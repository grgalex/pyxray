import os
import re
import csv
import json
import logging
from pathlib import Path
import subprocess as sp

log = logging.getLogger(__name__)

# Global verbose flag — when True, subprocess output is streamed in real time
verbose = False


class PyXrayError(Exception):
    """Base exception for PyXray pipeline errors."""
    pass


def normalize_name(name):
    """Normalize package name per PEP 503 (using underscores for filesystem paths).

    PyJWT -> pyjwt, my-package -> my_package, My.Package -> my_package
    """
    return re.sub(r'[-_.]+', '_', name).lower()


def namesnip(name, version):
    """Build hierarchical path snippet: first_char/normalized_name/version."""
    norm = normalize_name(name)
    return f"{norm[0]}/{norm}/{version}"


def setup_logging(level_str):
    """Configure logging with the given level string."""
    levels = {
        "critical": logging.CRITICAL, "error": logging.ERROR,
        "warn": logging.WARNING, "warning": logging.WARNING,
        "info": logging.INFO, "debug": logging.DEBUG,
    }
    level = levels.get(level_str.lower(), logging.INFO)
    fmt = "%(asctime)s [%(levelname)s] %(message)s"
    logging.basicConfig(level=level, format=fmt, datefmt='%H:%M:%S')


import time as _time

class StageTimer:
    """Context manager for logging pipeline stages with timing."""

    def __init__(self, stage_label, logger=None):
        self.label = stage_label
        self.log = logger or logging.getLogger('pyxray')
        self.start = None

    def __enter__(self):
        self.start = _time.monotonic()
        self.log.info(f">>> {self.label}")
        return self

    def __exit__(self, *exc):
        elapsed = _time.monotonic() - self.start
        if elapsed < 60:
            t = f"{elapsed:.1f}s"
        else:
            t = f"{elapsed/60:.1f}m"
        if exc[0] is not None:
            self.log.error(f"<<< {self.label} FAILED ({t})")
        else:
            self.log.info(f"<<< {self.label} done ({t})")
        return False


def load_csv(filename):
    package_names = []
    with open(filename, 'r') as file:
        csv_reader = csv.reader(file)
        package_names = [row[0] for row in csv_reader if row]
    return package_names


def to_mod_name(name):
    return os.path.splitext(name)[0].replace("/", ".")


def repo_name_to_tuple(pkg):
    parts = pkg.split('/')
    user = parts[0]
    repo = parts[1]
    return (user, repo)


def pkg_name_to_tuple(pkg):
    parts = pkg.split(':')
    name = parts[0]
    version = parts[1]
    return (name, version)


def get_mod_import_name(mod_path, pkg_root_path):
    if pkg_root_path == 'naked':
        return os.path.basename(mod_path).split('.')[0]

    if mod_path.endswith(".so"):
        first_part = os.path.dirname(mod_path)
        last_part = os.path.basename(mod_path).split('.')[0]
        mod_path = os.path.join(first_part, last_part)

    rel = os.path.relpath(mod_path, pkg_root_path)
    import_name = os.path.basename(pkg_root_path) + '.' + to_mod_name(rel)

    return import_name


def run_cmd(opts, timeout=None, shell=False):
    if verbose:
        return _run_cmd_verbose(opts, timeout=timeout, shell=shell)
    cmd = sp.Popen(opts, stdout=sp.PIPE, stderr=sp.PIPE, text=True, shell=shell)
    out, err = cmd.communicate(timeout=timeout)
    ret = cmd.returncode
    log.debug(opts)
    log.debug("ret = %s" % ret)
    log.debug(out)
    log.debug(err)
    return ret, out, err


def _run_cmd_verbose(opts, timeout=None, shell=False):
    """Run command with real-time output streaming.

    The reader threads must drain the child's pipes whatever happens to the
    echo, or the child blocks in pipe_write forever and proc.wait() with it:
    our own stderr may be closed (``pyxray -v ... | head``), gone
    (``sys.stderr is None``) or unable to take a line, and a line need not
    decode (undecodable bytes are replaced, not raised on)."""
    import sys as _sys
    import threading
    import io

    cmd_str = ' '.join(str(o) for o in opts[:4])
    log.debug(f"Running: {cmd_str}")
    proc = sp.Popen(opts, stdout=sp.PIPE, stderr=sp.PIPE, text=True,
                    errors='replace', shell=shell)

    out_lines = io.StringIO()
    err_lines = io.StringIO()

    def _stream(pipe, sink, prefix):
        echo = True
        for line in pipe:
            sink.write(line)
            if not echo:
                continue
            try:
                # no flush: a line-buffered terminal flushes by itself, and a
                # failure that surfaces at a later write is caught here too
                _sys.stderr.write(f"  {prefix} {line}")
            except (AttributeError, OSError, ValueError):
                echo = False
        pipe.close()

    t_out = threading.Thread(target=_stream, args=(proc.stdout, out_lines, '|'))
    t_err = threading.Thread(target=_stream, args=(proc.stderr, err_lines, '|'))
    t_out.start()
    t_err.start()

    try:
        proc.wait(timeout=timeout)
    except sp.TimeoutExpired:
        # the child would otherwise outlive the call, still holding the pipes
        proc.kill()
        proc.wait()
        t_out.join()
        t_err.join()
        raise
    t_out.join()
    t_err.join()

    ret = proc.returncode
    log.debug("ret = %s" % ret)
    return ret, out_lines.getvalue(), err_lines.getvalue()


def run_cmd_checked(opts, timeout=None, shell=False):
    """Run command, raise PyXrayError on non-zero exit."""
    ret, out, err = run_cmd(opts, timeout=timeout, shell=shell)
    if ret != 0:
        cmd_str = ' '.join(str(o) for o in opts[:4])
        raise PyXrayError(f"Command failed (exit {ret}): {cmd_str}\n{err[:500]}")
    return out, err


def write_json_atomic(path, obj, indent=2):
    """Write `obj` as JSON to `path` through a sibling temporary file and
    os.replace, so a reader never sees a truncated file. Every file under
    data/ that more than one run reads (a package's bridges, its partial
    call graph, a binary call graph) is written this way."""
    tmp = path + '.tmp'
    with open(tmp, 'w') as f:
        json.dump(obj, f, indent=indent)
    os.replace(tmp, path)


def create_dir(path):
    p = Path(path)
    if not p.exists():
        p.mkdir(parents=True)


def sha256_file(path, chunk=1 << 20):
    """Hex sha256 of a file, streamed."""
    import hashlib
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for block in iter(lambda: f.read(chunk), b''):
            h.update(block)
    return h.hexdigest()


# A data directory holds two kinds of things, and they are keyed differently.
#
#   data/cache/   artifacts that are a pure function of their input, keyed by
#                 the input's content hash, shared by every run. Reuse is
#                 always correct, so the cache can be carried between
#                 environments and target versions.
#
#   data/runs/    artifacts that describe one analysis of one target: bridges,
#                 stitched graphs, the unified and reached graphs, bloat,
#                 the scan manifest. They depend on the whole configuration, cannot be
#                 hashed usefully, and so are given an identity instead.
#
# Install trees (data/install*) sit outside both: they are inputs supplied by
# the user or by pip, not results.


def write_json_atomic(path, data, indent=2):
    """Write JSON data to path atomically (write .tmp then rename)."""
    tmp = path + '.tmp'
    with open(tmp, 'w') as f:
        json.dump(data, f, indent=indent)
    os.rename(tmp, path)


def find_closest_match(query, options):
    import Levenshtein
    distances = {option: Levenshtein.distance(query, option) for option in options}
    return min(distances, key=distances.get)


# ---------------------------------------------------------------------------
# From a live address to a binary call-graph node
# ---------------------------------------------------------------------------
#
# gdb answers `info symbol` from the symbol tables of the loaded objects. A
# stripped extension module has no `.symtab`, and the functions a Python
# object points at (the `ml_meth` of a `PyMethodDef`, a `tp_*` slot) are
# `static` in every generated binding (Cython, pybind11, OpenCV's
# `pyopencv_cv_*`), so they are not in `.dynsym` either. gdb then answers
# "No symbol matches <addr>." and the hop used to be dropped: no bridge at
# all, silently.
#
# Ghidra names such a function after its address, so the address is still a
# usable join key. These helpers turn a runtime address into the node name the
# binary call graph gives that function.


class ProcessMaps:
    """File-backed mappings of a live process, address -> (file, file vaddr).

    The load bias of a mapped object is `start - offset` of its lowest
    mapping, so subtracting it from a runtime address gives the address the
    binary itself is compiled at — the one Ghidra reports, up to its image
    base.

    Of its lowest-*addressed* mapping, not the smallest `start - offset` over
    all of them: a file rewritten by patchelf (every auditwheel-repaired
    wheel) gains a PT_LOAD whose file offset lies far beyond its vaddr
    (Pillow's `_avif`: offset 0x15000 at vaddr 0x7000), which made the bias
    0xe000 too low and every address in the file a wrong `FUN_` name.
    """

    def __init__(self, pid='self', lines=None):
        self.ranges = []       # (start, end, path)
        self.bias = {}         # path -> load bias
        lowest = {}            # path -> start of its lowest mapping
        if lines is None:
            try:
                with open(f"/proc/{pid}/maps") as f:
                    lines = f.readlines()
            except OSError:
                lines = []
        for line in lines:
            parts = line.split(maxsplit=5)
            if len(parts) < 6:
                continue
            path = parts[5].strip()
            if not path or path.startswith('['):
                continue
            addrs, _perms, offset = parts[0], parts[1], parts[2]
            try:
                start, end = (int(x, 16) for x in addrs.split('-'))
                off = int(offset, 16)
            except ValueError:
                continue
            self.ranges.append((start, end, path))
            if path not in lowest or start < lowest[path]:
                lowest[path] = start
                self.bias[path] = start - off
        self.ranges.sort()

    def resolve(self, addr):
        """(mapped file, vaddr inside it) for a runtime address, or None."""
        import bisect
        if not self.ranges or addr is None:
            return None
        i = bisect.bisect_right(self.ranges, (addr, float('inf'), '')) - 1
        if i < 0:
            return None
        start, end, path = self.ranges[i]
        if not (start <= addr < end):
            return None
        return path, addr - self.bias[path]
