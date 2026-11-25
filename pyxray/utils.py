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


_GHIDRA_STARTED = False


def ghidra_warm_up(pending, workers):
    """Start Ghidra once, alone, before `workers` instances start at once.

    pyhidra's first start on a machine writes the user settings directory:
    it creates it, saves the JDK it found and installs its plugin there.
    Several first starts race on those writes and the losers die on
    startup ("Failed to create directory ...", LaunchSupport exit 1), so
    a scan's first parallel batch lost libraries at random. With fewer
    than two uncached libraries, or one worker, nothing races. Returns
    whether a warm-up ran; a failed one is a warning, the per-library
    retry still stands."""
    global _GHIDRA_STARTED
    if _GHIDRA_STARTED or pending < 2 or workers < 2:
        return False
    import sys
    log.info("Starting Ghidra once before the parallel binary call graphs")
    try:
        run_cmd_checked([sys.executable, '-c',
                         'import pyhidra; pyhidra.start()'], timeout=900)
    except PyXrayError as e:
        log.warning(f"Ghidra warm-up failed; parallel starts may race: "
                    f"{str(e)[:200]}")
        return False
    _GHIDRA_STARTED = True
    return True


def create_dir(path):
    p = Path(path)
    if not p.exists():
        p.mkdir(parents=True)


def find_git_root():
    path = Path.cwd()
    if (path/".git").exists():
        return path.as_posix()
    for parent in path.parents:
        if (parent/".git").exists():
            return parent.as_posix()
    # Not inside a git repo — use cwd as data root
    log.warning(f"Not inside a git repository; using {path} as data root")
    return path.as_posix()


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


def xlcg_path(run_d):
    """The run's XLCG file: xlcg/xlcg.json, or the pre-rename unified_cg/unified.json
    when only that exists (older runs)."""
    new = os.path.join(run_d, 'xlcg', 'xlcg.json')
    old = os.path.join(run_d, 'unified_cg', 'unified.json')
    return old if (not os.path.exists(new) and os.path.exists(old)) else new


def package_bridges_path(git_root, name, version):
    """A package's bridges: every Python-to-native bridge its extension
    modules expose, found by the module walk (`pyxray bridges`)."""
    return os.path.join(git_root, 'data', 'bridges', namesnip(name, version),
                        'bridges.json')


def legacy_package_bridges_path(git_root, name, version):
    """Where a package's bridges lived before the rename."""
    return os.path.join(git_root, 'data', 'star_bridges',
                        namesnip(name, version), 'starbridges.json')


def leaf_bridges_path(run_d, name, version):
    """A run's leaf bridges of one package: its bridges that the package's
    Python call graph reaches, attached to the names it reaches them by."""
    return os.path.join(run_d, 'leaf_bridges', namesnip(name, version),
                        'leaf_bridges.json')


def legacy_leaf_bridges_path(run_d, name, version):
    """Where a run's leaf bridges lived before the rename."""
    return os.path.join(run_d, 'bridges', namesnip(name, version),
                        'bridges.json')


def existing_or_legacy(new, old, what):
    """`new` unless only `old` exists, in which case `old`, said out loud:
    data written before a rename is read where it is, not recomputed."""
    if not os.path.exists(new) and os.path.exists(old):
        log.info(f"{what}: found under its old name at {old} "
                 f"(new name: {new})")
        return old
    return new


def run_dir(git_root, name, version, run_label):
    """Directory holding every artifact of one analysis run."""
    return os.path.join(git_root, 'data', 'runs',
                        namesnip(name, version), run_label)


def analysis_tree_path(git_root, analysis_of, run_label):
    """The analysis tree of a completed run named `<name>:<version>`."""
    name, version = analysis_of.split(':', 1)
    return os.path.join(run_dir(git_root, name, version, run_label),
                        'analysis-tree')


def binary_cg_path(git_root, origin, pkg, version, lib, digest):
    """Cache path of one binary call graph.

    `origin` says where the analysed file came from ('from-wheel',
    'from-source', 'from-system'), which is what a reader wants to know at a
    glance; `digest` is the sha256 prefix of that exact file, which is what
    makes reuse correct. Two builds of the same version, or the same library in
    two images, never collide.
    """
    if origin == 'from-system':
        return os.path.join(git_root, 'data', 'cache', 'binary_cg', origin,
                            f"{os.path.basename(lib)}.{digest}.json")
    return os.path.join(git_root, 'data', 'cache', 'binary_cg', origin,
                        namesnip(pkg, version), f"{lib}.{digest}.json")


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


def bincg_add_fun_suffix(lib, bincg_path):
    # Add extra lib-specific suffix on FUN_* nodes to avoid clashes
    # with similarly-named nodes from other binaries when stitching.
    suffix = lib.replace('/', '_')
    with open(bincg_path, 'r') as infile:
        cg = json.loads(infile.read())
    nodes = cg["nodes"]
    for k in nodes.keys():
        if nodes[k]["name"].startswith("FUN_"):
            # Already processed
            if suffix in nodes[k]["name"]:
                return
            newname = nodes[k]["name"] + '_' + suffix
            cg["nodes"][k]["name"] = newname

    with open(bincg_path, 'w') as outfile:
        outfile.write(json.dumps(cg, indent=2))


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

# Ghidra rebases an object whose lowest PT_LOAD vaddr is 0 — every shared
# library, and every PIE — onto this image base, so a function at file vaddr
# 0xcd0 is `FUN_00100cd0`. A non-PIE executable keeps its own vaddrs.
GHIDRA_DEFAULT_IMAGE_BASE = 0x100000


def elf_min_load_vaddr(path):
    """Lowest p_vaddr among the PT_LOAD segments, or None if not an ELF."""
    from pyxray.elf import read_or_none
    elf = read_or_none(path)
    return elf.min_load_vaddr() if elf is not None else None


def ghidra_address_delta(path):
    """What Ghidra adds to a file vaddr of this binary, or None if unknown."""
    min_vaddr = elf_min_load_vaddr(path)
    if min_vaddr is None:
        return None
    return GHIDRA_DEFAULT_IMAGE_BASE if min_vaddr == 0 else 0


def bincg_fun_node_name(vaddr, lib, delta=GHIDRA_DEFAULT_IMAGE_BASE):
    """Name of the call-graph node for the unnamed function at `vaddr`.

    Ghidra labels it `FUN_<8 hex digits>` of its rebased address;
    `bincg_add_fun_suffix` then appends the library path so that two binaries
    cannot collide. Producing the final name here means an address-matched
    bridge needs no special case in any consumer: it is an ordinary
    symbol-named bridge whose symbol happens to be Ghidra's label.
    """
    return "FUN_%08x_%s" % (vaddr + delta, lib.replace('/', '_'))


def is_address_derived_target(cfunc):
    """Was this bridge target named after an address rather than a symbol?"""
    return isinstance(cfunc, str) and cfunc.startswith('FUN_')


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
