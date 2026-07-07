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
    """Run command with real-time output streaming."""
    import sys as _sys
    import threading
    import io

    cmd_str = ' '.join(str(o) for o in opts[:4])
    log.debug(f"Running: {cmd_str}")
    proc = sp.Popen(opts, stdout=sp.PIPE, stderr=sp.PIPE, text=True, shell=shell)

    out_lines = io.StringIO()
    err_lines = io.StringIO()

    def _stream(pipe, sink, prefix):
        for line in pipe:
            sink.write(line)
            _sys.stderr.write(f"  {prefix} {line}")
        pipe.close()

    t_out = threading.Thread(target=_stream, args=(proc.stdout, out_lines, '|'))
    t_err = threading.Thread(target=_stream, args=(proc.stderr, err_lines, '|'))
    t_out.start()
    t_err.start()

    proc.wait(timeout=timeout)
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
