"""Where PyXray's data directory keeps things.

Every path the pipeline reads or writes under data/ is made here, so a
rename of a directory is one change, and a file written before a rename
is read where it is (`existing_or_legacy`).
"""
import os
import logging
from pathlib import Path

from pyxray.utils import namesnip, normalize_name

log = logging.getLogger(__name__)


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


def pkg_label(name, version):
    """`<normalized name>/<version>`: the prefix of every library path a
    package's bridges and call-graph nodes carry, as in
    `pillow/12.2.0/PIL/_imaging.cpython-312-x86_64-linux-gnu.so`. The same
    two components end every per-package directory under data/."""
    return f"{normalize_name(name)}/{version}"


def strip_pkg_label(lib):
    """A library path without its `<name>/<version>/` prefix."""
    parts = lib.split('/', 2)
    return parts[2] if len(parts) == 3 else lib
