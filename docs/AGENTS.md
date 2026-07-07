# AGENTS.md

This file provides guidance to AI coding agents when working with code in this repository.

## Project Overview

**PyXray** is a hybrid (static/dynamic) analysis tool that constructs cross-language call graphs (XLCGs) of Python packages with native extensions (ICSE'26 research artifact). It is a pip-installable Python package designed to run inside Docker.

## Docker Setup

The image is split in two:
- `Dockerfile` builds `pyxray-slim:latest` — minimal runtime (Python 3.12, GDB 15.1, OpenJDK 21 + Ghidra, pyxray + PyCG + ghidra-callgraph). Enough for `-W` wheel-only mode.
- `Dockerfile.extras` builds `pyxray:latest` (the default image) on top of `pyxray-slim:latest` — adds system `-dev` headers and Python build backends (cython, cmake, ninja, maturin, meson-python, scikit-build-core, setuptools-rust, auditwheel, etc.) needed to source-build user packages with native extensions.

Tests and full xlcg runs need `pyxray:latest` (the default image).

```bash
sudo docker build -t pyxray-slim:latest .
sudo docker build -f Dockerfile.extras -t pyxray:latest .
sudo docker run --name pyxray \
    -e GHIDRA_INSTALL_DIR=/ghidra --cap-add=SYS_PTRACE \
    --security-opt seccomp=unconfined -it --rm \
    -v ${PWD}:/pyxray -w /pyxray \
    pyxray:latest
```

For local (non-Docker) setup, see `docs/installation.md`.

## Package Structure

PyXray is a Python package (`pyxray/`) installable via `pip install .` or `pip install -e ".[dev]"`.

The `pyxray` CLI command is registered as an entry point in `pyproject.toml`:
```bash
pyxray bridges numpy:1.26.4
pyxray bridges pillow                  # latest version from PyPI
pyxray bridge-reach numpy:1.26.4
pyxray xlcg cryptography:42.0.0 -j 4
pyxray bloat numpy:1.26.4
```

Or via `python -m pyxray`. Individual modules can be invoked as `python -m pyxray.call_chain`, etc.

## CLI Usage

```bash
# Single package analysis
pyxray bridges numpy:1.26.4
pyxray bridges pillow                  # latest version from PyPI
pyxray bridge-reach numpy:1.26.4
pyxray xlcg cryptography:42.0.0
pyxray bloat numpy:1.26.4

# Batch processing from CSV file
pyxray bridges -i packages.csv
pyxray xlcg -i packages.csv -j 4

# Source directory analysis (auto-detect name/version)
pyxray xlcg --source-dir /path/to/project

# Pre-installed package analysis
pyxray xlcg --install-dir /opt/venv/lib/python3.10/site-packages numpy:1.0.0
```

Common flags: `--log debug`, `-A` (force regeneration), `-B` (force binary CG regeneration, xlcg/bridge-reach), `-j N` (parallel workers), `-W` (wheel-only, skip source builds), `--version`.

## Testing

```bash
pip install -e ".[dev]"
pytest
```

Tests cover core utilities, installer logic, CLI parsing, and bloat metrics. They run without Docker.

## Architecture

### Pipeline (runs sequentially, each stage caches output under `data/`)

```
Input (name:version)
  -> installer              -> data/install/, data/install_source/, data/install_solo/, data/install_wheel/
  -> resolve_deps           -> data/dependencies/           (pipdeptree)
  -> produce_partial_cg     -> data/partial_callgraphs/     (PyCG static analysis)
  -> find_candidates + analyze_candidates -> data/bridges/
  -> analyze_separate_so    -> data/star_bridges/           (object layout bridge detection)
  -> augment_partial_cg     -> data/augmented_partial_cg/
  -> stitch                 -> data/augstitched_cg/
  -> Ghidra (pyhidra)       -> data/binary_callgraphs/
  -> unify_cg_all_binary    -> data/unified_cg/
  -> reachability           -> data/reached_cg/
  -> bloat                  -> data/bloat/
```

Bridges and call graphs are cached per package version. The dominant cost is Ghidra binary analysis.

### Install directory layout

All installs are managed by `pyxray/installer.py` (PackageInstaller class):
- `data/install/{pkg___version}/` -- full install (wheels, for dep resolution, stitching, lib discovery)
- `data/install_source/{pkg___version}/` -- source build (--no-binary, debug flags, for GDB bridge detection)
- `data/install_solo/{pkg___version}/` -- solo install (package only, no deps)
- `data/install_wheel/{pkg___version}/` -- wheel install (binary wheels for ldd analysis)

Package names are normalized per PEP 503 (`PyJWT` -> `pyjwt`, `my-package` -> `my_package`) via `utils.normalize_name()`. All filesystem paths use normalized names for consistent caching. Path snippets use `utils.namesnip(name, version)` -> `first_char/normalized_name/version`.

Top-level module discovery uses `.dist-info/top_level.txt` as the primary strategy, with heuristic fallbacks.

### Error handling

Pipeline errors raise `utils.PyXrayError` (not return codes). The CLI catches exceptions at the top level. Use `utils.run_cmd_checked()` for subprocess calls that should fail on non-zero exit.

### Key data formats (all JSON)
- **star_bridges**: `{count, modules, jump_libs, bridges: [{pyname, cfunc, library}]}`
- **Partial/unified CGs**: `{nodes: {id: {name, type}}, edges: {src: [dests]}}`
- **Reached CGs**: filtered subgraph showing only reachable code
- **Bloat**: `{direct_dependencies: {...}, transitive_dependencies: {...}}` with per-package metrics and per-library binary breakdown

### Module responsibilities
| File | Role |
|------|------|
| `pyxray/cli.py` | CLI entry point (bridges, bridge-reach, xlcg, bloat subcommands) |
| `pyxray/installer.py` | Unified package installer and top-level discovery |
| `pyxray/pyxray_bridges.py` | Bridge finding via object layout analysis |
| `pyxray/bridge_reach.py` | Bridge reachability (bridges + Ghidra binary CGs + NetworkX DFS) |
| `pyxray/pypi_unistitch.py` | XLCG orchestrator (install, bridge, augment, stitch, Ghidra, unify) |
| `pyxray/resolve_deps.py` | Dependency resolution (DependencyResolver class) |
| `pyxray/produce_partial_cg.py` | PyCG partial call graph generation |
| `pyxray/reachability.py` | Reachability analysis (target-specific or batch) |
| `pyxray/reach_sane.py` | Core DFS reachability logic |
| `pyxray/bloat.py` | Bloat metric computation |
| `pyxray/python_dependencies.py` | Dependency tree extraction from installed packages |
| `pyxray/utils.py` | Shared utilities (CSV loading, subprocess, git root) |
| `pyxray/objects.py` | Data classes for bridges and hops |
| `ghidra-callgraph/` | Custom Ghidra call graph extraction via pyhidra (git submodule) |

### Subprocess-invoked modules

Some modules are invoked as separate processes for isolation (they manipulate `sys.path` to load user package code):
- `pyxray.analyze_candidates` -- GDB-based bridge candidate analysis
- `pyxray.analyze_separate_so` -- Runtime object layout bridge detection
- `pyxray.stitch` -- Python call graph stitching (imports user packages)
- `pyxray.python_dependencies` -- Dependency tree extraction
- `pyxray.bloat` -- Bloat metric computation

These are invoked via `sys.executable, '-m', 'pyxray.module_name'`.

### Data directory layout

`data/` is initially empty and populated at runtime:
- `data/install/<pkg___version>/` -- wheel installs (deps, stitching, lib discovery)
- `data/install_source/<pkg___version>/` -- source builds (debug symbols, GDB bridge detection)
- `data/install_solo/<pkg___version>/` -- solo installs (no deps)
- `data/install_wheel/<pkg___version>/` -- wheel installs (binary wheels for ldd)
- `data/star_bridges/<letter>/<pkg>/<version>/starbridges.json` -- bridge cache
- `data/bridge_reach/<letter>/<pkg>/<version>/bridge_reach.json` -- bridge reachability
- `data/binary_callgraphs/<letter>/<pkg>/<version>/` -- Ghidra-extracted binary graphs
- `data/unified_cg/pypi/<letter>/<pkg>/<version>/unified.json` -- final XLCGs
- `data/reached_cg/pypi/<letter>/<pkg>/<version>/reached.json` -- reachable subgraphs
- `data/bloat/<letter>/<pkg>/<version>/` -- bloat metrics

### Docker build assets

Single Dockerfile at repo root. Git submodules:
- `PyCG/` -- PyCG static analysis tool (submodule: github.com/grgalex/PyCG)
- `ghidra-callgraph/` -- Ghidra binary call graph extractor (submodule: github.com/grgalex/ghidra-callgraph)
