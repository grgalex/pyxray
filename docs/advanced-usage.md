# PyXray Advanced Usage

This document covers the full CLI surface, every subcommand, the architecture, and the on-disk data layout. For a quickstart, see the [README](../README.md). For installation (Docker, pip, or manual setup without Docker), see [installation.md](installation.md).

## Table of Contents

- [Usage](#usage)
  * [Find bridges for PyPI packages](#find-bridges-for-pypi-packages)
  * [Bridge reachability analysis](#bridge-reachability-analysis)
  * [Construct cross-language call graphs (XLCGs)](#construct-cross-language-call-graphs-xlcgs)
  * [CVE reachability analysis](#cve-reachability-analysis)
  * [Dependency bloat quantification](#dependency-bloat-quantification)
  * [Batch processing and parallelism](#batch-processing-and-parallelism)
  * [Wheel-only mode](#wheel-only-mode-faster-less-accurate)
  * [Analyzing local projects](#analyzing-local-projects)
- [CLI Reference](#cli-reference)
- [Development](#development)
- [Architecture](#architecture)
- [Data Directory Layout](#data-directory-layout)

## Usage

All examples below assume you are running inside the Docker container, or have installed PyXray with all required system dependencies.

### Find bridges for PyPI packages

There is no need for a-priori knowledge that a Python package contains native extensions. If the package has no native extensions, PyXray will simply output zero bridges.

Bridges are detected for the given package itself — its dependencies are not scanned. (Dependency packages get their own bridge analysis when processed, e.g. as part of an `xlcg` run.)

```bash
pyxray bridges charset-normalizer:3.4.4
```

If you omit the version, PyXray automatically resolves the latest version from PyPI:
```bash
pyxray bridges charset-normalizer
```

Analyze multiple packages at once:
```bash
pyxray bridges charset-normalizer:3.4.4 pillow:12.0.0
```

Results are written as JSON under `data/star_bridges/`, organized by package name and version:
```bash
less data/star_bridges/c/charset_normalizer/3.4.4/starbridges.json
```

A bridge file contains:

- **objects_examined**: Total Python objects examined
- **callable_objects**: Python callables found
- **foreign_callable_objects**: Callables backed by foreign or FFI targets
- **duration_sec**: Scan time in seconds
- **count**: Number of detected Python-to-native bridges
- **modules**: Modules yielding foreign callables
- **jump_libs**: Native libraries containing at least one bridged symbol
- **bridges**: Python-to-native edges (`pyname`, `cfunc`, `library`)

Example bridge entry:
```json
{
  "pyname": "nacl._sodium.lib.crypto_aead_chacha20poly1305_abytes",
  "cfunc": "_cffi_f_crypto_aead_chacha20poly1305_abytes",
  "library": "pynacl___1.5.0/nacl/_sodium.abi3.so"
}
```

### Bridge reachability analysis

The `bridge-reach` command computes which native functions are reachable from ANY Python-to-native bridge: it starts from every bridge detected by object layout analysis and follows the Ghidra-extracted binary call graphs.

This is the **baseline (upper bound) for CVE reachability analysis**. `xlcg` is stricter — it only crosses bridges that are actually invoked along the Python call graph — whereas `bridge-reach` assumes every bridge can be called. Reading the two together:

- If a vulnerable native symbol is **not** in the `bridge-reach` output, no Python code path can ever reach it, so a "not affected" verdict from `xlcg` can be trusted.
- If it **is** reachable per `bridge-reach` but absent from the `xlcg` reached graph, reachability hinges on the Python-side call graph — scrutinize a "not affected" verdict more closely (e.g. dynamic calls that static analysis may have missed).

```bash
pyxray bridge-reach numpy:1.26.4
```

Output: `data/bridge_reach/<first_char>/<pkg>/<version>/bridge_reach.json`

### Construct cross-language call graphs (XLCGs)

```bash
pyxray xlcg thumbor:7.7.4
```

This runs the full pipeline: dependency resolution, Python call graph construction (PyCG), bridge identification, binary call graph extraction (Ghidra), graph stitching, and reachability analysis.

It is normal for binary call graph generation of large binaries to take a significant amount of time. Binary call graphs are cached and reused across packages that share the same native dependency.

Outputs:
- Unified XLCGs: `data/unified_cg/pypi/<first_char>/<pkg>/<version>/unified.json`
- Reached XLCGs (reachable subgraph): `data/reached_cg/pypi/<first_char>/<pkg>/<version>/reached.json`

### CVE reachability analysis

Check if a client is transitively affected by a CVE in a dependency:

```bash
# CVE-2024-28219 affects symbol `buildTransform` in Pillow < 10.3.0
# Check if thumbor:7.7.4 reaches the vulnerable symbol
grep -r buildTransform data/reached_cg/pypi/t/thumbor/7.7.4/reached.json
```

Find cross-language call chains reaching a vulnerable function:
```bash
python3 -m pyxray.call_chain \
    -i data/reached_cg/pypi/t/thumbor/7.7.4/reached.json \
    -s buildTransform
```

Example output:
```json
[
  "thumbor.engines.pil.Engine.read",
  "thumbor.utils.ensure_srgb",
  "PIL.ImageCms.ImageCmsTransform.__init__",
  "PIL._imagingcms.buildTransform",
  "buildTransform"
]
```

### Dependency bloat quantification

Quantify unused dependency code (requires a prior `xlcg` run):

```bash
pyxray bloat thumbor:7.7.4
```

Print an ASCII summary table:
```bash
pyxray bloat thumbor:7.7.4 -T
```

Output:
- `data/bloat/<pkg>/<version>/bloat.json` — Bloat metrics for the target package and all dependencies (Python + binary functions, files, sizes, per-library breakdown)

### Batch processing and parallelism

Process packages from a CSV file (one `name:version` per line):
```bash
pyxray xlcg -i packages.csv
```

Run with parallel workers:
```bash
pyxray xlcg -i packages.csv -j 4
```

### Wheel-only mode (faster, less accurate)

By default, PyXray builds packages from source (`--no-binary`) with debug flags to maximize the number of symbols available for Ghidra binary analysis. This produces richer call graphs but is slower — source builds compile C/C++/Rust extensions from scratch.

Pass `-W` to skip source builds and install pre-built wheels instead:
```bash
pyxray xlcg cryptography:42.0.0 -W
pyxray bridges pillow -W
```

This is useful for quick exploratory runs or when source builds fail due to missing build-time dependencies. The trade-off: pre-built wheels are often stripped, so Ghidra extracts fewer symbols and the resulting call graphs may be less complete.

### Analyzing local projects

Analyze a source project directory (auto-detects name/version from `pyproject.toml`, `setup.cfg`, or `setup.py`):
```bash
pyxray xlcg --source-dir /path/to/myproject
```

A bare clone of a pip-installable repository works directly:
```bash
git clone --depth 1 --branch 3.0.3 https://github.com/pallets/markupsafe.git
```

```bash
pyxray xlcg --source-dir markupsafe
```

To pin the dependency versions used during analysis of a source project, pass `--requirements` (one `name:version` per line):
```bash
pyxray xlcg --source-dir /path/to/myproject --requirements deps.txt
```

Analyze against a pre-installed site-packages directory:
```bash
pyxray xlcg --install-dir /opt/venv/lib/python3.10/site-packages mypackage:1.0.0
```

## CLI Reference

```
pyxray <command> [PACKAGE...] [options]

Commands:
  bridges       Find Python-to-native bridges of the package itself (deps excluded)
  bridge-reach  Compute native reachability from ANY bridge (baseline for CVE reachability)
  xlcg          Compute cross-language call graph (XLCG)
  bloat         Calculate dependency bloat (requires prior xlcg)

Package sources:
  PACKAGE              One or more packages as name:version (e.g. numpy:1.26.4)
                       or just name (e.g. pillow) to use the latest PyPI version
  -i, --input-file     CSV file with name:version entries (one per line)
  --source-dir DIR     Source project directory (auto-detect & install)
  --install-dir DIR    Pre-installed site-packages directory
  --requirements FILE  Requirements file (name:version per line) for --source-dir deps

Options:
  --version            Show version and exit
  -j, --jobs N         Number of parallel workers (default: 1)
  -A, --always         Force regeneration of all artifacts
  -B, --binary-always  Force binary CG regeneration via Ghidra (xlcg/bridge-reach)
  -W, --wheel-only     Use pre-built wheels instead of source builds (see below)
  -T, --table          Print ASCII summary table (bloat only)
  -v, --verbose        Stream subprocess output in real time
  --log LEVEL          Logging level (debug, info, warning, error)
```

## Development

### Install for development

```bash
pip install -e ".[dev]"
```

### Run tests

Unit tests (no Docker required):
```bash
pytest
```

Integration tests (require Docker image):
```bash
pytest tests/test_integration.py -v -s -m integration
```

Force full regeneration (passes `-A` to all pyxray commands):
```bash
pytest tests/test_integration.py -v -s --force-regen
```

Unit tests cover core utilities, installer module discovery, CLI argument parsing, and bloat helpers.
Integration tests run the full pipeline inside Docker (bridge detection, XLCG construction).

## Architecture

The pipeline runs sequentially; each stage caches output under `data/`:

```
Input (package:version)
  -> resolve_deps          -> data/dependencies/
  -> produce_partial_cg    -> data/partial_callgraphs/     (PyCG static analysis)
  -> pyxray_bridges        -> data/star_bridges/           (object layout bridge detection)
  -> augment_partial_cg    -> data/augmented_partial_cg/
  -> stitch                -> data/augstitched_cg/
  -> pypi_unistitch        -> data/binary_callgraphs/      (Ghidra via pyhidra)
  -> unify_cg_all_binary   -> data/unified_cg/
  -> reachability          -> data/reached_cg/
```

The dominant cost is Ghidra binary analysis (can take hours for large packages like `torch`).

### Key data formats (all JSON)

- **star_bridges**: `{count, modules, jump_libs, bridges: [{pyname, cfunc, library}]}`
- **Partial/unified CGs**: `{nodes: {id: {name, type}}, edges: {src: [dests]}}`
- **Reached CGs**: filtered subgraph showing only reachable code

### Project structure

```
pyxray/              Python package (all pipeline modules)
  cli.py             CLI entry point
  utils.py           Shared utilities
  installer.py       Unified package installer
  ...                Pipeline stage modules
tests/               Test suite (pytest)
PyCG/                PyCG static analysis tool (git submodule)
ghidra-callgraph/    Ghidra binary CG extractor (git submodule)
Dockerfile           Slim Docker image (pyxray-slim:latest)
Dockerfile.extras    Default Docker image (pyxray:latest)
pyproject.toml       Package metadata and build config
```

## Data Directory Layout

`data/` is initially empty and populated at runtime:
- `data/install/` — wheel installs (dep resolution, stitching, lib discovery)
- `data/install_source/` — source builds with debug flags (GDB bridge detection)
- `data/install_solo/` — solo installs, no deps (PyCG top-level discovery)
- `data/install_wheel/` — binary wheel installs of deps (ldd, Ghidra)
- `data/dependencies/` — resolved dependency lists
- `data/partial_callgraphs/` — PyCG static call graphs
- `data/star_bridges/` — bridge cache (per package/version)
- `data/bridges/` — GDB-based bridge candidates (xlcg pipeline)
- `data/augmented_partial_cg/` — augmented Python call graphs
- `data/augstitched_cg/` — stitched Python call graphs
- `data/binary_callgraphs/` — Ghidra-extracted binary call graphs
- `data/unified_cg/` — final cross-language call graphs (XLCGs)
- `data/reached_cg/` — post-reachability XLCGs
- `data/bridge_reach/` — native reachability from all bridges
- `data/bloat/` — dependency bloat metrics
