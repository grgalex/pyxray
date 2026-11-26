# PyXray Advanced Usage

This document covers the CLI, every subcommand, the architecture, and the on-disk data layout. For a quickstart, see the [README](../README.md). For installation (Docker, pip, or manual setup without Docker), see [installation.md](installation.md).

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

Results are written as JSON under `data/bridges/`, organized by package name and version:
```bash
less data/bridges/c/charset_normalizer/3.4.4/bridges.json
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
- XLCGs: `data/runs/<first_char>/<pkg>/<version>/<label>/xlcg/xlcg.json`
- Reached XLCGs (reachable subgraph): `data/runs/<first_char>/<pkg>/<version>/<label>/reached_cg/reached.json`

#### Bridges and leaf bridges: `--bridges-from`

A package's **bridges** (`data/bridges/<snip>/bridges.json`, what
`pyxray bridges` writes) are every bridge its extension modules expose. Its
**leaf bridges** in a run (`<run>/leaf_bridges/<snip>/leaf_bridges.json`)
are the ones its Python call graph reaches, attached to the names it reaches
them by; they are what the XLCG is built from. `--bridges-from` says how they
are computed:

- `--bridges-from bridges` (the default): `pyxray.resolve_bridges` resolves
  the package's PyCG names against its bridges, without gdb. The bridges file
  is reused when its `lib_shas` match the binaries of the run's analysis
  tree, and walked again (as `pyxray bridges` does) otherwise. An import of a
  compiled module (`/M/`) becomes the file's `PyInit_*` export, read from the
  ELF; an attribute (`/M/attr`) or an external name becomes the C function
  behind the imported object, named by the ELF symbol at its address (or
  Ghidra's `FUN_<addr>_<lib>` label); a method on a returned object
  (`/M/a.b`) becomes the package's bridges whose attribute is `b` (one leaf
  bridge per row, marked `ambiguous: n` when there are several); a `dlopen:`
  symbol becomes the library's export. Names it cannot resolve are listed
  under `unresolved` with the reason.
- `--bridges-from leaf-bridges`: the candidate-driven path. Every PyCG name
  without line numbers, plus its dotted prefixes, is imported, the C pointer
  is read out of the object, and gdb names the function (`sudo gdb --pid`);
  `candidates.json` is kept beside the output.

```bash
pyxray xlcg pillow:12.2.0 --bridges-from leaf-bridges --run-label leaf
```

An existing leaf-bridges file is reused only when it was made the same way.
`xlcg.json` itself is not keyed by it: to compare the two on one target,
give each a different `--run-label` (or pass `-A`). Data written under the
earlier file names is read where it is.

### CVE reachability analysis

Check if a client is transitively affected by a CVE in a dependency:

```bash
# CVE-2024-28219 affects symbol `buildTransform` in Pillow < 10.3.0
# Check if thumbor:7.7.4 reaches the vulnerable symbol
grep -r buildTransform data/runs/t/thumbor/7.7.4/wheels/reached_cg/reached.json
```

Find cross-language call chains reaching a vulnerable function:
```bash
python3 -m pyxray.tools.call_chain \
    -i data/runs/t/thumbor/7.7.4/wheels/reached_cg/reached.json \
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
- `data/runs/<first_char>/<pkg>/<version>/<label>/bloat/bloat.json` — Bloat metrics for the target package and all dependencies (Python + binary functions, files, sizes, per-library breakdown)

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
pyxray [-v] [--log LEVEL] [--version] <command> [PACKAGE...] [options]

Commands:
  bridges         Find Python-to-native bridges of the package itself (deps excluded)
  bridge-reach    Compute native reachability from ANY bridge (baseline for CVE reachability)
  xlcg            Compute cross-language call graph (XLCG)
  bloat           Calculate dependency bloat (requires prior xlcg)
  static-bridges  Read the binding tables out of extension module files

Global options (before the command):
  --version            Show version and exit
  -v, --verbose        Stream subprocess output in real time
  --log LEVEL          Logging level (debug, info, warning, error)

Package sources:
  PACKAGE              One or more packages as name:version (e.g. numpy:1.26.4)
                       or just name (e.g. pillow) to use the latest PyPI version
  -i, --input-file     CSV file with name:version entries (one per line)
  --source-dir DIR     Source project directory (auto-detect & install)
  --install-dir DIR    Deployed site-packages directory, analysed as it is
                       (nothing fetched from PyPI; binaries analysed as deployed
                       unless --syms-from-source)
  --app-dir DIR        With --install-dir: deployed application directory that
                       is the target (apps that run from a source tree)
  --app-exclude NAMES  Comma-separated --app-dir entries to skip
  --requirements FILE  Requirements file: deps for --source-dir, or the direct
                       deps of an --app-dir target

Options:
  -j, --jobs N         Number of parallel workers (default: 1)
  -A, --always         Force regeneration of all artifacts
  -B, --binary-always  Force binary CG regeneration via Ghidra (xlcg/bridge-reach)
  -W, --wheel-only     Use pre-built wheels instead of source builds
  --static-scan        Join the static ELF bridge scan to the object-layout
  --no-static-scan     analysis (default: on; bridges/bridge-reach/xlcg)
  --no-gc-heap         Skip the GC heap scan of the object-layout analysis
                       (default: on; bridges/bridge-reach/xlcg)
  --bridges-from SRC   bridges (default) or leaf-bridges: how xlcg resolves the
                       call graph's names to bridges
  --analysis-of N:V    bridges/bridge-reach: analyse the binaries of a completed
                       xlcg run of N:V instead of the install directory
  --app-max-iter N     Bound PyCG iterations on large targets (default: 1)
  --pycg-time-budget S Seconds PyCG may spend on one package (default: 0, none)
  --syms-from-source   With --install-dir: source-build deps for symbol names only;
                       paths, library set and linkage stay deployed (excludes -W)
  --build-options FILE JSON per-package pip_args/env for --syms-from-source builds
  --run-label LABEL    Keep this run's outputs apart from other runs of the same
                       target (default: wheels, or source-syms with --syms-from-source)
  -T, --table          Print ASCII summary table (bloat only)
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
  -> resolve_deps          -> runs/<snip>/<label>/dependencies/
  -> python_cg             -> data/partial_callgraphs/     (PyCG static analysis)
  -> bridges               -> data/bridges/                (a package's bridges: object layout
                                                            analysis + static ELF scan)
  -> resolve_bridges       -> runs/<snip>/<label>/leaf_bridges/  (leaf bridges)
  -> stitch                -> runs/<snip>/<label>/augstitched_cg/  (PyCG graphs + leaf bridges)
  -> xlcg                  -> data/cache/binary_cg/        (Ghidra via pyhidra, keyed by sha256)
  -> unify                 -> runs/<snip>/<label>/xlcg/
  -> reachability          -> runs/<snip>/<label>/reached_cg/
```

The dominant cost is Ghidra binary analysis (can take hours for large packages like `torch`).

### Key data formats (all JSON)

- **bridges**: `{count, modules, jump_libs, lib_shas, bridges: [{pyname, cfunc, library, attrs, owners, kinds}]}`
- **leaf bridges**: `{internal, external: [{pyname, cfunc, library}], ignored_libs, unresolved}`
- **Partial/unified CGs**: `{nodes: {id: {name, package[, library]}}, edges: [[src, dst], ...]}`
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
- `runs/<snip>/<label>/dependencies/` — a run's resolved dependency lists (`data/dependencies/` only for `--source-dir --requirements`)
- `data/partial_callgraphs/` — PyCG static call graphs
- `data/bridges/` — a package's bridges (per package/version, shared by every run)
- `runs/<snip>/<label>/leaf_bridges/` — a run's leaf bridges, one file per package
- `runs/<snip>/<label>/augstitched_cg/` — the stitched Python call graphs, leaf bridges attached
- `data/cache/binary_cg/{from-wheel,from-source,from-system}/` — Ghidra-extracted binary call graphs, keyed by the file's sha256 and shared by every run
- `runs/<snip>/<label>/xlcg/xlcg.json` — the cross-language call graph (XLCG) of a run
- `runs/<snip>/<label>/reached_cg/reached.json` — the reachable subgraph of a run's XLCG
- `data/bridge_reach/<snip>/bridge_reach.json` — native reachability from all bridges (per package, shared by every run)
- `runs/<snip>/<label>/bloat/bloat.json` — dependency bloat metrics
