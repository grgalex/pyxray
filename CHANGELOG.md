# Changelog

## 1.3.0 (unreleased)

- Data layout: install trees live at `data/install*/<n>/<name>/<version>/`, the shape every other per-package directory under `data/` has, and the library paths in bridges and call-graph nodes are prefixed `<name>/<version>/` (`pillow/12.2.0/PIL/_imaging...so`) instead of `<name>___<version>/`. Data directories written by earlier versions are not migrated.
- Fix: the cache files several runs share (a package's bridges, its partial call graph, the binary call graphs) are written through a temporary file and renamed into place, and a cached binary call graph is no longer rewritten on every visit. Two runs over one data directory could read a truncated file.
- Fix: a binary whose Ghidra analysis failed is left out of the XLCG, as `bincg_status.json` records, instead of the unifier aborting the run on the missing file.

## 1.2.0 (2026-11-26)

- Static ELF bridge scan, on by default: the binding tables (`PyMethodDef`, `PyGetSetDef`, `PyTypeObject`, `PyType_Spec`, `PyModuleDef`, cffi's `_cffi_globals`, PyO3's items) are read out of each extension module's ELF image and joined to the bridges the object-layout analysis finds. `pyxray static-bridges FILE.so` runs it on one file, `--no-static-scan` turns it off.
- GC heap scan, on by default: after each extension module's object layout is read, every object the garbage collector tracks is examined too, so a callable stored nowhere `dir()` reaches is still a bridge. `--no-gc-heap` turns it off. A bridges file made without the scan is analysed again by a run that wants it.
- Bridges through programmatically loaded libraries: calls through `ctypes.CDLL`, `cdll.LoadLibrary`, cffi's `dlopen` and `numpy.ctypeslib.load_library` handles become bridges to the library's functions (PyCG fork).
- Bridges are a property of the package: `pyxray bridges` writes every bridge a package exposes, and `pyxray xlcg` resolves the call graph's names against that table (`--bridges-from bridges`, the default).
- Module imports in the call graph are resolved to the module's `PyInit_` bridge.
- Bridges into stripped extension modules are named by address (`FUN_<addr>`) and matched in the binary call graph.
- Analyse a deployed environment: `--install-dir` and `--app-dir` take a site-packages and an application directory as they are deployed, `scripts/build-target-image.sh` builds the analysis image `FROM` the deployment image, and `--syms-from-source` takes symbol names from debug builds while keeping the deployed paths and linkage (`docs/deployment-scan.md`).
- `--run-label`: several analyses of one target in one data directory. Each run's artifacts live in their own directory, binary call graphs are content-keyed and shared between runs, and `bridge-reach` reuses the XLCG's cache and analysis tree.
- `--app-max-iter` and `--pycg-time-budget` bound what PyCG spends on a large target.
- Modules named for what they do: `pypi_unistitch.py` is `xlcg.py` (class `XlcgPipeline`), `analyze_separate_so.py` is `object_layout.py`, `pyxray_bridges.py` is `bridges.py`, `produce_partial_cg.py` is `python_cg.py` (class `PyCGRunner`), `unify_cg_all_binary.py` is `unify.py`, `reach_sane.py` is folded into `reachability.py`, the call-chain tool is `pyxray.tools.call_chain`, and `utils.py` is split: the data-directory layout is `paths.py`, Ghidra's addressing and warm-up are `ghidra.py`.
- Fix: a submodule is loaded under its real parent package. Every pyyaml bridge was named `_yaml.X` and seven numpy.random modules gave no bridges at all.
- Fix: libraries behind symlinked install entries are found. The stitcher analysed no package binary at all for such installs.
- Fix: the analysis stops when gdb cannot attach (no `SYS_PTRACE`) instead of naming every bridge `FUN_<addr>`.
- Fix: Ghidra starts once before a parallel batch. Concurrent first starts under `-j` raced on its settings directory.
- Fix: source builds never reuse pip's wheel cache, which defeated per-package build options.

## 1.0.1 (2026-07-08)

- Run containers as the non-root user `pyxray` (UID 1000).

## 1.0.0 (2026-07-07)

- Initial release.
