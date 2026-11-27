# Analysing a deployed environment

This document describes how to obtain a cross-language call graph (XLCG) that
describes an application **exactly as deployed**: the application's own code,
the Python dependencies installed next to it, the native extension modules
those wheels ship, the system shared libraries they link against, and the
interpreter that runs them. Nothing is downloaded, rebuilt or modified.

## The two steps

### 1. Build a PyXray image on top of the deployment image

```bash
scripts/build-target-image.sh --base myapp:1.2.3 --tag pyxray-target:myapp
```

`Dockerfile.target` starts `FROM` the image you name and adds only the
analysis toolchain:

| Added | From | Why |
|---|---|---|
| `gdb`, `sudo`, `unzip`, `python3-pip`, `fontconfig` + a font, `ca-certificates` | the image's **own** package manager, via `scripts/install-packages.sh` | gdb ptraces the deployed interpreter, so it must be the target's own binary; Ghidra headless aborts without a font |
| `/opt/pyxray/jdk` (Temurin 21), `/opt/pyxray/ghidra` (Ghidra 11.2.1) | downloaded during the build, pinned by sha256 | Ghidra binary call graphs |
| `/opt/pyxray/lib` on `PYTHONPATH` | `pip install --target` with the **image's** interpreter | PyXray, PyCG, pyhidra. Not a virtualenv: `sys.executable` stays `/usr/bin/python3`, the deployment's own |

Nothing under the deployment's own paths is touched. The script then runs a
gate: `dpkg-query -W` of the base image versus the result. Every package that
existed in the base must keep the identical version; only additions are
allowed. The two package lists, the diff of added packages and the image ids
are written to `build/target/<tag>/` for the scan manifest.

There is no toolchain image to keep in step with the target. Ghidra's release
ships prebuilt linux_x86_64 natives that need only `GLIBC_2.14`, and Temurin's
JDK needs `GLIBC_2.15`, so both run on any glibc distribution. Override either
with `--jdk-url`/`--jdk-sha` and `--ghidra-url`/`--ghidra-sha`.

The one real constraint is that **the JVM must not require a newer glibc than
the target provides** — a JDK taken from an Ubuntu 24.04 image needs
`GLIBC_2.38` and will not load on bookworm (2.36). The build asserts
`java -version` before finishing, so this fails at build time with a clear
message rather than mid-scan.

Everything the analysis adds lives under `/opt/pyxray`, which is what
`pyxray.tools.scan_manifest --tool-prefix` checks against: an analysed binary
found under it means the toolchain leaked into the results.

The base image must be Debian or Ubuntu: the package gate in
`build-target-image.sh` and the ownership check in the scan manifest read
dpkg. `install-packages.sh` itself dispatches on
`apt-get`/`dnf`/`yum`/`apk`/`zypper`, so the package step is ready for other
distributions, but the gate is not. musl (Alpine) targets are **not**
supported. Ghidra's natives and the Temurin glibc build both need glibc.

### 2. Run PyXray inside it

```bash
docker run --rm -it --cap-add=SYS_PTRACE \
    -v ${PWD}:/pyxray -w /pyxray pyxray-target:myapp
```

Bind-mount the PyXray checkout at `/pyxray` (results land in `/pyxray/data`,
owned by your user because the image's runtime user has your uid). Use a
fresh `data/` directory per deployment image so cached artifacts never cross
environments.

A pip-installed target:

```bash
pyxray xlcg --install-dir /opt/venv/lib/python3.11/site-packages mypackage:1.2.3
```

An application that runs from a source tree and is not a distribution:

```bash
pyxray xlcg --install-dir /srv/venv/lib/python3.11/site-packages \
            --app-dir /srv/app --app-exclude docs,contrib \
            --requirements /srv/app/requirements.txt \
            myapp:3f9c2d1
```

Then, as usual, `pyxray bridge-reach ...` and `pyxray bloat -T ...` with the
same arguments, and:

```bash
python3 -m pyxray.tools.scan_manifest myapp:3f9c2d1 \
    --meta target_image=myapp:1.2.3 --meta app_commit=3f9c2d1 \
    --dpkg-baseline /pyxray/build/target/pyxray-target_myapp/dpkg-base.txt
```

## What `--install-dir` means

The directory is the source of truth. PyXray

- resolves dependencies with `pipdeptree` over it: every installed
  distribution is a dependency (pip, setuptools and wheel included, since they
  are in the environment; they end up unreachable in the graph);
- takes each dependency's files from its `dist-info/RECORD`, so PyCG reads the
  deployed Python sources and no solo copy is fetched from PyPI;
- runs bridge detection by importing the deployed extension modules under the
  analysis interpreter, which is why that interpreter must share their ABI
  (the derived image guarantees this);
- runs `ldd` on the deployed `.so` files, inside the deployment image, and adds
  every resolved system library plus the interpreter binary to the analysis;
- disassembles the deployed `.so` files with Ghidra in place;
- never invokes pip. Source builds are disabled: a rebuilt binary is not the
  deployed one, so `-W` is implied.

If a dependency has no dist-info in the directory, that is an error in the
environment and PyXray stops rather than falling back to PyPI.

## What `--app-dir` means

The target is the application directory. Its top-level packages and modules
(directories containing `.py` files, with or without `__init__.py`, and
top-level `.py` files other than `setup.py`) are the target's code; `docs`,
`static`, `templates`, `__pycache__` and anything in `--app-exclude` are
skipped. PyXray keeps an internal index of the app under
`data/install_solo/<n>/<name>/<version>/` (symlinks plus a minimal dist-info
that exists only there). The `name:version` you pass is a label; a git SHA is
fine. `--requirements` marks which installed packages are the app's direct
dependencies; the full set is still what is installed.

## `--syms-from-source`: symbol names from debug builds, everything else deployed

Stripped wheels cost symbol names, not structure. With `--syms-from-source`
(only meaningful together with `--install-dir`; excludes `-W`) PyXray
additionally source-builds every dependency **at its installed version** with
debug flags (`-g -O0 -fno-inline`) into `data/install_source/`, and then:

| Stage | Reads | Labelled as |
|---|---|---|
| gdb bridge detection | the debug build of each extension module | the deployed path relative to site-packages |
| Ghidra on an extension module | the debug build, when one exists for that module | the deployed path (cached under `data/cache/binary_cg/from-source/`, keyed by the build's sha256) |
| Ghidra on a vendored library (`<pkg>.libs/...`) | the deployed file, as shipped | the deployed path |
| Library set and `ldd` closure | the deployed `.so` files only | unchanged |
| System libraries | the deployment image's own | unchanged |

So the graph still describes the deployed wheels and their linkage (a debug
`PIL/_imaging` calls `jpeg_read_header`, and that resolves into the vendored
`pillow.libs/libjpeg-*.so` exactly as in the wheel), while function names
inside extension modules come from DWARF instead of `FUN_<addr>`. The
scan manifest records `symbols_from` next to the deployed `path` for
every substituted binary.

Only Python extension modules (files exporting `PyInit_*`) are ever
substituted. Libraries a wheel ships next to its modules (`pymupdf/libmupdf.so.29.0`,
`<pkg>.libs/*`) are analysed as shipped: a source build may produce another
version of them. A debug build is also rejected, and the deployed module kept,
when its linkage differs from the deployed module's in either direction or it
no longer exports a symbol the wheel exports:

| `syms_fallback_reason` | What it means |
|---|---|
| `debug build links [...], which the deployed module embeds statically (not in its linkage)` | The build links a library the wheel compiled in (cffi's libffi, numpy's OpenBLAS): the debug graph would push that code out of the module into a library the scan does not have. |
| `debug build lacks deployed linkage: libavcodec, libavformat, ...` | The build was configured without something the wheel has (`-DWITH_FFMPEG=OFF -DWITH_QT=OFF` for opencv-python), so it imports no symbol of those libraries and nothing in the scan ever reaches them. Comparison is by `lib_stem`; a *system* C/C++ runtime library (`libpthread`, `librt`, `libdl`, `libgcc_s`, `libstdc++`, the loader) is excused as a build-environment difference, a library the wheel vendors never is. |
| `debug build lacks N exported symbols of the deployed module, e.g. [...]` | The wheel has code the build does not (Pillow's `_imagingft` built without raqm). |

The reason is recorded per binary in `bincg_status.json` and the
scan manifest (`syms_fallback_reason`).

Caveats: a debug build is a *similar* binary, not the same one. Inlined
functions reappear as nodes, optional features may differ from the wheel, and a
package that fails to build falls back to its wheel (recorded in
`data/install_source/<n>/<name>/<version>.fallbacks.json`). pip's isolated build environment is
constrained to `setuptools<82` so that sdists importing `pkg_resources` still
build.

### Making the source builds succeed for a given application

The analysis image needs compilers: `scripts/build-target-image.sh
--with-build-tools` adds build-essential and the common -dev headers (the dpkg
gate still applies: the deployment's own packages are unchanged). What a given
application's dependencies need beyond that is application-specific and lives
next to the scan, not in PyXray:

- `--build-deps FILE`: extra apt packages, one per line (for example
  `libpq-dev` for psycopg2, `libsasl2-dev` for python-ldap);
- `--build-pip FILE`: extra pip packages for the tool directory
  `/opt/pyxray/lib`, one per line (for example a pinned `swig` when a
  package's setup.py pulls the newest SWIG and its generated code no longer
  compiles);
- build environment variables, passed with `docker run --env-file` (for
  example the variables that point such a package at that SWIG).

Find out what is missing *before* the long scan with the pre-flight, which runs
only the source-build step into the data directory (the scan then reuses it):

```bash
python3 -m pyxray.tools.source_build_check --install-dir ... --app-dir ... -j 8 myapp:3f9c2d1
```

It prints one line per dependency with extension modules (built, FALLBACK, or
incomplete when the build reproduces only some of the wheel's modules) and
exits 1 if anything fell back or is incomplete. Pure-Python packages are
skipped. Fix the inputs, rebuild the image, rerun with `--only <pkg>`. Rust packages
(cryptography) bootstrap their own toolchain during the build; large packages
take long (opencv-python ~20 min, PyMuPDF ~11 min).

## Scan manifest

`python3 -m pyxray.tools.scan_manifest name:version` writes
`scan_manifest/manifest.json` in the run's directory
(`data/runs/<n>/<name>/<version>/<run-label>/`) with, for every binary that
entered the graph: path, sha256, and owner (pip `name:version` via RECORD, or
Debian package and version via `dpkg -S`). It also records the interpreter,
the full `ldd` closure per binary (the run's `system_deps/`), which binaries
were skipped or failed Ghidra (the run's `bincg_status/`), and
bridge-detection hops that were ignored. Pass the run's `--run-label` when it
is not `wheels` (a `--syms-from-source` run is labelled `source-syms`). Two invariants are enforced (exit status 1 on violation):

- no analysed binary lies under the toolchain prefix `/opt/pyxray`;
- with `--dpkg-baseline`, every system library is owned by a package that was
  in the unmodified deployment image, at the same version.

## Known limits

- `ldd` follows link-time dependencies only. A library loaded at runtime is
  analysed only when the Python code names it through `ctypes`, `cffi` or
  `numpy.ctypeslib` and the call graph resolves the name. Other `dlopen`
  targets are not analysed.
- Deployed wheels are usually stripped. gdb names a bridge's C function only
  if it is an exported symbol, and Ghidra labels non-exported functions
  `FUN_<addr>`. Bridge discovery itself is unaffected (it works from object
  layout). `--syms-from-source` (above) recovers the names.
- Reachability roots are every function of the target, not its real entry
  points (WSGI app, management commands); reachable sets over-approximate.
- Transitive dependency versions are whatever the image build resolved; tie
  results to the image digest, not only to the source commit.
- PyCG with unbounded iterations over a large application can take a long
  time.
