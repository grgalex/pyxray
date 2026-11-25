# PyXray Installation

There are two ways to install PyXray:

- [Via Docker (recommended)](#via-docker-recommended) — everything bundled, works out of the box
- [Manual setup (without Docker)](#manual-setup-without-docker) — local installation of all system-level prerequisites, then `pip install` from the repository

For usage instructions, see [advanced-usage.md](advanced-usage.md). For a quickstart, see the [README](../README.md).

## Via Docker (recommended)

The full pipeline requires Ghidra, GDB, PyCG, and other system-level tools that are bundled in the Docker image.

The image comes in two variants:

* **`pyxray`** (default, built from `Dockerfile.extras`) — the slim runtime plus a broad set of build-time dependencies (compilers, development headers, Rust/Cargo, Fortran, Python build backends such as Cython, pybind11, and maturin, etc.) that are pre-installed to maximize the likelihood that source-building arbitrary Python packages with native extensions will succeed out of the box.
* **`pyxray-slim`** (`Dockerfile`) — minimal pyxray runtime: Python 3.12, GDB 15.1, OpenJDK 21 + Ghidra, and the pyxray + PyCG + ghidra-callgraph Python packages. Sufficient for `-W` (wheel-only) mode and for analyzing packages whose dependencies are available as binary wheels.

### 1. Clone the repository

```bash
git clone --recurse-submodules https://github.com/grgalex/pyxray.git
```

```bash
cd pyxray
```

### 2. Obtain the Docker image (build or pull)

**Option A (recommended): Pull the prebuilt image**

```bash
docker pull docker.io/grgalex/pyxray:latest
```

The default image is recommended: to maximize bridge-detection accuracy, PyXray builds the package under analysis (and its dependencies) from source with debug symbols, and the default image bundles the compilers, system `-dev` headers, and Python build backends this needs.

For a smaller image, sufficient for wheel-only (`-W`) analysis, pull the slim variant instead:
```bash
docker pull docker.io/grgalex/pyxray:slim
```

Versioned tags are also published per release: `grgalex/pyxray:<X.Y.Z>` (default) and `grgalex/pyxray:slim-<X.Y.Z>` (slim).

**Option B: Build the images locally**
```bash
docker build -t pyxray-slim:latest .
docker build -f Dockerfile.extras -t pyxray:latest .
```

### 3. Start a container

```bash
docker run --name pyxray \
    -e GHIDRA_INSTALL_DIR=/ghidra --cap-add=SYS_PTRACE \
    --security-opt seccomp=unconfined -it --rm \
    -v ${PWD?}:/pyxray \
    -w /pyxray \
    grgalex/pyxray:latest
```

(If you use the slim variant or a locally built image, substitute `grgalex/pyxray:slim`, `pyxray:latest`, or `pyxray-slim:latest` accordingly.)

Inside the container, the `pyxray` command is available:
```bash
pyxray --help
```

### Container user

The container runs as a non-root user named `pyxray` (UID 1000). The user has passwordless sudo, so you can still install extra system packages inside the container with `sudo apt-get install ...`.

UID 1000 matches the default first user on most Linux systems, so the analysis results that PyXray writes under the bind-mounted `data/` directory are owned by your host user. If your host user has a different UID, add `--user root` to the `docker run` command; results will then be owned by root on the host.

## Manual setup (without Docker)

This section lists system requirements for running PyXray without Docker. Using the Docker image is the recommended approach.

### Operating System

- Ubuntu 22.04+ or Debian 12+ (tested on Ubuntu 22.04)

### Python

- Python 3.10+
- pip

### Java

- OpenJDK 21 (`apt install openjdk-21-jdk`)

### Ghidra

- Ghidra 11.2.1 (download from [GitHub releases](https://github.com/NationalSecurityAgency/ghidra/releases/tag/Ghidra_11.2.1_build))
- The release ships prebuilt native components (`decompile`, `sleigh`) that need only GLIBC_2.14; `gradle buildNatives` is not required
- Set environment variable: `export GHIDRA_INSTALL_DIR=/path/to/ghidra`

### GDB

- GDB with Python support (`apt install gdb`)
- Required for runtime bridge detection via `analyze_candidates.py`

### System Packages

> **Note:** The Docker image ships with a broad set of system-level build dependencies (compilers, development headers, Rust/Cargo, Fortran, etc.) that are not required by PyXray itself. They are included to maximize the likelihood that source-building arbitrary Python packages with native extensions (via `pip install --no-binary`) will succeed out of the box. If you are setting up a local environment, you may install only the subset relevant to the packages you intend to analyze.

```bash
apt install -y \
    build-essential gcc g++ gfortran pkg-config cmake ninja-build \
    autoconf automake libtool m4 swig git curl ca-certificates patchelf \
    libffi-dev libssl-dev libbz2-dev liblzma-dev libreadline-dev \
    libsqlite3-dev libncursesw5-dev libxml2-dev libxslt1-dev \
    libjpeg-dev libpng-dev libtiff-dev libfreetype6-dev \
    libblas-dev liblapack-dev libopenblas-dev \
    libgmp-dev libmpdec-dev libzstd-dev libcurl4-openssl-dev libexpat1-dev \
    libhdf5-dev libprotobuf-dev protobuf-compiler \
    libtiff5-dev libjpeg8-dev libopenjp2-7-dev zlib1g-dev \
    liblcms2-dev libwebp-dev tcl8.6-dev tk8.6-dev \
    libharfbuzz-dev libfribidi-dev libxcb1-dev \
    fontconfig libxrender1 libxtst6 libxi6 \
    rustc cargo portaudio19-dev jq vim
```

### Python Packages

> **Note:** Similarly, Python build backends such as Cython, pybind11, maturin, meson-python, and scikit-build-core are pre-installed in the Docker image to support source builds of packages that depend on them. They are not dependencies of PyXray itself.

```bash
pip install pyhidra ghidra-stubs
pip install networkx pipdeptree pypi_simple levenshtein configparser toml \
    stdlib-list numpy matplotlib
pip install setuptools wheel build setuptools_scm virtualenv packaging \
    tomli cython pybind11 maturin meson-python scikit-build-core \
    setuptools-rust auditwheel
```

### PyCG (Static Python Call Graph Generator)

Install the bundled PyCG (git submodule at `PyCG/`):

```bash
git submodule update --init
pip install PyCG/
```

### Ghidra Call Graph Extractor

Install the bundled Ghidra call graph module (git submodule at `ghidra-callgraph/`):

```bash
git submodule update --init
pip install ghidra-callgraph/
```

### PyXray

Finally, install PyXray itself from the repository root:

```bash
pip install .
```

### Environment Variables Summary

| Variable | Description |
|----------|-------------|
| `GHIDRA_INSTALL_DIR` | Path to Ghidra installation (e.g. `/opt/ghidra`) |
