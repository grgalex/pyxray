FROM gradle:jdk21 AS builder

RUN apt-get update && apt-get install -y curl git bison flex build-essential unzip

ENV VERSION=11.2.1_PUBLIC
ENV GHIDRA_SHA=ce4db5117da0fbaf8f33863fec4f40902f754f06b68945a59fb1c0f9b1bc461c
ENV GHIDRA_URL=https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_11.2.1_build/ghidra_11.2.1_PUBLIC_20241105.zip

ENV DEBIAN_FRONTEND=noninteractive \
    TZ=UTC

RUN apt-get update && apt-get install -y fontconfig libxrender1 libxtst6 libxi6 wget unzip python3-requests --no-install-recommends \
    && wget --progress=bar:force -O /tmp/ghidra.zip ${GHIDRA_URL} \
    && echo "$GHIDRA_SHA /tmp/ghidra.zip" | sha256sum -c - \
    && unzip /tmp/ghidra.zip \
    && mv ghidra_${VERSION} /ghidra \
    && chmod +x /ghidra/ghidraRun \
    && apt-get purge -y --auto-remove wget unzip \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/* /var/cache/apt/archives /tmp/* /var/tmp/* /ghidra/docs /ghidra/Extensions/Eclipse /ghidra/licenses

WORKDIR /ghidra/support/gradle
RUN gradle buildNatives

##########################################################################################
# pyxray-slim — minimal runtime for analysis. Sufficient for wheel-only (-W)
# mode and for analyzing packages whose native deps already exist in wheels.
# For source-building user packages with native extensions, layer
# Dockerfile.extras on top of this image to produce the default pyxray image.
#
# Ubuntu 24.04 chosen for GDB 15.1 (proper DWARF 5 support — GDB 12.1 on 22.04
# crashes with a fatal internal error when loading source-built .so files
# emitted by recent GCC).
FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive \
    TZ=UTC \
    PIP_BREAK_SYSTEM_PACKAGES=1

RUN apt-get update && apt-get install -y --no-install-recommends \
        sudo gdb jq curl ca-certificates \
        gcc g++ build-essential pkg-config git \
        openjdk-21-jdk \
        fontconfig libxrender1 libxtst6 libxi6 \
        python3 python3-pip python3-dev \
        libffi-dev libssl-dev \
    && rm -rf /var/lib/apt/lists/*

# Run as a non-root user. Rename the stock ubuntu user (UID 1000, matching
# the default first user on most Linux hosts, so bind-mounted output stays
# owned by the host user) and grant passwordless sudo for in-container
# apt installs.
RUN usermod -l pyxray -d /home/pyxray -m ubuntu && \
    groupmod -n pyxray ubuntu && \
    echo 'pyxray ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/pyxray && \
    chmod 0440 /etc/sudoers.d/pyxray

# Bootstrap a current pip; system pip on noble is PEP 668 externally-managed
# (we override that via PIP_BREAK_SYSTEM_PACKAGES above).
RUN curl -fsSL https://bootstrap.pypa.io/get-pip.py -o /tmp/get-pip.py && \
    python3 /tmp/get-pip.py --ignore-installed && \
    rm /tmp/get-pip.py

# Ghidra integration deps for ghidra-callgraph.
RUN pip install pyhidra ghidra-stubs

COPY PyCG/ /PyCG
RUN pip install /PyCG
COPY ghidra-callgraph/ /ghidra-callgraph
RUN pip install /ghidra-callgraph/

# /ghidra must be writable by the runtime user: pyhidra installs its plugin
# into the Ghidra directory on first launch. --chown avoids a separate
# chown -R layer that would duplicate the ~1 GB Ghidra tree.
COPY --from=builder --chown=pyxray:pyxray /ghidra /ghidra

# Install pyxray (pin setuptools<82 to keep pkg_resources for PyCG).
COPY pyproject.toml /pyxray/pyproject.toml
COPY pyxray/ /pyxray/pyxray/
RUN pip install 'setuptools<82' && \
    pip install '/pyxray/[dev]'

ENV GHIDRA_INSTALL_DIR=/ghidra

# Docker does not derive HOME from /etc/passwd, so set it explicitly.
USER pyxray
ENV HOME=/home/pyxray

ENTRYPOINT ["/bin/bash"]
