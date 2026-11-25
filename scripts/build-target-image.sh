#!/usr/bin/env bash
# Build a PyXray analysis image on top of a deployment image, then verify
# that the deployment's own Debian packages were not changed by doing so.
#
#   scripts/build-target-image.sh --base myapp:1.2.3 [--tag pyxray-target:myapp]
#
# Options:
#   --base IMAGE        deployment image to analyse (required)
#   --tag  TAG          tag for the result (default: pyxray-target:<base, sanitized>)
#   --jdk-url URL / --jdk-sha SHA      override the pinned Temurin JDK
#   --ghidra-url URL / --ghidra-sha SHA override the pinned Ghidra release
#   --uid UID           runtime user id inside the image (default: $(id -u))
#   --out DIR           where to write the gate artifacts
#                       (default: build/target/<tag, sanitized>/)
#   --with-build-tools  add compilers and -dev headers (for --syms-from-source)
#   --build-deps FILE   extra apt packages for source builds, one per line
#                       (application-specific; implies --with-build-tools)
#   --build-pip FILE    extra pip requirement specs for the tool directory,
#                       one per line (e.g. swig==4.4.1; implies
#                       --with-build-tools)
#   --build-script FILE shell script run inside the image after the build
#                       tools, for build-time dependencies the distribution
#                       cannot provide at the needed version (implies
#                       --with-build-tools)
#   --no-cache          pass --no-cache to docker build
#
# The JDK and Ghidra are downloaded during the build, pinned by sha256, and
# unpacked under /opt/pyxray. Nothing is copied from another image: both are
# built against an ancient glibc and run on any glibc distribution, so there
# is no toolchain image to keep in step with the target's distribution.
#
# Gate: `dpkg-query -W` of --base versus the built image. Every package that
# exists in the base must have the identical version in the result; only
# additions (gdb, sudo, unzip, ...) are allowed. The two package lists
# and their diff are written to --out for the scan manifest.
set -euo pipefail
export LC_ALL=C   # join/comm need byte-order sorting

here=$(cd "$(dirname "$0")/.." && pwd)
base= tag= uid=$(id -u) out= nocache= buildtools=0 build_apt= build_pip= build_script=
jdk_url= jdk_sha= ghidra_url= ghidra_sha=

usage() { sed -n '2,22p' "$0" | sed 's/^# \{0,1\}//'; exit "${1:-0}"; }

while [ $# -gt 0 ]; do
    case "$1" in
        --base) base=$2; shift 2 ;;
        --tag) tag=$2; shift 2 ;;
        --jdk-url) jdk_url=$2; shift 2 ;;
        --jdk-sha) jdk_sha=$2; shift 2 ;;
        --ghidra-url) ghidra_url=$2; shift 2 ;;
        --ghidra-sha) ghidra_sha=$2; shift 2 ;;
        --uid) uid=$2; shift 2 ;;
        --out) out=$2; shift 2 ;;
        --no-cache) nocache=--no-cache; shift ;;
        --with-build-tools) buildtools=1; shift ;;
        --build-deps) build_apt=$(sed -e 's/#.*//' "$2" | tr '\n' ' ' | tr -s ' '); buildtools=1; shift 2 ;;
        --build-pip) build_pip=$(sed -e 's/#.*//' "$2" | tr '\n' ' ' | tr -s ' '); buildtools=1; shift 2 ;;
        --build-script) build_script=$2; buildtools=1; shift 2 ;;
        -h|--help) usage 0 ;;
        *) echo "unknown option: $1" >&2; usage 1 ;;
    esac
done
[ -n "$base" ] || { echo "--base is required" >&2; usage 1; }

sanitize() { echo "$1" | tr '/:@' '___'; }
[ -n "$tag" ] || tag="pyxray-target:$(sanitize "$base")"
[ -n "$out" ] || out="$here/build/target/$(sanitize "$tag")"
mkdir -p "$out"

if ! docker image inspect "$base" >/dev/null 2>&1; then
    echo "base image $base not found locally" >&2; exit 1
fi

echo "== base image"
# `range`, not `join`: a locally built base has no RepoDigests, and Go's
# template engine then sees an empty []interface{} that `join` rejects.
docker image inspect "$base" --format '{{.Id}}{{range .RepoDigests}} {{.}}{{end}}' | tee "$out/base-image-id.txt"
docker run --rm --entrypoint sh "$base" -c 'dpkg-query -W' | sort > "$out/dpkg-base.txt"
echo "   $(wc -l < "$out/dpkg-base.txt") packages"

# The build script must sit in the build context; copy it in and remove it after.
trap 'rm -f "$here/build-extra.sh"' EXIT
if [ -n "$build_script" ]; then
    cp "$build_script" "$here/build-extra.sh"
fi

echo "== building $tag"
extra_args=""
[ -n "$jdk_url" ]    && extra_args="$extra_args --build-arg JDK_URL=$jdk_url"
[ -n "$jdk_sha" ]    && extra_args="$extra_args --build-arg JDK_SHA=$jdk_sha"
[ -n "$ghidra_url" ] && extra_args="$extra_args --build-arg GHIDRA_URL=$ghidra_url"
[ -n "$ghidra_sha" ] && extra_args="$extra_args --build-arg GHIDRA_SHA=$ghidra_sha"
# shellcheck disable=SC2086
DOCKER_BUILDKIT=1 docker build $nocache $extra_args -f "$here/Dockerfile.target" \
    --build-arg TARGET_IMAGE="$base" \
    --build-arg UID="$uid" \
    --build-arg WITH_BUILD_TOOLS="$buildtools" \
    --build-arg BUILD_APT="$build_apt" \
    --build-arg BUILD_PIP="$build_pip" \
    --build-arg BUILD_SCRIPT="${build_script:+1}" \
    -t "$tag" "$here" > "$out/docker-build.log" 2>&1 || {
        tail -30 "$out/docker-build.log" >&2; echo "build failed; log: $out/docker-build.log" >&2; exit 1; }
docker image inspect "$tag" --format '{{.Id}}' | tee "$out/target-image-id.txt"

echo "== gate: Debian packages of the base must be unchanged"
docker run --rm --entrypoint sh "$tag" -c 'dpkg-query -W' | sort > "$out/dpkg-target.txt"
# join on package name; report base packages whose version differs or vanished
join -t "$(printf '\t')" -a 1 -e MISSING -o '0,1.2,2.2' "$out/dpkg-base.txt" "$out/dpkg-target.txt" \
    | awk -F'\t' '$2 != $3' > "$out/dpkg-changed.txt" || true
comm -13 <(cut -f1 "$out/dpkg-base.txt") <(cut -f1 "$out/dpkg-target.txt") > "$out/dpkg-added.txt"
echo "   added: $(wc -l < "$out/dpkg-added.txt") packages ($(tr '\n' ' ' < "$out/dpkg-added.txt" | cut -c1-120)...)"
if [ -s "$out/dpkg-changed.txt" ]; then
    echo "   FAILED: base packages changed:" >&2
    cat "$out/dpkg-changed.txt" >&2
    exit 2
fi
echo "   OK: all $(wc -l < "$out/dpkg-base.txt") base packages unchanged"

echo "== smoke test"
docker run --rm "$tag" -c '
    set -e
    py=$(python3 -c "import sys,os; print(os.path.realpath(sys.executable))")
    echo "   interpreter: $py ($(python3 --version))"
    case "$py" in /opt/pyxray/*) echo "   FAILED: analysis interpreter is not the deployment one" >&2; exit 3;; esac
    python3 -c "import pyxray" || { echo "   FAILED: pyxray not importable" >&2; exit 3; }
    echo "   $(gdb --version | head -1), java $(java -version 2>&1 | head -1 | cut -d\" -f2)"
    sudo -n true && echo "   sudo: ok"
    for d in /opt/pyxray/ghidra/Ghidra/Features/Decompiler/os/linux_x86_64/decompile; do
        [ -x "$d" ] || continue
        err=$("$d" </dev/null 2>&1 | grep -E "not found|cannot open shared" || true)
        if [ -n "$err" ]; then echo "   FAILED: Ghidra decompiler cannot run: $err" >&2; exit 4; fi
        echo "   ghidra decompiler ok: $d"
    done
    fc-list 2>/dev/null | grep -q . && echo "   fonts: ok" || { echo "   FAILED: no fonts for Ghidra headless (fontconfig)" >&2; exit 5; }'

echo
echo "image: $tag"
echo "gate artifacts: $out"
echo "run:  docker run --rm -it --cap-add SYS_PTRACE -v \$PWD:/pyxray -w /pyxray $tag"
