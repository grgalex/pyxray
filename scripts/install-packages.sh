#!/bin/sh
# Install packages using whatever package manager the target image has.
#
#   install-packages.sh <logical-name>...
#
# PyXray needs a handful of things inside the image it analyses (a debugger,
# sudo, a font for Ghidra's headless AWT, ...). Their package names differ
# per distribution, so callers name them logically and this script maps them.
# An unknown name is passed through verbatim, which is what application
# supplied lists (--build-deps) rely on: those are already written for the
# target's distribution.
#
# Nothing here is a PyXray dependency in the Python sense; it is the part of
# the analysis toolchain that MUST come from the target's own distribution,
# because it operates on the target's own binaries (gdb ptraces the deployed
# interpreter) and because introducing a foreign libc-linked binary would
# make the image no longer representative of the deployment.
set -eu

if command -v apt-get >/dev/null 2>&1;   then MGR=apt
elif command -v dnf >/dev/null 2>&1;     then MGR=dnf
elif command -v yum >/dev/null 2>&1;     then MGR=yum
elif command -v apk >/dev/null 2>&1;     then MGR=apk
elif command -v zypper >/dev/null 2>&1;  then MGR=zypper
else
    echo "install-packages.sh: no supported package manager found." >&2
    echo "Supported: apt-get, dnf, yum, apk, zypper." >&2
    exit 1
fi

# logical name -> per-manager name. "-" means the distribution has no such
# package because the capability is already part of another one.
map() {
    case "$1:$MGR" in
        font:apt)          echo fonts-dejavu-core ;;
        font:dnf|font:yum) echo dejavu-sans-fonts ;;
        font:apk)          echo ttf-dejavu ;;
        font:zypper)       echo dejavu-fonts ;;

        python3-pip:apk)   echo py3-pip ;;
        python3-pip:*)     echo python3-pip ;;

        python3-dev:apt)   echo python3-dev ;;
        python3-dev:apk)   echo python3-dev ;;
        python3-dev:*)     echo python3-devel ;;

        cxx-toolchain:apt)        echo build-essential ;;
        cxx-toolchain:apk)        echo 'build-base' ;;
        cxx-toolchain:zypper)     echo 'gcc gcc-c++ make' ;;
        cxx-toolchain:*)          echo 'gcc gcc-c++ make' ;;

        ninja:apt)         echo ninja-build ;;
        ninja:apk)         echo samurai ;;
        ninja:*)           echo ninja-build ;;

        *) echo "$1" ;;
    esac
}

pkgs=
for logical in "$@"; do
    name=$(map "$logical")
    [ "$name" = "-" ] && continue
    pkgs="$pkgs $name"
done
[ -n "$pkgs" ] || exit 0

echo "install-packages.sh: $MGR <-$pkgs"
# Freeze the base image's own packages at their exact versions before adding
# anything. Without this, installing a -dev package drags its runtime library
# up with it whenever the archive has moved on: liblzma-dev pulled liblzma5
# from 5.4.1-1+deb12u1 to +deb12u2 (bookworm-security), so the analysis image
# no longer contained the library the deployment links against. The build gate
# catches that, but it should not happen in the first place. Priority 1001
# also forbids a downgrade, so apt must pick a -dev version compatible with
# what is installed, or fail loudly.
freeze_apt() {
    [ -f /etc/apt/preferences.d/00-pyxray-freeze-base ] && return 0
    mkdir -p /etc/apt/preferences.d
    dpkg-query -W -f='Package: ${Package}\nPin: version ${Version}\nPin-Priority: 1001\n\n' \
        > /etc/apt/preferences.d/00-pyxray-freeze-base
    echo "install-packages.sh: froze $(dpkg-query -W | wc -l) base packages at their installed versions"
}

# Ask for the -dev package that matches the runtime library the deployment
# already has, rather than whatever the archive currently offers.
#
# A -dev package depends on its runtime sibling with a strict "(= version)".
# When the archive has moved on -- liblzma-dev is 5.4.1-1+deb12u2 in
# bookworm-security while the image carries liblzma5 5.4.1-1+deb12u1 from
# bookworm -- apt picks the newer candidate and will not backtrack to the
# older one that is still published, so the install fails against the freeze.
# Both versions exist; apt just needs to be told which. The two share a source
# package, so the installed sibling's version is the one to ask for.
pin_to_installed_sibling() {
    pkg=$1
    case "$pkg" in *=*) echo "$pkg"; return 0 ;; esac
    src=$(apt-cache show "$pkg" 2>/dev/null | awk '/^Source:/{print $2; exit}')
    [ -n "$src" ] || src=$pkg
    ver=$(dpkg-query -W -f='${source:Package} ${Version}\n' 2>/dev/null \
          | awk -v s="$src" '$1==s {print $2; exit}')
    if [ -n "$ver" ] && apt-cache madison "$pkg" 2>/dev/null | grep -qF " $ver "; then
        echo "$pkg=$ver"
    else
        echo "$pkg"
    fi
}

# shellcheck disable=SC2086
case "$MGR" in
    apt)
        export DEBIAN_FRONTEND=noninteractive
        freeze_apt
        apt-get update
        pinned=
        for p in $pkgs; do pinned="$pinned $(pin_to_installed_sibling "$p")"; done
        [ "$pinned" = "$pkgs" ] || echo "install-packages.sh: version-matched ->$pinned"
        # Fall back to unversioned if a pin is unsatisfiable (binNMU skew and
        # the like); the build gate still refuses a changed base package.
        apt-get install -y --no-install-recommends $pinned \
            || apt-get install -y --no-install-recommends $pkgs
        rm -rf /var/lib/apt/lists/*
        ;;
    dnf)    dnf install -y $pkgs && dnf clean all ;;
    yum)    yum install -y $pkgs && yum clean all ;;
    apk)    apk add --no-cache $pkgs ;;
    zypper) zypper --non-interactive install $pkgs ;;
esac
