"""pyxray.tools.scan_manifest (no Docker)."""

import hashlib
import json
import os

from pyxray.tools import scan_manifest
from pyxray.utils import namesnip


class TestScanManifest:
    def test_manifest_and_violations(self, tmp_path):
        data = tmp_path / "data"
        snip = namesnip("myapp", "abc123")
        inst = tmp_path / "sp"
        (inst / "numpy.libs").mkdir(parents=True)
        lib = inst / "numpy.libs" / "libopenblas.so"
        lib.write_bytes(b"\x7fELF")
        (inst / "numpy-2.0.2.dist-info").mkdir()
        (inst / "numpy-2.0.2.dist-info" / "RECORD").write_text(
            "numpy.libs/libopenblas.so,,\n")
        os.makedirs(data / "install" / "m" / "myapp")
        os.symlink(inst, data / "install" / "m" / "myapp" / "abc123")

        tool = tmp_path / "opt" / "pyxray" / "venv" / "lib"
        tool.mkdir(parents=True)
        leaked = tool / "leak.so"
        leaked.write_bytes(b"\x7fELF")
        syslib = tmp_path / "lib" / "libc.so.6"
        syslib.parent.mkdir()
        syslib.write_bytes(b"\x7fELF")

        run = f"runs/{snip}/wheels"

        def w(rel, obj):
            p = data / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(json.dumps(obj))
        w(f"{run}/dependencies/deps.json", ["numpy:2.0.2", "pip:24.0"])
        w(f"{run}/dependencies/direct.json", [{"name": "numpy", "required_version": "==2.0.2"}])
        w(f"{run}/system_deps/system_deps.json",
          {"python3": None, "system_deps": [str(syslib)],
           "lib2systemdeps": {str(lib): [str(syslib)]}})
        w(f"{run}/bincg_status/bincg_status.json", {
            "analysed": [
                {"lib": "numpy.libs/libopenblas.so", "path": str(lib), "package": "numpy:2.0.2", "bincg": "x"},
                {"lib": "libc.so.6", "path": str(syslib), "package": "system", "bincg": "y"},
                {"lib": "leak.so", "path": str(leaked), "package": "system", "bincg": "z"},
            ],
            "skipped_unmapped": ["weird/lib.so"], "failed": ["cv2/cv2.so"]})
        # one bridge file per package; the manifest must scan them all
        w(f"{run}/leaf_bridges/n/numpy/2.0.2/leaf_bridges.json", {"ignored_libs": [str(leaked)]})

        baseline = tmp_path / "dpkg.txt"
        baseline.write_text("libc6\t2.36-9\n")

        m = scan_manifest.build_manifest(
            "myapp:abc123", str(data), {"target_image": "t:1"},
            str(tmp_path / "opt" / "pyxray"), str(baseline))

        bins = {b["lib"]: b for b in m["binaries"]}
        assert bins["numpy.libs/libopenblas.so"]["owner"] == "numpy:2.0.2"
        assert bins["numpy.libs/libopenblas.so"]["owner_kind"] == "pip"
        assert bins["numpy.libs/libopenblas.so"]["sha256"] == hashlib.sha256(b"\x7fELF").hexdigest()
        assert m["not_analysed"] == {"unmapped_to_package": ["weird/lib.so"],
                                     "ghidra_failed": ["cv2/cv2.so"]}
        assert m["dependencies"]["tooling_not_imported_by_target"] == ["pip:24.0"]
        v = "\n".join(m["invariants"]["violations"])
        assert "under tool prefix" in v            # leak.so analysed from the tool venv
        assert "shadowed module" in v             # ignored_libs hop into tool venv
        # libc has no dpkg owner in a tmp dir: flagged against the baseline
        assert "no dpkg owner" in v or "not in the target image" in v
