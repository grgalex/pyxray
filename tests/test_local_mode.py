"""Local mode (--install-dir): nothing comes from PyPI, everything from the
pre-installed site-packages directory."""

import logging
import json
import os

import pytest

from pyxray import utils

from pyxray import paths

from pyxray import ghidra
from pyxray.installer import PackageInstaller
from pyxray.utils import PyXrayError


def _dist_info(sp, name, version, record_entries, top_level=None):
    di = sp / f"{name}-{version}.dist-info"
    di.mkdir(parents=True)
    (di / "METADATA").write_text(
        f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n")
    lines = [f"{e},," for e in record_entries]
    lines.append(f"{di.name}/METADATA,,")
    (di / "RECORD").write_text("\n".join(lines) + "\n")
    if top_level is not None:
        (di / "top_level.txt").write_text("\n".join(top_level) + "\n")
    return di


@pytest.fixture
def site_packages(tmp_path):
    sp = tmp_path / "site-packages"
    sp.mkdir()
    # regular package with a .libs dir and a console script in RECORD
    (sp / "numpy" / "core").mkdir(parents=True)
    (sp / "numpy" / "__init__.py").write_text("")
    (sp / "numpy" / "core" / "_multiarray.cpython-311-x86_64-linux-gnu.so").write_bytes(b"\x7fELF")
    (sp / "numpy.libs").mkdir()
    (sp / "numpy.libs" / "libopenblas.so").write_bytes(b"\x7fELF")
    _dist_info(sp, "numpy", "2.0.2", [
        "numpy/__init__.py",
        "numpy/core/_multiarray.cpython-311-x86_64-linux-gnu.so",
        "numpy.libs/libopenblas.so",
        "../../../bin/f2py",
        "numpy/__pycache__/__init__.cpython-311.pyc",
        "__pycache__/x.pyc",
    ], top_level=["numpy"])
    # single-file module
    (sp / "six.py").write_text("")
    _dist_info(sp, "six", "1.17.0", ["six.py", "__pycache__/six.cpython-311.pyc"],
               top_level=["six"])
    # naked extension + .pth file
    (sp / "_cbor2.cpython-311-x86_64-linux-gnu.so").write_bytes(b"\x7fELF")
    (sp / "cbor2").mkdir()
    (sp / "cbor2" / "__init__.py").write_text("")
    (sp / "distutils-precedence.pth").write_text("")
    _dist_info(sp, "cbor2", "5.4.5", [
        "_cbor2.cpython-311-x86_64-linux-gnu.so", "cbor2/__init__.py",
        "distutils-precedence.pth",
    ])
    # dist-info without RECORD but with top_level.txt
    (sp / "attrs").mkdir()
    (sp / "attrs" / "__init__.py").write_text("")
    di = sp / "attrs-26.1.0.dist-info"
    di.mkdir()
    (di / "METADATA").write_text("Metadata-Version: 2.1\nName: attrs\nVersion: 26.1.0\n")
    (di / "top_level.txt").write_text("attrs\n")
    # package present on disk but with no dist-info at all
    (sp / "orphan").mkdir()
    (sp / "orphan" / "__init__.py").write_text("")
    return sp


@pytest.fixture
def installer(tmp_path):
    root = tmp_path / "root"
    (root / ".git").mkdir(parents=True)
    return PackageInstaller(str(root), always=False, wheel_only=True)


class TestRecordTopEntries:
    def test_skips_scripts_pycache_pth(self, site_packages):
        di = site_packages / "numpy-2.0.2.dist-info"
        entries = PackageInstaller.record_top_entries(str(di))
        assert entries == ["numpy", "numpy-2.0.2.dist-info", "numpy.libs"]

    def test_naked_so_and_pth(self, site_packages):
        di = site_packages / "cbor2-5.4.5.dist-info"
        entries = PackageInstaller.record_top_entries(str(di))
        assert "_cbor2.cpython-311-x86_64-linux-gnu.so" in entries
        assert "cbor2" in entries
        assert not any(e.endswith(".pth") for e in entries)

    def test_missing_record(self, site_packages):
        di = site_packages / "attrs-26.1.0.dist-info"
        assert PackageInstaller.record_top_entries(str(di)) is None


class TestLinkLocal:
    def test_links_full_and_wheel_dirs(self, installer, site_packages):
        installer.link_local(str(site_packages), "numpy", "2.0.2")
        assert installer.local_install_dir == str(site_packages)
        for d in (installer.full_dir("numpy", "2.0.2"),
                  installer.wheel_dir("numpy", "2.0.2")):
            assert os.path.islink(d)
            assert os.readlink(d) == str(site_packages)

    def test_idempotent(self, installer, site_packages):
        installer.link_local(str(site_packages), "numpy", "2.0.2")
        installer.link_local(str(site_packages), "numpy", "2.0.2")

    def test_refuses_foreign_existing_dir(self, installer, site_packages, tmp_path):
        d = installer.full_dir("numpy", "2.0.2")
        os.makedirs(d)
        with pytest.raises(PyXrayError):
            installer.link_local(str(site_packages), "numpy", "2.0.2")

    def test_target_solo_dir(self, installer, site_packages):
        installer.link_local(str(site_packages), "numpy", "2.0.2")
        solo = installer.solo_dir("numpy", "2.0.2")
        assert sorted(os.listdir(solo)) == ["numpy", "numpy-2.0.2.dist-info", "numpy.libs"]
        assert os.path.islink(os.path.join(solo, "numpy"))
        # discovery helpers work over the solo dir
        assert PackageInstaller.find_top_levels(solo, "numpy") == ["numpy", "numpy.libs"]


class TestInstallSoloLocal:
    def test_single_file_module(self, installer, site_packages):
        installer.link_local(str(site_packages), "numpy", "2.0.2")
        installer.install_solo("six", "1.17.0")
        solo = installer.solo_dir("six", "1.17.0")
        assert sorted(os.listdir(solo)) == ["six-1.17.0.dist-info", "six.py"]
        assert PackageInstaller.find_top_levels(solo, "six") == ["six"]

    def test_naked_so(self, installer, site_packages):
        installer.link_local(str(site_packages), "numpy", "2.0.2")
        installer.install_solo("cbor2", "5.4.5")
        solo = installer.solo_dir("cbor2", "5.4.5")
        assert PackageInstaller.find_naked_sos(solo, "cbor2") == [
            "_cbor2.cpython-311-x86_64-linux-gnu.so"]
        assert not os.path.lexists(os.path.join(solo, "distutils-precedence.pth"))

    def test_top_level_fallback_without_record(self, installer, site_packages):
        installer.link_local(str(site_packages), "numpy", "2.0.2")
        installer.install_solo("attrs", "26.1.0")
        solo = installer.solo_dir("attrs", "26.1.0")
        assert "attrs" in os.listdir(solo)

    def test_missing_dist_info_raises(self, installer, site_packages):
        installer.link_local(str(site_packages), "numpy", "2.0.2")
        with pytest.raises(PyXrayError):
            installer.install_solo("orphan", "0.1")

    def test_build_tl2pkg_offline(self, installer, site_packages):
        installer.link_local(str(site_packages), "numpy", "2.0.2")
        tl2pkg, first = installer.build_tl2pkg(
            "numpy", "2.0.2", ["six:1.17.0", "cbor2:5.4.5"])
        assert tl2pkg["numpy"] == "numpy:2.0.2"
        assert tl2pkg["six"] == "six:1.17.0"
        assert tl2pkg["_cbor2"] == "cbor2:5.4.5"
        assert first["numpy.libs"] == "numpy:2.0.2"
        assert first["_cbor2.cpython-311-x86_64-linux-gnu.so"] == "cbor2:5.4.5"


class TestNoPipInLocalMode:
    """Even with -A/--always no method may shell out to pip."""

    @pytest.fixture
    def strict(self, tmp_path, site_packages, monkeypatch):
        root = tmp_path / "root2"
        (root / ".git").mkdir(parents=True)
        inst = PackageInstaller(str(root), always=True, wheel_only=False)
        inst.link_local(str(site_packages), "numpy", "2.0.2")

        def boom(*a, **k):
            raise AssertionError(f"pip was invoked: {a}")
        monkeypatch.setattr(utils, "run_cmd_checked", boom)
        return inst

    def test_install_solo(self, strict):
        strict.install_solo("six", "1.17.0")

    def test_install_wheel_deps(self, strict):
        strict.install_wheel_deps("numpy", "2.0.2", ["six:1.17.0"])

    def test_install_full_from_deps(self, strict):
        strict.install_full_from_deps("numpy", "2.0.2", ["six:1.17.0"])

    def test_retry_no_binary(self, strict):
        with pytest.raises(PyXrayError):
            strict._retry_no_binary("/tmp/x", ["six:1.17.0"])

    def test_install_from_source(self, strict):
        with pytest.raises(PyXrayError):
            strict.install_from_source("/src", "numpy", "2.0.2")


class TestFindAllLibsThroughSymlink:
    """Regression: relpath must be computed against the resolved dir, or
    every library becomes '../../..' and is never analysed."""

    def test_relpaths_have_no_dotdot(self, installer, site_packages):
        from pyxray.xlcg import XlcgPipeline
        installer.link_local(str(site_packages), "numpy", "2.0.2")
        st = XlcgPipeline("numpy:2.0.2", installer.git_root, installer)
        st.find_all_libs()
        assert st.all_libs, "no libraries discovered"
        assert not any(l.startswith("..") for l in st.all_libs), st.all_libs
        assert "numpy.libs/libopenblas.so" in st.all_libs
        assert "numpy/core/_multiarray.cpython-311-x86_64-linux-gnu.so" in st.all_libs
        assert "_cbor2.cpython-311-x86_64-linux-gnu.so" in st.all_libs


    def test_symlink_farm_entries_are_found_and_named_by_their_link(
            self, installer, site_packages, tmp_path):
        """An install dir whose entries are symlinks into other installs
        (one per package). The libraries behind a symlinked directory were
        not found at all, and a symlinked file was named by its target,
        '../site/...', which no package owns."""
        from pyxray.xlcg import XlcgPipeline
        farm = tmp_path / "farm"
        farm.mkdir()
        for entry in ("numpy", "numpy.libs", "numpy-2.0.2.dist-info",
                      "_cbor2.cpython-311-x86_64-linux-gnu.so"):
            (farm / entry).symlink_to(site_packages / entry)
        installer.link_local(str(farm), "numpy", "2.0.2")
        st = XlcgPipeline("numpy:2.0.2", installer.git_root, installer)
        st.find_all_libs()
        assert not any(l.startswith("..") for l in st.all_libs), st.all_libs
        assert "numpy.libs/libopenblas.so" in st.all_libs
        assert "numpy/core/_multiarray.cpython-311-x86_64-linux-gnu.so" in st.all_libs
        assert "_cbor2.cpython-311-x86_64-linux-gnu.so" in st.all_libs
        assert st.all_libs == sorted(st.all_libs)


class TestGhidraWarmUp:
    """Several first starts of pyhidra race on creating the user settings
    directory and installing the plugin; the losers died on startup and a
    scan's first parallel batch lost libraries at random."""

    @pytest.fixture(autouse=True)
    def _cold(self, monkeypatch):
        from pyxray import utils
        monkeypatch.setattr(ghidra, "_STARTED", False)
        self.calls = []
        monkeypatch.setattr(
            utils, "run_cmd_checked",
            lambda opts, timeout=None, shell=False: self.calls.append(opts))

    def test_runs_once_before_a_parallel_batch(self):
        from pyxray import utils
        assert ghidra.warm_up(pending=3, workers=4) is True
        assert len(self.calls) == 1
        assert "pyhidra.start()" in self.calls[0][-1]
        assert ghidra.warm_up(pending=3, workers=4) is False
        assert len(self.calls) == 1

    def test_nothing_to_race(self):
        from pyxray import utils
        assert ghidra.warm_up(pending=1, workers=8) is False
        assert ghidra.warm_up(pending=5, workers=1) is False
        assert ghidra.warm_up(pending=0, workers=8) is False
        assert self.calls == []

    def test_failure_is_a_warning(self, monkeypatch):
        from pyxray import utils
        from pyxray.utils import PyXrayError

        def boom(opts, timeout=None, shell=False):
            raise PyXrayError("no java")
        monkeypatch.setattr(utils, "run_cmd_checked", boom)
        assert ghidra.warm_up(pending=2, workers=2) is False
        assert ghidra._STARTED is False

    def test_bridge_reach_warms_up_for_its_uncached_libraries(
            self, tmp_path, monkeypatch):
        from pyxray import utils
        from pyxray.bridge_reach import BridgeReachAnalyzer
        install = tmp_path / "site"
        (install / "x").mkdir(parents=True)
        (install / "x" / "a.so").write_bytes(b"a")
        (install / "x" / "b.so").write_bytes(b"b")

        class Inst:
            run_label = "run"; always = False
            def full_dir(self, n, v): return str(install)
            def source_dir(self, n, v): return str(tmp_path / "none")
        a = BridgeReachAnalyzer("x", "1.0", str(tmp_path), Inst(), False,
                                jobs=2)
        a.find_all_libs()
        seen = []
        monkeypatch.setattr(ghidra, "warm_up",
                            lambda pending, workers: seen.append(
                                (pending, workers)))
        monkeypatch.setattr(BridgeReachAnalyzer, "_do_bincg_single",
                            lambda self, lib, bp, op: None)
        a.generate_binary_cgs()
        assert seen == [(2, 2)]


class TestSystemDepsPersisted:
    def test_save_system_deps(self, installer, site_packages):
        from pyxray.xlcg import XlcgPipeline
        installer.link_local(str(site_packages), "numpy", "2.0.2")
        st = XlcgPipeline("numpy:2.0.2", installer.git_root, installer)
        st.system_deps = ["/lib/x86_64-linux-gnu/libc.so.6"]
        st.lib2systemdeps = {"/x/a.so": ["/lib/x86_64-linux-gnu/libc.so.6"]}
        st.save_system_deps("/usr/bin/python3")
        path = os.path.join(installer.run_dir("numpy", "2.0.2"),
                            "system_deps", "system_deps.json")
        data = json.load(open(path))
        assert data["system_deps"] == ["/lib/x86_64-linux-gnu/libc.so.6"]
        assert data["lib2systemdeps"] == {"/x/a.so": ["/lib/x86_64-linux-gnu/libc.so.6"]}
        assert data["package"] == "numpy:2.0.2"


@pytest.fixture
def app_dir(tmp_path):
    a = tmp_path / "srv" / "app"
    for pkg in ("coreapp", "apiserver", "helpers"):
        (a / pkg / "sub").mkdir(parents=True)
        (a / pkg / "sub" / "mod.py").write_text("def f():\n    pass\n")
    (a / "coreapp" / "__init__.py").write_text("")
    # apiserver/helpers: implicit namespace packages (no __init__.py)
    (a / "docs").mkdir()
    (a / "docs" / "conf.py").write_text("")       # excluded by default
    (a / "contrib").mkdir()
    (a / "contrib" / "entrypoint.sh").write_text("")
    (a / "static").mkdir()
    (a / "static" / "app.js").write_text("")
    (a / "manage.py").write_text("")
    (a / "setup.py").write_text("")
    (a / "requirements.txt").write_text("numpy==2.0.2\nsix==1.17.0  # c\n")
    return a


class TestAppDir:
    def test_find_app_top_levels(self, app_dir):
        tops = PackageInstaller.find_app_top_levels(str(app_dir))
        assert tops == ["apiserver", "coreapp", "helpers", "manage.py"]
        tops = PackageInstaller.find_app_top_levels(str(app_dir), ["helpers"])
        assert tops == ["apiserver", "coreapp", "manage.py"]

    def test_link_local_with_app_dir(self, installer, site_packages, app_dir):
        installer.link_local(str(site_packages), "coreapp", "3f9c2d1",
                             app_dir=str(app_dir), app_excludes=["manage.py"])
        assert installer.app_dir == str(app_dir)
        assert installer.app_top_levels == ["apiserver", "coreapp", "helpers"]
        assert installer.wheel_only is True
        # environment untouched
        assert sorted(os.listdir(app_dir)) == sorted([
            "coreapp", "apiserver", "helpers", "docs", "contrib", "static",
            "manage.py", "setup.py", "requirements.txt"])
        assert not any(n.startswith("coreapp") for n in os.listdir(site_packages))
        # solo dir: symlinks to app top-levels + internal dist-info
        solo = installer.solo_dir("coreapp", "3f9c2d1")
        entries = sorted(os.listdir(solo))
        assert entries == ["apiserver", "coreapp", "coreapp-3f9c2d1.dist-info", "helpers"]
        assert os.readlink(os.path.join(solo, "apiserver")) == str(app_dir / "apiserver")
        assert PackageInstaller.find_top_levels(solo, "coreapp") == [
            "apiserver", "coreapp", "helpers"]

    def test_partial_cg_generator_sees_all_packages(self, installer, site_packages, app_dir):
        from pyxray.python_cg import PyCGRunner
        installer.link_local(str(site_packages), "coreapp", "3f9c2d1",
                             app_dir=str(app_dir))
        gen = PyCGRunner("coreapp:3f9c2d1", True,
                                        installer.git_root, installer)
        dirs = gen.find_toplevel_dirs()
        assert [os.path.basename(d) for d in dirs] == ["apiserver", "coreapp", "helpers", "manage.py"]
        files = []
        for d in dirs:
            if d.endswith(".py"):
                files.append(d)
            else:
                files.extend(gen._get_python_files(__import__("pathlib").Path(d)))
        assert len(files) == 5  # 3 mod.py + coreapp/__init__.py + manage.py
        assert all(installer.solo_dir("coreapp", "3f9c2d1") in f for f in files)

    def test_python_files_are_sorted_whatever_order_the_disk_gives(
            self, tmp_path, installer, monkeypatch):
        """The file list PyCG gets does not depend on directory order.

        PyCG visits files in the order given and, under --max-iter 1, a
        name resolves only if its definition came first. glob() returns
        the directory's on-disk order, so two copies of one install gave
        two different graphs (Pillow: 961 vs 2630 namespaces reachable
        from its compiled module).
        """
        from pathlib import Path
        from pyxray.python_cg import PyCGRunner
        pkg = tmp_path / "pkg"
        (pkg / "sub").mkdir(parents=True)
        for name in ("__init__.py", "b.py", "a.py", "sub/__init__.py",
                     "sub/z.py", "sub/c.py"):
            (pkg / name).write_text("")
        gen = PyCGRunner("pkg:1", False, installer.git_root,
                                        installer)

        real_glob = Path.glob
        def shuffled(self, pattern):
            return reversed(sorted(real_glob(self, pattern)))
        monkeypatch.setattr(Path, "glob", shuffled)
        files = gen._get_python_files(pkg)

        assert files == sorted(files)
        assert [os.path.relpath(f, pkg) for f in files] == [
            "__init__.py", "a.py", "b.py",
            "sub/__init__.py", "sub/c.py", "sub/z.py"]

    def test_module_coverage_check_flags_silently_dropped_modules(
            self, tmp_path, installer, caplog):
        """A module PyCG failed on still shows up, holding only its namespace.

        PyCG catches every exception per entry point, so the module is in the
        output and nothing failed; only the shape gives it away. Before this
        check a Pillow or PyMuPDF module could lose every definition and no
        scan would say a word.
        """
        import logging
        from pyxray.python_cg import PyCGRunner

        root = tmp_path / "pkgroot"
        (root / "pkg").mkdir(parents=True)
        (root / "pkg" / "broke.py").write_text(
            "class A:\n    def m(self, x=1, /):\n        return x\n"
            "def f():\n    pass\n")
        (root / "pkg" / "fine.py").write_text(
            "def g():\n    pass\ndef h():\n    pass\n")
        # a module that really defines nothing must not be reported
        (root / "pkg" / "empty.py").write_text("VERSION = '1'\n")

        gen = PyCGRunner("pkg:1.0", False,
                                        installer.git_root, installer)
        os.makedirs(gen.partial_cg_dir, exist_ok=True)
        with open(gen.partial_cg_path, "w") as f:
            json.dump({"modules": {"internal": {
                "/pkg.broke/": {"sourceFile": "pkg/broke.py",
                                "namespaces": {"0": {}}},
                "/pkg.fine/": {"sourceFile": "pkg/fine.py",
                               "namespaces": {"1": {}, "2": {}, "3": {}}},
                "/pkg.empty/": {"sourceFile": "pkg/empty.py",
                                "namespaces": {"4": {}}},
            }}}, f)

        with caplog.at_level(logging.WARNING,
                             logger="pyxray.python_cg"):
            dropped = gen.check_module_coverage(root)

        assert dropped == [("/pkg.broke/", 3)]
        messages = "\n".join(r.message for r in caplog.records)
        assert "/pkg.broke/" in messages and "3 functions/classes" in messages
        assert "/pkg.fine/" not in messages and "/pkg.empty/" not in messages

    def test_target_info_roundtrip(self, installer, site_packages, app_dir):
        installer.link_local(str(site_packages), "coreapp", "3f9c2d1",
                             app_dir=str(app_dir))
        installer.save_target_info("coreapp", "3f9c2d1")
        fresh = PackageInstaller(installer.git_root)
        info = fresh.load_target_info("coreapp", "3f9c2d1")
        assert info["app_dir"] == str(app_dir)
        assert info["install_dir"] == str(site_packages)
        assert "apiserver" in info["app_top_levels"]

    def test_build_tl2pkg_includes_app(self, installer, site_packages, app_dir):
        installer.link_local(str(site_packages), "coreapp", "3f9c2d1",
                             app_dir=str(app_dir))
        tl2pkg, first = installer.build_tl2pkg("coreapp", "3f9c2d1", ["six:1.17.0"])
        assert tl2pkg["apiserver"] == "coreapp:3f9c2d1"
        assert tl2pkg["coreapp"] == "coreapp:3f9c2d1"
        assert tl2pkg["six"] == "six:1.17.0"

    def test_resolve_deps_without_target_dist_info(self, installer, site_packages, app_dir, monkeypatch):
        installer.link_local(str(site_packages), "coreapp", "3f9c2d1",
                             app_dir=str(app_dir))
        fake = json.dumps([
            {"package": {"package_name": "numpy", "installed_version": "2.0.2"}, "dependencies": []},
            {"package": {"package_name": "six", "installed_version": "1.17.0"}, "dependencies": []},
        ])
        monkeypatch.setattr(utils, "run_cmd_checked", lambda *a, **k: (fake, ""))
        deps_all, direct = installer.resolve_deps("coreapp", "3f9c2d1")
        assert sorted(deps_all) == ["numpy:2.0.2", "six:1.17.0"]
        assert direct == []

    def test_app_dir_missing_raises(self, installer, site_packages, tmp_path):
        with pytest.raises(PyXrayError):
            installer.link_local(str(site_packages), "x", "1",
                                 app_dir=str(tmp_path / "nope"))

    def test_bloat_app_dir_sizes(self, app_dir):
        from pyxray.bloat import calculate_app_dir_sizes
        py, binsz = calculate_app_dir_sizes(str(app_dir))
        assert py == sum(os.path.getsize(p) for p in app_dir.rglob("*.py"))
        assert binsz == 0


def test_sha256_file(tmp_path):
    f = tmp_path / "f"
    f.write_bytes(b"abc")
    assert utils.sha256_file(str(f)) == (
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")


class TestSymsFromSource:
    def test_excludes_wheel_only(self, tmp_path):
        with pytest.raises(PyXrayError):
            PackageInstaller(str(tmp_path), wheel_only=True, syms_from_source=True)

    def test_link_local_keeps_source_builds_enabled(self, tmp_path, site_packages):
        inst = PackageInstaller(str(tmp_path / "r"), syms_from_source=True)
        inst.link_local(str(site_packages), "numpy", "2.0.2")
        assert inst.wheel_only is False
        assert inst.syms_from_source is True

    def test_debug_binary_for(self, tmp_path, site_packages, monkeypatch):
        inst = PackageInstaller(str(tmp_path / "r"), syms_from_source=True)
        inst.link_local(str(site_packages), "numpy", "2.0.2")
        # deployed files are not real ELF: stub the readers
        monkeypatch.setattr(PackageInstaller, "elf_needed", staticmethod(lambda p: ["libc.so.6"]))
        monkeypatch.setattr(PackageInstaller, "elf_exports", staticmethod(lambda p, code_only=False: ["PyInit_x"]))
        # a library shipped next to the modules (not an extension module)
        (site_packages / "numpy" / "libfoo.so.29.0").write_bytes(b"\x7fELF")
        (site_packages / "numpy" / "_ext.cpython-311-x86_64-linux-gnu.so").write_bytes(b"\x7fELF")
        src = tmp_path / "r" / "data" / "install_source" / "n" / "numpy" / "2.0.2"
        (src / "numpy" / "core").mkdir(parents=True)
        exact = src / "numpy" / "core" / "_multiarray.cpython-311-x86_64-linux-gnu.so"
        exact.write_bytes(b"\x7fELF")
        (src / "PIL").mkdir()
        tagged = src / "PIL" / "_imaging.abi3.so"
        tagged.write_bytes(b"\x7fELF")
        (src / "numpy.libs").mkdir()
        (src / "numpy.libs" / "libopenblas.so").write_bytes(b"\x7fELF")
        f = inst.debug_binary_for
        assert f("numpy", "2.0.2", "numpy/core/_multiarray.cpython-311-x86_64-linux-gnu.so") == (str(exact), None)
        # different ABI tag, same module stem -> matched (no deployed file to compare against)
        assert f("numpy", "2.0.2", "PIL/_imaging.cpython-311-x86_64-linux-gnu.so")[0] == str(tagged)
        # vendored third-party libs: always the deployed copy
        assert f("numpy", "2.0.2", "numpy.libs/libopenblas.so") == (None, "vendored third-party library")
        # a non-extension library next to the modules: never substituted, even with a same-stem build
        (src / "numpy" / "libfoo.so.28.0").write_bytes(b"\x7fELF")
        monkeypatch.setattr(PackageInstaller, "elf_exports",
                            staticmethod(lambda p, code_only=False: [] if "libfoo" in p else ["PyInit_x"]))
        assert f("numpy", "2.0.2", "numpy/libfoo.so.29.0") == (None, "vendored library (not a Python extension module)")
        assert f("numpy", "2.0.2", "numpy/_ext.cpython-311-x86_64-linux-gnu.so")[1] == "no source-built counterpart"
        assert f("numpy", "2.0.2", "cv2/cv2.abi3.so") == (None, "no source-built counterpart")
        # packages that fell back to the wheel are not debug builds
        (tmp_path / "r" / "data" / "install_source" / "n" / "numpy" / "2.0.2.fallbacks.json").write_text(
            '["pillow:12.2.0"]')
        assert f("numpy", "2.0.2", "PIL/_imaging.cpython-311-x86_64-linux-gnu.so", owner="Pillow:12.2.0") == (
            None, "source build fell back to the wheel")
        inst.syms_from_source = False
        assert f("numpy", "2.0.2", "numpy/core/_multiarray.cpython-311-x86_64-linux-gnu.so") == (None, None)

    def test_lib_stem(self):
        f = PackageInstaller.lib_stem
        assert f("pillow.libs/libjpeg-8296d2fa.so.62.4.0") == "libjpeg"
        assert f("libjpeg.so.62") == "libjpeg"
        assert f("libffi.so.8") == "libffi"
        assert f("/lib/x86_64-linux-gnu/libstdc++.so.6") == "libstdc++"
        assert f("numpy.libs/libscipy_openblas64_-99b71e71.so") == "libscipy_openblas64_"

    def test_debug_build_acceptable(self):
        ok = PackageInstaller.debug_build_acceptable
        # cffi: wheel embeds libffi statically; debug build links libffi.so.8 -> reject
        r = ok(["libffi.so.8", "libc.so.6"], ["libpthread.so.0", "libc.so.6"],
               {"libc", "libpthread", "libm"}, ["PyInit__cffi_backend", "ffi_call"], ["PyInit__cffi_backend"])
        assert r[0] is False and "libffi" in r[1]
        # pillow: system libjpeg has a vendored counterpart in pillow.libs -> accept
        r = ok(["libjpeg.so.62", "libwebp.so.7", "libstdc++.so.6", "libc.so.6"],
               ["libjpeg-8296d2fa.so.62.4.0", "libc.so.6"],
               {"libwebp", "libstdc++", "libc"}, ["PyInit__imaging"], ["PyInit__imaging", "extra"])
        assert r == (True, None)
        # same linkage but an export disappeared -> reject
        r = ok(["libc.so.6"], ["libc.so.6"], set(), ["PyInit_x", "ffi_prep_cif@@LIBFFI"], ["PyInit_x", "_init"])
        assert r[0] is False and "exported" in r[1]
        # data symbols (vtables, typeinfo) are filtered out before this point:
        # elf_exports(code_only=True) only returns T/W/i symbols
        # linker-synthesised symbols present only in the wheel -> not a reason to reject
        r = ok(["libc.so.6"], ["libc.so.6"], set(),
               ["PyInit_x", "__bss_start", "_edata", "_end", "_init", "_fini", "__dso_handle"],
               ["PyInit_x"])
        assert r == (True, None)

    def test_debug_build_acceptable_lost_linkage(self):
        """A debug build that no longer links a library the deployed module
        links imports no symbol of it, so the scan reaches none of its code.

        opencv-python's wheel links vendored FFmpeg, Qt5 and OpenBLAS; a
        source build with -DWITH_FFMPEG=OFF -DWITH_QT=OFF links none of them
        and was substituted anyway, making the whole media stack unreachable.
        """
        ok = PackageInstaller.debug_build_acceptable
        deployed = ["libpng16-1bde1c40.so.16.43.0",
                    "libavcodec-9aae324f.so.59.37.100",
                    "libavformat-3ff1be5b.so.59.27.100",
                    "libQt5Core-e6d3f451.so.5.15.13", "libz.so.1",
                    "libpthread.so.0", "librt.so.1", "libdl.so.2",
                    "libstdc++.so.6", "libc.so.6", "ld-linux-x86-64.so.2"]
        debug = ["libpng16.so.16", "libz.so.1", "libstdc++.so.6",
                 "libc.so.6", "ld-linux-x86-64.so.2"]
        vendored = {"libpng16", "libavcodec", "libavformat", "libQt5Core"}
        allowed = vendored | {"libz", "libpthread", "librt", "libdl",
                              "libstdc++", "libc", "ld-linux-x86-64"}
        r = ok(debug, deployed, allowed, ["PyInit_cv2"], ["PyInit_cv2"],
               vendored_stems=vendored)
        assert r[0] is False
        assert r[1] == ("debug build lacks deployed linkage: libQt5Core, "
                        "libavcodec, libavformat")
        # libpthread/librt/libdl/ld-linux are the only losses -> still accepted:
        # glibc 2.34+ folded them into libc, which is a build-environment
        # difference and not third-party code.
        r = ok(debug, [s for s in deployed
                       if PackageInstaller.lib_stem(s) not in
                       ("libavcodec", "libavformat", "libQt5Core")],
               allowed, ["PyInit_cv2"], ["PyInit_cv2"],
               vendored_stems=vendored)
        assert r == (True, None)
        # a *system* library lost is lost code too (lxml without libxml2)
        r = ok(["libc.so.6"], ["libxml2.so.2", "libc.so.6"],
               {"libxml2", "libc"}, ["PyInit_etree"], ["PyInit_etree"])
        assert r == (False, "debug build lacks deployed linkage: libxml2")
        # a vendored runtime is never excused, even a compiler one
        r = ok(["libc.so.6"], ["libstdc++-1234abcd.so.6", "libc.so.6"],
               {"libstdc++", "libc"}, ["PyInit_x"], ["PyInit_x"],
               vendored_stems={"libstdc++"})
        assert r == (False, "debug build lacks deployed linkage: libstdc++")
        # the linkage the debug build ADDS is still rejected first, as before
        r = ok(["libffi.so.8", "libc.so.6"], ["libpthread.so.0", "libc.so.6"],
               {"libc", "libpthread"}, ["PyInit_x"], ["PyInit_x"])
        assert r[0] is False and "libffi" in r[1]

    def test_source_build_rebuilds_deps_not_app(self, tmp_path, site_packages, monkeypatch):
        app = tmp_path / "app" / "pkg"
        app.mkdir(parents=True)
        (app / "m.py").write_text("")
        inst = PackageInstaller(str(tmp_path / "r"), jobs=2, syms_from_source=True)
        inst.link_local(str(site_packages), "myapp", "abc", app_dir=str(tmp_path / "app"))
        calls = []
        monkeypatch.setattr(utils, "run_cmd_checked", lambda cmd, **k: calls.append(cmd) or ("", ""))
        inst.install_full_from_deps("myapp", "abc", ["numpy:2.0.2", "six:1.17.0"])
        specs = [c[-1] for c in calls]
        assert specs == ["numpy==2.0.2", "six==1.17.0"]          # target not rebuilt
        assert all("--no-binary" in c for c in calls)
        assert all(c[c.index("-t") + 1] == inst.source_dir("myapp", "abc") for c in calls)

    def test_without_flag_install_dir_never_builds(self, tmp_path, site_packages, monkeypatch):
        inst = PackageInstaller(str(tmp_path / "r"))
        inst.link_local(str(site_packages), "numpy", "2.0.2")
        monkeypatch.setattr(utils, "run_cmd_checked",
                            lambda *a, **k: (_ for _ in ()).throw(AssertionError("pip called")))
        inst.install_full_from_deps("numpy", "2.0.2", ["six:1.17.0"])
        assert not os.path.exists(inst.source_dir("numpy", "2.0.2"))


def test_app_max_iter_passthrough(tmp_path, site_packages):
    from pyxray.python_cg import PyCGRunner
    inst = PackageInstaller(str(tmp_path / "r"))
    assert inst.app_max_iter == 1
    inst.app_max_iter = 3
    gen = PyCGRunner("numpy:2.0.2", True, inst.git_root, inst)
    assert str(getattr(gen.installer, 'app_max_iter')) == "3"


class _FakePyCG:
    """Stand in for the `python3 -m pycg` subprocess, recording its argv."""

    def __init__(self, cg_json, cmd, **kwargs):
        self.cmd = cmd
        self.returncode = 0
        self.stdout = []
        self._cg_json = cg_json

    def communicate(self, timeout=None):
        # writes where it was told to, like PyCG: the runner moves the file
        # into place afterwards
        out = self.cmd[self.cmd.index('--output') + 1]
        os.makedirs(os.path.dirname(out), exist_ok=True)
        with open(out, "w") as f:
            json.dump(self._json_body, f)
        return "", ""


def _run_pycg(tmp_path, site_packages, monkeypatch, budget, body):
    """Run generate_callgraph against a fake PyCG and return (argv, gen)."""
    from pyxray import python_cg as ppcg
    inst = PackageInstaller(str(tmp_path / "r"))
    inst.link_local(str(site_packages), "numpy", "2.0.2")
    inst.pycg_time_budget = budget
    gen = ppcg.PyCGRunner("numpy:2.0.2", False,
                                         inst.git_root, inst)
    gen.top_level_dirs = gen.find_toplevel_dirs()
    gen.top_level_dir = gen.top_level_dirs[0]

    seen = {}

    def fake_popen(cmd, **kwargs):
        seen["cmd"] = cmd
        proc = _FakePyCG(gen.partial_cg_path, cmd)
        proc._json_body = body
        return proc

    monkeypatch.setattr(ppcg.subprocess, "Popen", fake_popen)
    gen.generate_callgraph()
    return seen["cmd"], gen


def test_pycg_time_budget_default_is_no_limit(tmp_path, site_packages,
                                              monkeypatch):
    """PyCG used to `sys.exit(1)` after 30 minutes in complete_definitions,
    leaving no cg.json at all and aborting the scan. The replacement is a
    budget, and pyxray does not impose one by default: numpy legitimately
    needs well over an hour and any default below that would silently
    coarsen every scan."""
    inst = PackageInstaller(str(tmp_path / "r"))
    assert inst.pycg_time_budget == 0
    cmd, _ = _run_pycg(tmp_path, site_packages, monkeypatch, 0,
                       {"modules": {"internal": {}}})
    assert "--time-budget" not in cmd


def test_pycg_time_budget_passthrough(tmp_path, site_packages, monkeypatch):
    cmd, _ = _run_pycg(tmp_path, site_packages, monkeypatch, 1800,
                       {"modules": {"internal": {}}})
    assert cmd[cmd.index("--time-budget") + 1] == "1800"


def test_pycg_incomplete_is_warned_about(tmp_path, site_packages, monkeypatch,
                                         caplog):
    body = {"modules": {"internal": {}},
            "incomplete": {"phase": "the pointer refinement loop",
                           "iterations": 2, "timeBudgetSeconds": 1800}}
    with caplog.at_level(logging.WARNING):
        _, gen = _run_pycg(tmp_path, site_packages, monkeypatch, 1800, body)
    assert "fixpoint-in-progress" in caplog.text
    assert "the pointer refinement loop" in caplog.text
    assert gen.check_incomplete() == body["incomplete"]


def test_no_binary_cmd_build_constraints(tmp_path):
    inst = PackageInstaller(str(tmp_path))
    cmd = inst._no_binary_cmd("/d", "cbor2", "5.4.5")
    assert "--no-binary" in cmd and cmd[-1] == "cbor2==5.4.5" and cmd[cmd.index("-t") + 1] == "/d"
    cfile = cmd[cmd.index("--build-constraint") + 1]
    assert open(cfile).read().strip() == "setuptools<82"
    assert "--no-build-isolation" not in cmd


def test_bincg_retry_once(tmp_path, site_packages, monkeypatch):
    from pyxray.xlcg import XlcgPipeline
    inst = PackageInstaller(str(tmp_path / "r"))
    inst.link_local(str(site_packages), "numpy", "2.0.2")
    st = XlcgPipeline("numpy:2.0.2", inst.git_root, inst)
    calls = []

    def flaky(lib, path):
        calls.append(lib)
        if len(calls) == 1:
            raise PyXrayError("Failed to init global cache")
    monkeypatch.setattr(st, "do_bincg_single", flaky)
    st._bincg_with_retry("a.so", "/x/a.so")
    assert calls == ["a.so", "a.so"]

    def always(lib, path):
        raise PyXrayError("real failure")
    monkeypatch.setattr(st, "do_bincg_single", always)
    with pytest.raises(PyXrayError):
        st._bincg_with_retry("b.so", "/x/b.so")


def test_run_directories_keep_modes_apart(tmp_path, site_packages):
    """Two modes of one target no longer need a guard: they are different
    directories, and the target file records which run lives where."""
    root = str(tmp_path / "r")
    a = PackageInstaller(root)
    a.link_local(str(site_packages), "numpy", "2.0.2")
    a.save_target_info("numpy", "2.0.2")
    b = PackageInstaller(root, syms_from_source=True)
    b.link_local(str(site_packages), "numpy", "2.0.2")
    b.save_target_info("numpy", "2.0.2")
    assert a.load_target_info("numpy", "2.0.2")["mode"] == "deployed-wheels"
    assert b.load_target_info("numpy", "2.0.2")["mode"] == "syms-from-source"
    assert a.target_info_path("numpy", "2.0.2") != b.target_info_path("numpy", "2.0.2")
    # reusing one label for a different mode is still refused
    c = PackageInstaller(root, syms_from_source=True, run_label="wheels")
    with pytest.raises(PyXrayError):
        c.save_target_info("numpy", "2.0.2")


class TestDataLayout:
    """Caches are keyed by content; runs are keyed by identity."""

    def test_run_dir_and_default_label(self, tmp_path):
        wheels = PackageInstaller(str(tmp_path))
        syms = PackageInstaller(str(tmp_path), syms_from_source=True)
        named = PackageInstaller(str(tmp_path), run_label="before-upgrade")
        # the default label says what the run analyses
        assert wheels.run_label == "wheels" and syms.run_label == "source-syms"
        assert wheels.run_dir("coreapp", "abc").endswith("data/runs/c/coreapp/abc/wheels")
        assert syms.run_dir("coreapp", "abc").endswith("data/runs/c/coreapp/abc/source-syms")
        assert named.run_dir("coreapp", "abc").endswith("data/runs/c/coreapp/abc/before-upgrade")
        # ... while the expensive caches stay shared between runs
        for f in ("full_dir", "source_dir", "solo_dir", "wheel_dir"):
            assert getattr(wheels, f)("numpy", "2.0.2") == getattr(syms, f)("numpy", "2.0.2")

    def test_binary_cg_paths_are_content_keyed(self):
        f = paths.binary_cg_path
        wheel = f("/g", "from-wheel", "Pillow", "12.2.0", "PIL/_imaging.so", "deadbeef1234")
        source = f("/g", "from-source", "Pillow", "12.2.0", "PIL/_imaging.so", "cafebabe5678")
        assert wheel == "/g/data/cache/binary_cg/from-wheel/p/pillow/12.2.0/PIL/_imaging.so.deadbeef1234.json"
        assert source == "/g/data/cache/binary_cg/from-source/p/pillow/12.2.0/PIL/_imaging.so.cafebabe5678.json"
        # the same library rebuilt differently cannot collide
        assert f("/g", "from-wheel", "Pillow", "12.2.0", "PIL/_imaging.so", "0000") != wheel
        # system libraries are keyed by basename and content, without a package
        assert f("/g", "from-system", None, None, "/lib/x86_64-linux-gnu/libc.so.6", "abc123") \
            == "/g/data/cache/binary_cg/from-system/libc.so.6.abc123.json"

    def test_stitcher_artifacts_live_in_the_run_dir(self, tmp_path, site_packages):
        from pyxray.xlcg import XlcgPipeline
        inst = PackageInstaller(str(tmp_path / "r"), syms_from_source=True)
        inst.link_local(str(site_packages), "numpy", "2.0.2")
        st = XlcgPipeline("numpy:2.0.2", inst.git_root, inst)
        rd = inst.run_dir("numpy", "2.0.2")
        for p in (st.unified_cg_path, st.deps_path, st.augstitched_cg_path,
                  st.tl2pkg_path, st.analysis_tree,
                  st.package_leaf_bridges_dir("six:1.17.0")):
            assert p.startswith(rd), p
        assert st.package_leaf_bridges_dir("six:1.17.0").endswith(
            "leaf_bridges/s/six/1.17.0")


class TestAnalysisTree:
    """One consistent set of binaries per run: what gdb imports is what
    Ghidra disassembles."""

    def _stitcher(self, tmp_path, site_packages, syms, monkeypatch):
        from pyxray.xlcg import XlcgPipeline
        inst = PackageInstaller(str(tmp_path / "r"), syms_from_source=syms)
        inst.link_local(str(site_packages), "numpy", "2.0.2")
        st = XlcgPipeline("numpy:2.0.2", inst.git_root, inst)
        st.find_all_libs()
        st.first_comp2pkg = {"numpy": "numpy:2.0.2", "numpy.libs": "numpy:2.0.2",
                             "cbor2": "cbor2:5.4.5",
                             "_cbor2.cpython-311-x86_64-linux-gnu.so": "cbor2:5.4.5"}
        return inst, st

    def test_without_syms_everything_is_deployed(self, tmp_path, site_packages, monkeypatch):
        inst, st = self._stitcher(tmp_path, site_packages, False, monkeypatch)
        st.compose_analysis_tree()
        tree = st.analysis_tree
        assert os.path.isdir(tree)
        assert st.lib2symsrc == {}
        lib = "numpy/core/_multiarray.cpython-311-x86_64-linux-gnu.so"
        assert os.path.realpath(os.path.join(tree, lib)) == \
            os.path.realpath(os.path.join(str(site_packages), lib))

    def test_accepted_modules_are_grafted_in(self, tmp_path, site_packages, monkeypatch):
        inst, st = self._stitcher(tmp_path, site_packages, True, monkeypatch)
        src = tmp_path / "r" / "data" / "install_source" / "n" / "numpy" / "2.0.2"
        (src / "numpy" / "core").mkdir(parents=True)
        debug = src / "numpy" / "core" / "_multiarray.cpython-311-x86_64-linux-gnu.so"
        debug.write_bytes(b"\x7fELFdebug")
        monkeypatch.setattr(PackageInstaller, "elf_needed", staticmethod(lambda p: ["libc.so.6"]))
        monkeypatch.setattr(PackageInstaller, "elf_exports", staticmethod(lambda p, code_only=False: ["PyInit_x"]))
        st.compose_analysis_tree()
        tree = st.analysis_tree
        lib = "numpy/core/_multiarray.cpython-311-x86_64-linux-gnu.so"
        # the accepted module resolves to the debug build ...
        assert os.path.realpath(os.path.join(tree, lib)) == str(debug)
        assert lib in st.lib2symsrc
        # ... its siblings still resolve to the deployed files ...
        sib = "numpy.libs/libopenblas.so"
        assert os.path.realpath(os.path.join(tree, sib)) == \
            os.path.realpath(os.path.join(str(site_packages), sib))
        # ... and nothing in the deployed environment was touched
        assert not (site_packages / "numpy" / "core" / "_multiarray.cpython-311-x86_64-linux-gnu.so").is_symlink()

    def test_bridge_detection_reads_the_same_tree(self, tmp_path, site_packages, monkeypatch):
        inst, st = self._stitcher(tmp_path, site_packages, True, monkeypatch)
        st.compose_analysis_tree()
        seen = {}
        # the default: the package's bridges are walked in the tree, and
        # the call graph is resolved in it
        monkeypatch.setattr(st, "package_bridges",
                            lambda dep, tree: seen.setdefault("walk", tree))
        monkeypatch.setattr(st, "do_resolve_bridges_single",
                            lambda cg, sysdir, out, pkg, bf: seen.setdefault(pkg, sysdir))
        st.deps = []
        st.pkg2pcg = {"numpy:2.0.2": "/x/cg.json"}
        st.find_bridges()
        assert seen["walk"] == seen["numpy"] == st.analysis_tree
        # --bridges-from leaf-bridges: the candidate path, same tree
        seen.clear()
        st.bridges_from = "leaf-bridges"
        monkeypatch.setattr(st, "do_find_candidates_single", lambda *a, **k: None)
        monkeypatch.setattr(st, "do_analyze_candidates_single",
                            lambda cand, sysdir, out, pkg: seen.setdefault(pkg, sysdir))
        st.find_bridges()
        assert seen["numpy"] == st.analysis_tree


class TestBridgesWithAppDir:
    """pyxray bridges / bridge-reach must handle an application target, and
    must never delete a tree it did not create."""

    def _detector(self, tmp_path, site_packages, app_dir):
        from pyxray.bridges import BridgeDetector
        inst = PackageInstaller(str(tmp_path / "r"), syms_from_source=True)
        inst.link_local(str(site_packages), "coreapp", "abc",
                        app_dir=str(app_dir))
        return inst, BridgeDetector("coreapp", "abc", inst.git_root, inst)

    def test_base_dir_is_the_app_dir(self, tmp_path, site_packages, app_dir):
        inst, d = self._detector(tmp_path, site_packages, app_dir)
        assert d._base_dir() == str(app_dir)

    def test_top_levels_resolve_to_the_app(self, tmp_path, site_packages, app_dir):
        inst, d = self._detector(tmp_path, site_packages, app_dir)
        d.find_toplevels()
        d.resolve_toplevels()
        assert d.top_levels, "application packages were not resolved"
        assert all(t.startswith(str(app_dir)) for t in d.top_levels)
        assert any(t.endswith("/coreapp") for t in d.top_levels)

    def test_never_deletes_a_tree_it_did_not_create(self, tmp_path, site_packages, app_dir, monkeypatch):
        inst, d = self._detector(tmp_path, site_packages, app_dir)
        src = tmp_path / "r" / "data" / "install_source" / "c" / "coreapp" / "abc"
        src.mkdir(parents=True)
        (src / "precious.so").write_bytes(b"\x7fELF")
        # a target whose top-level names are not in the tree we were given
        def names_that_are_not_there():
            d._top_level_names = ["nowhere"]
            d._naked_names = []
        monkeypatch.setattr(d, "find_toplevels", names_that_are_not_there)
        with pytest.raises(PyXrayError):
            d.process()
        assert (src / "precious.so").exists(), "source tree was destroyed"


def test_elf_exports_code_only(monkeypatch):
    """Data symbols (vtables, typeinfo, constants) are not call targets, so
    the gate must not treat their absence as lost code.

    This exercises the binutils path, which is now only the fallback for a
    file `pyxray.elf` cannot parse (here: a path that does not exist).
    """
    import subprocess
    nm_output = (
        "0000000000001234 T real_function\n"
        "0000000000005678 W weak_function\n"
        "000000000000abcd V _ZTVSt23_Sp_counted_ptr_inplaceIfSaIfEE\n"
        "000000000000beef R _ZTSSt23_Sp_counted_ptr_inplaceIfSaIfEE\n"
        "000000000000cafe D some_data\n")

    class Done:
        stdout = nm_output
        stderr = ""
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: Done())
    monkeypatch.setattr("pyxray.installer.shutil.which", lambda x: "/usr/bin/nm")
    allsyms = PackageInstaller.elf_exports("/x.so")
    code = PackageInstaller.elf_exports("/x.so", code_only=True)
    assert code == ["real_function", "weak_function"]
    assert set(allsyms) - set(code) == {
        "_ZTVSt23_Sp_counted_ptr_inplaceIfSaIfEE",
        "_ZTSSt23_Sp_counted_ptr_inplaceIfSaIfEE", "some_data"}


def test_elf_facts_do_not_need_binutils(tmp_path, monkeypatch):
    """The ELF readers are pure Python first: an analysis image built FROM a
    deployment image has no nm and no readelf, and these three returning None
    there made LinkGraph see a library that links nothing and exports nothing
    -- zero cross-library edges in every stock-mode scan, silently."""
    import subprocess
    from tests.test_elf import build_elf

    def no_subprocess(*a, **k):
        raise AssertionError("binutils must not be shelled out to for a real ELF")
    monkeypatch.setattr(subprocess, "run", no_subprocess)
    monkeypatch.setattr("pyxray.installer.shutil.which", lambda x: "/usr/bin/nm")

    so = build_elf(tmp_path / "lib.so", needed=["libB.so.1"], symbols=[
        ("PyInit_mod", "text", "global", "func", "T"),
        ("some_data", "data", "global", "object", "D"),
        ("undef_function", "undef", "global", "func", "U")])
    assert PackageInstaller.elf_needed(so) == ["libB.so.1"]
    assert PackageInstaller.elf_exports(so) == ["PyInit_mod", "some_data"]
    assert PackageInstaller.elf_exports(so, code_only=True) == ["PyInit_mod"]
    assert PackageInstaller.elf_undefined(so) == ["undef_function"]
    assert PackageInstaller.is_extension_module(so) is True


def test_dependency_files_live_in_the_run_dir(tmp_path, site_packages, monkeypatch):
    """Regression: the stitcher reads deps from the run dir, so whoever
    writes them must use the same path. A mismatch fails the whole scan
    one stage after PyCG, an hour in."""
    from pyxray.xlcg import XlcgPipeline
    inst = PackageInstaller(str(tmp_path / "r"), syms_from_source=True)
    inst.link_local(str(site_packages), "numpy", "2.0.2")
    fake = json.dumps([{"package": {"package_name": "six", "installed_version": "1.17.0"},
                        "dependencies": []}])
    monkeypatch.setattr(utils, "run_cmd_checked", lambda *a, **k: (fake, ""))
    inst.resolve_deps("numpy", "2.0.2")
    st = XlcgPipeline("numpy:2.0.2", inst.git_root, inst)
    assert os.path.exists(st.deps_path), st.deps_path
    st.load_dependencies()
    assert st.deps == ["six:1.17.0"]


def test_bloat_resolves_the_same_run_as_the_scan(tmp_path):
    """Regression: bloat built its installer without the mode, so it looked
    in the wheels run while a --syms-from-source scan had written to the
    source-syms one."""
    scan = PackageInstaller(str(tmp_path), syms_from_source=True)
    bloat = PackageInstaller(str(tmp_path), syms_from_source=True)
    assert bloat.run_dir("coreapp", "abc") == scan.run_dir("coreapp", "abc")
    assert PackageInstaller(str(tmp_path)).run_dir("coreapp", "abc") != scan.run_dir("coreapp", "abc")


def test_unify_uses_only_the_binary_call_graphs_that_exist(tmp_path, monkeypatch,
                                                           caplog):
    """A library whose Ghidra run failed has no cache entry. The unifier used
    to be handed its path anyway and died on the open(), so one failed
    binary cost the whole XLCG instead of its own nodes."""
    from pyxray import xlcg as X, unify
    st = X.XlcgPipeline.__new__(X.XlcgPipeline)
    st.package, st.name, st.version = "pkg:1", "pkg", "1"

    class Inst:
        def wheel_dir(self, n, v):
            return str(tmp_path / "w")
    st.installer = Inst()
    good = tmp_path / "a.json"
    good.write_text("{}")
    st.lib2bcg = {"pkg/a.so": str(good), "pkg/b.so": str(tmp_path / "missing.json")}
    st.lib2pkg = {}
    st.augstitched_cg_path = str(tmp_path / "aug.json")
    st.unified_cg_dir = str(tmp_path / "xlcg")
    st.unified_cg_path = str(tmp_path / "xlcg" / "xlcg.json")
    seen = {}

    class FakeUnifier:
        def __init__(self, aug, paths, wheel_d, lib2pkg=None):
            seen["paths"] = list(paths)

        def unify(self):
            return {"nodes": {}, "edges": []}
    monkeypatch.setattr(unify, "Unifier", FakeUnifier)
    with caplog.at_level("WARNING"):
        st.do_unify()
    assert seen["paths"] == [str(good)]
    assert any("pkg/b.so" in r.getMessage() for r in caplog.records)
    assert os.path.exists(st.unified_cg_path)
