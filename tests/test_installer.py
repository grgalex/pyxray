import os
import tempfile

from pyxray.utils import normalize_name
from pyxray.installer import PackageInstaller


class TestUuid:
    def test_basic(self):
        assert PackageInstaller._uuid("numpy", "1.26.4") == "numpy___1.26.4"

    def test_normalization(self):
        assert PackageInstaller._uuid("PyJWT", "2.8.0") == "pyjwt___2.8.0"

    def test_hyphen(self):
        assert PackageInstaller._uuid("charset-normalizer", "3.4.4") == "charset_normalizer___3.4.4"


class TestPathHelpers:
    def test_full_dir(self):
        inst = PackageInstaller("/root", always=False)
        assert inst.full_dir("numpy", "1.26.4") == "/root/data/install/numpy___1.26.4"

    def test_solo_dir(self):
        inst = PackageInstaller("/root", always=False)
        assert inst.solo_dir("numpy", "1.26.4") == "/root/data/install_solo/numpy___1.26.4"

    def test_wheel_dir(self):
        inst = PackageInstaller("/root", always=False)
        assert inst.wheel_dir("numpy", "1.26.4") == "/root/data/install_wheel/numpy___1.26.4"

    def test_normalization_in_paths(self):
        inst = PackageInstaller("/root", always=False)
        assert inst.full_dir("PyJWT", "2.8.0") == "/root/data/install/pyjwt___2.8.0"


class TestFindDistInfo:
    def test_finds_matching(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, "numpy-1.26.4.dist-info"))
            result = PackageInstaller._find_dist_info(tmp, "numpy")
            assert result is not None
            assert "numpy-1.26.4.dist-info" in result

    def test_normalized_match(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, "charset_normalizer-3.4.4.dist-info"))
            result = PackageInstaller._find_dist_info(tmp, "charset-normalizer")
            assert result is not None

    def test_hyphenated_dist_info_name(self):
        """Packages like my-cool-package should match my_cool_package-1.0.dist-info."""
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, "my-cool-package-1.0.dist-info"))
            result = PackageInstaller._find_dist_info(tmp, "my_cool_package")
            assert result is not None

    def test_no_match(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, "other-1.0.dist-info"))
            result = PackageInstaller._find_dist_info(tmp, "numpy")
            assert result is None

    def test_empty_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = PackageInstaller._find_dist_info(tmp, "numpy")
            assert result is None


class TestFindTopLevels:
    def test_from_top_level_txt(self):
        with tempfile.TemporaryDirectory() as tmp:
            di = os.path.join(tmp, "numpy-1.26.4.dist-info")
            os.makedirs(di)
            with open(os.path.join(di, "top_level.txt"), "w") as f:
                f.write("numpy\n")
            result = PackageInstaller.find_top_levels(tmp, "numpy")
            assert result == ["numpy"]

    def test_single_dir_fallback(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, "mypackage"))
            with open(os.path.join(tmp, "mypackage", "__init__.py"), "w") as f:
                f.write("")
            result = PackageInstaller.find_top_levels(tmp, "mypackage")
            assert result == ["mypackage"]

    def test_skips_dist_info(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, "mypackage"))
            os.makedirs(os.path.join(tmp, "mypackage-1.0.dist-info"))
            with open(os.path.join(tmp, "mypackage", "__init__.py"), "w") as f:
                f.write("")
            result = PackageInstaller.find_top_levels(tmp, "mypackage")
            assert result == ["mypackage"]

    def test_multiple_dirs_picks_most_py(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, "small"))
            with open(os.path.join(tmp, "small", "a.py"), "w") as f:
                f.write("")
            os.makedirs(os.path.join(tmp, "big"))
            for name in ["a.py", "b.py", "c.py"]:
                with open(os.path.join(tmp, "big", name), "w") as f:
                    f.write("")
            result = PackageInstaller.find_top_levels(tmp, "somepkg")
            assert result == ["big"]


class TestFindNakedSos:
    def test_finds_so_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            open(os.path.join(tmp, "mod.cpython-310-x86_64-linux-gnu.so"), "w").close()
            open(os.path.join(tmp, "regular.py"), "w").close()
            result = PackageInstaller.find_naked_sos(tmp, "mod")
            assert len(result) == 1
            assert "mod" in result[0]

    def test_no_so_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            open(os.path.join(tmp, "regular.py"), "w").close()
            result = PackageInstaller.find_naked_sos(tmp, "pkg")
            assert result == []
