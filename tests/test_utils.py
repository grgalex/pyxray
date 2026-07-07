import json
import os
import tempfile

from pyxray.utils import (
    normalize_name,
    namesnip,
    pkg_name_to_tuple,
    repo_name_to_tuple,
    to_mod_name,
    get_mod_import_name,
    create_dir,
    PyXrayError,
    bincg_add_fun_suffix,
)


class TestNormalizeName:
    def test_lowercase(self):
        assert normalize_name("PyJWT") == "pyjwt"

    def test_hyphens_to_underscores(self):
        assert normalize_name("my-package") == "my_package"

    def test_dots_to_underscores(self):
        assert normalize_name("My.Package") == "my_package"

    def test_mixed_separators(self):
        assert normalize_name("My-Cool_Package.Name") == "my_cool_package_name"

    def test_consecutive_separators(self):
        assert normalize_name("my--package") == "my_package"

    def test_already_normalized(self):
        assert normalize_name("simple") == "simple"

    def test_underscores_preserved(self):
        assert normalize_name("my_package") == "my_package"


class TestNamesnip:
    def test_basic(self):
        assert namesnip("numpy", "1.26.4") == "n/numpy/1.26.4"

    def test_normalization(self):
        assert namesnip("PyJWT", "2.8.0") == "p/pyjwt/2.8.0"

    def test_hyphen_package(self):
        assert namesnip("charset-normalizer", "3.4.4") == "c/charset_normalizer/3.4.4"

    def test_first_char(self):
        assert namesnip("Pillow", "10.2.0") == "p/pillow/10.2.0"


class TestPkgNameToTuple:
    def test_basic(self):
        assert pkg_name_to_tuple("numpy:1.26.4") == ("numpy", "1.26.4")

    def test_complex_version(self):
        assert pkg_name_to_tuple("my-pkg:1.0.0rc1") == ("my-pkg", "1.0.0rc1")


class TestRepoNameToTuple:
    def test_basic(self):
        assert repo_name_to_tuple("user/repo") == ("user", "repo")


class TestToModName:
    def test_py_file(self):
        assert to_mod_name("foo/bar/baz.py") == "foo.bar.baz"

    def test_so_file(self):
        assert to_mod_name("foo/bar.so") == "foo.bar"


class TestGetModImportName:
    def test_regular(self):
        result = get_mod_import_name("/pkg/mymod/sub.py", "/pkg/mymod")
        assert result == "mymod.sub"

    def test_naked(self):
        result = get_mod_import_name("/pkg/mymod.cpython-310-x86_64-linux-gnu.so", "naked")
        assert result == "mymod"

    def test_so_file(self):
        result = get_mod_import_name(
            "/install/nacl/_sodium.cpython-310.so", "/install/nacl")
        assert result == "nacl._sodium"


class TestCreateDir:
    def test_creates_nested(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "a", "b", "c")
            create_dir(path)
            assert os.path.isdir(path)

    def test_existing_dir_ok(self):
        with tempfile.TemporaryDirectory() as tmp:
            create_dir(tmp)  # should not raise


class TestPyXrayError:
    def test_is_exception(self):
        assert issubclass(PyXrayError, Exception)

    def test_message(self):
        err = PyXrayError("test error")
        assert str(err) == "test error"


class TestBincgAddFunSuffix:
    def test_adds_suffix_to_fun_nodes(self):
        cg = {
            "nodes": {
                "1": {"name": "FUN_00401000"},
                "2": {"name": "printf"},
            }
        }
        with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as f:
            json.dump(cg, f)
            f.flush()
            path = f.name

        try:
            bincg_add_fun_suffix("mylib/foo.so", path)
            with open(path) as f:
                result = json.load(f)
            assert "mylib_foo.so" in result["nodes"]["1"]["name"]
            assert result["nodes"]["2"]["name"] == "printf"
        finally:
            os.unlink(path)

    def test_idempotent(self):
        cg = {
            "nodes": {
                "1": {"name": "FUN_00401000_mylib_foo.so"},
            }
        }
        with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as f:
            json.dump(cg, f)
            f.flush()
            path = f.name

        try:
            bincg_add_fun_suffix("mylib/foo.so", path)
            with open(path) as f:
                result = json.load(f)
            # Should not double-suffix
            assert result["nodes"]["1"]["name"] == "FUN_00401000_mylib_foo.so"
        finally:
            os.unlink(path)
