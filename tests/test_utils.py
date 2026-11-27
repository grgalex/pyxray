import json
import os
import tempfile

from pyxray.ghidra import add_fun_suffix
from pyxray.utils import (
    normalize_name,
    namesnip,
    pkg_name_to_tuple,
    repo_name_to_tuple,
    to_mod_name,
    get_mod_import_name,
    create_dir,
    PyXrayError,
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
            add_fun_suffix("mylib/foo.so", path)
            with open(path) as f:
                result = json.load(f)
            assert "mylib_foo.so" in result["nodes"]["1"]["name"]
            assert result["nodes"]["2"]["name"] == "printf"
        finally:
            os.unlink(path)

    def test_a_graph_without_fun_nodes_is_left_alone(self, tmp_path):
        """A cached graph is read by every run that uses its library; one
        with no FUN_ node used to be rewritten in place on every visit."""
        p = tmp_path / "cg.json"
        p.write_text(json.dumps({"nodes": {"1": {"name": "printf"}}}))
        before = p.stat().st_mtime_ns
        os.utime(p, ns=(before - 10**9, before - 10**9))
        before = p.stat().st_mtime_ns
        add_fun_suffix("mylib/foo.so", str(p))
        assert p.stat().st_mtime_ns == before
        assert not (tmp_path / "cg.json.tmp").exists()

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
            add_fun_suffix("mylib/foo.so", path)
            with open(path) as f:
                result = json.load(f)
            # Should not double-suffix
            assert result["nodes"]["1"]["name"] == "FUN_00401000_mylib_foo.so"
        finally:
            os.unlink(path)


def test_verbose_run_cmd_survives_a_closed_stderr(tmp_path):
    """``pyxray -v ... | head``: our stderr goes away, the child must not.

    The reader threads echoed every line to ``sys.stderr``; the first write
    after the read end closed raised BrokenPipeError, the thread died, nobody
    drained the pipe any more and the child blocked in pipe_write forever.
    Run the verbose runner in a parent process whose stderr is a pipe we
    close at once, over a child writing far more than a pipe buffer holds.
    """
    import subprocess
    import sys
    import textwrap

    repo = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    parent = tmp_path / "parent.py"
    parent.write_text(textwrap.dedent(f"""
        import sys
        sys.path.insert(0, {repo!r})
        from pyxray import utils
        utils.verbose = True
        child = [sys.executable, "-c",
                 "import sys\\n"
                 "for i in range(20000):\\n"
                 "    print('x' * 60, i)\\n"
                 "    print('y' * 60, i, file=sys.stderr)\\n"]
        ret, out, err = utils.run_cmd(child, timeout=60)
        with open({str(tmp_path / 'result')!r}, 'w') as f:
            f.write(f"{{ret}} {{out.count(chr(10))}} {{err.count(chr(10))}}")
    """))
    proc = subprocess.Popen([sys.executable, str(parent)],
                            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    proc.stderr.close()
    try:
        proc.wait(timeout=60)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
        raise AssertionError("child blocked writing to a pipe nobody drains")
    assert (tmp_path / "result").read_text() == "0 20000 20000"


def _verbose_child(code):
    import sys
    return [sys.executable, "-c", code]


def test_verbose_run_cmd_keeps_draining_without_a_stderr(monkeypatch):
    """`sys.stderr is None` (a daemon, pythonw): the echo raises
    AttributeError; the readers must still drain the child."""
    import sys
    from pyxray import utils
    monkeypatch.setattr(utils, "verbose", True)
    monkeypatch.setattr(sys, "stderr", None)
    ret, out, err = utils.run_cmd(_verbose_child(
        "for i in range(20000): print('y' * 60)"), timeout=60)
    assert ret == 0 and out.count("\n") == 20000


def test_verbose_run_cmd_replaces_undecodable_bytes(monkeypatch):
    """A byte that is not UTF-8 killed the reader thread with
    UnicodeDecodeError; the child then blocked on a full pipe."""
    from pyxray import utils
    monkeypatch.setattr(utils, "verbose", True)
    ret, out, err = utils.run_cmd(_verbose_child(
        "import sys\n"
        "sys.stdout.buffer.write(b'\\xff\\n'); sys.stdout.buffer.flush()\n"
        "for i in range(20000): print('y' * 60)\n"), timeout=60)
    assert ret == 0 and out.startswith("�\n")
    assert out.count("\n") == 20001


def test_verbose_run_cmd_kills_the_child_on_timeout(monkeypatch, tmp_path):
    import subprocess
    import pytest
    from pyxray import utils
    monkeypatch.setattr(utils, "verbose", True)
    pidfile = tmp_path / "pid"
    with pytest.raises(subprocess.TimeoutExpired):
        utils.run_cmd(_verbose_child(
            f"import os, time\nopen({str(pidfile)!r}, 'w').write(str(os.getpid()))\n"
            "time.sleep(60)\n"), timeout=2)
    pid = int(pidfile.read_text())
    with pytest.raises(ProcessLookupError):
        os.kill(pid, 0)
