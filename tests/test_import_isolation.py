"""The analysing interpreter must not offer its own modules to the target.

PyXray imports its dependencies to run, so without isolation a module that
exists both in the toolchain and in the analysed environment resolves to the
toolchain's copy. The bridge is then attributed to a file the deployment does
not contain, and dropped without a word.
"""

import os
import subprocess
import sys
import textwrap
from pathlib import Path


def _run(script, cwd):
    return subprocess.run([sys.executable, "-c", textwrap.dedent(script)],
                          capture_output=True, text=True, cwd=cwd)


def test_import_resolves_to_the_target_not_the_toolchain(tmp_path):
    """A name present in both must come from the analysed tree."""
    tool = tmp_path / "toolchain"; tool.mkdir()
    (tool / "shadowed.py").write_text("WHERE = 'toolchain'\n")
    target = tmp_path / "scope"; target.mkdir()
    (target / "shadowed.py").write_text("WHERE = 'target'\n")

    repo = Path(__file__).resolve().parent.parent
    out = _run(f"""
        import sys
        sys.path.insert(0, {str(tool)!r})      # the toolchain's own deps
        sys.path.insert(0, {str(repo)!r})
        import shadowed                         # imported before isolation
        assert shadowed.WHERE == 'toolchain'
        from pyxray.analyze_candidates import isolate_import_path
        unloaded = isolate_import_path({str(target)!r}, [])
        assert 'shadowed' in unloaded, unloaded
        import shadowed as after
        print(after.WHERE)
    """, cwd=str(repo))
    assert out.returncode == 0, out.stderr
    assert out.stdout.strip() == "target", out.stdout


def test_stdlib_still_importable_after_isolation(tmp_path):
    repo = Path(__file__).resolve().parent.parent
    out = _run(f"""
        import sys
        sys.path.insert(0, {str(repo)!r})
        from pyxray.analyze_candidates import isolate_import_path
        isolate_import_path({str(tmp_path)!r}, [])
        import json, ctypes, sqlite3        # pure, extension and stdlib .so
        print('ok')
    """, cwd=str(repo))
    assert out.returncode == 0, out.stderr
    assert out.stdout.strip() == "ok"


def test_toolchain_libraries_are_recognised():
    from pyxray import analyze_candidates as ac
    ac.EXCLUDE_LIBS = ["/opt/pyxray/venv", "/usr/bin/python3.11"]
    assert ac._is_toolchain_library("/opt/pyxray/venv/lib/python3.11/site-packages/x__mypyc.so")
    assert ac._is_toolchain_library("/usr/bin/python3.11")
    assert not ac._is_toolchain_library("/srv/venv/lib/python3.11/site-packages/PIL/_imaging.so")
    # a path that merely starts with the same characters is not inside it
    assert not ac._is_toolchain_library("/opt/pyxray/venv-other/lib/x.so")
