"""bridge-reach must key its binary call graphs exactly like the XLCG stage."""
import json
import os
import tempfile
import unittest
from pathlib import Path

from pyxray import utils

from pyxray import paths
from pyxray.bridge_reach import BridgeReachAnalyzer


class _Installer:
    def __init__(self, root, install_dir):
        self.root = root; self.install = install_dir
        self.run_label = 'source-syms'; self.always = False

    def full_dir(self, name, version):
        return self.install

    def source_dir(self, name, version):
        return os.path.join(self.root, 'nonexistent')


class BridgeReachCacheTests(unittest.TestCase):
  def test_analysis_tree_keys_match_xlcg(self):
   with tempfile.TemporaryDirectory() as td:
    tmp_path = Path(td)
    git_root = tmp_path
    install = tmp_path / 'site-packages'
    (install / 'PIL').mkdir(parents=True); (install / 'pillow.libs').mkdir(); (install / 'numpy').mkdir()
    ext = install / 'PIL' / '_imaging.cpython-311-x86_64-linux-gnu.so'; ext.write_bytes(b'deployed-ext')
    vend = install / 'pillow.libs' / 'libjpeg-8296d2fa.so.62.4.0'; vend.write_bytes(b'vendored')
    other = install / 'numpy' / '_core.so'; other.write_bytes(b'numpy')
    debug = tmp_path / 'install_source' / '_imaging.so'; debug.parent.mkdir(); debug.write_bytes(b'debug-build')
    run_d = Path(paths.run_dir(str(git_root), 'myapp', '1.0', 'source-syms'))
    tree = run_d / 'analysis-tree'; tree.mkdir(parents=True)
    for entry in ('pillow.libs', 'numpy'):
        os.symlink(install / entry, tree / entry)
    (tree / 'PIL').mkdir(); os.symlink(debug, tree / 'PIL' / ext.name)   # grafted debug build
    (run_d / 'first_comp2pkg.json').write_text(json.dumps({'PIL': 'pillow:12.2.0', 'pillow.libs': 'pillow:12.2.0', 'numpy': 'numpy:2.0.2'}))

    a = BridgeReachAnalyzer('pillow', '12.2.0', str(git_root), _Installer(str(tmp_path), str(install)), False,
                            jobs=1, analysis_of='myapp:1.0')
    a.find_all_libs()
    assert sorted(a.libs) == ['PIL/_imaging.cpython-311-x86_64-linux-gnu.so', 'pillow.libs/libjpeg-8296d2fa.so.62.4.0']
    plan = {lib: path for lib, _bp, path in a.plan_binary_cgs()}
    assert plan['PIL/_imaging.cpython-311-x86_64-linux-gnu.so'] == paths.binary_cg_path(
        str(git_root), 'from-source', 'pillow', '12.2.0', 'PIL/_imaging.cpython-311-x86_64-linux-gnu.so', utils.sha256_file(str(debug))[:12])
    assert plan['pillow.libs/libjpeg-8296d2fa.so.62.4.0'] == paths.binary_cg_path(
        str(git_root), 'from-wheel', 'pillow', '12.2.0', 'pillow.libs/libjpeg-8296d2fa.so.62.4.0', utils.sha256_file(str(vend))[:12])


  def test_without_analysis_tree_uses_deployed_files_and_new_cache(self):
   with tempfile.TemporaryDirectory() as td:
    tmp_path = Path(td)
    install = tmp_path / 'site-packages'; (install / 'x').mkdir(parents=True)
    so = install / 'x' / 'ext.so'; so.write_bytes(b'abc')
    a = BridgeReachAnalyzer('x', '1.0', str(tmp_path), _Installer(str(tmp_path), str(install)), False, jobs=1)
    a.find_all_libs()
    assert a.libs == ['x/ext.so']
    (_lib, _bp, path), = a.plan_binary_cgs()
    assert path == paths.binary_cg_path(str(tmp_path), 'from-wheel', 'x', '1.0', 'x/ext.so', utils.sha256_file(str(so))[:12])
