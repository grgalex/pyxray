"""A call that leaves a library must land in the library that defines it.

Every binary call graph stops at its own undefined symbols, so a package whose
extension module calls into a library it ships (cv2 -> the vendored libpng,
FFmpeg, Qt and OpenSSL of opencv_python.libs) used to report reach into exactly
one library. The join is the dynamic linker's: DT_NEEDED, the package's own
libraries first -- never a global lookup of the name across every package.
"""
import json
import os
import tempfile
import unittest
from pathlib import Path

from pyxray import native_link
from pyxray.bridge_reach import BridgeReachAnalyzer

LIB_A = 'app/libA.so'
LIB_B = 'app/libB.so'


class _Installer:
    run_label = 'source-syms'
    always = True

    def __init__(self, root):
        self.root = root

    def full_dir(self, name, version):        # no deployed tree in this test
        return os.path.join(self.root, 'install')


def _analyzer(tmp_path, needed):
    """Two libraries: A calls `foo`, which only B defines. `needed` says what
    each one links."""
    tree = tmp_path / 'tree'
    (tree / 'app').mkdir(parents=True)
    for lib in (LIB_A, LIB_B):
        (tree / lib).write_bytes(b'not really an ELF')

    cg_a = tmp_path / 'a.json'
    cg_a.write_text(json.dumps({
        'library': LIB_A, 'edges': [[0, 1]],
        'nodes': {'0': {'name': 'a_entry'}, '1': {'name': 'foo'}}}))
    cg_b = tmp_path / 'b.json'
    cg_b.write_text(json.dumps({
        'library': LIB_B, 'edges': [[0, 1]],
        'nodes': {'0': {'name': 'foo'}, '1': {'name': 'b_helper'}}}))

    a = BridgeReachAnalyzer.__new__(BridgeReachAnalyzer)
    a.name, a.version = 'demo', '1.0'
    a.git_root = str(tmp_path)
    a.installer = _Installer(str(tmp_path))
    a.analysis_tree = str(tree)
    a.first_comp2pkg = {'app': 'demo:1.0'}
    a.libs = [LIB_A, LIB_B]
    a.lib2bcg = {LIB_A: str(cg_a), LIB_B: str(cg_b)}
    a.lib2sha = {}
    a.bridge_lib_shas = {}
    a.bridges = [{'pyname': 'demo.call', 'cfunc': 'a_entry',
                  'library': 'demo___1.0/' + LIB_A}]
    a.output_dir = str(tmp_path / 'out')
    a.output_path = str(tmp_path / 'out' / 'bridge_reach.json')

    # No real ELF here: DT_NEEDED is stated, and the symbol tables fall back to
    # what each call graph says (a node with outgoing edges is a definition).
    a.link_graph = lambda: native_link.LinkGraph(
        needed_fn=lambda path: needed.get(os.path.basename(path), []),
        exports_fn=lambda path: None,
        undefined_fn=lambda path: None)
    return a


class CrossLibraryStitchTests(unittest.TestCase):

    def test_a_needed_library_resolves_the_undefined_symbol(self):
        with tempfile.TemporaryDirectory() as td:
            a = _analyzer(Path(td), {'libA.so': ['libB.so']})
            a.stitch_and_reach()
            out = json.loads(Path(a.output_path).read_text())

            nodes = out['nodes']
            def find(name, lib):
                return [int(i) for i, n in nodes.items()
                        if n['name'] == name and n.get('library') == lib]

            stub, impl = find('foo', LIB_A), find('foo', LIB_B)
            assert stub and impl, out['reachable_by_library']
            # the call left A and landed in B, and both nodes survived: one
            # name exported by two libraries is still two nodes
            assert [stub[0], impl[0]] in out['edges']
            # ... and what B does from there is reachable
            assert find('b_helper', LIB_B)
            assert out['reachable_by_library'][LIB_B] == 2
            assert out['cross_library']['edges'] == 1
            # every native node names its library and its package
            assert all(n['package'] == 'demo:1.0' for n in nodes.values()
                       if 'library' in n)

    def test_without_the_link_there_is_no_edge(self):
        """The resolution is the link graph, not the name: B defines `foo`,
        but A does not link B, so nothing in B becomes reachable."""
        with tempfile.TemporaryDirectory() as td:
            a = _analyzer(Path(td), {})
            a.stitch_and_reach()
            out = json.loads(Path(a.output_path).read_text())

            assert out['cross_library']['edges'] == 0
            assert LIB_B not in out['reachable_by_library']
            assert 'b_helper' not in [n['name'] for n in out['nodes'].values()]

    def test_an_auditwheel_renamed_library_is_still_the_needed_one(self):
        """auditwheel ships libpng16.so.16 as libpng16-1bde1c40.so.16.43.0 and
        a debug build links the unrenamed soname; both are one library."""
        lg = native_link.LinkGraph(needed_fn=lambda p: [],
                                   exports_fn=lambda p: None,
                                   undefined_fn=lambda p: None)
        lg.add_library('cv2/cv2.abi3.so', kind=native_link.PACKAGE)
        lg.add_library('opencv_python.libs/libpng16-1bde1c40.so.16.43.0',
                       kind=native_link.PACKAGE)
        lg.add_library('libpng16.so.16.43.0', kind=native_link.SYSTEM)
        assert lg.resolve_soname('libpng16.so.16') == \
            'opencv_python.libs/libpng16-1bde1c40.so.16.43.0'
        assert lg.resolve_soname('libnosuch.so.1') is None


def test_link_graph_reads_real_elf_files_without_binutils(tmp_path, monkeypatch):
    """The default readers are `PackageInstaller.elf_*`, and in an analysis
    image built FROM a deployment image there is no readelf and no nm. They
    used to return None there, so `needed()` was [], the link order empty and
    every imported symbol unresolved: zero cross-library edges, no warning.
    """
    from tests.test_elf import build_elf

    monkeypatch.setattr('pyxray.installer.shutil.which', lambda x: None)
    a = build_elf(tmp_path / 'libA.so', needed=['libB.so.1'], symbols=[
        ('a_entry', 'text', 'global', 'func', 'T'),
        ('foo', 'undef', 'global', 'func', 'U')])
    b = build_elf(tmp_path / 'libB.so.1', soname='libB.so.1', symbols=[
        ('foo', 'text', 'global', 'func', 'T'),
        ('b_helper', 'text', 'global', 'func', 'T')])

    lg = native_link.LinkGraph()
    lg.add_library(LIB_A, path=a, kind=native_link.PACKAGE)
    lg.add_library('app/libB.so.1', path=b, kind=native_link.PACKAGE)

    assert lg.needed(LIB_A) == ['libB.so.1']
    assert lg.link_order(LIB_A) == ['app/libB.so.1']
    assert lg.imports(LIB_A) == {'foo'}
    assert lg.provider(LIB_A, 'foo') == 'app/libB.so.1'
    assert lg.provider(LIB_A, 'nowhere') is None
    assert lg.unresolved_summary()['unresolved_symbol_count'] == 1


if __name__ == '__main__':
    unittest.main()
