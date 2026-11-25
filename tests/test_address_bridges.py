"""Bridges into stripped extension modules, matched by address.

A stripped module keeps no symbol for the generated bindings a Python object
points at (they are `static`), so gdb answers "No symbol matches <addr>" and
the bridge used to vanish without a trace. Ghidra still names such a function
after its address, so the address is the join key of last resort. These tests
pin the address arithmetic, the node name it has to produce, and the refusal
to trust an address that was read from a different build of the library.
"""

import json
import os
import struct

from pyxray import utils
from pyxray import analyze_candidates
from pyxray import analyze_separate_so


def _elf(path, min_vaddr=0):
    """A minimal 64-bit little-endian ELF with one PT_LOAD at min_vaddr."""
    e_phoff = 64
    e_phentsize = 56
    header = bytearray(64)
    header[0:4] = b'\x7fELF'
    header[4] = 2          # ELFCLASS64
    header[5] = 1          # ELFDATA2LSB
    header[6] = 1          # EV_CURRENT
    struct.pack_into('<H', header, 16, 3)            # e_type = ET_DYN
    struct.pack_into('<H', header, 18, 0x3e)         # e_machine = x86-64
    struct.pack_into('<I', header, 20, 1)            # e_version
    struct.pack_into('<Q', header, 32, e_phoff)      # e_phoff
    struct.pack_into('<H', header, 52, 64)           # e_ehsize
    struct.pack_into('<H', header, 54, e_phentsize)  # e_phentsize
    struct.pack_into('<H', header, 56, 1)            # e_phnum
    phdr = bytearray(e_phentsize)
    struct.pack_into('<I', phdr, 0, 1)               # p_type = PT_LOAD
    struct.pack_into('<Q', phdr, 8, 0)               # p_offset
    struct.pack_into('<Q', phdr, 16, min_vaddr)      # p_vaddr
    path.write_bytes(bytes(header) + bytes(phdr))
    return path


class TestGhidraAddressNaming:
    def test_shared_object_is_rebased_to_the_default_image_base(self, tmp_path):
        so = _elf(tmp_path / 'lib.so', min_vaddr=0)
        assert utils.elf_min_load_vaddr(str(so)) == 0
        assert utils.ghidra_address_delta(str(so)) == 0x100000

    def test_non_pie_keeps_its_own_addresses(self, tmp_path):
        exe = _elf(tmp_path / 'prog', min_vaddr=0x400000)
        assert utils.ghidra_address_delta(str(exe)) == 0

    def test_not_an_elf(self, tmp_path):
        junk = tmp_path / 'notelf'
        junk.write_bytes(b'MZ\x00\x00')
        assert utils.elf_min_load_vaddr(str(junk)) is None
        assert utils.ghidra_address_delta(str(junk)) is None

    def test_name_is_the_one_the_binary_call_graph_uses(self, tmp_path):
        """The name produced here must be byte-identical to the node name in
        the cached graph, or the bridge points at nothing."""
        lib = 'opencv_python.libs/libXau-00ec42fe.so.6.0.0'
        cg = tmp_path / 'cg.json'
        cg.write_text(json.dumps(
            {'library': lib, 'edges': [],
             'nodes': {'0': {'name': 'FUN_00100cd0'}}}))
        utils.bincg_add_fun_suffix(lib, str(cg))
        from_graph = json.loads(cg.read_text())['nodes']['0']['name']
        assert utils.bincg_fun_node_name(0xcd0, lib) == from_graph
        assert utils.is_address_derived_target(from_graph)
        assert not utils.is_address_derived_target('pyopencv_cv_imread')


class TestProcessMaps:
    def test_address_becomes_a_file_relative_vaddr(self):
        maps = utils.ProcessMaps(lines=[
            "7f5f00000000-7f5f00100000 r--p 00000000 fe:01 1 /srv/cv2.abi3.so\n",
            "7f5f00100000-7f5f00900000 r-xp 00100000 fe:01 1 /srv/cv2.abi3.so\n",
            "7ffd0f000000-7ffd0f021000 rw-p 00000000 00:00 0 [stack]\n",
        ])
        assert maps.resolve(0x7f5f0052a410) == ('/srv/cv2.abi3.so', 0x52a410)

    def test_patchelf_segment_does_not_move_the_load_bias(self):
        # Pillow's _avif after auditwheel: the last PT_LOAD sits at file
        # offset 0x15000 but vaddr 0x7000. Taking the smallest start-offset
        # over every mapping put the bias 0xe000 too low.
        lib = '/site/PIL/_avif.so'
        maps = utils.ProcessMaps(lines=[
            f"7f3249560000-7f3249562000 r--p 00000000 fe:01 1 {lib}\n",
            f"7f3249562000-7f3249564000 r-xp 00002000 fe:01 1 {lib}\n",
            f"7f3249566000-7f3249567000 rw-p 00005000 fe:01 1 {lib}\n",
            f"7f3249567000-7f3249569000 rw-p 00015000 fe:01 1 {lib}\n",
        ])
        assert maps.resolve(0x7f3249563270) == (lib, 0x3270)

    def test_unmapped_address(self):
        maps = utils.ProcessMaps(lines=[
            "7f5f00000000-7f5f00100000 r--p 00000000 fe:01 1 /srv/cv2.abi3.so\n",
        ])
        assert maps.resolve(0x7f5f00100001) is None
        assert maps.resolve(0x10) is None


def _tree_with_grafted_module(tmp_path):
    """A symlink farm like a run's analysis tree: the module is a symlink to
    a build that lives somewhere else entirely."""
    real = _elf(tmp_path / 'install_source' / 'cv2.abi3.so')
    tree = tmp_path / 'analysis-tree'
    (tree / 'cv2').mkdir(parents=True)
    link = tree / 'cv2' / 'cv2.abi3.so'
    os.symlink(real, link)
    return tree, real, link


class TestWalkAddressMatching:
    def test_address_names_the_target_through_the_symlink(self, tmp_path):
        (tmp_path / 'install_source').mkdir()
        tree, real, link = _tree_with_grafted_module(tmp_path)
        maps = utils.ProcessMaps(lines=[
            f"7f5f00000000-7f5f00900000 r-xp 00000000 fe:01 1 {real}\n"])

        a = analyze_separate_so.Analyzer(
            str(tree / 'cv2'), str(tree), str(link), None,
            pkg_uuid='opencv_python___4.10.0.84')
        target = a.address_target(0x7f5f0052a410, maps)

        assert target == (
            'opencv_python___4.10.0.84/cv2/cv2.abi3.so',
            'FUN_0062a410_cv2_cv2.abi3.so')

    def test_address_outside_the_analysed_tree_is_not_a_bridge(self, tmp_path):
        (tmp_path / 'install_source').mkdir()
        tree, real, link = _tree_with_grafted_module(tmp_path)
        other = _elf(tmp_path / 'libc.so.6')
        maps = utils.ProcessMaps(lines=[
            f"7f5f00000000-7f5f00900000 r-xp 00000000 fe:01 1 {other}\n"])

        a = analyze_separate_so.Analyzer(
            str(tree / 'cv2'), str(tree), str(link), None,
            pkg_uuid='opencv_python___4.10.0.84')
        assert a.address_target(0x7f5f0052a410, maps) is None

    def test_pkg_uuid_defaults_to_the_sysdir_basename(self, tmp_path):
        d = tmp_path / 'opencv_python___4.10.0.84'
        d.mkdir()
        a = analyze_separate_so.Analyzer(str(d), str(d), str(d / 'x.so'), None)
        assert a.pkg_uuid == 'opencv_python___4.10.0.84'
        assert a.package_name == 'opencv_python'
        assert a.package_version == '4.10.0.84'


class TestCandidateAddressMatching:
    def test_xlcg_path_names_the_target_the_same_way(self, tmp_path):
        (tmp_path / 'install_source').mkdir()
        tree, real, link = _tree_with_grafted_module(tmp_path)
        candidates = tmp_path / 'candidates.json'
        candidates.write_text(json.dumps({'internal': [], 'external': []}))
        maps = utils.ProcessMaps(lines=[
            f"7f5f00000000-7f5f00900000 r-xp 00000000 fe:01 1 {real}\n"])

        a = analyze_candidates.Analyzer(
            str(candidates), str(tree), None, 'opencv-python')
        # bridges.json of the XLCG stage carries no package prefix
        assert a.address_target(0x7f5f0052a410, maps) == (
            'cv2/cv2.abi3.so', 'FUN_0062a410_cv2_cv2.abi3.so')


class TestBridgeReachTrustsOnlyTheAnalysedBuild:
    def _analyzer(self, tmp_path, bridge_sha, analysed_bytes):
        from pyxray.bridge_reach import BridgeReachAnalyzer

        lib = 'cv2/cv2.abi3.so'
        cg = tmp_path / 'cg.json'
        cg.write_text(json.dumps({
            'library': lib, 'edges': [[0, 1]],
            'nodes': {'0': {'name': 'FUN_0062a410_cv2_cv2.abi3.so'},
                      '1': {'name': 'cv::imread'}}}))

        class _Installer:
            run_label = 'source-syms'
            always = True
            app_dir = None

        a = BridgeReachAnalyzer.__new__(BridgeReachAnalyzer)
        a.name, a.version = 'opencv-python', '4.10.0.84'
        a.git_root = str(tmp_path)
        a.installer = _Installer()
        a.libs = [lib]
        a.lib2bcg = {lib: str(cg)}
        a.lib2sha = {lib: analysed_bytes}
        a.bridge_lib_shas = {
            'opencv_python___4.10.0.84/cv2/cv2.abi3.so': bridge_sha}
        a.bridges = [{'pyname': 'cv2.imread',
                      'cfunc': 'FUN_0062a410_cv2_cv2.abi3.so',
                      'library': 'opencv_python___4.10.0.84/cv2/cv2.abi3.so'}]
        a.output_dir = str(tmp_path / 'out')
        a.output_path = str(tmp_path / 'out' / 'bridge_reach.json')
        return a

    def test_same_build_reaches_through_the_address_named_node(self, tmp_path):
        a = self._analyzer(tmp_path, 'deadbeef', 'deadbeef')
        a.stitch_and_reach()
        out = json.loads(open(a.output_path).read())
        assert out['reachable_edge_count'] == 2      # entry -> FUN_ -> imread
        assert 'cv::imread' in [n['name'] for n in out['nodes'].values()]

    def test_a_different_build_is_refused(self, tmp_path):
        a = self._analyzer(tmp_path, 'deadbeef', 'f00dface')
        a.stitch_and_reach()
        out = json.loads(open(a.output_path).read())
        assert out['reachable_edge_count'] == 0
        assert 'cv::imread' not in [n['name'] for n in out['nodes'].values()]
