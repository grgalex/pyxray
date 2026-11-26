"""The resolver: a package's leaf bridges from its PyCG names and its
bridges, without gdb.

`find_candidates` + `analyze_candidates` import every line-less name and ask
gdb for the symbol. PyCG now names a package's compiled module as an
internal module whose `sourceFile` is the binary, so most of what a bridge
needs is in the ELF: the module namespace is its `PyInit_*` export, a
`dlopen:` symbol is the library's export, and a pointer read from a live
object is named by the symbol that starts at its vaddr (or the way Ghidra
names it). Method chains on returned objects (`/M/new.convert`) import
nothing and are matched against the package's bridges (the module walk's
rows). These tests pin each rule, the reasons a name stays unresolved, the
`--bridges-from` flag (default: the package's bridges; `leaf-bridges` keeps
the candidate path), the reuse of a bridges file made from the same
binaries, and the reading of data written under the old names.
"""

import collections
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from pyxray import elf
from pyxray import resolve_bridges as rb
from pyxray import utils
from pyxray import paths
from pyxray import ghidra
from pyxray.object_layout import chain_attrs
from tests.test_elf import TEXT_ADDR, build_elf

REPO = Path(__file__).resolve().parent.parent

_PYINIT_ELF = [
    ('PyInit_mod', 'text', 'global', 'func', 'T', TEXT_ADDR + 0x10, 8),
    ('helper', 'text', 'global', 'func', 'T', TEXT_ADDR + 0x20, 8),
]
_DL_ELF = [
    ('AES_start_operation', 'text', 'global', 'func', 'T', TEXT_ADDR + 0x10, 8),
    ('AES_encrypt', 'text', 'global', 'func', 'T', TEXT_ADDR + 0x20, 8),
]


def _ns(namespace, **md):
    return {'namespace': namespace, 'metadata': md}


def _cg(internal=None, external=None, dynamic_loads=None):
    def number(mods):
        out, i = {}, 0
        for key, (src, names, meta) in (mods or {}).items():
            m = {'sourceFile': src, 'namespaces': {}}
            if meta:
                m['metadata'] = meta
            for n in names:
                m['namespaces'][str(i)] = n
                i += 1
            out[key] = m
        return out
    cg = {'modules': {'internal': number(internal),
                      'external': number(external)},
          'graph': {'internalCalls': [], 'externalCalls': []}}
    if dynamic_loads is not None:
        cg['dynamicLoads'] = dynamic_loads
    return cg


def _run_resolver(tmp_path, sysdir, cg):
    """The resolver as the pipeline runs it: its own interpreter, because it
    narrows sys.path and imports the target."""
    cg_path = tmp_path / 'cg.json'
    cg_path.write_text(json.dumps(cg))
    out = tmp_path / 'leaf_bridges.json'
    r = subprocess.run(
        [sys.executable, '-m', 'pyxray.resolve_bridges', '-i', str(cg_path),
         '-s', str(sysdir), '-o', str(out), '-p', 'pkg'],
        capture_output=True, text=True, cwd=str(REPO),
        env=dict(os.environ, PYTHONPATH=str(REPO)))
    assert r.returncode == 0, r.stderr
    return json.loads(out.read_text())


def _reasons(result):
    return {u['pyname']: u['reason'] for u in result['unresolved']}


# ---------------------------------------------------------------------------
# ELF: the symbol that names an address
# ---------------------------------------------------------------------------

class TestFunctionAt:
    def test_only_a_symbol_starting_at_the_address_names_it(self, tmp_path):
        p = build_elf(tmp_path / 'm.so', symbols=_PYINIT_ELF)
        e = elf.read_symbols(p)
        assert e.function_at(TEXT_ADDR + 0x10) == 'PyInit_mod'
        assert e.function_at(TEXT_ADDR + 0x20) == 'helper'
        # inside `helper`: gdb says "helper + 4", which never was a bridge
        assert e.function_at(TEXT_ADDR + 0x24) is None

    def test_data_is_not_a_function(self, tmp_path):
        syms = [('table', 'data', 'global', 'object', 'D', 0x2000, 8)]
        e = elf.read_symbols(build_elf(tmp_path / 'm.so', symbols=syms))
        assert e.function_at(0x2000) is None

    def test_aliases_resolve_like_gdb(self, tmp_path):
        # gdb sorts by (address, name), takes the last, and prefers a sized
        # symbol over a zero-sized one
        syms = [('zz_label', 'text', 'global', 'func', 'T', TEXT_ADDR, 0),
                ('aa_func', 'text', 'global', 'func', 'T', TEXT_ADDR, 16),
                ('mm_func', 'text', 'global', 'func', 'T', TEXT_ADDR, 16)]
        e = elf.read_symbols(build_elf(tmp_path / 'm.so', symbols=syms))
        assert e.function_at(TEXT_ADDR) == 'mm_func'

    def test_symtab_is_preferred_and_names_static_functions(self, tmp_path):
        # with a .symtab gdb ignores .dynsym; a static function is only there
        static = [('_static_impl', 'text', 'local', 'func', 't',
                   TEXT_ADDR + 0x30, 8),
                  ('PyInit_mod', 'text', 'global', 'func', 'T',
                   TEXT_ADDR + 0x10, 8)]
        p = build_elf(tmp_path / 'm.so', symbols=_PYINIT_ELF, static=static)
        e = elf.read_symbols(p)
        assert e.has_symtab
        assert e.function_at(TEXT_ADDR + 0x30) == '_static_impl'
        # in .dynsym only: not consulted once a .symtab exists
        assert e.function_at(TEXT_ADDR + 0x20) is None
        # read() (the linkage reader) does not pay for the .symtab
        assert elf.read(p).static_symbols == []

    def test_pyinit_symbols(self, tmp_path):
        e = elf.read(build_elf(tmp_path / 'm.so', symbols=_PYINIT_ELF))
        assert e.pyinit_symbols() == ['PyInit_mod']


# ---------------------------------------------------------------------------
# A live pointer -> (library, cfunc), without gdb
# ---------------------------------------------------------------------------

def _ml_meth(func):
    from pyxray.analyze_candidates import PyCFunctionObject
    return PyCFunctionObject.from_address(id(func)).m_ml[0].ml_meth


class TestNameAddress:
    def test_a_builtin_of_a_shared_object_gets_a_library_and_a_name(self):
        import _json
        so = getattr(_json, '__file__', None)
        if not so or not so.endswith('.so'):
            pytest.skip('_json is built into this interpreter')
        sysdir = os.path.dirname(so)
        lib, cfunc = rb.name_address(
            _ml_meth(_json.encode_basestring_ascii), utils.ProcessMaps(),
            rb.lib_index(sysdir), sysdir)
        assert lib == os.path.basename(so)
        # the static C function: its symbol when the file keeps a .symtab,
        # else Ghidra's label for it
        if cfunc.startswith('FUN_'):
            assert re.fullmatch(
                r'FUN_[0-9a-f]{8}_' + re.escape(lib.replace('/', '_')), cfunc)
        else:
            assert re.fullmatch(r'[A-Za-z_][\w.$]*', cfunc), cfunc

    def test_math_cos_outside_the_tree_is_not_a_bridge(self, tmp_path):
        import math
        addr = _ml_meth(math.cos)
        maps = utils.ProcessMaps()
        mapped = maps.resolve(addr)
        assert mapped is not None
        got = rb.name_address(addr, maps, rb.lib_index(str(tmp_path)),
                              str(tmp_path))
        assert got[0] is None and got[1] == rb.OUTSIDE_TREE
        assert got[2] == mapped[0]

    def test_toolchain_rule_comes_first(self, tmp_path):
        import math
        got = rb.name_address(_ml_meth(math.cos), utils.ProcessMaps(),
                              {}, str(tmp_path), toolchain=lambda p: True)
        assert got[:2] == (None, rb.TOOLCHAIN)

    def test_symbol_named_through_a_symlinked_tree(self, tmp_path):
        # /proc/self/maps names the real file; the bridge names the tree path
        real = tmp_path / 'build' / 'mod.so'
        real.parent.mkdir()
        build_elf(real, symbols=_PYINIT_ELF)
        tree = tmp_path / 'tree'
        (tree / 'pkg').mkdir(parents=True)
        os.symlink(real, tree / 'pkg' / 'mod.so')
        maps = utils.ProcessMaps(lines=[
            f"7f0000000000-7f0000003000 r-xp 00000000 fe:01 1 {real}\n"])
        assert rb.name_address(0x7f0000000000 + TEXT_ADDR + 0x20, maps,
                               rb.lib_index(str(tree)), str(tree)) == \
            ('pkg/mod.so', 'helper')
        # no symbol at the address: Ghidra's name for it
        assert rb.name_address(0x7f0000000000 + TEXT_ADDR + 0x40, maps,
                               rb.lib_index(str(tree)), str(tree)) == \
            ('pkg/mod.so', ghidra.fun_node_name(
                TEXT_ADDR + 0x40, 'pkg/mod.so'))


# ---------------------------------------------------------------------------
# <M>**.z against the walk's rows
# ---------------------------------------------------------------------------

F = 'PIL/_imaging.so'
ROWS = [
    {'file': F, 'cfunc': '_convert', 'attrs': ['convert'],
     'owners': ['PIL._imaging.ImagingCore'], 'kinds': ['tp_method']},
    {'file': F, 'cfunc': '_draw_convert', 'attrs': ['convert'],
     'owners': ['PIL._imaging.ImagingDraw'], 'kinds': ['method']},
    {'file': F, 'cfunc': '_getbbox', 'attrs': ['getbbox'],
     'owners': ['PIL._imaging.ImagingCore'], 'kinds': ['tp_method']},
    {'file': 'other.so', 'cfunc': 'x_convert', 'attrs': ['convert'],
     'owners': [], 'kinds': ['method']},
]


class TestPattern:
    def test_last_attribute_in_the_modules_own_file(self):
        assert [r['cfunc'] for r in rb.match_pattern(ROWS, F, 'getbbox')] == \
            ['_getbbox']
        assert [r['cfunc'] for r in rb.match_pattern(ROWS, F, 'convert')] == \
            ['_convert', '_draw_convert']
        assert rb.match_pattern(ROWS, F, 'nothing') == []

    def test_owner_narrows_it(self):
        got = rb.match_pattern(ROWS, F, 'convert',
                               owner='PIL._imaging.ImagingDraw')
        assert [r['cfunc'] for r in got] == ['_draw_convert']

    def test_chain_attributes_of_walk_paths(self):
        m = 'PIL._imaging'
        assert chain_attrs('ImagingCore.convert', 'tp_method', m) == \
            {'convert'}
        assert chain_attrs('PIL._imaging.ImagingCore.convert', 'method',
                               m) == {'convert'}
        # a module function is identity's business, a slot is its type's
        assert chain_attrs('PIL._imaging.blend', 'function', m) == set()
        assert chain_attrs('PIL._imaging.ImagingCore', 'slot:tp_new',
                               m) == set()
        # a pybind11 method reached through its instancemethod
        assert chain_attrs('m.T.area.__func__', 'pybind11', 'm') == \
            {'area'}

    def test_the_walk_keeps_every_attribute_of_a_row(self, tmp_path):
        # decide_bridge keeps one name per address; the bridge it writes
        # carries every attribute the address was reached by
        from pyxray import object_layout as A
        an = A.Analyzer(str(tmp_path), str(tmp_path), str(tmp_path / 'm.so'),
                        None, pkg_uuid='pillow___12.2.0')
        an.mod_import_name = 'PIL._imaging'
        an._pointer('method', lambda o: 'PIL._imaging.ImagingCore')
        an.decide_bridge('PIL._imaging.ImagingCore.convert', 0x1000)
        an._pointer('tp_method', lambda o: 'PIL._imaging.ImagingCore')
        assert an.decide_bridge('ImagingCore.convert2', 0x1000) == -1
        an._pointer('function')
        an.decide_bridge('PIL._imaging.blend', 0x1000)
        assert an.row_facts(0x1000) == {
            'attrs': ['convert', 'convert2'],
            'owners': ['PIL._imaging.ImagingCore'],
            'kinds': ['function', 'method', 'tp_method']}
        # one row seen from two modules: the facts merge
        def res(attrs):
            return {'modules': [], 'jump_libs': [], 'objects_examined': 0,
                    'callable_objects': 0, 'foreign_callable_objects': 0,
                    'bridges': [{'pyname': 'x', 'cfunc': 'f', 'library': 'L',
                                 'attrs': attrs, 'owners': [], 'kinds': []}]}
        big = A.update_big(res(['a']), res(['b']))
        assert big['bridges'][0]['attrs'] == ['a', 'b']

    def test_several_rows_are_one_bridge_each_flagged(self, monkeypatch,
                                                      tmp_path):
        cg = tmp_path / 'cg.json'
        cg.write_text(json.dumps(_cg()))
        r = rb.Resolver(str(cg), str(tmp_path), None, 'pillow')
        r._rows = ROWS
        monkeypatch.setattr(r, 'try_import', lambda name: [])
        r.rule_pattern('/PIL._imaging/new.convert', 'PIL._imaging',
                       'new.convert', F)
        r.rule_pattern('/PIL._imaging/new.getbbox', 'PIL._imaging',
                       'new.getbbox', F)
        r.rule_pattern('/PIL._imaging/new.nothing', 'PIL._imaging',
                       'new.nothing', F)
        got = [b for b, _rule in r.bridges]
        assert got == [
            {'pyname': '/PIL._imaging/new.convert', 'cfunc': '_convert',
             'library': F, 'ambiguous': 2},
            {'pyname': '/PIL._imaging/new.convert', 'cfunc': '_draw_convert',
             'library': F, 'ambiguous': 2},
            {'pyname': '/PIL._imaging/new.getbbox', 'cfunc': '_getbbox',
             'library': F}]
        assert _reasons({'unresolved': r.unresolved}) == {
            '/PIL._imaging/new.nothing': rb.NO_WALK_ROW}

    def test_a_type_at_the_head_filters_by_owner(self, monkeypatch, tmp_path):
        cg = tmp_path / 'cg.json'
        cg.write_text(json.dumps(_cg()))
        r = rb.Resolver(str(cg), str(tmp_path), None, 'pillow')
        r._rows = ROWS
        # a C type (its methods are C: here, OrderedDict's)
        ImagingDraw = type('ImagingDraw', (collections.OrderedDict,),
                           {'__module__': 'PIL._imaging'})
        monkeypatch.setattr(r, 'try_import', lambda name: [ImagingDraw])
        r.rule_pattern('/PIL._imaging/ImagingDraw.x.convert', 'PIL._imaging',
                       'ImagingDraw.x.convert', F)
        assert [b['cfunc'] for b, _ in r.bridges] == ['_draw_convert']

    def test_a_type_that_returns_another_type_falls_back(self, monkeypatch,
                                                         tmp_path):
        # lxml's ElementTree(...) returns an _ElementTree: identity fails on
        # the head type, so the owner filter alone would match nothing
        cg = tmp_path / 'cg.json'
        cg.write_text(json.dumps(_cg()))
        r = rb.Resolver(str(cg), str(tmp_path), None, 'lxml')
        r._rows = ROWS
        Factory = type('Factory', (collections.OrderedDict,),
                       {'__module__': 'PIL._imaging'})
        monkeypatch.setattr(r, 'try_import', lambda name: [Factory])
        r.rule_pattern('/PIL._imaging/Factory.getbbox', 'PIL._imaging',
                       'Factory.getbbox', F)
        assert [b for b, _ in r.bridges] == [
            {'pyname': '/PIL._imaging/Factory.getbbox', 'cfunc': '_getbbox',
             'library': F, 'owner_mismatch': 'PIL._imaging.Factory'}]


    def test_a_chain_through_a_python_object_is_not_matched(
            self, monkeypatch, tmp_path):
        """`M.a` is a dict, a str, a Python function or class: `.z` is that
        object's attribute, never one of the extension's rows called `z`
        (lxml's `nsmap.get` matched six `get` rows that way)."""
        import types as t
        cg = tmp_path / 'cg.json'
        cg.write_text(json.dumps(_cg()))
        r = rb.Resolver(str(cg), str(tmp_path), None, 'pillow')
        r._rows = ROWS
        heads = {'PIL._imaging.nsmap': [{'a': 1}],
                 'PIL._imaging.version': ['12.2.0'],
                 'PIL._imaging.helper': [lambda: None],
                 'PIL._imaging.new': [len],
                 'PIL._imaging.missing': []}
        monkeypatch.setattr(r, 'try_import', lambda name: heads[name])
        for head in ('nsmap', 'version', 'helper', 'new', 'missing'):
            r.rule_pattern(f'/PIL._imaging/{head}.getbbox', 'PIL._imaging',
                           f'{head}.getbbox', F)
        assert [b['pyname'] for b, _ in r.bridges] == [
            '/PIL._imaging/new.getbbox', '/PIL._imaging/missing.getbbox']
        assert {u['pyname']: (u['reason'], u['head_type'])
                for u in r.unresolved} == {
            '/PIL._imaging/nsmap.getbbox': (rb.PYTHON_CHAIN, 'builtins.dict'),
            '/PIL._imaging/version.getbbox': (rb.PYTHON_CHAIN, 'builtins.str'),
            '/PIL._imaging/helper.getbbox': (rb.PYTHON_CHAIN,
                                            'builtins.function')}

    def test_first_step_kinds(self):
        import collections
        import ctypes
        import enum
        import fractions
        import functools
        import os
        import re
        import types as t
        kind = rb.first_step_kind
        PyClass = type('PyClass', (), {'m': lambda self: None})
        assert kind(PyClass) == kind(PyClass()) == kind(PyClass().m) \
            == 'python'
        # exactly a builtin data type, or a class made only of Python and
        # CPython's own types
        for plain in ({}, [], b'', '', 1, 1.0, None, (1,), frozenset(), True,
                      lambda: 0, fractions.Fraction(1, 2),
                      collections.Counter(), enum.IntEnum('E', 'a')(1),
                      ctypes.CDLL):
            assert kind(plain) == 'python', plain
        # C, whatever module it says it lives in: C subclasses of builtins
        # (their methods are their own), C types of stdlib modules, a
        # Python subclass of a C type (it inherits C methods), and a class
        # like PyO3's, declared in a Python package but made of C members
        PyO3Like = type('PyO3Like', (), {
            '__module__': 'pkg',
            'pop': collections.OrderedDict.__dict__['popitem']})
        Sub = type('Sub', (collections.OrderedDict,), {'__module__': 'pkg'})
        # lxml's ElementTree: a class whose `__new__` is a C function
        import math
        LxmlLike = type('LxmlLike', (), {'__new__': staticmethod(math.cos)})
        # holding only CPython's own members does not make a class C
        Plain = type('Plain', (), {'__module__': 'pkg',
                                   'get': dict.__dict__['get']})
        for native in (len, str.join, 'x'.join, dict.__dict__['get'],
                       int.__add__, (1).__add__, dict,
                       collections.OrderedDict(), os.stat('/'),
                       re.compile('x'), functools.partial(len),
                       collections.defaultdict(list), ctypes.c_int,
                       ctypes.c_int(3), ctypes.Structure, PyO3Like,
                       PyO3Like(), Sub, Sub(), LxmlLike):
            assert kind(native) == 'native', native
        assert kind(Plain) == 'python'
        assert kind(t) == 'other'


# ---------------------------------------------------------------------------
# End to end: PyInit, dlopen, the unresolved reasons
# ---------------------------------------------------------------------------

class TestResolver:
    def test_module_namespace_is_its_pyinit_without_importing(self, tmp_path):
        tree = tmp_path / 'tree'
        (tree / 'pkg').mkdir(parents=True)
        # not loadable at all: the rule must read the ELF, not import it
        build_elf(tree / 'pkg' / 'mod.cpython-311-x86_64-linux-gnu.so',
                  symbols=_PYINIT_ELF)
        build_elf(tree / 'pkg' / 'noinit.so', symbols=_DL_ELF)
        cg = _cg(internal={
            '/pkg.mod/': ('pkg/mod.cpython-311-x86_64-linux-gnu.so',
                          [_ns('/pkg.mod/', first=None, last=None)], None),
            '/pkg.noinit/': ('pkg/noinit.so',
                             [_ns('/pkg.noinit/', first=None, last=None)],
                             None)})
        out = _run_resolver(tmp_path, tree, cg)
        assert out['internal'] == [{
            'pyname': '/pkg.mod/', 'cfunc': 'PyInit_mod',
            'library': 'pkg/mod.cpython-311-x86_64-linux-gnu.so'}]
        assert out['external'] == []
        assert _reasons(out) == {'/pkg.noinit/': rb.NO_PYINIT}
        assert out['bridges_from'] == 'bridges'
        # the keys scan_manifest and the stitcher read are all there
        for key in ('count_internal', 'count_external', 'jump_libs',
                    'ignored_libs'):
            assert key in out

    def test_dlopen_symbols_are_the_librarys_exports(self, tmp_path):
        tree = tmp_path / 'tree'
        (tree / 'Crypto' / 'Cipher').mkdir(parents=True)
        build_elf(tree / 'Crypto' / 'Cipher' / '_raw_aes.abi3.so',
                  symbols=_DL_ELF)
        build_elf(tree / 'Crypto' / 'Cipher' / '_raw_des.abi3.so',
                  symbols=_DL_ELF)
        dl = '//dlopen:{0}//dlopen:{0}.{1}'
        sym = lambda lib, s: _ns(dl.format(lib, s), kind='dynamic-symbol',
                                 symbol=s)
        lib_md = {'kind': 'dynamic-library'}
        cg = _cg(external={
            # sourceFile found by PyCG under the package root
            'dlopen:Crypto.Cipher._raw_aes': (
                'Crypto/Cipher/_raw_aes.abi3.so',
                [sym('Crypto.Cipher._raw_aes', 'AES_start_operation'),
                 sym('Crypto.Cipher._raw_aes', 'AES_missing')], lib_md),
            # only dynamicLoads knows the file
            'dlopen:Crypto.Cipher._raw_des': (
                '', [sym('Crypto.Cipher._raw_des', 'AES_encrypt')], lib_md),
            # a CPU variant this build does not ship
            'dlopen:Crypto.Cipher._raw_aes_armv8': (
                '', [sym('Crypto.Cipher._raw_aes_armv8', 'AES_encrypt')],
                lib_md)},
            dynamic_loads=[{
                'namespace': 'Crypto.Cipher.DES', 'line': 1,
                'library': ['Crypto.Cipher._raw_aes_armv8',
                            'Crypto.Cipher._raw_des'],
                'file': [None, 'Crypto/Cipher/_raw_des.abi3.so']}])
        out = _run_resolver(tmp_path, tree, cg)
        assert out['external'] == [
            {'pyname': dl.format('Crypto.Cipher._raw_aes',
                                 'AES_start_operation'),
             'cfunc': 'AES_start_operation',
             'library': 'Crypto/Cipher/_raw_aes.abi3.so'},
            {'pyname': dl.format('Crypto.Cipher._raw_des', 'AES_encrypt'),
             'cfunc': 'AES_encrypt',
             'library': 'Crypto/Cipher/_raw_des.abi3.so'}]
        assert _reasons(out) == {
            dl.format('Crypto.Cipher._raw_aes', 'AES_missing'):
                rb.NOT_EXPORTED,
            dl.format('Crypto.Cipher._raw_aes_armv8', 'AES_encrypt'):
                rb.LIB_NOT_IN_TREE}

    def test_unresolved_names_say_why(self, tmp_path):
        tree = tmp_path / 'tree'
        (tree / 'pkg').mkdir(parents=True)
        (tree / 'pkg' / '__init__.py').write_text(
            'def pyfunc():\n    pass\n')
        cg = _cg(internal={
            '/pkg/': ('pkg/__init__.py', [
                _ns('/pkg/pyfunc', first=None, last=None),
                _ns('/pkg/absent', first=None, last=None),
                _ns('/pkg/defined', first=1, last=2)], None)},
            external={
                '.builtin': (None, [_ns('//.builtin//len')], None),
                'math': (None, [_ns('//math//math.cos')], None)})
        out = _run_resolver(tmp_path, tree, cg)
        assert out['internal'] == [] and out['external'] == []
        reasons = _reasons(out)
        assert reasons['/pkg/pyfunc'] == rb.NO_POINTER
        assert reasons['/pkg/absent'] == rb.NO_OBJECT
        assert reasons['//.builtin//len'] == rb.BUILTIN
        # the interpreter's own function: a hop into the toolchain
        assert reasons['//math//math.cos'] in (rb.TOOLCHAIN, rb.OUTSIDE_TREE)
        # a Python def is no candidate, as in find_candidates
        assert '/pkg/defined' not in reasons
        assert out['stats']['unresolved'][rb.NO_OBJECT] == 1


# ---------------------------------------------------------------------------
# --bridges-from
# ---------------------------------------------------------------------------

class TestBridgesFromFlag:
    def test_default_is_the_packages_bridges(self):
        from pyxray.cli import build_parser
        args = build_parser().parse_args(['xlcg', 'pillow:12.2.0'])
        assert args.bridges_from == 'bridges'
        args = build_parser().parse_args(
            ['xlcg', 'pillow:12.2.0', '--bridges-from', 'leaf-bridges'])
        assert args.bridges_from == 'leaf-bridges'
        for old in ('candidates', 'resolver'):
            with pytest.raises(SystemExit):
                build_parser().parse_args(
                    ['xlcg', 'pillow:12.2.0', '--bridges-from', old])

    def test_defaults_down_the_call_chain(self):
        import inspect
        from pyxray.cli import _do_xlcg_single
        from pyxray.xlcg import XlcgPipeline
        for f in (_do_xlcg_single, XlcgPipeline.__init__):
            assert inspect.signature(f).parameters[
                'bridges_from'].default == 'bridges'

    def _stitcher(self, tmp_path, bridges_from):
        from pyxray.xlcg import XlcgPipeline

        class Inst:
            always = False
            app_dir = None

            def full_dir(self, name, version):
                return str(tmp_path / 'install')

        s = object.__new__(XlcgPipeline)
        s.package, s.name, s.version = 'pillow:12.2.0', 'pillow', '12.2.0'
        s.deps = ['olefile:0.47']
        s.installer = Inst()
        s.git_root = str(tmp_path / 'g')
        s.run_dir = str(tmp_path / 'g' / 'data' / 'runs' / 'p' / 'default')
        s.analysis_tree = str(tmp_path / 'tree')
        (tmp_path / 'tree').mkdir()
        s.leaf_bridges_root = os.path.join(s.run_dir, 'leaf_bridges')
        s.pkg2pcg = {'pillow:12.2.0': 'p.json', 'olefile:0.47': 'o.json'}
        s.bridges_from = bridges_from
        s.static_scan = False
        s.gc_heap = True
        return s

    def test_default_resolves_against_each_packages_bridges(
            self, tmp_path, monkeypatch):
        s = self._stitcher(tmp_path, 'bridges')
        calls = []
        monkeypatch.setattr(s, 'package_bridges',
                            lambda dep, tree: f'/b/{dep}')
        monkeypatch.setattr(s, 'do_resolve_bridges_single',
                            lambda cg, sysdir, out, pkg, bf: calls.append(
                                (cg, sysdir, pkg, bf, out)))
        for unused in ('do_find_candidates_single',
                       'do_analyze_candidates_single'):
            monkeypatch.setattr(s, unused, lambda *a, **k: pytest.fail(
                'candidate path used'))
        s.find_bridges()
        tree = str(tmp_path / 'tree')
        assert calls == [
            ('p.json', tree, 'pillow', '/b/pillow:12.2.0',
             os.path.join(s.run_dir, 'leaf_bridges', 'p', 'pillow', '12.2.0',
                          'leaf_bridges.json')),
            ('o.json', tree, 'olefile', '/b/olefile:0.47',
             os.path.join(s.run_dir, 'leaf_bridges', 'o', 'olefile', '0.47',
                          'leaf_bridges.json'))]

    def test_leaf_bridges_flag_keeps_the_candidate_path(self, tmp_path,
                                                        monkeypatch):
        s = self._stitcher(tmp_path, 'leaf-bridges')
        seen = []
        monkeypatch.setattr(s, 'do_find_candidates_single',
                            lambda cg, out, only_external=False: None)
        monkeypatch.setattr(s, 'do_analyze_candidates_single',
                            lambda cand, sysdir, out, pkg: seen.append(
                                (os.path.basename(cand),
                                 os.path.relpath(out, s.run_dir))))
        monkeypatch.setattr(s, 'do_resolve_bridges_single',
                            lambda *a: pytest.fail('resolver used'))
        s.find_bridges()
        assert seen == [
            ('candidates.json', 'leaf_bridges/p/pillow/12.2.0/leaf_bridges.json'),
            ('candidates.json', 'leaf_bridges/o/olefile/0.47/leaf_bridges.json')]

    def test_leaf_bridges_of_the_other_source_are_not_reused(self, tmp_path):
        s = self._stitcher(tmp_path, 'leaf-bridges')
        out = Path(s.package_leaf_bridges_path('pillow:12.2.0'))
        out.parent.mkdir(parents=True)
        out.write_text(json.dumps({'bridges_from': 'bridges',
                                   'internal': [], 'external': []}))
        assert not s._leaf_bridges_current(str(out))
        out.write_text(json.dumps({'internal': [], 'external': []}))
        assert s._leaf_bridges_current(str(out))
        s.bridges_from = 'bridges'
        assert not s._leaf_bridges_current(str(out))
        # what a file made before the rename says it was made by (the
        # scan flags are checked apart: a file saying nothing of the GC
        # heap scan is redone, test_bridge_defects.py)
        out.write_text(json.dumps({'bridges_from': 'resolver',
                                   'gc_heap': True}))
        assert s._leaf_bridges_current(str(out))


# ---------------------------------------------------------------------------
# The package's bridges as the table: reused, not recomputed
# ---------------------------------------------------------------------------

class TestPackageBridges:
    def _setup(self, tmp_path, monkeypatch):
        s = TestBridgesFromFlag()._stitcher(tmp_path, 'bridges')
        so = tmp_path / 'tree' / 'PIL' / '_imaging.so'
        so.parent.mkdir(parents=True)
        so.write_bytes(b'\x7fELF built once')
        walks = []
        from pyxray import bridges

        class Walk:
            def __init__(self, pkg, ver, git_root, installer,
                         analysis_tree=None, static_scan=False,
                         gc_heap=True):
                walks.append((pkg, ver, analysis_tree))
                self.path = paths.package_bridges_path(git_root, pkg, ver)

            def process(self, force=False, install=True):
                assert force and not install
                os.makedirs(os.path.dirname(self.path), exist_ok=True)
                Path(self.path).write_text(json.dumps({'bridges': []}))

        monkeypatch.setattr(bridges, 'BridgeDetector', Walk)
        return s, so, walks

    def _write(self, path, so_sha):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({
            'bridges': [], 'gc_heap': True, 'lib_shas': {
                'pillow___12.2.0/PIL/_imaging.so': so_sha}}))

    def test_bridges_made_from_the_same_binaries_are_reused(
            self, tmp_path, monkeypatch):
        s, so, walks = self._setup(tmp_path, monkeypatch)
        path = Path(paths.package_bridges_path(s.git_root, 'pillow',
                                               '12.2.0'))
        self._write(path, utils.sha256_file(str(so)))
        assert s.package_bridges('pillow:12.2.0', s.analysis_tree) == \
            str(path)
        assert walks == []

    def test_bridges_of_other_binaries_are_walked_again(self, tmp_path,
                                                        monkeypatch):
        s, so, walks = self._setup(tmp_path, monkeypatch)
        path = Path(paths.package_bridges_path(s.git_root, 'pillow',
                                               '12.2.0'))
        self._write(path, '0' * 64)
        assert s.package_bridges('pillow:12.2.0', s.analysis_tree) == \
            str(path)
        assert walks == [('pillow', '12.2.0', s.analysis_tree)]

    def test_old_name_is_read_and_said(self, tmp_path, monkeypatch, caplog):
        s, so, walks = self._setup(tmp_path, monkeypatch)
        old = Path(paths.legacy_package_bridges_path(s.git_root, 'pillow',
                                                     '12.2.0'))
        assert old.name == 'starbridges.json' and 'star_bridges' in str(old)
        self._write(old, utils.sha256_file(str(so)))
        with caplog.at_level('INFO'):
            got = s.package_bridges('pillow:12.2.0', s.analysis_tree)
        assert got == str(old)
        assert walks == []
        assert any('old name' in r.getMessage() and str(old) in r.getMessage()
                   for r in caplog.records)

    def test_resolver_matches_chains_against_the_bridges_file(self,
                                                              tmp_path):
        bridges = tmp_path / 'bridges.json'
        bridges.write_text(json.dumps({'bridges': [
            {'pyname': '___IMPORT___', 'cfunc': 'PyInit__imaging',
             'library': 'pillow___12.2.0/' + F},
            {'pyname': 'ImagingCore.convert', 'cfunc': '_convert',
             'library': 'pillow___12.2.0/' + F, 'attrs': ['convert'],
             'owners': ['PIL._imaging.ImagingCore'], 'kinds': ['tp_method']},
            # written before the walk recorded attrs: its one name decides
            {'pyname': 'ImagingCore.getbbox', 'cfunc': '_getbbox',
             'library': 'pillow___12.2.0/' + F}]}))
        rows = rb.load_rows(str(bridges))
        assert [(r['file'], r['cfunc'], r['attrs']) for r in rows] == [
            (F, '_convert', ['convert']), (F, '_getbbox', ['getbbox'])]

    def test_old_leaf_bridges_of_a_run_are_read(self, tmp_path, caplog):
        s = TestBridgesFromFlag()._stitcher(tmp_path, 'leaf-bridges')
        old = Path(paths.legacy_leaf_bridges_path(s.run_dir, 'pillow',
                                                  '12.2.0'))
        old.parent.mkdir(parents=True)
        old.write_text(json.dumps({'internal': [], 'external': []}))
        with caplog.at_level('INFO'):
            assert s.package_leaf_bridges_path('pillow:12.2.0') == str(old)
        assert any('old name' in r.getMessage() for r in caplog.records)
        # and reused as it is: the rename recomputes nothing
        assert s._leaf_bridges_current(str(old))


def test_node_names():
    from pyxray.stitch import node_name
    assert node_name('/PIL._imaging/') == 'PIL._imaging'
    assert node_name('/PIL._imaging/blend()') == 'PIL._imaging.blend'
    assert node_name('/PIL.Image/new') == 'PIL.Image.new'


# ---------------------------------------------------------------------------
# stitch: leaf bridges attached by namespace, the graphs left as PyCG wrote
# ---------------------------------------------------------------------------

def _fasten(product, internal, external=(), internal_calls=(),
            external_calls=()):
    """A minimal FASTEN graph: `internal` maps module -> [(id, namespace,
    metadata)], `external` likewise."""
    def mods(spec):
        return {m: {'sourceFile': m, 'namespaces': {
            str(i): {'namespace': ns, 'metadata': md} for i, ns, md in nss}}
            for m, nss in spec}
    return {'product': product, 'version': '1.0',
            'modules': {'internal': mods(internal),
                        'external': mods(external)},
            'graph': {'internalCalls': [[str(a), str(b), {}]
                                        for a, b in internal_calls],
                      'externalCalls': [[str(a), str(b), {}]
                                        for a, b in external_calls]}}


def _stitch(tmp_path, cgs, tables, tl2pkg=None):
    """`tables`: (package, leaf-bridges table) pairs."""
    from pyxray import stitch
    cg_paths = []
    for i, cg in enumerate(cgs):
        p = tmp_path / f'cg{i}.json'
        p.write_text(json.dumps(cg))
        cg_paths.append(str(p))
    tl = tmp_path / 'tl2pkg.json'
    tl.write_text(json.dumps(tl2pkg or {}))
    out = tmp_path / 'out.json'
    st = stitch.MyStitcher(cg_paths, str(tl), str(out), str(tmp_path),
                           str(tmp_path / 'stats.json'),
                           bridges=stitch.bridges_by_namespace(tables))
    st.stitch()
    g = json.loads(out.read_text())
    by_name = {n['URI']: n for n in g['nodes'].values()}
    names = {int(k): n['URI'] for k, n in g['nodes'].items()}
    edges = {(names[a], names[b]) for a, b in g['edges']}
    return by_name, edges


LIB = 'PIL/_imaging.cpython-311-x86_64-linux-gnu.so'


def test_stitch_attaches_leaf_bridges_by_namespace(tmp_path):
    """The stitcher reads the leaf bridges itself: before, augment copied
    every partial graph, joined the bridges onto it by name, appended `()`
    to each namespace it touched and wrote it back for the stitcher to read
    `metadata.bridges` out of again."""
    cg = _fasten('pillow', [
        ('/PIL.Image/', [(0, '/PIL.Image/', {}),
                         (1, '/PIL.Image/new()', {'first': 1, 'last': 2})]),
        ('/PIL._imaging/', [(2, '/PIL._imaging/', {}),
                            (3, '/PIL._imaging/fill', {})])],
        internal_calls=[(1, 3), (0, 2)])
    table = {'internal': [
        {'pyname': '/PIL._imaging/', 'cfunc': 'PyInit__imaging',
         'library': LIB},
        {'pyname': '/PIL._imaging/fill', 'cfunc': '_fill', 'library': LIB},
        {'pyname': '/PIL._imaging/fill', 'cfunc': '_fill', 'library': LIB},
        {'pyname': '/PIL/nowhere', 'cfunc': 'x', 'library': LIB}],
        'external': []}
    before = json.dumps(cg)
    nodes, edges = _stitch(tmp_path, [cg], [('pillow:1.0', table)])
    assert nodes['PIL._imaging']['metadata']['bridges'] == [
        {'symbol': 'PyInit__imaging', 'library': LIB}]
    assert nodes['PIL._imaging.fill']['metadata']['bridges'] == [
        {'symbol': '_fill', 'library': LIB}]
    assert nodes['PIL.Image.new']['metadata']['bridges'] is None
    assert set(nodes) == {'PIL.Image', 'PIL.Image.new', 'PIL._imaging',
                          'PIL._imaging.fill'}
    assert ('PIL.Image', 'PIL._imaging') in edges
    # the graph file is PyCG's, untouched
    assert (tmp_path / 'cg0.json').read_text() == before


def test_stitch_a_dotted_prefix_name_reaches_its_call_namespace(tmp_path):
    # the candidate path names `/M/f` where the graph says `/M/f()`
    cg = _fasten('p', [('/m/', [(0, '/m/', {}), (1, '/m/f()', {})])])
    nodes, _ = _stitch(tmp_path, [cg], [('p:1.0', {'internal': [
        {'pyname': '/m/f', 'cfunc': 'f_impl', 'library': 'm.so'}],
        'external': []})])
    assert nodes['m.f']['metadata']['bridges'] == [
        {'symbol': 'f_impl', 'library': 'm.so'}]


def test_stitch_external_bridges_land_where_augment_put_them(tmp_path):
    """augment attached an external leaf bridge in the graph of the package
    owning its top level: on the namespace of that name, else on one it
    created (after the module `/lib/` when the graph had none); a top level
    no stitched package owns, and a dlopen library, got nothing."""
    app = _fasten('app', [('/app/', [(0, '/app/', {}),
                                     (1, '/app/run()', {'first': 1})])],
                  external=[('lib', [(2, '//lib//lib._c.known', {}),
                                     (3, '//lib//lib._c.made', {})]),
                            ('zzz', [(5, '//zzz//zzz.q', {})]),
                            ('dlopen:libz.so', [
                                (4, '//dlopen:libz.so//dlopen:libz.so.crc32',
                                 {})])],
                  external_calls=[(1, 2), (1, 3), (1, 4), (1, 5)])
    lib = _fasten('lib', [('/lib._c/', [(0, '/lib._c/', {}),
                                        (1, '/lib._c/known()', {})])])
    table = {'internal': [], 'external': [
        {'pyname': '//lib//lib._c.known', 'cfunc': 'known_impl',
         'library': 'lib/_c.so'},
        {'pyname': '//lib//lib._c.made', 'cfunc': 'made_impl',
         'library': 'lib/_c.so'},
        {'pyname': '//zzz//zzz.q', 'cfunc': 'q', 'library': 'z.so'},
        {'pyname': '//dlopen:libz.so//dlopen:libz.so.crc32',
         'cfunc': 'crc32', 'library': 'libz.so'}]}
    nodes, edges = _stitch(tmp_path, [app, lib], [('app:1.0', table)],
                           tl2pkg={'app': 'app:1.0', 'lib': 'Lib:1.0'})
    assert nodes['lib._c.known']['metadata'] == {
        'package': 'lib:1.0',
        'bridges': [{'symbol': 'known_impl', 'library': 'lib/_c.so'}]}
    assert nodes['lib._c.made']['metadata'] == {
        'package': 'lib:1.0',
        'bridges': [{'symbol': 'made_impl', 'library': 'lib/_c.so'}]}
    # the module augment created because lib's graph had no `/lib/`
    assert nodes['lib']['metadata'] == {'package': 'lib:1.0', 'bridges': None}
    assert {('app.run', 'lib._c.known'), ('app.run', 'lib._c.made')} <= edges
    assert not any('crc32' in n or n.startswith('zzz') for n in nodes)


def test_stitch_keys_leaf_bridges_by_package(tmp_path):
    """Two graphs may both have `/util/helper`: the app's bridge is the
    app's node's, not the other wheel's."""
    app = _fasten('app', [('/app/', [(0, '/app/', {}),
                                     (2, '/util/helper', {})])])
    other = _fasten('other', [('/util/', [(0, '/util/', {}),
                                          (1, '/util/helper', {})])])
    table = {'internal': [{'pyname': '/util/helper', 'cfunc': 'h',
                           'library': 'x.so'}], 'external': []}
    from pyxray import stitch
    cg_paths = []
    for i, cg in enumerate([app, other]):
        p = tmp_path / f'cg{i}.json'
        p.write_text(json.dumps(cg))
        cg_paths.append(str(p))
    tab = tmp_path / 'leaf.json'
    tab.write_text(json.dumps(table))
    out = tmp_path / 'out.json'
    stitch.MyStitcher(cg_paths, None, str(out), str(tmp_path), None,
                      bridges=stitch.load_leaf_bridges(
                          [f'App:1.0={tab}'])).stitch()
    got = {(n['URI'], n['metadata']['package']): n['metadata']['bridges']
           for n in json.loads(out.read_text())['nodes'].values()}
    assert got[('util.helper', 'app:1.0')] == [{'symbol': 'h',
                                                'library': 'x.so'}]
    assert got[('util.helper', 'other:1.0')] is None
    with pytest.raises(ValueError):
        stitch.load_leaf_bridges([str(tab)])     # whose graph is it?
    tab.write_text(json.dumps(dict(table, package='app:1.0')))
    assert stitch.load_leaf_bridges([str(tab)]) == {
        'app:1.0': {'/util/helper': [{'symbol': 'h', 'library': 'x.so'}]}}


def test_xlcg_stitches_pycg_graphs_with_the_leaf_bridges(tmp_path,
                                                          monkeypatch):
    """No augmented copy of any graph: the stitcher gets PyCG's files and
    every package's leaf-bridges file."""
    from pyxray import utils as u
    s = TestBridgesFromFlag()._stitcher(tmp_path, 'bridges')
    s.augstitched_cg_dir = os.path.join(s.run_dir, 'augstitched_cg')
    s.augstitched_cg_path = os.path.join(s.augstitched_cg_dir, 'a.json')
    s.stitching_stats_path = os.path.join(s.augstitched_cg_dir, 's.json')
    s.tl2pkg_path = os.path.join(s.run_dir, 'tl2pkg.json')
    leaf = Path(s.package_leaf_bridges_path('pillow:12.2.0'))
    leaf.parent.mkdir(parents=True)
    leaf.write_text('{}')
    cmds = []
    monkeypatch.setattr(u, 'run_cmd_checked',
                        lambda cmd, **k: cmds.append(cmd))
    s.stitch_python_cgs()
    (cmd,) = cmds
    assert cmd[cmd.index('-m') + 1] == 'pyxray.stitch'
    assert cmd[-2:] == ['p.json', 'o.json']
    assert [cmd[i + 1] for i, a in enumerate(cmd) if a == '-b'] == [
        f'pillow:12.2.0={leaf}']
    assert not os.path.exists(os.path.join(s.run_dir, 'augmented_partial_cg'))
