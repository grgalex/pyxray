"""The static bridge scan: CPython binding tables read out of the binary.

The module walk only sees what an imported module exposes; these tests pin
the scan that reads the same facts from the file -- PyMethodDef/
PyGetSetDef tables, PyTypeObject slots, PyModuleDef -- with every pointer
resolved the way the loader resolves it. Two kinds of fixture:

  * a hand-built ELF (no toolchain): the relocation reader (RELA RELATIVE,
    symbolic R_X86_64_64 to a defined and an imported symbol, DT_RELR),
    the raw-pointer fallback of an image without relocations, and the
    record validator on a few bytes of table;
  * a real extension module compiled here with the system compiler and
    the interpreter's headers (skipped where either is absent), whose
    every row is asserted, unstripped and stripped.
"""

import json
import os
import shutil
import struct
import subprocess
import sysconfig
from pathlib import Path

import pytest

from pyxray import static_bridges as sb


# ---------------------------------------------------------------------------
# A synthetic ELF64 shared object: no section headers, three PT_LOADs
# ---------------------------------------------------------------------------

R_BASE, X_BASE, W_BASE = 0x0, 0x1000, 0x2000
DYNSTR, DYNSYM, HASH, RELA, RELR = 0x400, 0x500, 0x600, 0x700, 0x780
STRINGS = 0x800                 # .rodata
DYNAMIC = 0x2f00
CODE = X_BASE                   # every byte of [0x1000, 0x2000) is "code"

R_X86_64_64, R_X86_64_RELATIVE = 1, 8


class ElfBuilder:
    """Bytes at virtual addresses (= file offsets), plus relocations."""

    def __init__(self):
        self.buf = bytearray(0x3000)
        self.buf[X_BASE:W_BASE] = b'\xc3' * 0x1000     # ret
        self.relocs = []        # (offset, type, symindex, addend)
        self.relr = []          # raw DT_RELR entries
        self.syms = [('', 0, 0)]  # (name, shndx, value); index 0 is null
        self._str = STRINGS

    def string(self, s):
        va = self._str
        b = s.encode() + b'\0'
        self.buf[va:va + len(b)] = b
        self._str += len(b)
        return va

    def word(self, va, value):
        struct.pack_into('<Q', self.buf, va, value)

    def u32(self, va, value):
        struct.pack_into('<I', self.buf, va, value)

    def ptr(self, va, target):
        """A pointer the way a PIC object stores it: 0 in place, an
        R_X86_64_RELATIVE carrying the target."""
        self.relocs.append((va, R_X86_64_RELATIVE, 0, target))

    def sym_ptr(self, va, name, defined_at=None, addend=0):
        self.syms.append((name, 1 if defined_at is not None else 0,
                          defined_at or 0))
        self.relocs.append((va, R_X86_64_64, len(self.syms) - 1, addend))

    def build(self, relocated=True):
        b = self.buf
        # .dynstr / .dynsym / DT_HASH
        strtab = bytearray(b'\0')
        offs = []
        for name, _shndx, _value in self.syms:
            offs.append(len(strtab) if name else 0)
            if name:
                strtab += name.encode() + b'\0'
        b[DYNSTR:DYNSTR + len(strtab)] = strtab
        for i, ((name, shndx, value), off) in enumerate(zip(self.syms, offs)):
            info = (1 << 4) | (2 if shndx else 0)    # GLOBAL FUNC / NOTYPE
            struct.pack_into('<IBBHQQ', b, DYNSYM + 24 * i, off, info, 0,
                             shndx, value, 0)
        struct.pack_into('<IIII', b, HASH, 1, len(self.syms), 0, 0)
        for i, (off, rtype, sym, addend) in enumerate(self.relocs):
            struct.pack_into('<QQq', b, RELA + 24 * i, off,
                             (sym << 32) | rtype, addend)
        for i, e in enumerate(self.relr):
            struct.pack_into('<Q', b, RELR + 8 * i, e)
        dyn = [(5, DYNSTR), (10, len(strtab)), (6, DYNSYM), (11, 24),
               (4, HASH)]
        if relocated and self.relocs:
            dyn += [(7, RELA), (8, 24 * len(self.relocs)), (9, 24)]
        if relocated and self.relr:
            dyn += [(36, RELR), (35, 8 * len(self.relr)), (37, 8)]
        dyn.append((0, 0))
        for i, (tag, val) in enumerate(dyn):
            struct.pack_into('<qQ', b, DYNAMIC + 16 * i, tag, val)
        # header: ELF64 LSB, ET_DYN, EM_X86_64
        hdr = b'\x7fELF' + bytes([2, 1, 1, 0]) + bytes(8)
        hdr += struct.pack('<HHIQQQIHHHHHH', 3, 62, 1, 0, 64, 0, 0, 64,
                           56, 4, 64, 0, 0)
        b[0:64] = hdr
        phdrs = [(1, 4, R_BASE, 0x1000), (1, 5, X_BASE, 0x1000),
                 (1, 6, W_BASE, 0x1000), (2, 6, DYNAMIC, 0x100)]
        for i, (ptype, flags, va, size) in enumerate(phdrs):
            struct.pack_into('<IIQQQQQQ', b, 64 + 56 * i, ptype, flags, va,
                             va, va, size, size, 0x1000)
        return bytes(b)


def image(builder, **kw):
    return sb.Image(builder.build(**kw), path='m.cpython-311-x86_64-linux-gnu.so')


# ---------------------------------------------------------------------------
# Pointer resolution
# ---------------------------------------------------------------------------

def test_relative_relocation_is_the_target():
    eb = ElfBuilder()
    s = eb.string('name')
    eb.ptr(W_BASE, s)
    img = image(eb)
    assert img.relocated
    assert img._raw(W_BASE) == 0           # nothing in place: RELA
    assert img.pointer(W_BASE) == ('addr', s)
    assert img.string(img.pointer(W_BASE)[1]) == 'name'


def test_symbolic_relocation_defined_and_imported():
    eb = ElfBuilder()
    eb.sym_ptr(W_BASE, 'local_fn', defined_at=CODE + 0x40, addend=4)
    eb.sym_ptr(W_BASE + 8, 'PyObject_GenericGetAttr')
    img = image(eb)
    assert img.pointer(W_BASE) == ('addr', CODE + 0x44)
    assert img.pointer(W_BASE + 8) == ('ext', 'PyObject_GenericGetAttr')


def test_unrelocated_word_in_a_relocated_image_is_no_pointer():
    eb = ElfBuilder()
    eb.ptr(W_BASE, CODE)                   # the image has relocations
    eb.word(W_BASE + 8, CODE + 0x10)       # ... but not at this slot
    img = image(eb)
    assert img.pointer(W_BASE + 8) == ('bad', CODE + 0x10)
    assert img.pointer(W_BASE + 16) == ('null', 0)
    assert img.integer(W_BASE) is None     # relocated: not an integer
    assert img.integer(W_BASE + 8) == CODE + 0x10


def test_image_without_relocations_reads_raw_pointers():
    eb = ElfBuilder()
    eb.word(W_BASE, CODE + 0x10)
    img = image(eb, relocated=False)
    assert not img.relocated
    assert img.pointer(W_BASE) == ('addr', CODE + 0x10)


def test_relr_address_and_bitmap_entries():
    eb = ElfBuilder()
    eb.ptr(W_BASE + 0x100, CODE)           # keep a RELA too
    eb.word(W_BASE, CODE + 1)
    eb.word(W_BASE + 8, CODE + 2)
    eb.word(W_BASE + 24, CODE + 3)
    # address entry W_BASE, then a bitmap: bit 1 -> W_BASE+8, bit 3 -> +24
    eb.relr = [W_BASE, (0b101 << 1) | 1]
    img = image(eb)
    assert img.pointer(W_BASE) == ('addr', CODE + 1)
    assert img.pointer(W_BASE + 8) == ('addr', CODE + 2)
    assert img.pointer(W_BASE + 16) == ('null', 0)
    assert img.pointer(W_BASE + 24) == ('addr', CODE + 3)


# ---------------------------------------------------------------------------
# The record validator
# ---------------------------------------------------------------------------

def methoddef(eb, va, name, meth, flags, doc=None):
    eb.ptr(va, eb.string(name))
    eb.ptr(va + 8, meth)
    eb.u32(va + 16, flags)
    if doc is not None:
        eb.ptr(va + 24, eb.string(doc))


def test_methoddef_table_accepted_and_named():
    eb = ElfBuilder()
    methoddef(eb, W_BASE, 'alpha', CODE + 0x10, sb.METH_VARARGS, 'doc a')
    methoddef(eb, W_BASE + 32, 'beta', CODE + 0x20,
              sb.METH_FASTCALL | sb.METH_KEYWORDS)
    # W_BASE + 64: the all-zero terminator
    sc = sb.Scan('m.cpython-311-x86_64-linux-gnu.so', data=eb.build()).run()
    tabs = [t for t in sc.tables if t['kind'] == 'PyMethodDef']
    assert len(tabs) == 1 and tabs[0]['terminated']
    assert [r['name'] for r in tabs[0]['records']] == ['alpha', 'beta']
    rows = sc.rows('m.so')
    assert {(r['python_name'], r['owner'], r['vaddr'], r['symbol'])
            for r in rows if r['kind'] == 'method'} == {
        ('alpha', None, '0x1010', 'FUN_00101010_m.so'),
        ('beta', None, '0x1020', 'FUN_00101020_m.so')}


@pytest.mark.parametrize('mutate, reason', [
    (lambda eb: eb.u32(W_BASE + 16, 0x800), 'ml_flags: unknown bits'),
    (lambda eb: eb.u32(W_BASE + 20, 1), 'ml_flags: non-zero padding'),
    (lambda eb: eb.ptr(W_BASE + 24, CODE), 'ml_doc: not a string'),
    (lambda eb: eb.u32(W_BASE + 16, 0), 'ml_flags: no valid calling convention'),
])
def test_methoddef_rejections(mutate, reason):
    eb = ElfBuilder()
    methoddef(eb, W_BASE, 'alpha', CODE + 0x10, sb.METH_O)
    mutate(eb)
    img = image(eb)
    with pytest.raises(sb.Reject, match=reason):
        sb.parse_methoddef(img, W_BASE)


def test_methoddef_name_and_function_must_land_right():
    eb = ElfBuilder()
    eb.ptr(W_BASE, CODE)                   # "name" in code
    eb.ptr(W_BASE + 8, CODE)
    eb.u32(W_BASE + 16, sb.METH_O)
    eb.ptr(W_BASE + 32, eb.string('ok'))
    eb.ptr(W_BASE + 40, eb.string('data, not code'))
    eb.u32(W_BASE + 48, sb.METH_O)
    img = image(eb)
    with pytest.raises(sb.Reject, match='ml_name: not a string'):
        sb.parse_methoddef(img, W_BASE)
    with pytest.raises(sb.Reject, match='ml_meth: not a function'):
        sb.parse_methoddef(img, W_BASE + 32)


def test_unterminated_run_is_only_accepted_strictly():
    """Cython's single `__pyx_mdef_*` records: no terminator. A run of them
    is kept record by record when each names a calling convention; a
    record that is valid only inside a table is rejected."""
    eb = ElfBuilder()
    methoddef(eb, W_BASE, 'single', CODE + 0x10, sb.METH_NOARGS)
    methoddef(eb, W_BASE + 32, 'odd', CODE + 0x20,
              sb.METH_NOARGS | sb.METH_O)      # two conventions
    eb.word(W_BASE + 64, 0x1234)               # not a terminator
    sc = sb.Scan('m.cpython-311-x86_64-linux-gnu.so', data=eb.build()).run()
    tabs = [t for t in sc.tables if t['kind'] == 'PyMethodDef']
    assert len(tabs) == 1 and not tabs[0]['terminated']
    assert [r['name'] for r in tabs[0]['records']] == ['single']
    assert sc.rejected['PyMethodDef standalone'] == {
        'ml_flags: no valid calling convention': 1}
    with pytest.raises(sb.Reject, match='record 2: '):
        sb.walk_table(sc.img, W_BASE, sb.parse_methoddef, 32)


def test_getsetdef_and_imported_getter():
    eb = ElfBuilder()
    eb.ptr(W_BASE, eb.string('value'))
    eb.ptr(W_BASE + 8, CODE + 0x30)
    eb.ptr(W_BASE + 16, CODE + 0x40)
    eb.ptr(W_BASE + 40, eb.string('__dict__'))
    eb.sym_ptr(W_BASE + 48, 'PyObject_GenericGetDict')
    img = image(eb)
    recs = sb.walk_table(img, W_BASE, sb.parse_getsetdef, 40)
    assert [(r['name'], r['get'], r['set']) for r in recs] == [
        ('value', CODE + 0x30, CODE + 0x40), ('__dict__', None, None)]


def test_cffi_globals_sorted_run():
    eb = ElfBuilder()
    for i, name in enumerate(['a_fn', 'b_fn']):
        va = W_BASE + 32 * i
        eb.ptr(va, eb.string(name))
        eb.ptr(va + 8, CODE + 0x10 * (i + 1))
        eb.word(va + 16, (7 << 8) | 25)        # _CFFI_OP_CPYTHON_BLTN_N
        eb.ptr(va + 24, CODE + 0x100 + i)
    sc = sb.Scan('_x.abi3.so', data=eb.build()).run()
    rows = [r for r in sc.rows('_x.abi3.so') if r['kind'] == 'cffi-function']
    assert [r['python_name'] for r in rows] == ['lib.a_fn', 'lib.b_fn']


def test_abi_of_suffix():
    assert sb.abi_of('x.cpython-310-x86_64-linux-gnu.so') == ((3, 10), False, 16)
    assert sb.abi_of('x.abi3.so') == (None, True, 16)
    assert sb.abi_of('x.cpython-313t-x86_64-linux-gnu.so')[2] == 32


def test_cython_unmangle():
    assert sb.cython_unmangle('4yaml_5_yaml_7CParser_11peek_token',
                              'peek_token') == ['yaml', '_yaml', 'CParser']
    assert sb.cython_unmangle('4yaml_5_yaml_1get_version_string',
                              'get_version_string') == ['yaml', '_yaml']
    assert sb.cython_unmangle('4yaml_5_yaml_Mark', None) == [
        'yaml', '_yaml', 'Mark']
    assert sb.cython_unmangle('garbage', 'x') is None


def test_pyo3_owner_from_symbol():
    tramp = ('_ZN17cryptography_rust7padding214_$LT$impl$u20$pyo3..impl_..'
             'pyclass..PyMethods$LT$cryptography_rust..padding..'
             'PKCS7PaddingContext$GT$$u20$for$u20$pyo3..impl_..pyclass..'
             'PyClassImplCollector$LT$cryptography_rust..padding..'
             'PKCS7PaddingContext$GT$$GT$10py_methods5ITEMS10trampoline'
             '17h255c5901662b87ebE')
    assert sb.pyo3_owner(tramp) == ('PKCS7PaddingContext', 'type')
    getter = ('_ZN17cryptography_rust3oid16ObjectIdentifier22'
              '__pymethod_get__name__17h15cf57d615798c3bE')
    assert sb.pyo3_owner(getter) == ('ObjectIdentifier', 'type')
    assert sb.pyo3_owner('plain_c_function') == (None, None)


# ---------------------------------------------------------------------------
# A real extension module
# ---------------------------------------------------------------------------

EXT_SOURCE = r'''
#define PY_SSIZE_T_CLEAN
#include <Python.h>

typedef struct { PyObject_HEAD long v; } ThingObject;

static PyObject *thing_poke(PyObject *self, PyObject *noargs)
{ Py_RETURN_NONE; }

static PyObject *thing_get_value(PyObject *self, void *closure)
{ return PyLong_FromLong(((ThingObject *)self)->v); }

static int thing_set_value(PyObject *self, PyObject *v, void *closure)
{ ((ThingObject *)self)->v = PyLong_AsLong(v); return 0; }

static PyObject *thing_new(PyTypeObject *t, PyObject *a, PyObject *k)
{ return t->tp_alloc(t, 0); }

static PyMethodDef thing_methods[] = {
    {"poke", thing_poke, METH_NOARGS, "poke it"},
    {NULL, NULL, 0, NULL}
};

static PyGetSetDef thing_getset[] = {
    {"value", thing_get_value, thing_set_value, "the value", NULL},
    {NULL}
};

static PyTypeObject ThingType = {
    PyVarObject_HEAD_INIT(NULL, 0)
    .tp_name = "tinyext.Thing",
    .tp_basicsize = sizeof(ThingObject),
    .tp_flags = Py_TPFLAGS_DEFAULT,
    .tp_methods = thing_methods,
    .tp_getset = thing_getset,
    .tp_new = thing_new,
};

static PyObject *tiny_hello(PyObject *m, PyObject *args)
{ return PyUnicode_FromString("hello"); }

static PyMethodDef tiny_methods[] = {
    {"hello", tiny_hello, METH_VARARGS, NULL},
    {NULL, NULL, 0, NULL}
};

static struct PyModuleDef tinymodule = {
    PyModuleDef_HEAD_INIT, "tinyext", NULL, -1, tiny_methods,
};

PyMODINIT_FUNC PyInit_tinyext(void)
{
    if (PyType_Ready(&ThingType) < 0) return NULL;
    PyObject *m = PyModule_Create(&tinymodule);
    Py_INCREF(&ThingType);
    PyModule_AddObject(m, "Thing", (PyObject *)&ThingType);
    return m;
}
'''

EXPECTED = {
    # (python_name, kind, symbol)
    ('tinyext.___IMPORT___', 'module-init', 'PyInit_tinyext'),
    ('tinyext.hello', 'module-function', 'tiny_hello'),
    ('tinyext.Thing.poke', 'method', 'thing_poke'),
    ('tinyext.Thing.value', 'getset-get', 'thing_get_value'),
    ('tinyext.Thing.value', 'getset-set', 'thing_set_value'),
    ('tinyext.Thing', 'slot:tp_new', 'thing_new'),
}


@pytest.fixture(scope='module')
def tinyext(tmp_path_factory):
    inc = sysconfig.get_paths().get('include')
    if not shutil.which('gcc') or not inc or \
            not os.path.exists(os.path.join(inc, 'Python.h')):
        pytest.skip('needs gcc and the Python headers')
    d = tmp_path_factory.mktemp('tinyext')
    src = d / 'tinyext.c'
    src.write_text(EXT_SOURCE)
    so = d / ('tinyext' + sysconfig.get_config_var('EXT_SUFFIX'))
    subprocess.run(['gcc', '-shared', '-fPIC', '-O1', '-I', inc, '-o',
                    str(so), str(src)], check=True)
    return so


def test_real_extension_every_row(tinyext):
    out = sb.scan_file(str(tinyext))
    got = {(r['python_name'], r['kind'], r['symbol']) for r in out['rows']}
    assert got == EXPECTED
    assert out['module'] == 'tinyext'
    kinds = sorted(t['kind'] for t in out['tables'])
    assert kinds == ['PyGetSetDef', 'PyMethodDef', 'PyMethodDef',
                     'PyModuleDef', 'PyTypeObject']
    assert out['bridges'] and all(
        set(b) == {'pyname', 'cfunc', 'library', 'kind'}
        for b in out['bridges'])


def test_real_extension_stripped_keeps_python_names(tinyext, tmp_path):
    """Stripped, every static function loses its name (the walk would have
    FUN_<addr> only); the scan still names the Python side."""
    if not shutil.which('strip'):
        pytest.skip('needs strip')
    so = tmp_path / tinyext.name
    shutil.copy(tinyext, so)
    subprocess.run(['strip', '--strip-all', str(so)], check=True)
    out = sb.scan_file(str(so))
    rows = {(r['python_name'], r['kind']): r['symbol'] for r in out['rows']}
    assert set(rows) == {(p, k) for p, k, _s in EXPECTED}
    assert rows[('tinyext.___IMPORT___', 'module-init')] == 'PyInit_tinyext'
    for (p, k), sym in rows.items():
        if k != 'module-init':
            assert sym.startswith('FUN_') and sym.endswith('_' + so.name)


def test_cli_writes_a_bridges_file(tinyext, tmp_path):
    out = tmp_path / 'static_bridges.json'
    sb.main([str(tinyext), '-o', str(out), '-u', 'tiny___1.0',
             '--root', str(tinyext.parent)])
    import json
    d = json.loads(out.read_text())
    assert d['count'] == len(d['bridges']) == len(EXPECTED)
    lib = 'tiny___1.0/' + tinyext.name
    assert set(d['lib_shas']) == {lib}
    assert {b['library'] for b in d['bridges']} == {lib}


# ---------------------------------------------------------------------------
# --static-scan: the static rows join the walk's bridges file
# ---------------------------------------------------------------------------

def _walk():
    return {'count': 2, 'modules': [], 'jump_libs': ['pkg___1/pkg/_m.so'],
            'lib_shas': {'pkg___1/pkg/_m.so': 'a' * 64},
            'bridges': [
                {'pyname': 'pkg._m.T.meth', 'cfunc': 'T_meth',
                 'library': 'pkg___1/pkg/_m.so', 'attrs': ['meth'],
                 'owners': ['_m.T'], 'kinds': ['method']},
                {'pyname': '___IMPORT___', 'cfunc': 'PyInit__m',
                 'library': 'pkg___1/pkg/_m.so'},
                {'pyname': 'pkg._m.x.Cert.verify', 'cfunc': 'cert_verify',
                 'library': 'pkg___1/pkg/_m.so', 'attrs': ['verify'],
                 'owners': ['pkg._m.x.Cert'], 'kinds': ['method']}]}


def _static(sha='a' * 64):
    lib = 'pkg___1/pkg/_m.so'

    def row(pyname, owner, kind, sym, binding=None):
        return {'python_name': pyname, 'owner': owner, 'kind': kind,
                'symbol': sym, 'file': lib, 'vaddr': '0x0', 'table': None,
                'binding': binding}
    return {'count': 0, 'bridges': [], 'tables': {}, 'rejected': {lib: {}},
            'failed': {},
            'lib_shas': {lib: sha, 'pkg___1/pkg/_other.so': 'c' * 64},
            'modules': [{'library': lib, 'module': '_m'},
                        {'library': 'pkg___1/pkg/_other.so', 'module': None}],
            'rows': [
                row('_m.___IMPORT___', '_m', 'module-init', 'PyInit__m'),
                row('_m.T.meth', '_m.T', 'method', 'T_meth'),
                row('_m.T.alias', '_m.T', 'method', 'T_meth'),
                row('_m.T.size', '_m.T', 'getset-get', 'T_get_size'),
                row('_m.T', '_m.T', 'slot:tp_new', 'T_new'),
                row('_m.f', '_m', 'module-function', 'f_impl'),
                row('_m', '_m', 'slot:Py_mod_exec', 'm_exec'),
                row('Bare.go', 'Bare', 'method', 'bare_go'),
                row('np.obj', 'np.obj', 'slot:tp_repr', 'obj_repr'),
                row(None, None, 'slot:nb_int', 'anon_int'),
                row('Cert.issuer', 'Cert', 'getset-get', 'cert_issuer',
                    binding='pyo3'),
                row('Crl.next', 'Crl', 'method', 'crl_next',
                    binding='pyo3')]}


def test_union_adds_only_what_the_walk_lacks_named_as_the_walk_names():
    w = _walk()
    summary = sb.union(w, _static(), {'pkg___1/pkg/_m.so': 'pkg._m'})
    by = {b['cfunc']: b for b in w['bridges']}
    # the walk's row is kept as it was; the second attribute the table
    # names it under is kept apart, for runs that ask for the scan
    assert by['T_meth']['pyname'] == 'pkg._m.T.meth'
    assert by['T_meth']['attrs'] == ['meth']
    assert by['T_meth']['static_attrs'] == ['alias']
    assert by['T_meth']['owners'] == ['_m.T']
    assert 'static_owners' not in by['T_meth']
    assert by['T_meth']['kinds'] == ['method'] and 'static' not in by['T_meth']
    # the import row is the walk's; the static module-init row is not added
    assert by['PyInit__m'] == {'pyname': '___IMPORT___', 'cfunc': 'PyInit__m',
                               'library': 'pkg___1/pkg/_m.so'}
    # static-only rows, named under the import name
    assert by['T_get_size'] == {
        'pyname': 'pkg._m.T.size', 'cfunc': 'T_get_size',
        'library': 'pkg___1/pkg/_m.so', 'attrs': ['size'], 'owners': ['_m.T'],
        'kinds': ['getset-get'], 'static': True}
    assert by['T_new']['pyname'] == 'pkg._m.T'
    assert by['T_new']['attrs'] == [] and by['T_new']['owners'] == ['_m.T']
    # a module-level function is resolved by identity: no attribute, no owner
    assert by['f_impl']['pyname'] == 'pkg._m.f'
    assert by['f_impl']['attrs'] == [] and by['f_impl']['owners'] == []
    assert by['m_exec']['pyname'] == 'pkg._m' and by['m_exec']['owners'] == []
    # a type whose tp_name carries no module: its __module__ is builtins
    assert by['bare_go']['pyname'] == 'pkg._m.Bare.go'
    assert by['bare_go']['owners'] == ['builtins.Bare']
    # a PyO3 type: the walk's spelling of the same type, else no owner
    assert by['cert_issuer']['owners'] == ['pkg._m.x.Cert']
    assert by['cert_issuer']['attrs'] == ['issuer']
    assert by['crl_next']['owners'] == [] and by['crl_next']['attrs'] == ['next']
    # a type whose tp_name names another module is already qualified
    assert by['obj_repr']['pyname'] == 'np.obj'
    assert by['obj_repr']['owners'] == ['np.obj']
    # a slot with no readable owner is the module's
    assert by['anon_int']['pyname'] == 'pkg._m' and by['anon_int']['owners'] == []
    assert summary['added'] == 9 and summary['agreed'] == 2
    assert summary['complete'] and summary['other_binary'] == []
    assert w['count'] == len(w['bridges']) == 12
    # every scanned file is pinned; a library the walk read keeps its sha
    assert w['lib_shas'] == {'pkg___1/pkg/_m.so': 'a' * 64,
                             'pkg___1/pkg/_other.so': 'c' * 64}
    assert w['jump_libs'] == ['pkg___1/pkg/_m.so']
    assert w['static']['modules'][0]['module'] == '_m'


def test_union_skips_a_file_the_walk_read_in_another_build():
    """The walk's FUN_ names and sha belong to the file it loaded; a scan
    of a different build of that file must neither add rows to it nor
    replace the sha that lets bridges_match_tree catch the swap."""
    w = _walk()
    summary = sb.union(w, _static(sha='z' * 64), {'pkg___1/pkg/_m.so': 'pkg._m'})
    assert summary['added'] == 0 and summary['agreed'] == 0
    assert summary['other_binary'] == ['pkg___1/pkg/_m.so']
    assert w['lib_shas']['pkg___1/pkg/_m.so'] == 'a' * 64
    assert w['count'] == 3


def test_union_reports_an_incomplete_scan():
    w = _walk()
    st = _static()
    st['failed'] = {'pkg___1/pkg/_other.so': "ElfError('short')"}
    summary = sb.union(w, st)
    assert summary['complete'] is False
    assert summary['failed'] == st['failed']


def test_union_twice_adds_nothing():
    w = _walk()
    sb.union(w, _static(), {'pkg___1/pkg/_m.so': 'pkg._m'})
    again = sb.union(w, _static(), {'pkg___1/pkg/_m.so': 'pkg._m'})
    assert again['added'] == 0 and w['count'] == 12


def test_union_without_an_import_name_keeps_the_static_spelling():
    w = _walk()
    sb.union(w, _static())
    by = {b['cfunc']: b for b in w['bridges']}
    assert by['T_get_size']['pyname'] == '_m.T.size'
    assert by['bare_go']['pyname'] == 'Bare.go'
    assert by['anon_int']['pyname'] == '_m'


@pytest.mark.parametrize('pyname, owner, static_mod, import_name, want', [
    ('_portaudio.paDeviceInfo.name', '_portaudio.paDeviceInfo', '_portaudio',
     'pyaudio._portaudio', 'pyaudio._portaudio.paDeviceInfo.name'),
    ('CRLIterator', 'CRLIterator', None, 'cryptography.hazmat.bindings._rust',
     'cryptography.hazmat.bindings._rust.CRLIterator'),
    ('yaml._yaml', 'yaml._yaml', 'yaml._yaml', 'yaml._yaml', 'yaml._yaml'),
    ('yaml._yaml.CParser.scan', 'yaml._yaml.CParser', 'yaml._yaml',
     'yaml._yaml', 'yaml._yaml.CParser.scan'),
    ('lib.crypto_box', 'lib', None, 'nacl._sodium',
     'nacl._sodium.lib.crypto_box'),
    ('numpy.object_', 'numpy.object_', '_multiarray_umath',
     'numpy._core._multiarray_umath', 'numpy.object_'),
    ('numpy.ndarray.__reduce__', 'numpy.ndarray', '_multiarray_umath',
     'numpy._core._multiarray_umath', 'numpy.ndarray.__reduce__'),
    ('_m.T', '_m.T', '_m', None, '_m.T'),
])
def test_canon_pyname(pyname, owner, static_mod, import_name, want):
    assert sb.canon_pyname(pyname, owner, static_mod, import_name) == want


def test_pyo3_owner_of_an_intrinsic_items_trampoline():
    sym = ('_ZN92_$LT$cryptography_rust..exceptions..Reasons$u20$as$u20$pyo3'
           '..impl_..pyclass..PyClassImpl$GT$10items_iter15INTRINSIC_ITEMS'
           '10trampoline17h640dcfd24507d09dE.llvm.17112603315966288401')
    assert sb.pyo3_owner(sym) == ('Reasons', 'type')


class TestDetectorStaticScan:
    """BridgeDetector --static-scan: the scan runs on the files the walk
    was pointed at, and its rows join the file the walk wrote."""

    def _detector(self, tmp_path, monkeypatch, static_scan=True):
        from pyxray.installer import PackageInstaller
        from pyxray.bridges import BridgeDetector
        inst = PackageInstaller(str(tmp_path / 'r'))
        inst.always = False
        d = BridgeDetector('pkg', '1', inst.git_root, inst,
                           static_scan=static_scan)
        tree = tmp_path / 'tree'
        (tree / 'pkg').mkdir(parents=True)
        so = tree / 'pkg' / '_m.so'
        so.write_bytes(b'\x7fELF?')
        d.top_levels = [str(tree / 'pkg')]
        d.naked = None
        monkeypatch.setattr(d, '_base_dir', lambda: str(tree))
        scanned = []

        def scan(files, root=None, pkg_uuid=None):
            scanned.append((files, root, pkg_uuid))
            return _static()
        monkeypatch.setattr(sb, 'scan', scan)
        monkeypatch.setattr(sb, 'find_modules',
                            lambda p: [str(so)] if p.endswith('pkg') else [])
        os.makedirs(d.bridges_dir)
        walk = _walk()
        walk['modules'] = [{'path': str(so), 'import_name': 'pkg._m'}]
        Path(d.bridges_path).write_text(json.dumps(walk))
        return d, so, scanned

    def test_rows_join_the_walks_file(self, tmp_path, monkeypatch):
        d, so, scanned = self._detector(tmp_path, monkeypatch)
        d.add_static_scan()
        assert scanned == [([str(so)], str(tmp_path / 'tree'), 'pkg___1')]
        got = json.loads(Path(d.bridges_path).read_text())
        assert got['static']['added'] == 9
        by = {b['cfunc']: b for b in got['bridges']}
        assert by['T_get_size']['pyname'] == 'pkg._m.T.size'

    def test_an_existing_file_gets_the_scan_once(self, tmp_path, monkeypatch):
        d, so, scanned = self._detector(tmp_path, monkeypatch)
        d.generate_bridges()          # file exists: no walk, scan added
        assert len(scanned) == 1
        d.generate_bridges()
        assert len(scanned) == 1, 'a file with a static section was rescanned'
        d.add_static_scan(only_if_missing=True)
        assert len(scanned) == 1

    def test_without_the_flag_the_file_is_untouched(self, tmp_path,
                                                    monkeypatch):
        d, so, scanned = self._detector(tmp_path, monkeypatch,
                                        static_scan=False)
        d.generate_bridges()
        assert scanned == []
        assert 'static' not in json.loads(Path(d.bridges_path).read_text())

    def test_the_walk_is_followed_by_the_scan(self, tmp_path, monkeypatch):
        from pyxray import utils
        from pyxray import paths
        d, so, scanned = self._detector(tmp_path, monkeypatch)
        os.remove(d.bridges_path)
        walk = _walk()
        walk['modules'] = [{'path': str(so), 'import_name': 'pkg._m'}]
        monkeypatch.setattr(
            utils, 'run_cmd_checked',
            lambda cmd, timeout=None: Path(d.bridges_path).write_text(
                json.dumps(walk)))
        d.generate_bridges()
        assert len(scanned) == 1
        got = json.loads(Path(d.bridges_path).read_text())
        assert got['count'] == 12

    def test_an_incomplete_scan_is_redone(self, tmp_path, monkeypatch):
        d, so, scanned = self._detector(tmp_path, monkeypatch)
        broken = _static()
        broken['failed'] = {'pkg___1/pkg/_other.so': 'RuntimeError()'}
        monkeypatch.setattr(sb, 'scan', lambda *a, **k: (
            scanned.append(a), broken)[1])
        d.generate_bridges()
        d.generate_bridges()
        assert len(scanned) == 2
        monkeypatch.setattr(sb, 'scan', lambda *a, **k: (
            scanned.append(a), _static())[1])
        d.generate_bridges()
        d.generate_bridges()
        assert len(scanned) == 3

    def test_unresolved_top_levels_leave_the_file_alone(self, tmp_path,
                                                        monkeypatch):
        d, so, scanned = self._detector(tmp_path, monkeypatch)
        d.top_levels = None
        d._top_level_names = ['pkg']
        d._naked_names = []
        d.add_static_scan()
        assert scanned == []
        assert 'static' not in json.loads(Path(d.bridges_path).read_text())


class TestStitcherStaticScan:
    def _stitcher(self, tmp_path, static_scan):
        from pyxray.installer import PackageInstaller
        from pyxray.xlcg import XlcgPipeline
        inst = PackageInstaller(str(tmp_path / 'g'))
        inst.always = False
        s = XlcgPipeline.__new__(XlcgPipeline)
        s.installer = inst
        s.git_root = inst.git_root
        s.bridges_from = 'bridges'
        s.static_scan = static_scan
        s.gc_heap = True
        s.analysis_tree = str(tmp_path / 'tree')
        (tmp_path / 'tree' / 'pkg').mkdir(parents=True)
        return s

    def test_leaf_bridges_of_the_other_table_are_not_reused(self, tmp_path):
        s = self._stitcher(tmp_path, static_scan=True)
        out = tmp_path / 'leaf_bridges.json'
        out.write_text(json.dumps({'bridges_from': 'bridges'}))
        assert not s._leaf_bridges_current(str(out))
        out.write_text(json.dumps({'bridges_from': 'bridges',
                                   'static_scan': True, 'gc_heap': True}))
        assert s._leaf_bridges_current(str(out))
        s.static_scan = False
        assert not s._leaf_bridges_current(str(out))

    def test_reused_bridges_get_the_scan_added(self, tmp_path, monkeypatch):
        from pyxray import bridges, utils
        from pyxray import paths
        s = self._stitcher(tmp_path, static_scan=True)
        so = tmp_path / 'tree' / 'pkg' / '_m.so'
        so.write_bytes(b'\x7fELF built once')
        path = Path(paths.package_bridges_path(s.git_root, 'pkg', '1'))
        path.parent.mkdir(parents=True)
        path.write_text(json.dumps({'bridges': [], 'gc_heap': True,
                                    'lib_shas': {'pkg___1/pkg/_m.so':
                                                 utils.sha256_file(str(so))}}))
        calls = []

        class Walk:
            def __init__(self, pkg, ver, git_root, installer,
                         analysis_tree=None, static_scan=False,
                         gc_heap=True):
                calls.append(('new', pkg, static_scan))

            def ensure_static_scan(self):
                calls.append(('ensure',))

            def process(self, force=False, install=True):
                calls.append(('walk',))
        monkeypatch.setattr(bridges, 'BridgeDetector', Walk)
        assert s.package_bridges('pkg:1', s.analysis_tree) == str(path)
        assert calls == [('new', 'pkg', True), ('ensure',)]
        calls.clear()
        s.static_scan = False
        s.package_bridges('pkg:1', s.analysis_tree)
        assert calls == []


    def test_resolver_is_told_to_read_the_static_rows(self, tmp_path,
                                                      monkeypatch):
        from pyxray import utils
        from pyxray import paths
        s = self._stitcher(tmp_path, static_scan=True)
        cmds = []
        monkeypatch.setattr(utils, 'run_cmd',
                            lambda cmd: (cmds.append(cmd), (0, '', ''))[1])
        s.do_resolve_bridges_single('cg.json', '/tree', 'out.json', 'pkg',
                                    '/b.json')
        assert '--no-static-scan' not in cmds[0]
        s.static_scan = False
        s.do_resolve_bridges_single('cg.json', '/tree', 'out.json', 'pkg',
                                    '/b.json')
        assert '--no-static-scan' in cmds[1]


def _table(tmp_path):
    f = tmp_path / 'bridges.json'
    f.write_text(json.dumps({'bridges': [
        {'pyname': 'pkg._m.T.meth', 'cfunc': 'T_meth',
         'library': 'pkg___1/pkg/_m.so', 'attrs': ['meth'],
         'owners': ['_m.T'], 'kinds': ['method'],
         'static_attrs': ['alias'], 'static_owners': ['builtins.U']},
        {'pyname': 'pkg._m.T.size', 'cfunc': 'T_get_size',
         'library': 'pkg___1/pkg/_m.so', 'attrs': ['size'],
         'owners': ['_m.T'], 'kinds': ['getset-get'], 'static': True}]}))
    return f


def test_resolver_reads_static_rows_unless_told_not_to(tmp_path):
    """bridges.json is shared between runs: a run with --no-static-scan
    resolves against the walk's rows alone."""
    from pyxray import resolve_bridges as rb
    f = _table(tmp_path)
    plain = rb.load_rows(str(f))
    assert [r['cfunc'] for r in plain] == ['T_meth']
    assert plain[0]['attrs'] == ['meth'] and plain[0]['owners'] == ['_m.T']
    rows = rb.load_rows(str(f), static_rows=True)
    assert [(r['cfunc'], r['static']) for r in rows] == [
        ('T_meth', False), ('T_get_size', True)]
    assert rows[0]['attrs'] == ['alias', 'meth']
    assert rows[0]['owners'] == ['_m.T', 'builtins.U']
    assert rb.parse_args(['-i', 'a', '-s', 'b', '--static-scan']).static_scan
    assert rb.parse_args(['-i', 'a', '-s', 'b']).static_scan
    assert not rb.parse_args(['-i', 'a', '-s', 'b',
                              '--no-static-scan']).static_scan


def test_bridge_reach_reads_static_rows_unless_told_not_to(tmp_path):
    from pyxray.bridge_reach import BridgeReachAnalyzer as BRA
    f = _table(tmp_path)
    a = BRA.__new__(BRA)
    a.existing_bridges_path = lambda: str(f)
    a.static_scan = False
    a.load_bridges()
    assert [b['cfunc'] for b in a.bridges] == ['T_meth']
    a.static_scan = True
    a.load_bridges()
    assert [b['cfunc'] for b in a.bridges] == ['T_meth', 'T_get_size']


def test_bridge_reach_redoes_an_output_made_the_other_way(tmp_path):
    from pyxray.bridge_reach import BridgeReachAnalyzer as BRA
    a = BRA.__new__(BRA)
    a.output_path = str(tmp_path / 'bridge_reach.json')
    a.static_scan = True
    (tmp_path / 'bridge_reach.json').write_text(json.dumps({'nodes': {}}))
    assert not a._output_current()
    (tmp_path / 'bridge_reach.json').write_text(json.dumps(
        {'static_scan': True}))
    assert a._output_current()
    a.static_scan = False
    assert not a._output_current()


def test_find_modules_follows_the_symlink_farm(tinyext, tmp_path):
    """A run's analysis tree is real directories along a substituted
    binary's path and symlinks elsewhere; os.walk without followlinks
    never enters the symlinked ones."""
    tree = tmp_path / 'tree' / 'pkg'
    (tree / 'real').mkdir(parents=True)
    elsewhere = tmp_path / 'elsewhere'
    elsewhere.mkdir()
    (elsewhere / tinyext.name).symlink_to(tinyext)
    (tree / 'linked').symlink_to(elsewhere, target_is_directory=True)
    (tree / 'loop').symlink_to(tree, target_is_directory=True)
    found = sb.find_modules(str(tree))
    assert found == [str(tree / 'linked' / tinyext.name)]


def test_scan_keeps_going_past_a_file_it_cannot_read(tinyext, tmp_path,
                                                    monkeypatch):
    bad = tmp_path / 'bad.so'
    bad.write_bytes(b'\x7fELF' + b'\0' * 64)
    real_init = sb.Scan.__init__

    def boom(self, path):
        if path == str(bad):
            raise RuntimeError('a shape the reader has not met')
        real_init(self, path)
    monkeypatch.setattr(sb.Scan, '__init__', boom)
    out = sb.scan([str(bad), str(tinyext)], root=str(tmp_path),
                  pkg_uuid='t___1')
    assert list(out['failed']) == ['t___1/bad.so']
    assert out['count'] == len(EXPECTED)


def test_cli_flag_reaches_bridges_bridge_reach_and_xlcg():
    """The scan is on by default on every command that writes or reads a
    package's bridges; --no-static-scan opts out, --static-scan is kept
    for the scripts that spell the default out."""
    from pyxray.cli import build_parser
    p = build_parser()
    for cmd in ('bridges', 'xlcg', 'bridge-reach'):
        assert p.parse_args([cmd, 'x:1']).static_scan, cmd
        assert p.parse_args([cmd, 'x:1', '--static-scan']).static_scan, cmd
        assert not p.parse_args([cmd, 'x:1', '--no-static-scan']).static_scan


def test_default_of_every_constructor_is_the_scan():
    """The constructors' default is the scan too: a caller that never
    heard of the flag (the eval runners) gets the union."""
    import inspect
    from pyxray.bridges import BridgeDetector
    from pyxray.xlcg import XlcgPipeline
    from pyxray.bridge_reach import BridgeReachAnalyzer
    from pyxray.resolve_bridges import Resolver
    for cls in (BridgeDetector, XlcgPipeline, BridgeReachAnalyzer,
                Resolver):
        default = inspect.signature(cls.__init__).parameters[
            'static_scan'].default
        assert default is True, cls.__name__
