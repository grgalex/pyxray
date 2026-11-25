"""Bridges read from the binary: the tables CPython bindings lay out statically.

The module walk (`analyze_separate_so`) loads an
extension module and reads the C pointer out of every callable it reaches.
This module answers the same question without loading anything: a binding
that registers a Python-visible callable statically leaves a CPython
structure in the image that names it and points at the native function --

    PyMethodDef   {ml_name, ml_meth, ml_flags, ml_doc}           (tables or
                                                                  single
                                                                  records)
    PyGetSetDef   {name, get, set, doc, closure}
    PyTypeObject  {PyObject_VAR_HEAD, tp_name, ..., tp_methods, tp_getset,
                   ..., tp_new, ...}
    PyModuleDef   {PyModuleDef_Base, m_name, m_doc, m_size, m_methods,
                   m_slots, ...}
    PyType_Spec   {name, basicsize, itemsize, flags, PyType_Slot *slots}
    PyType_Slot   {int slot, void *pfunc}, zero-terminated

-- and these are found by shape. A pointer field is read through the
image's dynamic relocations (R_X86_64_RELATIVE: the addend is the target;
R_X86_64_64/GLOB_DAT: the symbol's value, or the imported symbol's name;
DT_RELR: the word in place), so a position-independent extension module
(every one) is read as the loader would see it. Only a file with no
dynamic relocations at all has its raw words taken as pointers; in a file
that has relocations, a non-zero pointer field without one is an integer
and the record is rejected.

A record is accepted only when every name pointer lands on a
NUL-terminated printable string, every function pointer in executable
code (or on an imported function), every integer field holds a value its
type allows, and -- for a table -- the run of records ends in a
terminator. Cython's module-level `def`s and its `cdef class` methods are
also emitted as single `__pyx_mdef_*` records, which are no table and
have no terminator; a run of such records is accepted under a stricter
rule (a valid calling convention in `ml_flags`, zero padding) and reported
as `standalone`. Every rejected candidate is counted with its reason.

Two binding generators lay out no CPython structs. cffi's `lib` functions
are `_cffi_globals` entries {name, wrapper, opcode, C function}, read here
as such. PyO3 keeps its items in Rust structs (fat `&CStr` names) and
builds the ffi records from them at runtime; its method/getter items and
its `PyClassItems.slots` arrays are read by their shape (see PyO3 below),
but the slots PyO3 adds while building the type (`tp_dealloc<T>`) exist
only in code. What is not static is not here: pybind11 builds its
`PyMethodDef`s on the heap when the module initialises (only `PyInit_*`
is in the image), and a slot a C module assigns in its init function
(`Type.tp_new = ...`) is a store instruction, not data.

Run as `python3 -m pyxray.static_bridges <file.so> [-o out.json]`; the
output has the top-level shape of a bridges file (`count`, `bridges`,
`lib_shas`) plus `rows`, `tables` and `rejected`.
"""

import argparse
import hashlib
import json
import logging
import os
import re
import struct
import sys
from collections import Counter, defaultdict

from pyxray import elf as elfmod
from pyxray import utils

log = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# ELF constants not in pyxray.elf
# ---------------------------------------------------------------------------

EM_X86_64, EM_AARCH64 = 62, 183
SHT_RELA, SHT_REL, SHT_RELR = 4, 9, 19
DT_RELA, DT_RELASZ, DT_RELAENT = 7, 8, 9
DT_REL, DT_RELSZ, DT_RELENT = 17, 18, 19
DT_RELRSZ, DT_RELR, DT_RELRENT = 35, 36, 37
PF_X, PF_W = 0x1, 0x2

# relocation type -> how its target is computed
_RELATIVE = {EM_X86_64: {8, 37}, EM_AARCH64: {1027, 1032}}   # +IRELATIVE
_SYMBOLIC = {EM_X86_64: {1, 6}, EM_AARCH64: {257, 1025}}     # 64, GLOB_DAT

# ---------------------------------------------------------------------------
# CPython layouts (64-bit). The PyTypeObject field order is the same from
# 3.8 (tp_vectorcall appended) through 3.14 up to tp_vectorcall; only the
# object header in front of it changes: 16 bytes normally, 32 with
# Py_TRACE_REFS (the `d` ABI tag) and 32 in a free-threaded build (`t`).
# ---------------------------------------------------------------------------

# PyTypeObject words after PyObject_HEAD: (name, field kind)
#   int: an integer (must carry no relocation), fn: a function pointer,
#   str: char*, sub: a slot sub-struct, md/gs/mb: PyMethodDef/PyGetSetDef/
#   PyMemberDef table, ptr: any pointer, nul: must be NULL in a static type
TYPE_FIELDS = [
    ('ob_size', 'int'), ('tp_name', 'str'), ('tp_basicsize', 'int'),
    ('tp_itemsize', 'int'), ('tp_dealloc', 'fn'),
    ('tp_vectorcall_offset', 'int'), ('tp_getattr', 'fn'),
    ('tp_setattr', 'fn'), ('tp_as_async', 'sub'), ('tp_repr', 'fn'),
    ('tp_as_number', 'sub'), ('tp_as_sequence', 'sub'),
    ('tp_as_mapping', 'sub'), ('tp_hash', 'fn'), ('tp_call', 'fn'),
    ('tp_str', 'fn'), ('tp_getattro', 'fn'), ('tp_setattro', 'fn'),
    ('tp_as_buffer', 'sub'), ('tp_flags', 'int'), ('tp_doc', 'doc'),
    ('tp_traverse', 'fn'), ('tp_clear', 'fn'), ('tp_richcompare', 'fn'),
    ('tp_weaklistoffset', 'int'), ('tp_iter', 'fn'), ('tp_iternext', 'fn'),
    ('tp_methods', 'md'), ('tp_members', 'mb'), ('tp_getset', 'gs'),
    ('tp_base', 'ptr'), ('tp_dict', 'nul'), ('tp_descr_get', 'fn'),
    ('tp_descr_set', 'fn'), ('tp_dictoffset', 'int'), ('tp_init', 'fn'),
    ('tp_alloc', 'fn'), ('tp_new', 'fn'), ('tp_free', 'fn'),
    ('tp_is_gc', 'fn'), ('tp_bases', 'nul'), ('tp_mro', 'nul'),
    ('tp_cache', 'nul'), ('tp_subclasses', 'nul'), ('tp_weaklist', 'nul'),
    ('tp_del', 'fn'), ('tp_version_tag', 'int'), ('tp_finalize', 'fn'),
    ('tp_vectorcall', 'fn'),
]

SUB_FIELDS = {
    'tp_as_async': ['am_await', 'am_aiter', 'am_anext', 'am_send'],
    'tp_as_number': [
        'nb_add', 'nb_subtract', 'nb_multiply', 'nb_remainder', 'nb_divmod',
        'nb_power', 'nb_negative', 'nb_positive', 'nb_absolute', 'nb_bool',
        'nb_invert', 'nb_lshift', 'nb_rshift', 'nb_and', 'nb_xor', 'nb_or',
        'nb_int', 'nb_reserved', 'nb_float', 'nb_inplace_add',
        'nb_inplace_subtract', 'nb_inplace_multiply', 'nb_inplace_remainder',
        'nb_inplace_power', 'nb_inplace_lshift', 'nb_inplace_rshift',
        'nb_inplace_and', 'nb_inplace_xor', 'nb_inplace_or',
        'nb_floor_divide', 'nb_true_divide', 'nb_inplace_floor_divide',
        'nb_inplace_true_divide', 'nb_index', 'nb_matrix_multiply',
        'nb_inplace_matrix_multiply'],
    'tp_as_sequence': [
        'sq_length', 'sq_concat', 'sq_repeat', 'sq_item', 'was_sq_slice',
        'sq_ass_item', 'was_sq_ass_slice', 'sq_contains',
        'sq_inplace_concat', 'sq_inplace_repeat'],
    'tp_as_mapping': ['mp_length', 'mp_subscript', 'mp_ass_subscript'],
    'tp_as_buffer': ['bf_getbuffer', 'bf_releasebuffer'],
}

# typeslots.h: PyType_Slot ids
SLOT_IDS = {i + 1: n for i, n in enumerate([
    'bf_getbuffer', 'bf_releasebuffer', 'mp_ass_subscript', 'mp_length',
    'mp_subscript', 'nb_absolute', 'nb_add', 'nb_and', 'nb_bool',
    'nb_divmod', 'nb_float', 'nb_floor_divide', 'nb_index',
    'nb_inplace_add', 'nb_inplace_and', 'nb_inplace_floor_divide',
    'nb_inplace_lshift', 'nb_inplace_multiply', 'nb_inplace_or',
    'nb_inplace_power', 'nb_inplace_remainder', 'nb_inplace_rshift',
    'nb_inplace_subtract', 'nb_inplace_true_divide', 'nb_inplace_xor',
    'nb_int', 'nb_invert', 'nb_lshift', 'nb_multiply', 'nb_negative',
    'nb_or', 'nb_positive', 'nb_power', 'nb_remainder', 'nb_rshift',
    'nb_subtract', 'nb_true_divide', 'nb_xor', 'sq_ass_item', 'sq_concat',
    'sq_contains', 'sq_inplace_concat', 'sq_inplace_repeat', 'sq_item',
    'sq_length', 'sq_repeat', 'tp_alloc', 'tp_base', 'tp_bases', 'tp_call',
    'tp_clear', 'tp_dealloc', 'tp_del', 'tp_descr_get', 'tp_descr_set',
    'tp_doc', 'tp_getattr', 'tp_getattro', 'tp_hash', 'tp_init',
    'tp_is_gc', 'tp_iter', 'tp_iternext', 'tp_methods', 'tp_new',
    'tp_repr', 'tp_richcompare', 'tp_setattr', 'tp_setattro', 'tp_str',
    'tp_traverse', 'tp_members', 'tp_getset', 'tp_free',
    'nb_matrix_multiply', 'nb_inplace_matrix_multiply', 'am_await',
    'am_aiter', 'am_anext', 'tp_finalize', 'am_send', 'tp_vectorcall',
    'tp_token'])}
# what a non-function slot's pointer is
SLOT_DATA = {'tp_methods': 'md', 'tp_getset': 'gs', 'tp_members': 'mb',
             'tp_doc': 'doc', 'tp_base': 'ptr', 'tp_bases': 'ptr',
             'tp_token': 'ptr'}

# moduleobject.h: PyModuleDef_Slot ids
MOD_SLOT_IDS = {1: 'Py_mod_create', 2: 'Py_mod_exec',
                3: 'Py_mod_multiple_interpreters', 4: 'Py_mod_gil'}
MOD_SLOT_FUNCS = {1, 2}

# methodobject.h
METH_VARARGS, METH_KEYWORDS, METH_NOARGS, METH_O = 0x1, 0x2, 0x4, 0x8
METH_CLASS, METH_STATIC, METH_COEXIST = 0x10, 0x20, 0x40
METH_FASTCALL, METH_STACKLESS, METH_METHOD = 0x80, 0x100, 0x200
METH_ALL = 0x3ff
_CALLCONV = METH_VARARGS | METH_KEYWORDS | METH_NOARGS | METH_O \
    | METH_FASTCALL | METH_METHOD
# the calling conventions CPython accepts (PyCMethod_New / method_vectorcall)
VALID_CALLCONV = {
    METH_VARARGS, METH_VARARGS | METH_KEYWORDS, METH_NOARGS, METH_O,
    METH_FASTCALL, METH_FASTCALL | METH_KEYWORDS,
    METH_METHOD | METH_FASTCALL | METH_KEYWORDS,
}

# Py_IMMORTAL_REFCNT and its successors are all >= 2**30
_IMMORTAL_MIN = 1 << 30

MAX_NAME = 512
MAX_DOC = 1 << 16

# ---------------------------------------------------------------------------
# The ABI a module was built for
# ---------------------------------------------------------------------------

_SUFFIX = re.compile(r'\.(?:cpython-(?P<ver>\d)(?P<minor>\d+)(?P<flags>[a-z]*)'
                     r'|(?P<abi3>abi3))(?:-[^.]*)?\.so$')


def abi_of(path):
    """(python version tuple or None, limited API?, object header size).

    Read off the extension suffix: `cpython-310` -> (3, 10), `abi3` -> the
    limited API (version unknown; built for the oldest it supports), `d` ->
    Py_TRACE_REFS (two more header words), `t` -> free-threaded (a 32-byte
    header). A bare `.so` is taken as a default 3.x build.
    """
    m = _SUFFIX.search(os.path.basename(path))
    if not m:
        return None, False, 16
    if m.group('abi3'):
        return None, True, 16
    ver = (int(m.group('ver')), int(m.group('minor')))
    flags = m.group('flags') or ''
    head = 16
    if 'd' in flags and ver < (3, 8):
        head = 32
    if 'd' in flags and ver >= (3, 8):
        # 3.8+ debug builds no longer imply Py_TRACE_REFS
        head = 16
    if 't' in flags:
        head = 32
    return ver, False, head


# ---------------------------------------------------------------------------
# The image: bytes, segments and relocations
# ---------------------------------------------------------------------------

class Image(elfmod.ElfFile):
    """An ELF file kept in memory with its dynamic relocations, so that a
    pointer stored in the image can be read the way the loader writes it."""

    def __init__(self, data, path=None):
        data = bytes(data)
        if len(data) >= 20 and data[:4] == elfmod.ELFMAG:
            self.machine = struct.unpack_from(
                '<H' if data[5] == elfmod.ELFDATA2LSB else '>H', data, 18)[0]
        else:
            self.machine = None
        self._dyn_kept = []
        super().__init__(data, path=path, symtab=True)
        if not self.is64 or self.end != '<':
            raise elfmod.ElfError(f'{path}: only little-endian ELF64 is read')
        # ElfFile released the image and the dynamic array; without section
        # headers .dynsym is found through the latter
        self._d = data
        self._dyn = self._dyn_kept
        self.section_names = self._section_names()
        self.dynsym_by_index = self._dynsym_table()
        self.relocs = {}
        self.reloc_count = 0
        self._read_relocations()
        self.relocated = self.reloc_count > 0
        self.exec_ranges = []
        self.data_ranges = []
        for ph in self.phdrs:
            if ph['type'] != elfmod.PT_LOAD:
                continue
            rng = (ph['vaddr'], ph['vaddr'] + ph['memsz'])
            (self.exec_ranges if ph['flags'] & PF_X else
             self.data_ranges).append(rng)
        # A section header, when present, is finer than a segment: .rodata
        # and .eh_frame share a read-only segment, but only text holds code.
        code = [(s['addr'], s['addr'] + s['size']) for s in self.shdrs
                if s['flags'] & elfmod.SHF_EXECINSTR and s['addr']]
        if code:
            self.exec_ranges = code
        self._objects = None

    def _read_dynamic(self):
        super()._read_dynamic()
        self._dyn_kept = list(self._dyn)

    def _dyn_tag(self, tag):
        for t, v in self._dyn_kept:
            if t == tag:
                return v
        return None

    def _section_names(self):
        if not self.shdrs or not self.e_shstrndx < len(self.shdrs):
            return [''] * len(self.shdrs)
        strsh = self.shdrs[self.e_shstrndx]
        names = []
        for sh in self.shdrs:
            n = self._cstr(strsh['offset'] + sh['name'],
                           strsh['offset'] + strsh['size'])
            names.append(n or '')
        return names

    def _dynsym_table(self):
        """`.dynsym` by index -- a relocation names its symbol by index, and
        ElfFile.symbols drops the nameless entries that keep the count."""
        off, count, ent = self._dynsym_span()
        str_off, str_size = self._dynstr_span()
        table = []
        if off is None:
            return table
        d = self._d
        for i in range(count):
            base = off + i * ent
            if base + ent > len(d):
                break
            st_name, _info, _other, shndx, value = struct.unpack_from(
                '<IBBHQ', d, base)
            name = (self._cstr(str_off + st_name, str_off + str_size)
                    if st_name and str_off is not None else '') or ''
            table.append((name.split('@', 1)[0], shndx, value))
        return table

    def _read_relocations(self):
        spans = []      # (kind, file offset, size, entsize)
        for kind, tag, sztag, enttag, dflt in (
                ('rela', DT_RELA, DT_RELASZ, DT_RELAENT, 24),
                ('rel', DT_REL, DT_RELSZ, DT_RELENT, 16),
                ('relr', DT_RELR, DT_RELRSZ, DT_RELRENT, 8)):
            addr = self._dyn_tag(tag)
            if addr is None:
                continue
            off = self.vaddr_to_offset(addr)
            if off is not None:
                spans.append((kind, off, self._dyn_tag(sztag) or 0,
                              self._dyn_tag(enttag) or dflt))
        if not spans:
            # No PT_DYNAMIC (a relocatable object or a static image): the
            # sections, minus the PLT's.
            for sh, name in zip(self.shdrs, self.section_names):
                if 'plt' in name:
                    continue
                kind = {SHT_RELA: 'rela', SHT_REL: 'rel',
                        SHT_RELR: 'relr'}.get(sh['type'])
                if kind and sh['size']:
                    spans.append((kind, sh['offset'], sh['size'],
                                  sh['entsize'] or
                                  {'rela': 24, 'rel': 16, 'relr': 8}[kind]))
        rel_types = _RELATIVE.get(self.machine, set())
        sym_types = _SYMBOLIC.get(self.machine, set())
        d = self._d
        for kind, off, size, ent in spans:
            end = min(off + size, len(d))
            if kind == 'relr':
                self._read_relr(off, end)
                continue
            p = off
            while p + ent <= end:
                if kind == 'rela':
                    r_off, r_info, addend = struct.unpack_from('<QQq', d, p)
                else:
                    r_off, r_info = struct.unpack_from('<QQ', d, p)
                    addend = self._raw(r_off) or 0
                p += ent
                rtype, rsym = r_info & 0xffffffff, r_info >> 32
                if rtype in rel_types:
                    self._set_reloc(r_off, ('addr', addend))
                elif rtype in sym_types:
                    if rsym >= len(self.dynsym_by_index):
                        continue
                    name, shndx, value = self.dynsym_by_index[rsym]
                    if shndx != elfmod.SHN_UNDEF:
                        self._set_reloc(r_off, ('addr', value + addend))
                    elif name:
                        self._set_reloc(r_off, ('ext', name))
                else:
                    # anything else (TLS, COPY, JUMP_SLOT) still makes the
                    # slot not a plain integer
                    self._set_reloc(r_off, ('other', rtype))

    def _read_relr(self, off, end):
        d = self._d
        base = None
        p = off
        while p + 8 <= end:
            entry = struct.unpack_from('<Q', d, p)[0]
            p += 8
            if not entry & 1:
                self._set_reloc(entry, ('addr', self._raw(entry) or 0))
                base = entry + 8
                continue
            if base is None:
                continue
            bits = entry >> 1
            i = 0
            while bits:
                if bits & 1:
                    a = base + i * 8
                    self._set_reloc(a, ('addr', self._raw(a) or 0))
                bits >>= 1
                i += 1
            base += 63 * 8

    def _set_reloc(self, vaddr, val):
        self.relocs[vaddr] = val
        self.reloc_count += 1

    # -- reading -----------------------------------------------------------

    def _raw(self, vaddr, size=8):
        """The little-endian word at `vaddr` as stored in the file; 0 past
        a segment's file image (.bss); None when not mapped."""
        for ph in self.phdrs:
            if ph['type'] != elfmod.PT_LOAD:
                continue
            if ph['vaddr'] <= vaddr and vaddr + size <= ph['vaddr'] + ph['memsz']:
                rel = vaddr - ph['vaddr']
                if rel + size <= ph['filesz']:
                    o = ph['offset'] + rel
                    return int.from_bytes(self._d[o:o + size], 'little')
                if rel >= ph['filesz']:
                    return 0
                return None
        return None

    def u32(self, vaddr):
        return self._raw(vaddr, 4)

    def integer(self, vaddr):
        """The word at `vaddr` as an integer, or None when it is relocated
        (the loader writes an address there) or unmapped."""
        if vaddr in self.relocs:
            return None
        return self._raw(vaddr)

    def pointer(self, vaddr):
        """What the loader leaves in the pointer slot at `vaddr`:
        ('null', 0), ('addr', target vaddr), ('ext', imported symbol),
        ('bad', raw word) -- a non-zero word no relocation covers in a
        relocated image, or ('bad', None) when the slot is not mapped."""
        r = self.relocs.get(vaddr)
        if r is not None:
            if r[0] == 'other':
                return ('bad', None)
            return r
        raw = self._raw(vaddr)
        if raw is None:
            return ('bad', None)
        if raw == 0:
            return ('null', 0)
        if self.relocated:
            return ('bad', raw)
        return ('addr', raw)

    def in_code(self, vaddr):
        return any(a <= vaddr < b for a, b in self.exec_ranges)

    def in_data(self, vaddr):
        return any(a <= vaddr < b for a, b in self.data_ranges)

    def string(self, vaddr, limit=MAX_NAME, doc=False):
        """The NUL-terminated printable string at `vaddr`, or None.

        A name must be printable ASCII without blanks; a doc may hold any
        printable UTF-8 plus newlines and tabs."""
        off = self.vaddr_to_offset(vaddr)
        if off is None or self.in_code(vaddr):
            return None
        stop = self._d.find(b'\0', off, off + limit + 1)
        if stop < 0:
            return None
        raw = self._d[off:stop]
        if doc:
            try:
                s = raw.decode('utf-8')
            except UnicodeDecodeError:
                return None
            return s if all(c.isprintable() or c in '\n\t\r' for c in s) else None
        if not raw or any(b < 0x21 or b > 0x7e for b in raw):
            return None
        return raw.decode('ascii')

    def object_at(self, vaddr):
        """The data symbol starting at `vaddr` (a table's name), or None."""
        if self._objects is None:
            idx = {}
            for s in list(self.static_symbols) + list(self.symbols):
                if s.defined and s.stype == elfmod.STT_OBJECT and s.value:
                    idx.setdefault(s.value, s.name)
            self._objects = idx
        return self._objects.get(vaddr)

    def section_of(self, vaddr):
        for sh, name in zip(self.shdrs, self.section_names):
            if sh['addr'] and sh['addr'] <= vaddr < sh['addr'] + sh['size']:
                return name
        for ph in self.phdrs:
            if ph['type'] == elfmod.PT_LOAD and \
                    ph['vaddr'] <= vaddr < ph['vaddr'] + ph['memsz']:
                return 'PT_LOAD[%s]' % ''.join(
                    c for c, f in (('R', 4), ('W', 2), ('X', 1))
                    if ph['flags'] & f)
        return None

    def data_words(self):
        """Every 8-aligned slot of the non-executable loaded image: the
        candidates when there are no relocations to start from."""
        for a, b in self.data_ranges:
            for va in range((a + 7) & ~7, b - 7, 8):
                yield va


# ---------------------------------------------------------------------------
# Field checks
# ---------------------------------------------------------------------------

class Reject(Exception):
    """A candidate is not the structure it was tried as; `args[0]` says
    which field failed and why (the rejection reason that gets counted)."""


def check_fn(img, va, field):
    """A function pointer: NULL, into code, or an imported function.
    Returns ('addr', target) / ('ext', name) / ('null', 0)."""
    p = img.pointer(va)
    if p[0] == 'null' or p[0] == 'ext':
        return p
    if p[0] == 'addr' and img.in_code(p[1]):
        return p
    raise Reject(f'{field}: not a function pointer')


def check_str(img, va, field, required=True, doc=False):
    p = img.pointer(va)
    if p[0] == 'null' and not required:
        return None
    if p[0] == 'addr':
        s = img.string(p[1], limit=MAX_DOC if doc else MAX_NAME, doc=doc)
        if s is not None:
            return s
    raise Reject(f'{field}: not a string')


def check_data_ptr(img, va, field, required=False):
    p = img.pointer(va)
    if p[0] == 'null' and not required:
        return None
    if p[0] == 'ext':
        return p
    if p[0] == 'addr' and img.in_data(p[1]):
        return p
    raise Reject(f'{field}: not a data pointer')


def check_int(img, va, field, lo=None, hi=None):
    v = img.integer(va)
    if v is None:
        raise Reject(f'{field}: relocated or unmapped')
    if v >= 1 << 63:
        v -= 1 << 64
    if (lo is not None and v < lo) or (hi is not None and v > hi):
        raise Reject(f'{field}: out of range ({v})')
    return v


def parse_methoddef(img, va, strict=False):
    """One PyMethodDef at `va` -> dict, or Reject.

    `strict` is the rule for a record outside any terminated table: its
    flags must name one calling convention CPython accepts."""
    name = check_str(img, va, 'ml_name')
    meth = check_fn(img, va + 8, 'ml_meth')
    if meth[0] == 'null':
        # a C++ dynamic initializer fills it at load time (torch's
        # castPyCFunctionWithKeywords tables): not static
        raise Reject('ml_meth: NULL in the file')
    if meth[0] != 'addr':
        raise Reject('ml_meth: not in this file')
    flags = img.u32(va + 16)
    pad = img.u32(va + 20)
    if (va + 16) in img.relocs or flags is None:
        raise Reject('ml_flags: relocated or unmapped')
    if flags & ~METH_ALL:
        raise Reject('ml_flags: unknown bits')
    if pad:
        raise Reject('ml_flags: non-zero padding')
    conv = flags & _CALLCONV
    if conv not in VALID_CALLCONV and (strict or conv == 0):
        raise Reject('ml_flags: no valid calling convention')
    check_str(img, va + 24, 'ml_doc', required=False, doc=True)
    return {'name': name, 'meth': meth[1], 'flags': flags}


def parse_getsetdef(img, va):
    name = check_str(img, va, 'name')
    get = check_fn(img, va + 8, 'get')
    set_ = check_fn(img, va + 16, 'set')
    if get[0] == 'null' and set_[0] == 'null':
        raise Reject('get/set: both NULL')
    # A getter imported from another library (PyObject_GenericGetDict for
    # `__dict__`) is a valid record but no bridge of this file.
    check_str(img, va + 24, 'doc', required=False, doc=True)
    p = img.pointer(va + 32)            # closure: anything but garbage
    if p[0] == 'bad' and p[1] is None:
        raise Reject('closure: unmapped')
    return {'name': name,
            'get': get[1] if get[0] == 'addr' else None,
            'set': set_[1] if set_[0] == 'addr' else None}


# cffi's `_cffi_opcode_t` ops of a function exposed on `lib` (parse_c_type.h)
CFFI_OP_CPYTHON_BLTN = {23: 'V', 25: 'N', 27: 'O'}


def parse_cffi_global(img, va):
    """One cffi `struct _cffi_global_s {name, address, type_op,
    size_or_direct_fn}` whose op is a function -> dict, or Reject.

    `address` is the `_cffi_f_<name>` wrapper `lib.<name>` calls (what the
    walk reads out of the builtin); `size_or_direct_fn` the C function
    itself, or NULL."""
    name = check_str(img, va, 'name')
    addr = check_fn(img, va + 8, 'address')
    if addr[0] != 'addr':
        raise Reject('address: not in this file')
    op = check_int(img, va + 16, 'type_op', 0, 1 << 32)
    if (op & 0xff) not in CFFI_OP_CPYTHON_BLTN:
        raise Reject('type_op: not a function')
    direct = check_fn(img, va + 24, 'size_or_direct_fn')
    return {'name': name, 'meth': addr[1],
            'direct': direct[1] if direct[0] == 'addr' else None}


def is_zero(img, va, size):
    for off in range(0, size, 8):
        if (va + off) in img.relocs or img._raw(va + off) != 0:
            return False
    return True


def walk_table(img, va, parse, size, limit=4096):
    """The records of a zero-terminated table starting at `va` -> list, or
    Reject naming the first record that is neither a record nor the
    terminator. A terminator is a NULL name (CPython stops there)."""
    out = []
    for i in range(limit):
        rec = va + i * size
        if img.pointer(rec)[0] == 'null':
            return out
        try:
            r = parse(img, rec)
        except Reject as e:
            raise Reject(f'record {i}: {e.args[0]}')
        r['va'] = rec
        out.append(r)
    raise Reject('no terminator')


def parse_slots(img, va, ids, funcs, data=None, limit=256):
    """A zero-terminated {int, pad, void*} array (PyType_Slot or
    PyModuleDef_Slot) -> [(slot name, kind, value)], or Reject."""
    data = data or {}
    out = []
    for i in range(limit):
        rec = va + 16 * i
        sid = img.u32(rec)
        pad = img.u32(rec + 4)
        if sid is None or rec in img.relocs or pad:
            raise Reject(f'slot {i}: bad id word')
        if sid == 0:
            if img.pointer(rec + 8)[0] != 'null':
                raise Reject(f'slot {i}: id 0 with a value')
            if not out:
                raise Reject('empty slot array')
            return out
        if sid not in ids:
            raise Reject(f'slot {i}: unknown id {sid}')
        name = ids[sid]
        if name in data:
            kind = data[name]
            if kind == 'doc':
                v = check_str(img, rec + 8, name, required=False, doc=True)
            else:
                v = check_data_ptr(img, rec + 8, name)
            out.append((name, kind, v))
        elif funcs is None or sid in funcs:
            out.append((name, 'fn', check_fn(img, rec + 8, name)))
        else:
            out.append((name, 'const', None))   # Py_mod_gil & co: a value
    raise Reject('no terminator')


# ---------------------------------------------------------------------------
# PyO3
# ---------------------------------------------------------------------------
#
# PyO3 (0.2x, as cryptography 4x-46 pins it) does not lay out ffi structs for
# its methods: `#[pymethods]` emits a Rust `PyMethodDefType` enum per item
# (64 bytes: Class=0, Static=1, Method=2, ClassAttribute=3, Getter=4,
# Setter=5, StructMember=6) whose payload holds `&'static CStr` fat pointers
# (address, length with the NUL), and `#[pyfunction]` a `PyMethodDef` of the
# same payload; the ffi::PyMethodDef / PyGetSetDef are built from them on
# the heap when the type object is created. rustc reorders the fields; the
# order read here is the one the pinned build has --
#
#   method:  [tag] [meth kind] [fn] [name, len] [doc, len] [ml_flags]
#   getter:  [tag] [name, len] [fn] [doc, len] ...
#
# -- anchored on the pair a fat pointer makes ([address][strlen + 1]), which
# random data does not. Only `PyClassItems.slots` is a real ffi array
# (`&[ffi::PyType_Slot]`, a slice, so unterminated); it is read through
# the `PyClassItems {methods: &[..], slots: &[..]}` header that counts it.

PYO3_TAGS = {0: 'method', 1: 'method', 2: 'method', 4: 'getset-get',
             5: 'getset-set'}


def fat_cstr(img, va):
    """The string a `&CStr` at `va` ([address][length incl. NUL]) names,
    or None."""
    p = img.pointer(va)
    if p[0] != 'addr':
        return None
    n = img.integer(va + 8)
    s = img.string(p[1], limit=MAX_NAME)
    if s is None or n != len(s) + 1:
        return None
    return s


def fat_doc_ok(img, va):
    """A doc `&CStr`: NULL-ish (dangling, length 0/1) or a pointer and an
    integer length."""
    if va + 8 in img.relocs:
        return False
    p = img.pointer(va)
    return p[0] == 'addr' or img.integer(va + 8) in (0, 1)


def parse_pyo3_method(img, va):
    """A PyO3 method payload anchored at its function pointer `va`."""
    fn = img.pointer(va)
    if fn[0] != 'addr' or not img.in_code(fn[1]):
        raise Reject('fn: not code')
    kind = img.integer(va - 8)
    if kind is None or kind > 8:
        raise Reject('meth kind: not a small integer')
    name = fat_cstr(img, va + 8)
    if name is None:
        raise Reject('name: not a &CStr')
    if not fat_doc_ok(img, va + 24):
        raise Reject('doc: not a &CStr')
    flags = img.u32(va + 40)
    if va + 40 in img.relocs or flags is None or img.u32(va + 44):
        raise Reject('ml_flags: relocated or padded')
    if flags & ~METH_ALL or (flags & _CALLCONV) not in VALID_CALLCONV:
        raise Reject('ml_flags: no valid calling convention')
    tag = img.integer(va - 16)
    return {'name': name, 'meth': fn[1], 'flags': flags,
            'kind': PYO3_TAGS.get(tag, 'module-function')
            if tag is not None and tag <= 2 else 'module-function'}


def parse_pyo3_getset(img, va):
    """A PyO3 Getter/Setter anchored at its name `&CStr` at `va`."""
    tag = img.integer(va - 8)
    if tag not in (4, 5):
        raise Reject('tag: not Getter/Setter')
    name = fat_cstr(img, va)
    if name is None:
        raise Reject('name: not a &CStr')
    fn = img.pointer(va + 16)
    if fn[0] != 'addr' or not img.in_code(fn[1]):
        raise Reject('fn: not code')
    if not fat_doc_ok(img, va + 24):
        raise Reject('doc: not a &CStr')
    return {'name': name, 'meth': fn[1], 'kind': PYO3_TAGS[tag]}


def parse_pyo3_items(img, va):
    """`PyClassItems {methods: &[PyMethodDefType], slots:
    &[ffi::PyType_Slot]}` at `va` -> [(slot name, kind, value)], or
    Reject. Each slice is (address, count); the slot records must all be
    valid ffi::PyType_Slot entries and the method entries carry a known
    tag, so the two counts are checked against what is there."""
    out = []
    n1, n2 = img.integer(va + 8), img.integer(va + 24)
    if n1 is None or n2 is None or n1 > 4096 or not 0 < n2 <= 128:
        raise Reject('counts: out of range')
    m = img.pointer(va)
    if n1:
        if m[0] != 'addr' or not img.in_data(m[1]):
            raise Reject('methods: not a data pointer')
        for i in range(n1):
            tag = img.integer(m[1] + 64 * i)
            if tag is None or tag > 6:
                raise Reject(f'methods[{i}]: no PyMethodDefType tag')
    sl = img.pointer(va + 16)
    if sl[0] != 'addr' or not img.in_data(sl[1]):
        raise Reject('slots: not a data pointer')
    for i in range(n2):
        rec = sl[1] + 16 * i
        sid, pad = img.u32(rec), img.u32(rec + 4)
        if rec in img.relocs or pad or sid not in SLOT_IDS:
            raise Reject(f'slots[{i}]: bad id')
        name = SLOT_IDS[sid]
        if name in SLOT_DATA:
            out.append((name, SLOT_DATA[name], img.pointer(rec + 8)))
        else:
            out.append((name, 'fn', check_fn(img, rec + 8, name)))
    return out


_RUST_IDENT = re.compile(r'(\d+)')


def rust_path(sym):
    """Components of a legacy-mangled Rust symbol (`_ZN..E`), or []."""
    if not sym or not sym.startswith('_ZN'):
        return []
    out, i = [], 3
    while i < len(sym) and sym[i] != 'E':
        m = _RUST_IDENT.match(sym, i)
        if not m:
            break
        n = int(m.group(1))
        out.append(sym[m.end():m.end() + n])
        i = m.end() + n
    return out


def pyo3_owner(sym):
    """The Rust type (or function module) a PyO3 trampoline belongs to,
    read off its symbol: `PyMethods<crate::mod::Type>` in an impl path,
    `Type::__pymethod_x__`, or `crate::mod::f::MakeDef`."""
    comps = rust_path(sym)
    for c in comps:
        c = c.replace('$LT$', '<').replace('$GT$', '>') \
            .replace('$u20$', ' ').replace('..', '::')
        m = re.search(r'PyMethods<([\w:]+)>', c)
        if m:
            return m.group(1).split('::')[-1], 'type'
        # `<crate::mod::Type as pyo3::impl_::pyclass::PyClassImpl>::
        #  items_iter::INTRINSIC_ITEMS::trampoline`
        m = re.search(r'<([\w:]+) as pyo3::impl_::pyclass::PyClassImpl>', c)
        if m:
            return m.group(1).split('::')[-1], 'type'
        m = re.search(r'impl ([\w:]+)::MakeDef', c)
        if m:
            parts = m.group(1).split('::')
            return '.'.join(parts[1:-1]) or parts[0], 'module'
    for i, c in enumerate(comps):
        if c.startswith('__pymethod') and i:
            return comps[i - 1], 'type'
    return None, None


# ---------------------------------------------------------------------------
# The scan
# ---------------------------------------------------------------------------

class Scan:
    def __init__(self, path, data=None):
        self.path = path
        if data is None:
            with open(path, 'rb') as f:
                data = f.read()
        self.img = Image(data, path=path)
        self.version, self.limited, self.head = abi_of(path)
        self.rejected = defaultdict(Counter)    # kind -> reason -> count
        self.candidates = Counter()
        self.methoddefs = {}        # va -> record (every valid one)
        self.getsetdefs = {}
        self.types = {}             # va -> type dict
        self.specs = {}
        self.moduledefs = {}
        self.cffi = {}
        self.pyo3 = {}              # va -> PyO3 method/getter record
        self.pyo3_items = {}        # va -> PyClassItems slots
        self.tables = []            # every table/run reported

    # -- candidate heads -------------------------------------------------

    def _string_slots(self):
        """Slots holding a pointer to a name-like string: where a record's
        name field can be. Relocations make this the short list."""
        img = self.img
        if img.relocated:
            for va in sorted(img.relocs):
                r = img.relocs[va]
                if r[0] == 'addr' and not img.in_code(va) \
                        and img.string(r[1]) is not None:
                    yield va
        else:
            for va in img.data_words():
                raw = img._raw(va)
                if raw and img.string(raw) is not None:
                    yield va

    def run(self):
        img = self.img
        name_slots = list(self._string_slots())
        for va in name_slots:
            self._try_cffi(va)
            if va not in self.cffi:
                self._try_methoddef(va)
            self._try_getsetdef(va)
            self._try_type(va - self.head - 8)
            self._try_moduledef(va - self.head - 24)
            self._try_spec(va)
            self._try_pyo3(va)
        if self.pyo3:
            self._try_pyo3_items()
        self._assemble()
        return self

    def _reject(self, kind, reason):
        # drop the record index so reasons aggregate
        self.rejected[kind][re.sub(r'^record \d+: ', '', reason)] += 1

    def _try_methoddef(self, va):
        img = self.img
        p = img.pointer(va + 8)
        if p[0] != 'addr' or not img.in_code(p[1]):
            return          # not even the shape: no candidate
        self.candidates['PyMethodDef'] += 1
        try:
            self.methoddefs[va] = parse_methoddef(img, va)
        except Reject as e:
            self._reject('PyMethodDef', e.args[0])

    def _try_pyo3(self, va):
        """A `&CStr` name at `va`: a PyO3 getter/setter (tag before it) or
        a PyO3 method (function pointer before it)."""
        img = self.img
        if img.integer(va + 8) is None:
            return
        n = img.integer(va + 8)
        s = img.string(img.pointer(va)[1]) if n else None
        if s is None or n != len(s) + 1:
            return
        for kind, at, parse in (('PyO3 method', va - 8, parse_pyo3_method),
                                ('PyO3 getset', va, parse_pyo3_getset)):
            if kind == 'PyO3 getset' and img.integer(va - 8) not in (4, 5):
                continue
            if kind == 'PyO3 method':
                p = img.pointer(at)
                if p[0] != 'addr' or not img.in_code(p[1]):
                    continue
            self.candidates[kind] += 1
            try:
                self.pyo3[at] = parse(img, at)
            except Reject as e:
                self._reject(kind, e.args[0])

    def _try_pyo3_items(self):
        """PyClassItems headers: a relocated slice address followed by a
        small count, twice."""
        img = self.img
        for va in sorted(img.relocs):
            r = img.relocs[va]
            if r[0] != 'addr' or not img.in_data(r[1]):
                continue
            n2 = img.integer(va + 8)
            if not n2 or n2 > 128:
                continue
            base = va - 16            # the slots slice is the second field
            n1 = img.integer(base + 8)
            if n1 is None or n1 > 4096:
                continue
            m = img.pointer(base)
            # an empty slice's address is dangling (its alignment), not
            # relocated; a non-empty one points at data
            if (n1 == 0) != (base not in img.relocs) or \
                    (n1 and (m[0] != 'addr' or not img.in_data(m[1]))):
                continue
            self.candidates['PyO3 PyClassItems'] += 1
            try:
                self.pyo3_items[base] = parse_pyo3_items(img, base)
            except Reject as e:
                self._reject('PyO3 PyClassItems', e.args[0])

    def _try_cffi(self, va):
        img = self.img
        p = img.pointer(va + 8)
        if p[0] != 'addr' or not img.in_code(p[1]) or va + 16 in img.relocs:
            return
        op = img.integer(va + 16)
        # An opcode is (type index << 8 | op), the index 0 included. The
        # function ops (23, 25, 27) are no calling convention CPython
        # accepts as ml_flags, so a PyMethodDef is never taken for one.
        if not op or op >= 1 << 32 or (op & 0xff) not in CFFI_OP_CPYTHON_BLTN:
            return
        self.candidates['cffi global'] += 1
        try:
            self.cffi[va] = parse_cffi_global(img, va)
        except Reject as e:
            self._reject('cffi global', e.args[0])

    def _try_getsetdef(self, va):
        img = self.img
        g, s = img.pointer(va + 8), img.pointer(va + 16)
        if not any(p[0] == 'addr' and img.in_code(p[1]) for p in (g, s)):
            return
        if g[0] not in ('addr', 'null') or s[0] not in ('addr', 'null'):
            # ml_flags of a PyMethodDef: the one shape both can have
            return
        self.candidates['PyGetSetDef'] += 1
        try:
            self.getsetdefs[va] = parse_getsetdef(img, va)
        except Reject as e:
            self._reject('PyGetSetDef', e.args[0])

    def _refcnt_ok(self, va):
        rc = self.img.integer(va)
        if self.head == 32 and self.version is None:
            return True
        return rc == 1 or (rc is not None and _IMMORTAL_MIN <= rc < 1 << 63)

    def _try_type(self, va):
        img = self.img
        if va < 0 or va in self.types:
            return
        h = self.head
        # shape: the header's refcount and ob_type, ob_size 0
        if not self._refcnt_ok(va) or img.integer(va + h) != 0:
            return
        if img.pointer(va + 8)[0] not in ('null', 'ext', 'addr'):
            return
        self.candidates['PyTypeObject'] += 1
        try:
            self.types[va] = self._parse_type(va)
        except Reject as e:
            self._reject('PyTypeObject', e.args[0])

    def _parse_type(self, va):
        img = self.img
        t = {'va': va, 'fields': {}, 'subs': {}, 'tables': {}}
        last = len(TYPE_FIELDS)
        if self.version is not None and self.version < (3, 8):
            last -= 1           # no tp_vectorcall
        for i, (field, kind) in enumerate(TYPE_FIELDS[:last]):
            fva = va + self.head + 8 * i
            if kind == 'int':
                lim = {'tp_basicsize': (0, 1 << 24),
                       'tp_itemsize': (0, 1 << 16),
                       'ob_size': (0, 0)}.get(field, (None, None))
                v = check_int(img, fva, field, *lim)
                if field == 'tp_flags' and v < 0:
                    raise Reject('tp_flags: out of range')
                t[field] = v
            elif kind == 'str':
                t['name'] = check_str(img, fva, field)
            elif kind == 'doc':
                check_str(img, fva, field, required=False, doc=True)
            elif kind == 'fn':
                p = check_fn(img, fva, field)
                if p[0] == 'addr':
                    t['fields'][field] = p[1]
            elif kind == 'nul':
                if img.pointer(fva)[0] != 'null':
                    raise Reject(f'{field}: not NULL')
            elif kind == 'ptr':
                check_data_ptr(img, fva, field)
            elif kind == 'sub':
                p = check_data_ptr(img, fva, field)
                if p is not None and p[0] == 'addr':
                    t['subs'][field] = p[1]
            elif kind in ('md', 'gs', 'mb'):
                p = check_data_ptr(img, fva, field)
                if p is not None and p[0] == 'addr':
                    t['tables'][field] = p[1]
        return t

    def _try_moduledef(self, va):
        img = self.img
        h = self.head
        if va < 0 or va in self.moduledefs:
            return
        if not self._refcnt_ok(va) or img.pointer(va + 8)[0] != 'null':
            return
        self.candidates['PyModuleDef'] += 1
        try:
            for off, f in ((h, 'm_init'), (h + 8, 'm_index'),
                           (h + 16, 'm_copy')):
                if img.pointer(va + off)[0] != 'null':
                    raise Reject(f'{f}: not NULL')
            name = check_str(img, va + h + 24, 'm_name')
            check_str(img, va + h + 32, 'm_doc', required=False, doc=True)
            check_int(img, va + h + 40, 'm_size', -1, 1 << 31)
            meth = check_data_ptr(img, va + h + 48, 'm_methods')
            slots = check_data_ptr(img, va + h + 56, 'm_slots')
            fns = {}
            for off, f in ((64, 'm_traverse'), (72, 'm_clear'),
                           (80, 'm_free')):
                p = check_fn(img, va + h + off, f)
                if p[0] == 'addr':
                    fns[f] = p[1]
            self.moduledefs[va] = {
                'va': va, 'name': name, 'fields': fns,
                'm_methods': meth[1] if meth and meth[0] == 'addr' else None,
                'm_slots': slots[1] if slots and slots[0] == 'addr' else None}
        except Reject as e:
            self._reject('PyModuleDef', e.args[0])

    def _try_spec(self, va):
        img = self.img
        p = img.pointer(va + 24)
        if p[0] != 'addr' or not img.in_data(p[1]):
            return
        if va + 8 in img.relocs or va + 16 in img.relocs or img.u32(va + 20):
            return      # basicsize/itemsize/flags and flags' padding
        self.candidates['PyType_Spec'] += 1
        try:
            name = check_str(img, va, 'name')
            basic = img.u32(va + 8)
            item = img.u32(va + 12)
            if basic is None or basic >= 1 << 24 or item >= 1 << 16:
                raise Reject('basicsize/itemsize: out of range')
            slots = parse_slots(img, p[1], SLOT_IDS, None, SLOT_DATA)
            self.specs[va] = {'va': va, 'name': name, 'slots': slots,
                              'slots_va': p[1]}
        except Reject as e:
            self._reject('PyType_Spec', e.args[0])

    # -- tables and rows ---------------------------------------------------

    def _table(self, kind, va, owner, owner_kind, parse, size, via):
        """An owned table: walk it from its start to the terminator."""
        try:
            recs = walk_table(self.img, va, parse, size)
        except Reject as e:
            self._reject(kind + ' table', f'{via}: {e.args[0]}')
            return None
        tab = {'kind': kind, 'va': va, 'records': recs, 'owner': owner,
               'owner_kind': owner_kind, 'via': via, 'terminated': True}
        self.tables.append(tab)
        return tab

    def _assemble(self):
        img = self.img
        owned_md, owned_gs = set(), set()

        def take(tab, seen):
            if tab:
                seen.update(r['va'] for r in tab['records'])

        for m in self.moduledefs.values():
            if m['m_methods']:
                take(self._table('PyMethodDef', m['m_methods'], m['name'],
                                 'module', parse_methoddef, 32,
                                 'PyModuleDef.m_methods'), owned_md)
            if m['m_slots']:
                try:
                    m['slots'] = parse_slots(img, m['m_slots'],
                                             MOD_SLOT_IDS, MOD_SLOT_FUNCS)
                except Reject as e:
                    self._reject('PyModuleDef_Slot', e.args[0])
        for t in self.types.values():
            for field, parse, size, seen in (
                    ('tp_methods', parse_methoddef, 32, owned_md),
                    ('tp_getset', parse_getsetdef, 40, owned_gs)):
                if field in t['tables']:
                    take(self._table(
                        'PyMethodDef' if size == 32 else 'PyGetSetDef',
                        t['tables'][field], t['name'], 'type', parse, size,
                        'PyTypeObject.' + field), seen)
        for s in self.specs.values():
            for name, kind, v in s['slots']:
                if kind in ('md', 'gs') and v and v[0] == 'addr':
                    take(self._table(
                        'PyMethodDef' if kind == 'md' else 'PyGetSetDef',
                        v[1], s['name'], 'type',
                        parse_methoddef if kind == 'md' else parse_getsetdef,
                        32 if kind == 'md' else 40,
                        'PyType_Slot.Py_' + name),
                        owned_md if kind == 'md' else owned_gs)
        self._cffi_runs()
        self._runs('PyMethodDef', self.methoddefs, owned_md, 32)
        self._runs('PyGetSetDef', self.getsetdefs, owned_gs, 40)

    def _cffi_runs(self):
        """cffi's `_cffi_globals` has no terminator (its count lives in
        `_cffi_type_context`) but is sorted by name, which cffi's
        `lib.__getattr__` bisects: a run is accepted when its names are in
        strictly increasing byte order. Constants and variables sit in the
        same array between the functions, so a run is the functions
        between two non-function entries."""
        free = sorted(self.cffi)
        i = 0
        while i < len(free):
            run = [free[i]]
            while i + 1 < len(free) and free[i + 1] == run[-1] + 32:
                i += 1
                run.append(free[i])
            i += 1
            names = [self.cffi[va]['name'].encode() for va in run]
            if any(a >= b for a, b in zip(names, names[1:])):
                self._reject('cffi global table', 'names not sorted')
                continue
            self.tables.append({'kind': 'cffi global', 'va': run[0],
                                'records': [dict(self.cffi[va], va=va)
                                            for va in run],
                                'owner': None, 'owner_kind': 'cffi-lib',
                                'via': self.img.object_at(run[0]) or 'shape',
                                'terminated': False})

    def _runs(self, kind, valid, owned, size):
        """Valid records no owner reached, grouped into runs of adjacent
        records: a run ending in a terminator is an (unowned) table; a
        PyMethodDef run without one is accepted only record by record
        under the strict rule (Cython's `__pyx_mdef_*` singletons)."""
        img = self.img
        free = sorted(va for va in valid if va not in owned)
        i = 0
        while i < len(free):
            start = free[i]
            run = [start]
            while i + 1 < len(free) and free[i + 1] == run[-1] + size:
                i += 1
                run.append(free[i])
            i += 1
            end = run[-1] + size
            recs = [dict(valid[va], va=va) for va in run]
            if img.pointer(end)[0] == 'null' and is_zero(img, end, size) \
                    or end in owned:
                # Terminated by a NULL record -- or running into an owned
                # table, which holds the terminator further on.
                self.tables.append({'kind': kind, 'va': start,
                                    'records': recs, 'owner': None,
                                    'owner_kind': None,
                                    'via': img.object_at(start) or 'shape',
                                    'terminated': True})
                continue
            if kind != 'PyMethodDef':
                self._reject(kind + ' table', 'unterminated run')
                continue
            ok = []
            for r in recs:
                try:
                    parse_methoddef(img, r['va'], strict=True)
                    ok.append(r)
                except Reject as e:
                    self._reject('PyMethodDef standalone', e.args[0])
            if ok:
                self.tables.append({'kind': kind, 'va': start,
                                    'records': ok, 'owner': None,
                                    'owner_kind': None, 'via': 'shape',
                                    'terminated': False})

    # -- output --------------------------------------------------------------

    def module_name(self):
        """The dotted module name: m_name, qualified by the package prefix
        that the module's own types carry in their tp_name."""
        stem = os.path.basename(self.path).split('.')[0]
        names = [m['name'] for m in self.moduledefs.values()]
        if stem in names or not names:
            # the module the file is imported as: PyInit_<file stem>
            inits = [n[len('PyInit_'):] for n in self.img.pyinit_symbols()]
            names = [stem] if stem in inits or stem in names else inits[:1]
        if not names:
            return None
        base = names[0]
        for t in list(self.types.values()) + list(self.specs.values()):
            parts = t['name'].split('.')
            if len(parts) >= 2 and parts[-2] == base:
                return '.'.join(parts[:-1])
        return base

    def symbol(self, va, library_rel):
        name = self.img.function_at(va)
        if name:
            return name
        delta = utils.GHIDRA_DEFAULT_IMAGE_BASE \
            if (self.img.min_load_vaddr() or 0) == 0 else 0
        return utils.bincg_fun_node_name(va, library_rel, delta)

    def rows(self, library_rel):
        img = self.img
        modname = self.module_name()
        type_names = {t['name'] for t in self.types.values()} | \
            {s['name'] for s in self.specs.values()}
        out = []

        def add(pyname, owner, kind, va, table=None, binding=None):
            out.append({'python_name': pyname, 'owner': owner, 'kind': kind,
                        'vaddr': '0x%x' % va,
                        'symbol': self.symbol(va, library_rel),
                        'file': library_rel, 'table': table,
                        'binding': binding})

        stem = os.path.basename(self.path).split('.')[0]
        for name in img.pyinit_symbols():
            s = next(x for x in img.symbols if x.name == name and x.defined)
            # PyO3 exports one PyInit_ per #[pymodule], submodules included;
            # only the file's own is what `import` runs
            own = name == 'PyInit_' + stem
            mod = modname if own and modname else name[len('PyInit_'):]
            add(f'{mod}.___IMPORT___', mod, 'module-init', s.value)
        for m in self.moduledefs.values():
            for f, va in m['fields'].items():
                add(modname or m['name'], modname or m['name'],
                    'slot:' + f, va, '0x%x' % m['va'])
            for sname, kind, v in m.get('slots', []):
                if kind == 'fn' and v[0] == 'addr':
                    add(modname or m['name'], modname or m['name'],
                        'slot:' + sname, v[1], '0x%x' % m['va'])
        for t in self.types.values():
            for field, va in t['fields'].items():
                add(t['name'], t['name'], 'slot:' + field, va,
                    '0x%x' % t['va'])
            for sub, sva in t['subs'].items():
                fields = SUB_FIELDS[sub]
                if sub == 'tp_as_async' and self.version is not None \
                        and self.version < (3, 10):
                    fields = fields[:3]
                try:
                    got = [(f, check_fn(img, sva + 8 * i, f))
                           for i, f in enumerate(fields)]
                except Reject as e:
                    self._reject('slot sub-struct', f'{sub}: {e.args[0]}')
                    continue
                for f, p in got:
                    if p[0] == 'addr':
                        add(t['name'], t['name'], 'slot:' + f, p[1],
                            '0x%x' % sva)
        for s in self.specs.values():
            for sname, kind, v in s['slots']:
                if kind == 'fn' and v[0] == 'addr':
                    add(s['name'], s['name'], 'slot:' + sname, v[1],
                        '0x%x' % s['slots_va'])
        for va, r in sorted(self.pyo3.items()):
            owner, okind = pyo3_owner(img.function_at(r['meth']))
            kind = r['kind']
            if okind == 'module' and kind == 'method':
                kind = 'module-function'
            add(f"{owner}.{r['name']}" if owner else r['name'], owner, kind,
                r['meth'], '0x%x' % va, binding='pyo3')
        for va, slots in sorted(self.pyo3_items.items()):
            owner = None
            for sname, kind, v in slots:
                if kind == 'fn' and v[0] == 'addr':
                    owner = owner or pyo3_owner(img.function_at(v[1]))[0]
            for sname, kind, v in slots:
                if kind == 'fn' and v[0] == 'addr':
                    add(owner, owner, 'slot:' + sname, v[1], '0x%x' % va,
                        binding='pyo3')
        for tab in self.tables:
            owner, okind = tab['owner'], tab['owner_kind']
            if okind == 'module':
                owner = modname or owner
            if owner is None and okind is None:
                owner, okind = self._owner_from_symbol(tab, type_names,
                                                       modname)
            for r in tab['records']:
                if tab['kind'] == 'cffi global':
                    lib = f'{modname}.lib' if modname else 'lib'
                    add(f"{lib}.{r['name']}", lib, 'cffi-function',
                        r['meth'], '0x%x' % tab['va'], binding='cffi')
                    continue
                if tab['kind'] == 'PyMethodDef':
                    rowner, rkind = owner, okind
                    if rowner is None:
                        rowner, rkind = self._cython_owner(
                            r, type_names, modname)
                    kind = 'module-function' if rkind == 'module' \
                        else 'method'
                    add(f"{rowner}.{r['name']}" if rowner else r['name'],
                        rowner, kind, r['meth'], '0x%x' % tab['va'])
                else:
                    for k, f in (('getset-get', 'get'), ('getset-set', 'set')):
                        if r[f]:
                            add(f"{owner}.{r['name']}" if owner
                                else r['name'], owner, k, r[f],
                                '0x%x' % tab['va'])
        # one row per (python name, kind, function)
        seen, uniq = set(), []
        for r in out:
            key = (r['python_name'], r['kind'], r['vaddr'])
            if key not in seen:
                seen.add(key)
                uniq.append(r)
        return uniq

    def _owner_from_symbol(self, tab, type_names, modname):
        """Cython names its tables `__pyx_methods_<mangled type>` and
        `__pyx_getsets_<mangled type>`, and the module's `__pyx_methods`."""
        sym = self.img.object_at(tab['va']) or ''
        if sym == '__pyx_methods' and modname:
            return modname, 'module'
        for prefix in ('__pyx_methods_', '__pyx_getsets_'):
            if sym.startswith(prefix):
                path = cython_unmangle(sym[len(prefix):], None)
                if path:
                    dotted = '.'.join(path)
                    return dotted, ('type' if dotted in type_names
                                    or len(path) > 1 else 'module')
        return None, None

    def _cython_owner(self, rec, type_names, modname):
        """A Cython `__pyx_mdef_<path>_<n><name>` record (or the
        `__pyx_pw_` wrapper it points at) names its owner."""
        for sym in (self.img.object_at(rec['va']),
                    self.img.function_at(rec['meth'])):
            if not sym:
                continue
            for prefix in ('__pyx_mdef_', '__pyx_pw_'):
                if sym.startswith(prefix):
                    path = cython_unmangle(sym[len(prefix):], rec['name'])
                    if path:
                        dotted = '.'.join(path)
                        if dotted in type_names:
                            return dotted, 'type'
                        if modname and dotted == modname:
                            return dotted, 'module'
                        return dotted, 'type' if modname and \
                            dotted.startswith(modname + '.') else 'module'
        return None, None

    def summary(self, library_rel):
        tabs = []
        for t in self.tables:
            tabs.append({'kind': t['kind'], 'vaddr': '0x%x' % t['va'],
                         'section': self.img.section_of(t['va']),
                         'symbol': self.img.object_at(t['va']),
                         'owner': t['owner'], 'via': t['via'],
                         'terminated': t['terminated'],
                         'records': len(t['records'])})
        for t in self.types.values():
            tabs.append({'kind': 'PyTypeObject', 'vaddr': '0x%x' % t['va'],
                         'section': self.img.section_of(t['va']),
                         'symbol': self.img.object_at(t['va']),
                         'owner': t['name'], 'via': 'shape',
                         'slots': sorted(t['fields'])})
        for s in self.specs.values():
            tabs.append({'kind': 'PyType_Spec', 'vaddr': '0x%x' % s['va'],
                         'section': self.img.section_of(s['va']),
                         'symbol': self.img.object_at(s['va']),
                         'owner': s['name'], 'via': 'shape',
                         'slots': [n for n, _k, _v in s['slots']]})
        if self.pyo3:
            tabs.append({'kind': 'PyO3 items', 'vaddr': None,
                         'section': None, 'symbol': None, 'owner': None,
                         'via': 'shape', 'records': len(self.pyo3)})
        for va, slots in self.pyo3_items.items():
            tabs.append({'kind': 'PyO3 PyClassItems', 'vaddr': '0x%x' % va,
                         'section': self.img.section_of(va),
                         'symbol': self.img.object_at(va), 'owner': None,
                         'via': 'shape', 'slots': [n for n, _k, _v in slots]})
        for m in self.moduledefs.values():
            tabs.append({'kind': 'PyModuleDef', 'vaddr': '0x%x' % m['va'],
                         'section': self.img.section_of(m['va']),
                         'symbol': self.img.object_at(m['va']),
                         'owner': m['name'], 'via': 'shape',
                         'multi_phase': bool(m['m_slots'])})
        return tabs


_CY_COMPONENT = re.compile(r'(\d+)')


def cython_unmangle(mangled, ml_name):
    """`4yaml_5_yaml_7CParser_11peek_token`, ml_name `peek_token` ->
    ['yaml', '_yaml', 'CParser'].

    Cython writes each qualified-name component as `<len><text>_` and
    ends with `<counter><name>`; the split point is ambiguous only when a
    component could also be read as the counter, so every split whose
    tail is exactly `<digits><ml_name>` (or, with no ml_name, the end of
    the string) is tried, left to right."""
    def components(s):
        out, i = [], 0
        while i < len(s):
            m = _CY_COMPONENT.match(s, i)
            if not m:
                return None
            n = int(m.group(1))
            j = m.end()
            if n == 0 or j + n > len(s):
                return None
            out.append(s[j:j + n])
            i = j + n
            if i < len(s):
                if s[i] != '_':
                    return None
                i += 1
        return out

    if ml_name is None:
        # a table name: `<len><text>_` components, then the type's own
        # name unprefixed (`__pyx_methods_4yaml_5_yaml_Mark`)
        for cut in range(len(mangled) - 1, 0, -1):
            if mangled[cut] == '_':
                head = components(mangled[:cut])
                if head:
                    return head + [mangled[cut + 1:]]
        return components(mangled)
    tail = re.compile(r'(?:^|_)(\d+)' + re.escape(ml_name) + '$')
    m = tail.search(mangled)
    if not m:
        return None
    head = mangled[:m.start()]
    return components(head) if head else None


# ---------------------------------------------------------------------------
# The bridges file
# ---------------------------------------------------------------------------

def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def scan_file(path, root=None, pkg_uuid=None):
    """Scan one extension module -> the static bridges dict."""
    rel = os.path.relpath(path, root) if root else os.path.basename(path)
    library = os.path.join(pkg_uuid, rel) if pkg_uuid else rel
    sc = Scan(path).run()
    rows = sc.rows(rel)
    for r in rows:
        r['file'] = library
    bridges, seen = [], set()
    for r in rows:
        key = (r['python_name'], r['symbol'], r['kind'])
        if key in seen:
            continue
        seen.add(key)
        bridges.append({'pyname': r['python_name'], 'cfunc': r['symbol'],
                        'library': library, 'kind': r['kind']})
    rejected = {k: dict(v) for k, v in sc.rejected.items()}
    n_rej = sum(sum(v.values()) for v in rejected.values())
    log.info(f'{rel}: {len(sc.tables)} tables, {len(sc.types)} types, '
             f'{len(sc.specs)} type specs, {len(sc.moduledefs)} module defs; '
             f'{len(bridges)} bridges; {n_rej} candidates rejected')
    for kind, reasons in sorted(sc.rejected.items()):
        log.info(f'  rejected {kind}: ' + '; '.join(
            f'{n} {reason}' for reason, n in reasons.most_common()))
    return {
        'library': library,
        'abi': {'python': '.'.join(map(str, sc.version)) if sc.version
                else None, 'limited_api': sc.limited,
                'object_header': sc.head},
        'relocated': sc.img.relocated,
        'has_symtab': sc.img.has_symtab,
        'module': sc.module_name(),
        'count': len(bridges),
        'bridges': bridges,
        'rows': rows,
        'tables': sc.summary(library),
        'candidates': dict(sc.candidates),
        'rejected': rejected,
        'sha': sha256(path),
    }


def scan(paths, root=None, pkg_uuid=None):
    """Several modules -> one bridges-file-shaped dict."""
    out = {'count': 0, 'bridges': [], 'lib_shas': {}, 'tables': {},
           'rows': [], 'rejected': {}, 'modules': [], 'failed': {}}
    for p in paths:
        try:
            r = scan_file(p, root, pkg_uuid)
        except Exception as e:
            # one file's failure (not an ELF, unreadable, or a shape the
            # reader has not met) is that file's; the others are scanned
            rel = os.path.relpath(p, root) if root else os.path.basename(p)
            lib = os.path.join(pkg_uuid, rel) if pkg_uuid else rel
            log.warning(f'{p}: not scanned: {e!r}')
            out['failed'][lib] = repr(e)
            continue
        lib = r['library']
        out['bridges'] += r['bridges']
        out['rows'] += r['rows']
        out['lib_shas'][lib] = r['sha']
        out['tables'][lib] = r['tables']
        out['rejected'][lib] = r['rejected']
        out['modules'].append({k: r[k] for k in (
            'library', 'module', 'abi', 'relocated', 'has_symtab',
            'candidates', 'count')})
    out['count'] = len(out['bridges'])
    return out


#: Static kinds reached as an attribute of an object: what the resolver's
#: `<M>**.z` may match (the walk's rule is chain_attrs). A slot is named
#: after its type and a module-level function is resolved by identity, so
#: neither has an attribute.
_ATTR_KINDS = ('method', 'getset-get', 'getset-set', 'cffi-function')


def canon_pyname(pyname, owner, static_module, import_name):
    """`pyname` as the walk spells it: under the module's import name.

    The static scan knows a module as its m_name (`_portaudio`) or, for a
    type with no module in its tp_name, not at all (`CRLIterator`); the
    walk knows it as it is imported (`pyaudio._portaudio`). A type whose
    tp_name names another module (`numpy.object_`, defined in
    `_multiarray_umath`) is already qualified and stays as it is."""
    if not import_name or pyname == import_name \
            or pyname.startswith(import_name + '.'):
        return pyname
    if static_module and (pyname == static_module
                          or pyname.startswith(static_module + '.')):
        return import_name + pyname[len(static_module):]
    if owner and '.' in owner:
        return pyname
    return import_name + '.' + pyname


def owner_as_walk(owner, binding, walk_owners):
    """The static owner spelled as the walk and the resolver spell owners:
    `type_name(cls)`, i.e. `__module__.__qualname__`.

    A dotted tp_name is that already. An undotted C tp_name is a type
    whose `__module__` is `builtins`. A PyO3 type's module is set when
    the type is built (`#[pyclass(module = ...)]`), which the image does
    not hold: the walk's spelling of the same type, when it has one, else
    no owner (an owner the resolver cannot match is worse than none)."""
    if not owner or '.' in owner:
        return owner
    same = {o for o in walk_owners if o.rsplit('.', 1)[-1] == owner}
    if len(same) == 1:
        return same.pop()
    if binding == 'pyo3':
        return None
    return 'builtins.' + owner


def union(walk, static, import_names=None):
    """Add the static scan's rows to the walk's result, in place.

    `walk` is a bridges file as `analyze_separate_so` writes it, `static`
    the dict `scan` returns for the same files, `import_names` maps a
    library (as both name it, `<pkg>___<ver>/<rel>`) to the name the walk
    imported it under. One row per (library, function): a function the
    walk reached keeps the walk's row, with the attribute and owner the
    static scan read for it in `static_attrs`/`static_owners` (read only
    by a run that asks for the scan); a function only the static scan
    found becomes a row marked `static`, named under the module's import
    name.
    `module-init` rows are not added: the walk writes its own
    `___IMPORT___` row and the resolver reads `PyInit_` from the ELF.
    Returns the summary also stored under `walk['static']`."""
    import_names = import_names or {}
    by_key = {(b['library'], b['cfunc']): b for b in walk['bridges']}
    walk_owners = defaultdict(set)
    for b in walk['bridges']:
        walk_owners[b['library']].update(b.get('owners') or ())
    static_mod = {m['library']: m.get('module')
                  for m in static.get('modules', [])}
    # The walk's sha of a library is the one its FUN_ names and symbols
    # belong to. A file the scan read with another sha is another build:
    # its rows are not this table's.
    walk_shas = walk.setdefault('lib_shas', {})
    other_binary = sorted(lib for lib, sha in static.get('lib_shas', {}).items()
                          if walk_shas.get(lib, sha) != sha)
    if other_binary:
        log.warning(f"static scan read {len(other_binary)} file(s) that "
                    f"differ from the ones the walk read; their rows are "
                    f"not added: {other_binary}")
    for lib, sha in static.get('lib_shas', {}).items():
        walk_shas.setdefault(lib, sha)
    added = agreed = 0
    libs_added = set()
    for r in static.get('rows', []):
        if r['kind'] == 'module-init' or r['file'] in other_binary:
            continue
        lib, sym, kind = r['file'], r['symbol'], r['kind']
        attr = None
        if kind in _ATTR_KINDS and '.' in (r.get('python_name') or ''):
            attr = r['python_name'].rsplit('.', 1)[1]
        owner = r.get('owner')
        if owner in (None, static_mod.get(lib), import_names.get(lib)):
            owner = None
        owner = owner_as_walk(owner, r.get('binding'), walk_owners[lib])
        row = by_key.get((lib, sym))
        if row is None:
            if r.get('python_name'):
                pyname = canon_pyname(r['python_name'], r.get('owner'),
                                      static_mod.get(lib),
                                      import_names.get(lib))
            else:
                # a slot whose owner the scan could not read (a PyO3
                # intrinsic-items trampoline, say): the module's
                pyname = import_names.get(lib) or static_mod.get(lib) \
                    or os.path.basename(lib).split('.')[0]
            row = {'pyname': pyname, 'cfunc': sym, 'library': lib,
                   'attrs': [], 'owners': [], 'kinds': [], 'static': True}
            by_key[(lib, sym)] = row
            walk['bridges'].append(row)
            added += 1
            libs_added.add(lib)
        else:
            agreed += 1
        if row.get('static'):
            # the scan's own row: its facts are the row's
            for key, val in (('attrs', attr), ('owners', owner),
                             ('kinds', kind)):
                if val:
                    row[key] = sorted(set(row.get(key, [])) | {val})
        else:
            # the walk's row: what the scan adds is kept apart, so a run
            # without --static-scan reads the walk's facts alone
            for key, val in (('static_attrs', attr),
                             ('static_owners', owner)):
                if val and val not in row.get(key[7:], ()):
                    row[key] = sorted(set(row.get(key, [])) | {val})
    walk['jump_libs'] = sorted(set(walk.get('jump_libs', [])) | libs_added)
    walk['count'] = len(walk['bridges'])
    failed = static.get('failed', {})
    walk['static'] = {'added': added, 'agreed': agreed,
                      # a scan that could not read every file is redone
                      # next time (BridgeDetector.add_static_scan)
                      'complete': not failed,
                      'failed': failed, 'other_binary': other_binary,
                      'modules': static.get('modules', []),
                      'rejected': static.get('rejected', {})}
    return walk['static']


def find_modules(path):
    """`path` itself, or the extension modules (files exporting PyInit_*)
    under a directory."""
    if os.path.isfile(path):
        return [path]
    found, seen = [], set()
    # followlinks: a run's analysis tree is a symlink farm (only the
    # directories along a substituted binary's path are real), as
    # analyze_separate_so.locate_somodules walks it
    for d, dirs, files in os.walk(path, followlinks=True):
        real = os.path.realpath(d)
        if real in seen:
            dirs[:] = []
            continue
        seen.add(real)
        for f in files:
            full = os.path.join(d, f)
            if '.so' in f:
                e = elfmod.read_or_none(full)
                if e is not None and e.exports_pyinit():
                    found.append(full)
    return sorted(found)


def add_arguments(p):
    """The scan's arguments, on its own parser or `pyxray static-bridges`."""
    p.add_argument('paths', nargs='+',
                   help='extension modules, or directories to search for '
                        'files exporting PyInit_*')
    p.add_argument('-o', '--output', help='output JSON (default: stdout)')
    p.add_argument('--root', help='library paths are relative to this '
                                  '(default: the file name)')
    p.add_argument('-u', '--pkg-uuid',
                   help='<name>___<version> prefix for library paths, as '
                        'the module walk writes them')
    return p


def build_parser():
    p = argparse.ArgumentParser(
        prog='python3 -m pyxray.static_bridges',
        description='Bridges read from the binary, without loading it')
    add_arguments(p)
    p.add_argument('--log', default='info')
    return p


def run(args):
    paths = []
    for p in args.paths:
        paths += find_modules(p)
    out = scan(paths, root=args.root, pkg_uuid=args.pkg_uuid)
    text = json.dumps(out, indent=2)
    if args.output:
        with open(args.output, 'w') as f:
            f.write(text)
        log.info(f'{out["count"]} static bridges -> {args.output}')
    else:
        sys.stdout.write(text + '\n')
    return out


def main(argv=None):
    args = build_parser().parse_args(argv)
    utils.setup_logging(args.log)
    run(args)


if __name__ == '__main__':
    main()
