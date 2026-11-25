"""The pure-Python ELF reader: linkage and dynamic symbols without binutils.

`elf_needed` / `elf_exports` / `elf_undefined` used to shell out to
`readelf`/`nm` and return `None` when binutils was missing -- which is the
normal state of an analysis image built `FROM` a deployment image. `None` then
read as "links nothing, exports nothing" all the way into `LinkGraph`, so the
stock-mode deployment scan reported zero cross-library edges for all sixteen
of its native packages and said nothing about why. These tests pin the reader that
replaced the shell-out, the `nm` type letters it has to reproduce, and the
promise that no readable ELF ever answers `None` again.

Fixtures are built here rather than checked in: an ELF is a handful of
structs, and a builder can produce the ELF32/ELF64, little/big-endian and
no-section-header variants a checked-in .so cannot.
"""

import logging
import os
import shutil
import struct
import subprocess

import pytest

from pyxray import elf
from pyxray.installer import PackageInstaller


# ---------------------------------------------------------------------------
# A synthetic ELF
# ---------------------------------------------------------------------------

# st_info binding/type
_B = {'local': 0, 'global': 1, 'weak': 2}
_T = {'notype': 0, 'object': 1, 'func': 2, 'ifunc': 10}

# where each symbol lives in the fixture
TEXT_ADDR, DATA_ADDR = 0x1000, 0x2000
DATA_FILESZ, DATA_MEMSZ = 0x10, 0x20      # anything past FILESZ is .bss

SYMS = [
    # (name, section, binding, type, expected nm letter)
    ('real_function', 'text', 'global', 'func', 'T'),
    ('PyInit_mod', 'global', 'global', 'func', 'T'),
    ('weak_function', 'text', 'weak', 'func', 'W'),
    ('ifunc_function', 'text', 'global', 'ifunc', 'i'),
    ('local_function', 'text', 'local', 'func', 't'),
    ('some_data', 'data', 'global', 'object', 'D'),
    ('bss_data', 'bss', 'global', 'object', 'B'),
    ('weak_object', 'data', 'weak', 'object', 'V'),
    ('versioned@@V1', 'text', 'global', 'func', 'T'),
    ('undef_function', 'undef', 'global', 'func', 'U'),
    ('undef_weak_function', 'undef', 'weak', 'func', 'w'),
    ('undef_weak_object', 'undef', 'weak', 'object', 'v'),
]
SYMS = [(n, ('text' if s == 'global' else s), b, t, k) for n, s, b, t, k in SYMS]


def build_elf(path, needed=(), soname=None, symbols=SYMS, bits=64,
              little=True, sections=True, hash_kind='sysv', static=None):
    """A small but real ELF: two PT_LOADs, PT_DYNAMIC, .dynstr/.dynsym.

    `sections=False` drops the section header table, which is the case
    `nm -D` cannot read at all and the reader must survive through
    PT_DYNAMIC and the hash table alone. A symbol tuple may carry a sixth
    and seventh element, its value and size (default: the section's fixed
    address, size 0). `static` (same tuples) adds a `.symtab`.
    """
    end = '<' if little else '>'
    is64 = bits == 64
    A = end + ('Q' if is64 else 'I')       # address-sized
    W, H = end + 'I', end + 'H'
    ehsize, phentsize, shentsize = (64, 56, 64) if is64 else (52, 32, 40)
    symsize, dynsize = (24, 16) if is64 else (16, 8)

    # --- .dynstr -----------------------------------------------------------
    strtab = bytearray(b'\0')
    stroff = {}

    def s_(name):
        if name not in stroff:
            stroff[name] = len(strtab)
            strtab.extend(name.encode() + b'\0')
        return stroff[name]

    for n in needed:
        s_(n)
    if soname:
        s_(soname)
    for name, *_ in list(symbols) + list(static or ()):
        s_(name)

    # --- .dynsym -----------------------------------------------------------
    # section indices used below (only meaningful when sections=True)
    SH_TEXT, SH_DATA, SH_BSS = 1, 2, 3
    shndx = {'text': SH_TEXT, 'data': SH_DATA, 'bss': SH_BSS, 'undef': 0}
    value = {'text': TEXT_ADDR + 0x40, 'data': DATA_ADDR,
             'bss': DATA_ADDR + DATA_FILESZ, 'undef': 0}
    def symtab_bytes(syms):
        out = bytearray(symsize)            # index 0: the null symbol
        for name, sec, bind, typ, _kind, *vs in syms:
            v = vs[0] if vs else value[sec]
            size = vs[1] if len(vs) > 1 else 0
            e = bytearray(symsize)
            info = (_B[bind] << 4) | _T[typ]
            struct.pack_into(W, e, 0, s_(name))
            if is64:
                e[4] = info
                struct.pack_into(H, e, 6, shndx[sec])
                struct.pack_into(A, e, 8, v)
                struct.pack_into(A, e, 16, size)
            else:
                struct.pack_into(A, e, 4, v)
                struct.pack_into(W, e, 8, size)
                e[12] = info
                struct.pack_into(H, e, 14, shndx[sec])
            out.extend(e)
        return out

    dynsym = symtab_bytes(symbols)
    nsyms = len(dynsym) // symsize

    # --- hash table --------------------------------------------------------
    if hash_kind == 'sysv':
        hashtab = struct.pack(W, 1) + struct.pack(W, nsyms) + struct.pack(W, 0)
        hashtab += struct.pack(W, 0) * nsyms
    else:                                   # gnu
        symoffset = 1
        hashtab = b''.join(struct.pack(W, v) for v in (1, symoffset, 1, 0))
        hashtab += struct.pack(A, 0)        # one bloom word
        hashtab += struct.pack(W, symoffset)
        chain = [0] * (nsyms - symoffset)
        chain[-1] = 1                       # end-of-chain marker
        hashtab += b''.join(struct.pack(W, v) for v in chain)

    # --- layout: everything but .data lives in the first PT_LOAD -----------
    off = ehsize + 3 * phentsize
    str_off, off = off, off + len(strtab)
    off = (off + 7) & ~7
    sym_off, off = off, off + len(dynsym)
    hash_off, off = off, off + len(hashtab)
    off = (off + 7) & ~7
    dyn_off = off

    dyn = [(elf.DT_NEEDED, s_(n)) for n in needed]
    if soname:
        dyn.append((elf.DT_SONAME, s_(soname)))
    dyn += [(elf.DT_STRTAB, str_off), (elf.DT_STRSZ, len(strtab)),
            (elf.DT_SYMTAB, sym_off), (elf.DT_SYMENT, symsize),
            (elf.DT_HASH if hash_kind == 'sysv' else elf.DT_GNU_HASH, hash_off),
            (elf.DT_NULL, 0)]
    dynamic = b''.join(struct.pack(A, t) + struct.pack(A, v) for t, v in dyn)
    off = dyn_off + len(dynamic)

    text_off = TEXT_ADDR                    # vaddr == file offset throughout
    blob = bytearray(b'\0' * (TEXT_ADDR - off)) if off < TEXT_ADDR else bytearray()
    text = b'\xc3' * 0x80
    seg1_filesz = TEXT_ADDR + len(text)
    pad = b'\0' * (DATA_ADDR - seg1_filesz)
    data = b'\0' * DATA_FILESZ

    shstr = bytearray(b'\0')
    shoff = {}

    def sh_(name):
        if name not in shoff:
            shoff[name] = len(shstr)
            shstr.extend(name.encode() + b'\0')
        return shoff[name]

    body = (bytes(strtab).ljust(sym_off - str_off, b'\0') + bytes(dynsym)
            + hashtab).ljust(dyn_off - str_off, b'\0') + dynamic
    image = bytearray()
    image += b'\0' * (ehsize + 3 * phentsize)
    image += body
    image += bytes(blob)
    image += text
    image += pad
    image += data
    assert len(image) == DATA_ADDR + DATA_FILESZ

    shdr_off = 0
    if sections:
        names = ['', '.text', '.data', '.bss', '.dynsym', '.dynstr', '.dynamic',
                 '.shstrtab', '.symtab']
        for n in names[1:]:
            sh_(n)
        shstr_off = len(image)
        image += bytes(shstr)
        image += b'\0' * ((8 - len(image) % 8) % 8)
        static_tab = symtab_bytes(static) if static is not None else b''
        static_off = len(image)
        image += static_tab
        image += b'\0' * ((8 - len(image) % 8) % 8)
        shdr_off = len(image)
        # (name, type, flags, addr, offset, size, link, entsize)
        SHF_W, SHF_A, SHF_X = elf.SHF_WRITE, elf.SHF_ALLOC, elf.SHF_EXECINSTR
        table = [
            ('', 0, 0, 0, 0, 0, 0, 0),
            ('.text', elf.SHT_PROGBITS, SHF_A | SHF_X, TEXT_ADDR, text_off,
             len(text), 0, 0),
            ('.data', elf.SHT_PROGBITS, SHF_A | SHF_W, DATA_ADDR, DATA_ADDR,
             DATA_FILESZ, 0, 0),
            ('.bss', elf.SHT_NOBITS, SHF_A | SHF_W, DATA_ADDR + DATA_FILESZ,
             DATA_ADDR + DATA_FILESZ, DATA_MEMSZ - DATA_FILESZ, 0, 0),
            ('.dynsym', elf.SHT_DYNSYM, SHF_A, sym_off, sym_off, len(dynsym),
             5, symsize),
            ('.dynstr', elf.SHT_STRTAB, SHF_A, str_off, str_off, len(strtab),
             0, 0),
            ('.dynamic', elf.SHT_DYNAMIC, SHF_A | SHF_W, dyn_off, dyn_off,
             len(dynamic), 5, 2 * (symsize // 3 if is64 else 4)),
            ('.shstrtab', elf.SHT_STRTAB, 0, 0, shstr_off, len(shstr), 0, 0),
        ]
        if static is not None:              # linked to .dynstr (index 5)
            table.append(('.symtab', elf.SHT_SYMTAB, 0, 0, static_off,
                          len(static_tab), 5, symsize))
        for name, typ, flags, addr, offset, size, link, entsize in table:
            e = bytearray(shentsize)
            struct.pack_into(W, e, 0, sh_(name) if name else 0)
            struct.pack_into(W, e, 4, typ)
            if is64:
                struct.pack_into(A, e, 8, flags)
                struct.pack_into(A, e, 16, addr)
                struct.pack_into(A, e, 24, offset)
                struct.pack_into(A, e, 32, size)
                struct.pack_into(W, e, 40, link)
                struct.pack_into(A, e, 56, entsize)
            else:
                struct.pack_into(A, e, 8, flags)
                struct.pack_into(A, e, 12, addr)
                struct.pack_into(A, e, 16, offset)
                struct.pack_into(A, e, 20, size)
                struct.pack_into(W, e, 24, link)
                struct.pack_into(A, e, 36, entsize)
            image += e

    # --- headers -----------------------------------------------------------
    hdr = bytearray(ehsize)
    hdr[0:4] = elf.ELFMAG
    hdr[4] = 2 if is64 else 1
    hdr[5] = 1 if little else 2
    hdr[6] = 1
    struct.pack_into(H, hdr, 16, 3)                  # ET_DYN
    struct.pack_into(H, hdr, 18, 0x3e)
    struct.pack_into(W, hdr, 20, 1)
    o = 32 if is64 else 28
    struct.pack_into(A, hdr, o, ehsize)              # e_phoff
    struct.pack_into(A, hdr, o + (8 if is64 else 4), shdr_off)   # e_shoff
    f = 52 if is64 else 40
    struct.pack_into(H, hdr, f, ehsize)
    struct.pack_into(H, hdr, f + 2, phentsize)
    struct.pack_into(H, hdr, f + 4, 3)               # e_phnum
    struct.pack_into(H, hdr, f + 6, shentsize if sections else 0)
    nsect = 9 if static is not None else 8
    struct.pack_into(H, hdr, f + 8, nsect if sections else 0)
    struct.pack_into(H, hdr, f + 10, 7 if sections else 0)
    image[0:ehsize] = hdr

    phdrs = [
        (elf.PT_LOAD, 5, 0, 0, seg1_filesz, seg1_filesz),
        (elf.PT_LOAD, 6, DATA_ADDR, DATA_ADDR, DATA_FILESZ, DATA_MEMSZ),
        (elf.PT_DYNAMIC, 6, dyn_off, dyn_off, len(dynamic), len(dynamic)),
    ]
    for i, (p_type, p_flags, p_off, p_vaddr, p_filesz, p_memsz) in enumerate(phdrs):
        e = bytearray(phentsize)
        struct.pack_into(W, e, 0, p_type)
        if is64:
            struct.pack_into(W, e, 4, p_flags)
            struct.pack_into(A, e, 8, p_off)
            struct.pack_into(A, e, 16, p_vaddr)
            struct.pack_into(A, e, 32, p_filesz)
            struct.pack_into(A, e, 40, p_memsz)
        else:
            struct.pack_into(A, e, 4, p_off)
            struct.pack_into(A, e, 8, p_vaddr)
            struct.pack_into(A, e, 16, p_filesz)
            struct.pack_into(A, e, 20, p_memsz)
            struct.pack_into(W, e, 24, p_flags)
        image[ehsize + i * phentsize:ehsize + (i + 1) * phentsize] = e

    path = str(path)
    with open(path, 'wb') as fh:
        fh.write(bytes(image))
    return path


# ---------------------------------------------------------------------------
# The parser
# ---------------------------------------------------------------------------

class TestSyntheticElf:
    def test_needed_soname_and_symbols(self, tmp_path):
        p = build_elf(tmp_path / 'lib.so', needed=['libB.so.1', 'libc.so.6'],
                      soname='libA.so.1')
        e = elf.read(p)
        assert e.needed == ['libB.so.1', 'libc.so.6']      # order is the link order
        assert e.soname == 'libA.so.1'
        assert e.undefined() == ['undef_function', 'undef_weak_function',
                                 'undef_weak_object']
        assert 'real_function' in e.defined()
        assert e.exports_pyinit() is True

    def test_nm_type_letters(self, tmp_path):
        """`elf_exports(code_only=True)` keeps meaning T/W/i, so the letters
        have to be the ones nm would print."""
        p = build_elf(tmp_path / 'lib.so')
        got = {s.name: s.kind for s in elf.read(p).symbols}
        for name, _sec, _bind, _typ, kind in SYMS:
            assert got[name.split('@', 1)[0]] == kind, name
        code = elf.read(p).defined(PackageInstaller.CODE_SYMBOL_KINDS)
        assert 'real_function' in code and 'weak_function' in code
        assert 'ifunc_function' in code
        assert 'some_data' not in code and 'weak_object' not in code

    def test_versioned_names_are_bare(self, tmp_path):
        p = build_elf(tmp_path / 'lib.so')
        assert 'versioned' in elf.read(p).defined()
        assert not any('@' in s for s in elf.read(p).defined())

    @pytest.mark.parametrize('bits', [32, 64])
    @pytest.mark.parametrize('little', [True, False])
    @pytest.mark.parametrize('sections', [True, False])
    @pytest.mark.parametrize('hash_kind', ['sysv', 'gnu'])
    def test_every_elf_shape(self, tmp_path, bits, little, sections, hash_kind):
        """ELF32/ELF64, both endiannesses, and -- the case nm -D cannot read
        at all -- a file whose section headers were stripped, where the
        symbol count comes from DT_HASH or DT_GNU_HASH."""
        p = build_elf(tmp_path / f'lib{bits}{little}{sections}{hash_kind}.so',
                      needed=['libB.so.1'], bits=bits, little=little,
                      sections=sections, hash_kind=hash_kind)
        e = elf.read(p)
        assert e.needed == ['libB.so.1']
        assert e.undefined() == ['undef_function', 'undef_weak_function',
                                 'undef_weak_object']
        assert 'real_function' in e.defined()
        code = e.defined(PackageInstaller.CODE_SYMBOL_KINDS)
        assert {'real_function', 'weak_function', 'ifunc_function'} <= set(code)
        # Without section headers a symbol is classified by the segment it
        # falls in, which still separates code from data.
        assert 'some_data' not in code

    def test_not_an_elf(self, tmp_path):
        junk = tmp_path / 'junk'
        junk.write_bytes(b'MZ' + b'\0' * 200)
        with pytest.raises(elf.ElfError):
            elf.read(str(junk))
        assert elf.read_or_none(str(junk)) is None
        assert elf.read_or_none(str(tmp_path / 'nope')) is None

    def test_truncated_elf_does_not_raise_struct_error(self, tmp_path):
        p = build_elf(tmp_path / 'lib.so', needed=['libB.so.1'])
        head = open(p, 'rb').read(200)
        cut = tmp_path / 'cut.so'
        cut.write_bytes(head)
        e = elf.read_or_none(str(cut))      # a struct.error must not escape
        assert e is None or isinstance(e.needed, list)

    def test_cache_follows_the_file(self, tmp_path):
        p = build_elf(tmp_path / 'lib.so', needed=['libB.so.1'])
        assert elf.read(p).needed == ['libB.so.1']
        build_elf(tmp_path / 'lib.so', needed=['libC.so.1'])
        os.utime(p, (12345, 12345))        # coarse mtimes would alias here
        assert elf.read(p).needed == ['libC.so.1']


# ---------------------------------------------------------------------------
# The installer helpers: never None for a readable ELF
# ---------------------------------------------------------------------------

class TestInstallerElfHelpers:
    def test_no_binutils_still_reads_the_file(self, tmp_path, monkeypatch):
        """The regression: an analysis image built FROM a deployment image
        has no readelf and no nm. These three used to return None there, and
        LinkGraph read None as 'links nothing, exports nothing'."""
        monkeypatch.setattr('pyxray.installer.shutil.which', lambda x: None)
        p = build_elf(tmp_path / 'lib.so', needed=['libB.so.1', 'libc.so.6'])
        assert PackageInstaller.elf_needed(p) == ['libB.so.1', 'libc.so.6']
        exports = PackageInstaller.elf_exports(p)
        assert exports and 'real_function' in exports and 'some_data' in exports
        code = PackageInstaller.elf_exports(p, code_only=True)
        assert 'some_data' not in code and 'real_function' in code
        assert PackageInstaller.elf_undefined(p) == [
            'undef_function', 'undef_weak_function', 'undef_weak_object']
        assert PackageInstaller.is_extension_module(p) is True

    def test_unreadable_file_warns_once(self, tmp_path, monkeypatch, caplog):
        monkeypatch.setattr('pyxray.installer.shutil.which', lambda x: None)
        junk = tmp_path / 'junk.so'
        junk.write_bytes(b'not an ELF at all')
        PackageInstaller._warned_unreadable.discard(str(junk))
        with caplog.at_level(logging.WARNING, logger='pyxray.installer'):
            assert PackageInstaller.elf_needed(str(junk)) is None
            assert PackageInstaller.elf_exports(str(junk)) is None
            assert PackageInstaller.elf_undefined(str(junk)) is None
        warnings = [r for r in caplog.records if 'cannot read ELF' in r.message]
        assert len(warnings) == 1

    def test_is_extension_module_without_pyinit(self, tmp_path, monkeypatch):
        monkeypatch.setattr('pyxray.installer.shutil.which', lambda x: None)
        syms = [s for s in SYMS if not s[0].startswith('PyInit_')]
        p = build_elf(tmp_path / 'libfoo.so.1', symbols=syms)
        assert PackageInstaller.is_extension_module(p) is False
        # a file that cannot be read at all still falls back to the ABI tag
        tag = tmp_path / '_x.cpython-311-x86_64-linux-gnu.so'
        tag.write_bytes(b'\x7fELF')
        assert PackageInstaller.is_extension_module(str(tag)) is True


# ---------------------------------------------------------------------------
# Cross-check against binutils, where binutils exists
# ---------------------------------------------------------------------------

def _system_libraries():
    import sysconfig
    cands = []
    for d in ('/lib/x86_64-linux-gnu', '/usr/lib/x86_64-linux-gnu',
              '/lib64', '/usr/lib', '/lib',
              sysconfig.get_config_var('LIBDIR') or ''):
        if not d or not os.path.isdir(d):
            continue
        for entry in sorted(os.listdir(d)):
            if '.so' in entry and os.path.isfile(os.path.join(d, entry)):
                cands.append(os.path.join(d, entry))
        if len(cands) > 40:
            break
    return cands[:40]


def _nm_symbols(path):
    out = subprocess.run(['nm', '-D', path], capture_output=True, text=True)
    defined, undefined = {}, {}
    for line in out.stdout.splitlines():
        parts = line.split()
        if len(parts) == 2:
            kind, name = parts
        elif len(parts) >= 3:
            kind, name = parts[1], parts[2]
        else:
            continue
        if len(kind) != 1:
            continue
        name = name.split('@', 1)[0]
        (undefined if kind in 'Uwv' else defined).setdefault(name, set()).add(kind)
    return defined, undefined


@pytest.mark.skipif(not shutil.which('nm') or not shutil.which('readelf'),
                    reason='binutils not installed in this image')
class TestAgainstBinutils:
    """Where binutils exists, the reader must agree with it symbol for symbol.

    Names are compared bare on both sides: `nm -D` prints
    `memcpy@GLIBC_2.2.5` and `memcpy@@GLIBC_2.14` for the two versions of
    one name that `.dynsym` stores once.
    """

    def test_libraries_on_this_system(self):
        libs = [p for p in _system_libraries() if elf.read_or_none(p)]
        assert libs, 'no readable shared library found to cross-check against'
        checked = 0
        for path in libs:
            e = elf.read(path)
            out = subprocess.run(['readelf', '-d', path],
                                 capture_output=True, text=True).stdout
            import re
            needed = re.findall(r'\(NEEDED\)\s+Shared library: \[([^\]]+)\]', out)
            assert e.needed == needed, path
            nm_def, nm_undef = _nm_symbols(path)
            if not nm_def and not nm_undef:
                continue
            mine_def, mine_undef = {}, {}
            for s in e.symbols:
                (mine_def if s.defined else mine_undef).setdefault(
                    s.name, set()).add(s.kind)
            assert set(mine_def) == set(nm_def), path
            assert set(mine_undef) == set(nm_undef), path
            assert mine_def == nm_def, path        # same nm letters too
            checked += 1
        assert checked, 'nm produced no symbols for any candidate'

    def test_installer_helpers_agree_with_binutils(self):
        path = next((p for p in _system_libraries()
                     if elf.read_or_none(p) and elf.read(p).needed), None)
        if path is None:
            pytest.skip('no linked library found')
        pure = PackageInstaller.elf_needed(path)
        out = subprocess.run(['readelf', '-d', path],
                             capture_output=True, text=True).stdout
        import re
        assert pure == re.findall(
            r'\(NEEDED\)\s+Shared library: \[([^\]]+)\]', out)
