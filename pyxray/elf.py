"""A pure-Python ELF reader: DT_NEEDED and the dynamic symbol table.

Why this exists. `PackageInstaller.elf_needed` / `elf_exports` /
`elf_undefined` used to shell out to `readelf -d` and `nm -D` and return
`None` when binutils was absent. An analysis image built `FROM` a deployment
image is exactly where binutils is absent -- a deployment image ships an
interpreter and its wheels, not a toolchain -- and every caller read that
`None` as "no linkage, no symbols":

    LinkGraph.needed() -> None -> [] -> empty link order -> every imported
    symbol unresolved -> zero cross-library edges

which is what a deployment scan's stock mode produced for all sixteen of its
native packages (pillow: 0 edges and 8536 unresolved symbols, against 908
edges in the `--syms-from-source` image, whose build toolchain happened to
include binutils). Nothing warned, because `None` is also what a genuinely unreadable
file returns.

The reader below removes the dependency instead of detecting it. It parses
ELF32/ELF64, little- and big-endian, and works from **program headers**
(PT_DYNAMIC) so a file whose section headers were stripped -- which `nm -D`
itself cannot read -- still yields its linkage and symbols. Section headers
are used when present, because `.dynsym`'s section header bounds the symbol
table exactly and `sh_flags` reproduces `nm`'s type letter exactly.

Symbol names are returned **bare** (`memcpy`, not `memcpy@@GLIBC_2.14`):
that is what `.dynsym` holds, and every consumer already strips the version
(`native_link.LinkGraph._bare`, `installer.debug_build_acceptable`).
Each symbol keeps the `nm` type letter it would have been printed with, so
`elf_exports(code_only=True)` keeps meaning "text, weak text, ifunc"
(`PackageInstaller.CODE_SYMBOL_KINDS`).
"""

import mmap
import os
import struct
from collections import namedtuple

# e_ident
ELFMAG = b'\x7fELF'
ELFCLASS32, ELFCLASS64 = 1, 2
ELFDATA2LSB, ELFDATA2MSB = 1, 2

# p_type
PT_LOAD, PT_DYNAMIC = 1, 2

# sh_type
SHT_PROGBITS, SHT_SYMTAB, SHT_STRTAB = 1, 2, 3
SHT_NOBITS, SHT_DYNAMIC, SHT_DYNSYM = 8, 6, 11

# sh_flags
SHF_WRITE, SHF_ALLOC, SHF_EXECINSTR = 0x1, 0x2, 0x4

# d_tag
DT_NULL, DT_NEEDED, DT_HASH, DT_STRTAB, DT_SYMTAB = 0, 1, 4, 5, 6
DT_STRSZ, DT_SYMENT, DT_SONAME = 10, 11, 14
DT_GNU_HASH = 0x6ffffef5

# st_shndx
SHN_UNDEF, SHN_ABS, SHN_COMMON, SHN_XINDEX = 0, 0xfff1, 0xfff2, 0xffff

# st_info
STB_LOCAL, STB_GLOBAL, STB_WEAK, STB_GNU_UNIQUE = 0, 1, 2, 10
STT_OBJECT, STT_FUNC, STT_SECTION, STT_FILE, STT_GNU_IFUNC = 1, 2, 3, 4, 10


class ElfError(Exception):
    """This file is not an ELF this reader can parse."""


#: One symbol. `kind` is the letter `nm` would print for it
#: ('T', 'W', 'i', 'D', 'B', 'R', 'V', 'U', 'w', 'v', 'A', ...); `value`,
#: `size` and `stype` (STT_*) are the raw fields, which naming an address
#: needs and nothing else does.
Symbol = namedtuple('Symbol', 'name kind defined value size stype',
                    defaults=(0, 0, 0))

#: nm letters of a defined symbol in an executable section.
CODE_KINDS = frozenset('tTWi')


def _u(data, fmt, off):
    try:
        return struct.unpack_from(fmt, data, off)[0]
    except struct.error as exc:
        raise ElfError(f'truncated ELF structure at offset {off}: {exc}')


class ElfFile:
    """The parsed dynamic facts of one ELF file.

    `data` is the whole file as `bytes` or an mmap. Everything is read in the
    constructor and the image is then released, so an instance is a snapshot
    that costs its symbol names -- not the 30 MB library they came from.
    """

    def __init__(self, data, path=None, symtab=False):
        self.path = path
        self._d = data
        if len(data) < 64 or data[:4] != ELFMAG:
            raise ElfError(f'{path}: not an ELF file')
        cls, enc = data[4], data[5]
        if cls not in (ELFCLASS32, ELFCLASS64):
            raise ElfError(f'{path}: unknown ELF class {cls}')
        if enc not in (ELFDATA2LSB, ELFDATA2MSB):
            raise ElfError(f'{path}: unknown ELF data encoding {enc}')
        self.is64 = cls == ELFCLASS64
        self.end = '<' if enc == ELFDATA2LSB else '>'
        self._addr = self.end + ('Q' if self.is64 else 'I')
        self._word = self.end + 'I'
        self._half = self.end + 'H'

        self._read_header()
        self._read_phdrs()
        self._read_shdrs()
        self.needed = []
        self.soname = None
        self.symbols = []
        self._dyn = []
        self._read_dynamic()
        self._read_dynsym()
        # `.symtab` (static functions included) only when asked: it is what
        # naming an address needs, and it can be far larger than .dynsym.
        self.static_symbols = []
        self.has_symtab = False
        if symtab:
            self._read_symtab()
        # Everything wanted has been extracted; do not hold the file image
        # (an instance is cached, and a vendored library is tens of MB).
        self._d = b''
        self._dyn = []

    # ------------------------------------------------------------------
    # Headers
    # ------------------------------------------------------------------

    def _read_header(self):
        d = self._d
        if self.is64:
            self.e_phoff = _u(d, self._addr, 32)
            self.e_shoff = _u(d, self._addr, 40)
            off = 52
        else:
            self.e_phoff = _u(d, self._addr, 28)
            self.e_shoff = _u(d, self._addr, 32)
            off = 40
        self.e_phentsize = _u(d, self._half, off + 2)
        self.e_phnum = _u(d, self._half, off + 4)
        self.e_shentsize = _u(d, self._half, off + 6)
        self.e_shnum = _u(d, self._half, off + 8)
        self.e_shstrndx = _u(d, self._half, off + 10)

    def _read_phdrs(self):
        """PT_LOAD (for vaddr -> file offset) and PT_DYNAMIC."""
        self.phdrs = []
        if not (self.e_phoff and self.e_phnum and self.e_phentsize):
            return
        d = self._d
        for i in range(self.e_phnum):
            base = self.e_phoff + i * self.e_phentsize
            if base + self.e_phentsize > len(d):
                break
            p_type = _u(d, self._word, base)
            if self.is64:
                p_flags = _u(d, self._word, base + 4)
                p_offset = _u(d, self._addr, base + 8)
                p_vaddr = _u(d, self._addr, base + 16)
                p_filesz = _u(d, self._addr, base + 32)
                p_memsz = _u(d, self._addr, base + 40)
            else:
                p_offset = _u(d, self._addr, base + 4)
                p_vaddr = _u(d, self._addr, base + 8)
                p_filesz = _u(d, self._addr, base + 16)
                p_memsz = _u(d, self._addr, base + 20)
                p_flags = _u(d, self._word, base + 24)
            self.phdrs.append({'type': p_type, 'flags': p_flags,
                               'offset': p_offset, 'vaddr': p_vaddr,
                               'filesz': p_filesz, 'memsz': p_memsz})

    def _read_shdrs(self):
        """Section headers, when the file still has them (`strip` keeps them;
        only an explicitly stripped-of-sections file lacks them)."""
        self.shdrs = []
        if not (self.e_shoff and self.e_shentsize):
            return
        d = self._d
        count = self.e_shnum
        if count == 0:
            # SHN_UNDEF's sh_size holds the real count (>= 0xff00 sections)
            if self.e_shoff + self.e_shentsize > len(d):
                return
            count = self._shdr_at(self.e_shoff)['size']
            if not count:
                return
        if self.e_shoff + count * self.e_shentsize > len(d):
            return
        for i in range(count):
            self.shdrs.append(self._shdr_at(self.e_shoff + i * self.e_shentsize))

    def _shdr_at(self, base):
        d = self._d
        if self.is64:
            return {'name': _u(d, self._word, base), 'type': _u(d, self._word, base + 4),
                    'flags': _u(d, self._addr, base + 8), 'addr': _u(d, self._addr, base + 16),
                    'offset': _u(d, self._addr, base + 24), 'size': _u(d, self._addr, base + 32),
                    'link': _u(d, self._word, base + 40), 'entsize': _u(d, self._addr, base + 56)}
        return {'name': _u(d, self._word, base), 'type': _u(d, self._word, base + 4),
                'flags': _u(d, self._addr, base + 8), 'addr': _u(d, self._addr, base + 12),
                'offset': _u(d, self._addr, base + 16), 'size': _u(d, self._addr, base + 20),
                'link': _u(d, self._word, base + 24), 'entsize': _u(d, self._addr, base + 36)}

    # ------------------------------------------------------------------
    # Addresses
    # ------------------------------------------------------------------

    def vaddr_to_offset(self, vaddr):
        """File offset of a virtual address, via PT_LOAD, or None."""
        for ph in self.phdrs:
            if ph['type'] != PT_LOAD:
                continue
            if ph['vaddr'] <= vaddr < ph['vaddr'] + ph['filesz']:
                return ph['offset'] + (vaddr - ph['vaddr'])
        # A file with no program headers (a relocatable object) addresses
        # its sections directly.
        for sh in self.shdrs:
            if sh['addr'] and sh['addr'] <= vaddr < sh['addr'] + sh['size'] \
                    and sh['type'] != SHT_NOBITS:
                return sh['offset'] + (vaddr - sh['addr'])
        return None

    def min_load_vaddr(self):
        """Lowest p_vaddr among PT_LOAD segments, or None (utils.py's
        `elf_min_load_vaddr`, which Ghidra's rebasing needs)."""
        vaddrs = [ph['vaddr'] for ph in self.phdrs if ph['type'] == PT_LOAD]
        return min(vaddrs) if vaddrs else None

    # ------------------------------------------------------------------
    # .dynamic
    # ------------------------------------------------------------------

    def _dynamic_span(self):
        """(offset, size) of the dynamic array: PT_DYNAMIC first, because it
        is there even when section headers are not."""
        for ph in self.phdrs:
            if ph['type'] == PT_DYNAMIC and ph['filesz']:
                return ph['offset'], ph['filesz']
        for sh in self.shdrs:
            if sh['type'] == SHT_DYNAMIC and sh['size']:
                return sh['offset'], sh['size']
        return None, 0

    def _read_dynamic(self):
        off, size = self._dynamic_span()
        if off is None:
            return
        d = self._d
        step = 16 if self.is64 else 8
        end = min(off + size, len(d))
        tags = []
        while off + step <= end:
            tag = _u(d, self._addr, off)
            # d_tag is signed in the ABI; it is read unsigned here because the
            # GNU extension tags (DT_GNU_HASH ...) are exactly the unsigned
            # values compared against.
            val = _u(d, self._addr, off + step // 2)
            if tag == DT_NULL:
                break
            tags.append((tag, val))
            off += step
        self._dyn = tags

        strtab_off, strsz = self._dynstr_span()
        for tag, val in tags:
            if tag in (DT_NEEDED, DT_SONAME) and strtab_off is not None:
                name = self._cstr(strtab_off + val, strtab_off + strsz)
                if name is None:
                    continue
                if tag == DT_NEEDED:
                    self.needed.append(name)
                else:
                    self.soname = name

    def _dyn_val(self, tag):
        for t, v in self._dyn:
            if t == tag:
                return v
        return None

    def _dynstr_span(self):
        """(file offset, size) of `.dynstr`."""
        for sh in self.shdrs:
            if sh['type'] == SHT_STRTAB and sh['size'] and self._is_dynstr(sh):
                return sh['offset'], sh['size']
        addr = self._dyn_val(DT_STRTAB)
        if addr is None:
            return None, 0
        off = self.vaddr_to_offset(addr)
        if off is None:
            return None, 0
        size = self._dyn_val(DT_STRSZ) or (len(self._d) - off)
        return off, size

    def _is_dynstr(self, sh):
        """The string table DT_STRTAB points at (matched by address, so the
        section's name is not needed and `.shstrtab`/`.strtab` cannot be
        mistaken for it)."""
        addr = self._dyn_val(DT_STRTAB)
        if addr is not None:
            return sh['addr'] == addr
        # No PT_DYNAMIC at all (a relocatable object): fall back to the
        # section `.dynsym`'s sh_link.
        for other in self.shdrs:
            if other['type'] == SHT_DYNSYM:
                return self.shdrs.index(sh) == other['link']
        return False

    def _cstr(self, off, end=None):
        d = self._d
        if off < 0 or off >= len(d):
            return None
        stop = d.find(b'\0', off, end if end is not None else len(d))
        if stop < 0:
            return None
        try:
            return d[off:stop].decode('utf-8', 'surrogateescape')
        except UnicodeDecodeError:          # pragma: no cover - surrogates
            return None

    # ------------------------------------------------------------------
    # .dynsym
    # ------------------------------------------------------------------

    def _dynsym_span(self):
        """(file offset, symbol count, entry size) of `.dynsym`.

        The section header gives the exact count. Without it the count comes
        from the hash table the object must carry for the loader to find a
        symbol at all: DT_HASH's `nchain` is the count outright, and
        DT_GNU_HASH's chain array ends at the highest symbol index.
        """
        syment = self._dyn_val(DT_SYMENT) or (24 if self.is64 else 16)
        for sh in self.shdrs:
            if sh['type'] == SHT_DYNSYM and sh['size']:
                ent = sh['entsize'] or syment
                return sh['offset'], sh['size'] // ent, ent
        addr = self._dyn_val(DT_SYMTAB)
        if addr is None:
            return None, 0, syment
        off = self.vaddr_to_offset(addr)
        if off is None:
            return None, 0, syment
        count = self._symcount_from_hash()
        if count is None:
            # Last resort: .dynstr conventionally follows .dynsym.
            str_off, _ = self._dynstr_span()
            limit = str_off if str_off and str_off > off else len(self._d)
            count = max(0, (limit - off) // syment)
        return off, count, syment

    def _symcount_from_hash(self):
        addr = self._dyn_val(DT_HASH)
        if addr is not None:
            off = self.vaddr_to_offset(addr)
            if off is not None and off + 8 <= len(self._d):
                return _u(self._d, self._word, off + 4)     # nchain
        addr = self._dyn_val(DT_GNU_HASH)
        if addr is None:
            return None
        off = self.vaddr_to_offset(addr)
        if off is None or off + 16 > len(self._d):
            return None
        d = self._d
        nbuckets = _u(d, self._word, off)
        symoffset = _u(d, self._word, off + 4)
        bloom_size = _u(d, self._word, off + 8)
        if not nbuckets:
            return symoffset
        bloom_word = 8 if self.is64 else 4
        buckets_off = off + 16 + bloom_size * bloom_word
        if buckets_off + nbuckets * 4 > len(d):
            return None
        last = 0
        for i in range(nbuckets):
            b = _u(d, self._word, buckets_off + i * 4)
            if b > last:
                last = b
        if last < symoffset:
            return symoffset
        chain_off = buckets_off + nbuckets * 4
        idx = last - symoffset
        while chain_off + idx * 4 + 4 <= len(d):
            if _u(d, self._word, chain_off + idx * 4) & 1:
                return last + 1
            last += 1
            idx += 1
        return None

    def _read_dynsym(self):
        off, count, ent = self._dynsym_span()
        if off is None or not count:
            return
        str_off, str_size = self._dynstr_span()
        d = self._d
        for i in range(1, count):           # index 0 is the null symbol
            base = off + i * ent
            if base + ent > len(d):
                break
            sym = self._symbol_at(base, str_off, str_size)
            if sym is not None:
                self.symbols.append(sym)

    def _symbol_at(self, base, str_off, str_size):
        """The symbol table entry at file offset `base`, or None."""
        d = self._d
        st_name = _u(d, self._word, base)
        if self.is64:
            st_info = d[base + 4]
            st_shndx = _u(d, self._half, base + 6)
            st_value = _u(d, self._addr, base + 8)
            st_size = _u(d, self._addr, base + 16)
        else:
            st_value = _u(d, self._addr, base + 4)
            st_size = _u(d, self._word, base + 8)
            st_info = d[base + 12]
            st_shndx = _u(d, self._half, base + 14)
        if not st_name:
            return None
        name = None
        if str_off is not None:
            name = self._cstr(str_off + st_name, str_off + str_size)
        if not name:
            return None
        # .dynsym holds bare names; the version lives in .gnu.version.
        name = name.split('@', 1)[0]
        kind = self._symclass(st_info, st_shndx, st_value)
        return Symbol(name, kind, st_shndx != SHN_UNDEF, st_value, st_size,
                      st_info & 0xf)

    def _read_symtab(self):
        """`.symtab`, through its section header (a file without section
        headers has none to read)."""
        d = self._d
        for sh in self.shdrs:
            if sh['type'] != SHT_SYMTAB or not sh['size']:
                continue
            if not sh['link'] < len(self.shdrs):
                continue
            strsh = self.shdrs[sh['link']]
            ent = sh['entsize'] or (24 if self.is64 else 16)
            self.has_symtab = True
            for i in range(1, sh['size'] // ent):
                base = sh['offset'] + i * ent
                if base + ent > len(d):
                    break
                sym = self._symbol_at(base, strsh['offset'], strsh['size'])
                if sym is not None:
                    self.static_symbols.append(sym)

    def _symclass(self, st_info, st_shndx, st_value):
        """The letter `nm` prints for this symbol (bfd_decode_symclass)."""
        bind, stype = st_info >> 4, st_info & 0xf
        if st_shndx == SHN_COMMON:
            return 'C'
        if st_shndx == SHN_UNDEF:
            if bind == STB_WEAK:
                return 'v' if stype == STT_OBJECT else 'w'
            return 'U'
        if stype == STT_GNU_IFUNC:
            return 'i'
        if bind == STB_WEAK:
            return 'V' if stype == STT_OBJECT else 'W'
        if bind == STB_GNU_UNIQUE:
            return 'u'
        c = 'a' if st_shndx == SHN_ABS else self._section_class(st_shndx, st_value)
        return c.upper() if bind == STB_GLOBAL else c

    def _section_class(self, st_shndx, st_value):
        """`nm`'s section letter: t(ext), d(ata), r(odata), b(ss), n(on-load)."""
        if st_shndx < len(self.shdrs) and st_shndx not in (SHN_UNDEF, SHN_XINDEX):
            sh = self.shdrs[st_shndx]
            if sh['flags'] & SHF_EXECINSTR:
                return 't'
            if sh['type'] == SHT_NOBITS:
                return 'b'
            if sh['flags'] & SHF_ALLOC:
                return 'd' if sh['flags'] & SHF_WRITE else 'r'
            return 'n'
        # No section headers: the segment the symbol's address falls in says
        # the same thing one step coarser (.rodata and a read-only .data.rel.ro
        # are one segment, which only matters for the R/D letter, never for
        # CODE_SYMBOL_KINDS).
        for ph in self.phdrs:
            if ph['type'] != PT_LOAD:
                continue
            if not (ph['vaddr'] <= st_value < ph['vaddr'] + ph['memsz']):
                continue
            if ph['flags'] & 0x1:                       # PF_X
                return 't'
            if st_value >= ph['vaddr'] + ph['filesz']:  # past the file image
                return 'b'
            return 'd' if ph['flags'] & 0x2 else 'r'    # PF_W
        return 'n'

    # ------------------------------------------------------------------
    # What the callers ask for
    # ------------------------------------------------------------------

    def defined(self, kinds=None):
        """Defined dynamic symbols, in symbol-table order, deduplicated.

        Names are bare, so a symbol with two versions (`memcpy@GLIBC_2.2.5`
        and `memcpy@@GLIBC_2.14`) appears once.
        """
        return self._names(s for s in self.symbols
                           if s.defined and (kinds is None or s.kind in kinds))

    def undefined(self):
        """Undefined dynamic symbols: the calls that leave this library."""
        return self._names(s for s in self.symbols if not s.defined)

    @staticmethod
    def _names(syms):
        out, seen = [], set()
        for s in syms:
            if s.name not in seen:
                seen.add(s.name)
                out.append(s.name)
        return out

    def exports_pyinit(self):
        """True when the file exports a CPython module init function."""
        return any(s.defined and s.name.startswith('PyInit_')
                   for s in self.symbols)

    def pyinit_symbols(self):
        """The `PyInit_*` functions the file exports, in table order."""
        return [n for n in self.defined()
                if n.startswith('PyInit_')]

    def function_at(self, vaddr):
        """The symbol gdb's `info symbol` prints for a function starting at
        `vaddr`, or None.

        Only a symbol that *starts* at the address names it: `info symbol`
        answers `sym + off` for any other address, which no bridge ever
        accepted (the address is then named the way Ghidra names it). Like
        gdb, the dynamic table is consulted only when the file has no
        `.symtab` (needs `read_symbols`), and among several names for one
        address a sized symbol wins, then the greatest name in byte order
        (gdb sorts its minimal symbols by address, then name, and takes the
        last).
        """
        index = getattr(self, '_by_value', None)
        if index is None:
            index = {}
            table = self.static_symbols if self.has_symtab else self.symbols
            for s in table:
                if not s.defined or s.kind not in CODE_KINDS \
                        or s.stype in (STT_SECTION, STT_FILE):
                    continue
                key = (s.size > 0, s.name.encode('utf-8', 'surrogateescape'))
                best = index.get(s.value)
                if best is None or key > best[0]:
                    index[s.value] = (key, s.name)
            self._by_value = index
        best = index.get(vaddr)
        return best[1] if best else None


# ---------------------------------------------------------------------------
# Reading files, with a small cache
# ---------------------------------------------------------------------------

_CACHE = {}
_CACHE_MAX = 256


def read(path):
    """Parse `path`, raising ElfError / OSError. Cached by (path, mtime, size)
    because every caller asks for a different fact about the same file.

    The file is mmapped and the mapping dropped once parsed, so a 30 MB
    vendored library costs its symbol names and nothing else.
    """
    st = os.stat(path)
    key = (os.path.abspath(path), st.st_mtime_ns, st.st_size)
    hit = _CACHE.get(key)
    if hit is not None:
        return hit
    if st.st_size < 64:
        raise ElfError(f'{path}: too small to be an ELF')
    with open(path, 'rb') as f:
        with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as data:
            elf = ElfFile(data, path=path)
    if len(_CACHE) >= _CACHE_MAX:
        _CACHE.clear()
    _CACHE[key] = elf
    return elf


_SYMS_CACHE = {}
_SYMS_CACHE_MAX = 32


def read_symbols(path):
    """`read()` plus `.symtab`, for naming addresses (`function_at`). Kept
    in a smaller cache of its own: a debug build's .symtab is large."""
    st = os.stat(path)
    key = (os.path.abspath(path), st.st_mtime_ns, st.st_size)
    hit = _SYMS_CACHE.get(key)
    if hit is not None:
        return hit
    if st.st_size < 64:
        raise ElfError(f'{path}: too small to be an ELF')
    with open(path, 'rb') as f:
        with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as data:
            elf = ElfFile(data, path=path, symtab=True)
    if len(_SYMS_CACHE) >= _SYMS_CACHE_MAX:
        _SYMS_CACHE.clear()
    _SYMS_CACHE[key] = elf
    return elf


def read_or_none(path):
    """`read()` but None for anything that is not a parseable ELF."""
    try:
        return read(path)
    except (ElfError, OSError, ValueError, struct.error):
        return None
