"""Cross-library native call resolution: the binary's link graph, not a name.

A binary call graph ends at its own library's edge. A call to a symbol the
library does not define is a node with no outgoing edges -- the PLT stub Ghidra
named after the undefined symbol (`png_read_info` in `cv2/cv2.abi3.so`) -- so a
graph that keeps every library in its own namespace stops there. The dynamic
linker does not stop: it resolves that symbol in the objects the binary links,
breadth-first over DT_NEEDED.

This module models that link graph and nothing else. Given a package's
libraries (and the system libraries whose call graphs the cache holds) it
answers *which library defines the symbol this one imports*. It never resolves
a symbol through a library the binary does not link, which a global lookup over
every analysed package would happily do -- that is the difference between "cv2
calls into the FFmpeg it ships" and "some library somewhere exports this name".

Two facts about a deployed environment make the soname comparison less literal
than it sounds:

  * auditwheel renames a vendored library -- `libpng16.so.16` is shipped as
    `opencv_python.libs/libpng16-1bde1c40.so.16.43.0` -- and rewrites the
    referring binary's DT_NEEDED to match. Under `--syms-from-source` the
    analysed file is a debug build linking the *unrenamed* soname, while the
    deployed file links the renamed one. Sonames are therefore compared by
    `PackageInstaller.lib_stem`, the same stem comparison
    `debug_build_acceptable` uses to decide those two linkages are one linkage.
  * `ldd` resolves a system soname to its realpath, so the closure holds
    `libGL.so.1.7.0` where the binary asks for `libGL.so.1`. Same remedy.

A library's own linkage is read from the **deployed** file first and the
analysed file second (under `--syms-from-source` the debug build supplies
symbol *names*; the deployment's linkage is what actually loads). Symbols come from the analysed file, because that is the file whose call
graph the nodes come from.

Whatever cannot be resolved is recorded rather than guessed:
`unresolved_sonames` (a DT_NEEDED entry with no library and no cached call
graph -- typically a system library Ghidra never ran on) and
`unresolved_symbols` (an imported symbol no linked library exports).
"""

import os
import logging
from collections import defaultdict, deque

from pyxray.installer import PackageInstaller

log = logging.getLogger(__name__)

PACKAGE = 'package'
SYSTEM = 'system'


class LinkGraph:
    """DT_NEEDED graph over a set of shared libraries, with symbol resolution.

    `needed_fn`, `exports_fn` and `undefined_fn` read an ELF file; they are
    injectable so a test can describe a synthetic library without an ELF, and
    so a library whose file this process cannot read falls back to what its
    call graph says (`set_cg_symbols`).
    """

    def __init__(self, needed_fn=None, exports_fn=None, undefined_fn=None):
        self._needed_fn = (needed_fn if needed_fn is not None
                           else PackageInstaller.elf_needed)
        self._exports_fn = (exports_fn if exports_fn is not None
                            else PackageInstaller.elf_exports)
        self._undefined_fn = (undefined_fn if undefined_fn is not None
                              else PackageInstaller.elf_undefined)
        self.libs = {}
        self.unresolved_sonames = defaultdict(set)
        self.unresolved_symbols = defaultdict(set)
        self._index = None
        self._link_order = {}

    # ------------------------------------------------------------------
    # Registration
    # ------------------------------------------------------------------

    def add_library(self, key, path=None, deployed_path=None, kind=PACKAGE,
                    needed=None, exports=None, imports=None):
        """Register one library under the name its graph nodes use.

        `key` is the library as the call graph names it: the path relative to
        the analysis tree for a package library, the file's basename for a
        system one. `path` is the file that was analysed, `deployed_path` its
        deployed counterpart when a debug build stood in for it.
        """
        self.libs[key] = {
            'kind': kind,
            'path': path,
            'deployed': deployed_path,
            'needed': list(needed) if needed is not None else None,
            'exports': set(exports) if exports is not None else None,
            'imports': set(imports) if imports is not None else None,
            'cg_defined': None,
            'cg_undefined': None,
        }
        self._index = None
        self._link_order.clear()

    def set_cg_symbols(self, key, defined, undefined):
        """Symbol sets read off the library's call graph, used only when nm
        cannot read the file (absent here, or no nm at all): a node with
        outgoing edges is a definition, one without is a call the graph does
        not explain. This is the rule the Unifier uses for every symbol
        (`is_impl`); here it is the fallback, because the dynamic symbol table
        distinguishes an undefined import from a local leaf function and node
        degree does not."""
        lib = self.libs.get(key)
        if lib is None:
            return
        lib['cg_defined'] = set(defined)
        lib['cg_undefined'] = set(undefined)

    # ------------------------------------------------------------------
    # ELF facts, read once per library
    # ------------------------------------------------------------------

    @staticmethod
    def _bare(symbols):
        """Symbol names without their version suffix (`png_read_info@PNG16_0`
        is the node Ghidra calls `png_read_info`)."""
        return {s.split('@', 1)[0] for s in symbols}

    def needed(self, key):
        """DT_NEEDED of this library: the deployed file's linkage first, then
        anything only the analysed file links."""
        lib = self.libs[key]
        if lib['needed'] is None:
            names = []
            for path in (lib['deployed'], lib['path']):
                if not path or not os.path.exists(path):
                    continue
                for soname in self._needed_fn(path) or ():
                    if soname not in names:
                        names.append(soname)
            lib['needed'] = names
        return lib['needed']

    def exports(self, key):
        """Defined dynamic symbols of the analysed file."""
        lib = self.libs[key]
        if lib['exports'] is None:
            syms = None
            if lib['path'] and os.path.exists(lib['path']):
                syms = self._exports_fn(lib['path'])
            if syms is None:
                syms = lib['cg_defined'] or set()
            lib['exports'] = self._bare(syms)
        return lib['exports']

    def imports(self, key):
        """Undefined dynamic symbols of the analysed file: the calls whose
        target lives in another library."""
        lib = self.libs[key]
        if lib['imports'] is None:
            syms = None
            if lib['path'] and os.path.exists(lib['path']):
                syms = self._undefined_fn(lib['path'])
            if syms is None:
                syms = lib['cg_undefined'] or set()
            lib['imports'] = self._bare(syms)
        return lib['imports']

    # ------------------------------------------------------------------
    # Resolution
    # ------------------------------------------------------------------

    def _build_index(self):
        by_base, by_stem = defaultdict(list), defaultdict(list)
        # A package library always wins over a system one of the same name:
        # that is what the RPATH auditwheel writes ($ORIGIN/../<pkg>.libs)
        # does at load time.
        for kind in (PACKAGE, SYSTEM):
            for key, lib in sorted(self.libs.items()):
                if lib['kind'] != kind:
                    continue
                base = os.path.basename(key)
                by_base[base].append(key)
                by_stem[PackageInstaller.lib_stem(base)].append(key)
        self._index = (by_base, by_stem)

    def resolve_soname(self, soname):
        """The registered library a DT_NEEDED entry names, or None."""
        if self._index is None:
            self._build_index()
        by_base, by_stem = self._index
        base = os.path.basename(soname)
        for cands in (by_base.get(base), by_stem.get(PackageInstaller.lib_stem(base))):
            if cands:
                return cands[0]
        return None

    def link_order(self, key):
        """The libraries this one resolves symbols in, breadth-first over
        DT_NEEDED -- the order the loader builds its search scope in."""
        if key in self._link_order:
            return self._link_order[key]
        order, seen = [], {key}
        queue = deque(self.needed(key))
        queued = set(queue)
        while queue:
            soname = queue.popleft()
            target = self.resolve_soname(soname)
            if target is None:
                self.unresolved_sonames[key].add(soname)
                continue
            if target in seen:
                continue
            seen.add(target)
            order.append(target)
            for nxt in self.needed(target):
                if nxt not in queued:
                    queued.add(nxt)
                    queue.append(nxt)
        self._link_order[key] = order
        return order

    def provider(self, key, symbol):
        """The library that defines `symbol` for `key`, or None (recorded)."""
        for cand in self.link_order(key):
            if symbol in self.exports(cand):
                return cand
        self.unresolved_symbols[key].add(symbol)
        return None

    def imported_here(self, key, names):
        """The names of `names` (a library's call graph nodes) that are really
        imports of that library, not functions it defines."""
        return sorted(self.imports(key) & set(names))

    def unresolved_summary(self, limit=8):
        sonames = sorted({s for v in self.unresolved_sonames.values() for s in v})
        symbols = sum(len(v) for v in self.unresolved_symbols.values())
        return {
            'unresolved_soname_count': len(sonames),
            'unresolved_sonames': sonames[:limit],
            'unresolved_symbol_count': symbols,
        }
