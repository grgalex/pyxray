"""A package's leaf bridges, from its PyCG graph and its bridges: no gdb.

A package's *bridges* are every Python-to-native bridge its extension
modules expose: the module walk (`pyxray bridges`, `object_layout`)
finds them without any call graph, in `data/bridges/<snip>/bridges.json`.
Its *leaf bridges* are the subset its Python call graph reaches, attached to
the names it reaches them by: what the stitcher attaches to the graph. This
module computes them by resolving PyCG's names, and writes the leaf-bridges
shape (`{internal, external: [{pyname, cfunc, library}]}`, libraries relative
to the analysis tree, `internal`/`external` split by the `//` prefix).

PyCG names a package's compiled module as an internal module whose
`sourceFile` is the binary:

- `/M/` (the module; an import is an edge into it): the file's `PyInit_*`
  export, read from the ELF. Nothing is imported.
- `/M/attr`, any other line-less internal name, an external name: the object
  is imported exactly as `try_import` does, its C pointers are read with the
  same ctypes extractors, each pointer is mapped through /proc/self/maps to
  (file, vaddr), and the function is named from the ELF symbol starting at
  that vaddr -- or, when there is none, the way Ghidra names it
  (`ghidra.fun_node_name`), as `address_target` always did.
- `/M/a.b...z` (a method on something `M.a` returned): identity first; when
  the chain imports nothing, the pattern `<M>**.z` against the package's
  bridges in M's file: every row whose attribute is `z` (preferably of type
  `M.a` when `M.a` is a type). One row is a bridge; several are one bridge
  per row, each marked `ambiguous: n`. Only a chain that starts at a native
  callable or a native type (or at nothing importable) is matched: one whose
  `M.a` is a plain Python object (a dict, a str, a Python function or
  class) leaves the extension's objects at its first step, so no row of
  the table is what it calls.
- `//dlopen:L//...S`: the file `L` resolves to (the module's `sourceFile`,
  else `dynamicLoads`) and its exported symbol `S`.

Every name that yields nothing is listed under `unresolved` with the reason.
The candidate-driven path (`find_candidates` + `analyze_candidates`, gdb)
computes the same shape and stays behind `xlcg --bridges-from leaf-bridges`.
"""

import argparse
import importlib.util
import json
import logging
import os
import sys
import types

from pyxray import analyze_candidates as ac
from pyxray import elf
from pyxray import utils
from pyxray import ghidra
from pyxray.object_layout import chain_attrs, type_name

log = logging.getLogger(__name__)

# Why a name produced no bridge.
NO_OBJECT = 'no object'
NO_POINTER = 'object without native pointer'
OUTSIDE_TREE = 'hop outside the tree'
TOOLCHAIN = 'toolchain'
LIB_NOT_IN_TREE = 'library not in tree'
NOT_EXPORTED = 'symbol not exported'
NO_PYINIT = 'no PyInit export'
NO_WALK_ROW = 'no walk row'
BUILTIN = 'builtin'
PYTHON_CHAIN = 'chain through a Python object'

def _strip_call(name):
    return name[:-2] if name.endswith('()') else name


def _has_lines(metadata):
    """The find_candidates predicate, inverted: a Python `def` has lines."""
    return not (metadata.get('first') is None and metadata.get('last') is None
                or metadata == {})


def _is_binary(path):
    return bool(path) and not path.endswith('.py') \
        and elf.read_or_none(path) is not None


# ---------------------------------------------------------------------------
# Naming an address
# ---------------------------------------------------------------------------

def lib_index(sysdir):
    """realpath -> tree-relative path for every shared object in `sysdir`
    (the index both bridge paths keep, see Analyzer.lib_index)."""
    index = {}
    for dirpath, _dirs, files in os.walk(sysdir, followlinks=True):
        for fn in files:
            if not (fn.endswith('.so') or '.so.' in fn):
                continue
            full = os.path.join(dirpath, fn)
            index.setdefault(os.path.realpath(full),
                             os.path.relpath(full, sysdir))
    return index


def name_address(addr, maps, index, sysdir, toolchain=None):
    """(library, cfunc) for a runtime address, or (None, reason, path).

    The library is tree-relative. The function is the ELF symbol that starts
    at the address (what gdb's `info symbol` printed), else Ghidra's
    `FUN_<addr>_<lib>` label. `toolchain(path)` decides the toolchain rule.
    """
    resolved = maps.resolve(addr)
    if resolved is None:
        return None, OUTSIDE_TREE, None
    path, vaddr = resolved
    if toolchain is not None and toolchain(path):
        return None, TOOLCHAIN, path
    rel = index.get(os.path.realpath(path))
    if rel is None:
        return None, OUTSIDE_TREE, path
    full = os.path.join(sysdir, rel)
    try:
        symbol = elf.read_symbols(full).function_at(vaddr)
    except (elf.ElfError, OSError, ValueError):
        symbol = None
    if symbol:
        return rel, symbol
    delta = ghidra.address_delta(full)
    if delta is None:
        return None, OUTSIDE_TREE, path
    return rel, ghidra.fun_node_name(vaddr, rel, delta)


# ---------------------------------------------------------------------------
# The package's bridges, as the table of `<M>**.z`
# ---------------------------------------------------------------------------

def load_rows(bridges_file, static_rows=False, gc_rows=True):
    """The rows of a package's bridges file (the module walk's output),
    with the library made tree-relative (the walk prefixes `<pkg>___<ver>/`).

    A file written before the walk recorded `attrs` gives each row the
    attribute of its one representative name only. Rows the static scan
    added (`static: true`) count unless the run opted out: the file is
    shared between runs, and a run with --no-static-scan resolves against
    the walk's rows alone. Likewise the rows only the GC heap scan found
    (`gc: true`) and --no-gc-heap."""
    with open(bridges_file) as f:
        data = json.load(f)
    rows = []
    for b in data.get('bridges', []):
        if b.get('pyname') == '___IMPORT___':
            continue
        if b.get('static') and not static_rows:
            continue
        if b.get('gc') and not gc_rows:
            continue
        lib = b.get('library', '')
        rel = lib.split('/', 1)[1] if '/' in lib else lib
        attrs = b.get('attrs')
        if attrs is None:
            attrs = sorted(chain_attrs(b.get('pyname', ''), None, None))
        owners = list(b.get('owners', []))
        if static_rows:
            # what the scan read for a row the walk has, kept apart in
            # the file so a run without the flag never sees it
            attrs = sorted(set(attrs) | set(b.get('static_attrs', [])))
            owners = sorted(set(owners) | set(b.get('static_owners', [])))
        rows.append({'file': rel, 'cfunc': b.get('cfunc'), 'attrs': attrs,
                     'owners': owners, 'kinds': b.get('kinds', []),
                     'static': bool(b.get('static'))})
    return rows



#: Objects whose methods are C, though the C is CPython's, not a package's:
#: what a chain through them calls is never a row of a package's table.
#: Matched by exact type: a C subclass (OrderedDict, os.stat_result, a
#: `cdef class X(dict)`) has methods of its own.
_PLAIN_DATA = (dict, list, tuple, set, frozenset, str, bytes, bytearray,
               int, float, complex, bool, type(None), memoryview, range,
               slice)

#: What a class's own `__dict__` holds when the class is C: descriptors
#: of C functions. `__dict__` and `__weakref__` are getsets every Python
#: class gets too.
_C_MEMBERS = (types.MethodDescriptorType, types.WrapperDescriptorType,
              types.GetSetDescriptorType, types.ClassMethodDescriptorType,
              types.BuiltinFunctionType)


def _cpython_type(t):
    """A type CPython itself implements. A C extension type whose tp_name
    has no dot says `builtins` too, so the name alone does not decide."""
    import builtins
    return isinstance(t, type) and t.__module__ == 'builtins' and (
        getattr(builtins, t.__name__, None) is t
        or t in vars(types).values())


def _cpythons(v):
    """A C member stored in a class but implemented by CPython for one of
    its own types (`IntEnum` keeps `int.__new__`, `int.__format__` and
    `int.__repr__` in its `__dict__`)."""
    owner = getattr(v, '__objclass__', None)
    if owner is None:
        owner = getattr(v, '__self__', None)
    if isinstance(owner, type):
        return _cpython_type(owner)
    return getattr(owner, '__name__', None) == 'builtins'


def _is_c_member(v):
    if isinstance(v, (staticmethod, classmethod)):
        # lxml's `ElementTree` is a class whose `__new__` is a Cython
        # function, stored as a staticmethod
        v = v.__func__
    if 'cython_function' in type(v).__name__:
        return True
    return isinstance(v, _C_MEMBERS) and not _cpythons(v)


def _defines_c_members(cls):
    try:
        own = vars(cls)
    except TypeError:
        return False
    return any(_is_c_member(v) for k, v in own.items()
               if k not in ('__dict__', '__weakref__'))


def _is_python_class(cls):
    """A class whose behaviour is Python or CPython's own: no class of its
    MRO but CPython's own types defines a C function in its own
    `__dict__`.

    Decided from the classes, not from where they say they live: PyO3
    declares `module="pkg"` for classes whose methods are Rust, `re.Pattern`
    and `functools.partial` are C types of stdlib modules, and a Python
    subclass of a C type (`ctypes.c_int`) inherits C methods."""
    if not isinstance(cls, type) or cls.__module__ == 'builtins':
        return False
    return not any(not _cpython_type(k) and _defines_c_members(k)
                   for k in cls.__mro__)


def first_step_kind(obj):
    """'native', 'python' or 'other' for the object `M.a` a chain starts at.

    'python': a plain Python object -- an instance of exactly one of the
    builtin data types, a Python function or bound method, a class made of
    Python (`_is_python_class`) or an instance of one. 'other': a module,
    which a chain may legitimately continue through. Everything else is
    'native': a builtin function or method, a descriptor, a Cython or
    pybind11 function, a ufunc, a C type or an instance of one."""
    if isinstance(obj, types.ModuleType):
        return 'other'
    if isinstance(obj, types.MethodType):
        return first_step_kind(obj.__func__)
    if isinstance(obj, types.FunctionType):
        return 'python'
    if isinstance(obj, type):
        return 'python' if _is_python_class(obj) else 'native'
    t = type(obj)
    if t in _PLAIN_DATA or _is_python_class(t):
        return 'python'
    return 'native'


def match_pattern(rows, file, attr, owner=None):
    """Rows of `file` matching `<M>**.attr` (optionally `base:owner`)."""
    out = []
    for r in rows:
        if r['file'] != file or attr not in r.get('attrs', ()):
            continue
        if owner is not None and owner not in r.get('owners', ()):
            continue
        out.append(r)
    return out


# ---------------------------------------------------------------------------
# The resolver
# ---------------------------------------------------------------------------

class Resolver(ac.Analyzer):
    """Resolves the names of one PyCG graph. Reuses the candidate path's
    import (`try_import`) and extractors (`check_bingo`), which record
    (pyname, address) pairs through `decide_bridge`."""

    def __init__(self, cg_path, sysdir_path, output_file, package,
                 bridges_file=None, extra_paths=(), static_scan=True,
                 gc_heap=True):
        # not super().__init__: there is no candidates file
        self.extra_paths = list(extra_paths)
        # the table's static rows count too, unless --no-static-scan; the
        # rows only the GC heap scan found, unless --no-gc-heap
        self.static_scan = static_scan
        self.gc_heap = gc_heap
        with open(cg_path) as f:
            self.cg = json.load(f)
        self.package = package
        self.sysdir_path = sysdir_path
        self.output_file = output_file
        # the package's bridges (the module walk's output): the table the
        # `<M>**.z` rule matches against
        self.bridges_file = bridges_file
        self._rows = None
        self.symbol_addresses = set()
        self.pyname_addr_pairs = []
        self.hops = []
        self.jump_libs = set()
        self.ignored_libs = set()
        self._lib_index = None
        self._pairs = set()
        self.bridges = []
        self._seen = set()
        self.unresolved = []
        self.stats = {}

    def decide_bridge(self, pyname, addr):
        # the candidate path's record, deduplicated by a set (its list
        # membership test is quadratic in the number of pointers)
        if addr is None:
            return -1
        key = (pyname, addr)
        if key not in self._pairs:
            self._pairs.add(key)
            self.pyname_addr_pairs.append({'pyname': pyname, 'address': addr})
        return 0

    # -- output -------------------------------------------------------------

    def _add(self, pyname, cfunc, library, rule, **extra):
        key = (pyname, cfunc, library)
        if key in self._seen:
            return
        self._seen.add(key)
        b = {'pyname': pyname, 'cfunc': cfunc, 'library': library}
        b.update(extra)
        self.bridges.append((b, rule))
        self.jump_libs.add(library)

    def _unresolved(self, pyname, reason, **extra):
        u = {'pyname': pyname, 'reason': reason}
        u.update(extra)
        self.unresolved.append(u)

    def _tree_file(self, rel):
        """`rel` when it is a file of the analysed tree, else None."""
        if not rel:
            return None
        full = os.path.join(self.sysdir_path, rel)
        return rel if os.path.isfile(full) else None

    # -- the names ----------------------------------------------------------

    def names(self):
        """(pyname, side, module key, module, namespace metadata), in graph
        order: line-less internal names, and every external name."""
        out = []
        for km, vm in self.cg['modules']['internal'].items():
            for vn in vm['namespaces'].values():
                if not _has_lines(vn.get('metadata', {})):
                    out.append((vn['namespace'], 'internal', km, vm,
                                vn.get('metadata', {})))
        for km, vm in self.cg['modules']['external'].items():
            for vn in vm['namespaces'].values():
                out.append((vn['namespace'], 'external', km, vm,
                            vn.get('metadata', {})))
        return out

    def _module_file(self, side, km, module):
        """Tree-relative binary file of the module the name lives in."""
        if side == 'internal':
            rel = self._tree_file(module.get('sourceFile'))
            if rel and _is_binary(os.path.join(self.sysdir_path, rel)):
                return rel
            return None
        try:
            spec = importlib.util.find_spec(km)
        except BaseException:
            return None
        origin = getattr(spec, 'origin', None) if spec else None
        if not origin or not os.path.isfile(origin):
            return None
        return self.lib_index().get(os.path.realpath(origin))

    @staticmethod
    def _split(pyname, side, km):
        """(dotted module, attribute chain) of a name."""
        if side == 'external':
            dotted = _strip_call(pyname.split('//')[-1])
            mod = km
        else:
            dotted = _strip_call(pyname).replace('/', '.').strip('.')
            mod = km.strip('/').replace('/', '.')
        rest = dotted[len(mod) + 1:] if dotted.startswith(mod + '.') else \
            ('' if dotted == mod else None)
        return dotted, mod, rest

    # -- rules ----------------------------------------------------------------

    def rule_pyinit(self, pyname, mod, rel):
        e = elf.read_or_none(os.path.join(self.sysdir_path, rel))
        inits = e.pyinit_symbols() if e is not None else []
        own = 'PyInit_' + mod.split('.')[-1]
        if own in inits:
            inits = [own]
        if not inits:
            self._unresolved(pyname, NO_PYINIT, library=rel)
            return
        for sym in inits:
            self._add(pyname, sym, rel, 'pyinit')

    def rule_dlopen(self, pyname, km, module, md):
        lib = km[len('dlopen:'):]
        rel = self._tree_file(module.get('sourceFile'))
        if rel is None:
            for d in self.cg.get('dynamicLoads', []):
                libs, files = d.get('library'), d.get('file')
                if not isinstance(libs, list):
                    libs, files = [libs], [files]
                for li, fi in zip(libs, files or []):
                    if li == lib and self._tree_file(fi):
                        rel = fi
                        break
                if rel:
                    break
        if rel is None:
            self._unresolved(pyname, LIB_NOT_IN_TREE, library=lib)
            return
        if ac._is_toolchain_library(os.path.join(self.sysdir_path, rel)):
            self._unresolved(pyname, TOOLCHAIN, library=rel)
            return
        symbol = md.get('symbol') or _strip_call(pyname.split('//')[-1])[
            len(km) + 1:]
        e = elf.read_or_none(os.path.join(self.sysdir_path, rel))
        if e is None or symbol not in e.defined():
            self._unresolved(pyname, NOT_EXPORTED, library=rel, symbol=symbol)
            return
        self._add(pyname, symbol, rel, 'dlopen')

    def rule_identity(self, pyname, dotted):
        """Import every split of the name; record (pyname, address) pairs.
        Returns (objects found, pointers found)."""
        objs = self.try_import(dotted)
        before = len(self.pyname_addr_pairs)
        for obj in objs:
            try:
                self.check_bingo(obj, pyname)
            except Exception as e:
                log.debug(f"{pyname}: {e}")
        return len(objs), len(self.pyname_addr_pairs) - before

    def try_import(self, name):
        # the candidate path's import, without its "No object" warning for
        # every name: unresolved names are reported in the output instead
        found = []
        for m, rest in ac.get_import_name_pairs(name):
            try:
                obj = ac._import_module_from_real_parent(m, self.sysdir_path)
            except BaseException as e:
                log.debug(e)
                continue
            ok = True
            for o in rest.split('.'):
                try:
                    obj = getattr(obj, o)
                except BaseException:
                    ok = False
                    break
            if ok:
                found.append(obj)
        return found

    def rule_pattern(self, pyname, mod, rest, rel):
        """`<M>**.z`, owner-filtered when `M.a` is a type."""
        parts = rest.split('.')
        attr = parts[-1]
        owner = None
        heads = self.try_import(mod + '.' + parts[0])
        kinds = {first_step_kind(obj) for obj in heads}
        if heads and kinds == {'python'}:
            # `nsmap` is a dict: its `get` is dict.get, whatever rows of
            # the package happen to be called `get`
            self._unresolved(pyname, PYTHON_CHAIN, library=rel,
                             head=f"{mod}.{parts[0]}",
                             head_type=type_name(type(heads[0])))
            return
        for obj in heads:
            if isinstance(obj, type):
                owner = type_name(obj)
                break
        if self._rows is None:
            self._rows = []
            if self.bridges_file and os.path.exists(self.bridges_file):
                self._rows = load_rows(self.bridges_file,
                                       static_rows=self.static_scan,
                                       gc_rows=self.gc_heap)
            else:
                log.warning(f"No bridges file ({self.bridges_file}): method "
                            f"chains stay unresolved")
        table = {'rows': self._rows}
        rows = match_pattern(table.get('rows', []), rel, attr, owner)
        extra = {}
        if not rows and owner is not None:
            # A type at the head does not say what its call returns: when
            # identity failed, `z` is not an attribute of that type at all
            # (lxml's `ElementTree(...)` returns an `_ElementTree`), so the
            # filter can only be a preference.
            rows = match_pattern(table.get('rows', []), rel, attr)
            if rows:
                extra['owner_mismatch'] = owner
        if not rows:
            self._unresolved(pyname, NO_WALK_ROW, library=rel,
                             pattern=f"<{mod}>**.{attr}" + (
                                 f" base:{owner}" if owner else ''))
            return
        if len(rows) > 1:
            extra['ambiguous'] = len(rows)
        for r in rows:
            self._add(pyname, r['cfunc'], r['file'], 'pattern', **extra)

    # -- driver ---------------------------------------------------------------

    def process(self):
        saved_path = list(sys.path)
        ac.isolate_import_path(self.sysdir_path, self.extra_paths)
        ac.configure_library_filters(self.sysdir_path)
        pending = []        # (pyname, start, count, chain) for identity hits
        try:
            for pyname, side, km, module, md in self.names():
                self._resolve_one(pyname, side, km, module, md, pending)
        finally:
            sys.path[:] = saved_path
        self._name_pointers(pending)
        return self.write()

    def _resolve_one(self, pyname, side, km, module, md, pending):
        if side == 'external' and km.startswith('dlopen:'):
            self.rule_dlopen(pyname, km, module, md)
            return
        if side == 'external' and '.builtin' in pyname:
            self._unresolved(pyname, BUILTIN)
            return
        dotted, mod, rest = self._split(pyname, side, km)
        rel = None
        if rest is not None:
            rel = self._module_file(side, km, module)
        if rest == '' and rel:
            self.rule_pyinit(pyname, mod, rel)
            return
        start = len(self.pyname_addr_pairs)
        nobj, nptr = self.rule_identity(pyname, dotted)
        if nptr:
            pending.append((pyname, start, nptr, mod, rest, rel, nobj))
            return
        if rel and rest and '.' in rest:
            self.rule_pattern(pyname, mod, rest, rel)
            return
        self._unresolved(pyname, NO_POINTER if nobj else NO_OBJECT)

    def _name_pointers(self, pending):
        """Name every pointer identity found, once every import is done (a
        library loaded late is in /proc/self/maps by now)."""
        maps = utils.ProcessMaps()
        index = self.lib_index()
        for pyname, start, count, mod, rest, rel, nobj in pending:
            reasons = []
            named = 0
            for p in self.pyname_addr_pairs[start:start + count]:
                lib, cfunc, *path = name_address(
                    p['address'], maps, index, self.sysdir_path,
                    toolchain=ac._is_toolchain_library)
                if lib is None:
                    reasons.append(cfunc)
                    if path and path[0]:
                        self.ignored_libs.add(os.path.normpath(path[0]))
                    continue
                self._add(pyname, cfunc, lib, 'identity')
                named += 1
            if named:
                continue
            if rel and rest and '.' in rest:
                self.rule_pattern(pyname, mod, rest, rel)
                continue
            reason = TOOLCHAIN if TOOLCHAIN in reasons else OUTSIDE_TREE
            self._unresolved(pyname, reason)

    def _static_rows_in_table(self):
        if not self.bridges_file or not os.path.exists(self.bridges_file):
            return 0
        try:
            return sum(1 for r in load_rows(self.bridges_file,
                                            static_rows=True)
                       if r['static'])
        except (OSError, ValueError):
            return 0

    def write(self):
        result = {'bridges_from': 'bridges',
                  'bridges_file': self.bridges_file,
                  # what this run asked for (xlcg reuses a
                  # leaf-bridges file only for a run asking the same), and
                  # how many static rows the table holds, used or not
                  'static_scan': self.static_scan,
                  'gc_heap': self.gc_heap,
                  'static_rows_in_table': self._static_rows_in_table(),
                  'count_internal': None, 'count_external': None,
                  'jump_libs': sorted(self.jump_libs),
                  'ignored_libs': sorted(self.ignored_libs),
                  'internal': [], 'external': [], 'unresolved': self.unresolved}
        rules = {}
        for b, rule in self.bridges:
            rules[rule] = rules.get(rule, 0) + 1
            side = 'external' if b['pyname'].startswith('//') else 'internal'
            result[side].append(b)
        result['count_internal'] = len(result['internal'])
        result['count_external'] = len(result['external'])
        reasons = {}
        for u in self.unresolved:
            reasons[u['reason']] = reasons.get(u['reason'], 0) + 1
        result['stats'] = {'by_rule': rules, 'unresolved': reasons,
                           'ambiguous': sum(1 for b, _ in self.bridges
                                            if 'ambiguous' in b)}
        log.info(f"Resolved bridges: {rules}; unresolved: {reasons}")
        if self.output_file:
            with open(self.output_file, 'w') as f:
                f.write(json.dumps(result, indent=2))
        return result


def resolve(cg_path, sysdir, output_file, package, bridges_file=None,
            extra_paths=(), static_scan=True, gc_heap=True):
    return Resolver(cg_path, sysdir, output_file, package,
                    bridges_file=bridges_file, extra_paths=extra_paths,
                    static_scan=static_scan, gc_heap=gc_heap).process()


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def parse_args(argv=None):
    p = argparse.ArgumentParser(
        description='Bridges of a PyCG graph by name resolution (no gdb)')
    p.add_argument('-i', '--input', required=True, help='PyCG cg.json')
    p.add_argument('-s', '--sysdir', required=True,
                   help='the analysis tree the libraries are relative to')
    p.add_argument('-o', '--output', default=None, help='leaf_bridges.json')
    p.add_argument('-p', '--package', default=None, help='package name')
    p.add_argument('-x', '--extra-path', action='append', default=[],
                   help='additional sys.path entries (not part of --sysdir)')
    p.add_argument('-b', '--bridges-file', default=None,
                   help="the package's bridges (pyxray bridges' output), "
                        "which method chains are matched against")
    p.add_argument('--static-scan', action=argparse.BooleanOptionalAction,
                   default=True,
                   help="match method chains against the rows the static "
                        "scan added to the bridges file too (the default; "
                        "--no-static-scan reads the walk's rows alone)")
    p.add_argument('--gc-heap', action=argparse.BooleanOptionalAction,
                   default=True,
                   help="match against the rows only the GC heap scan found "
                        "too (the default; --no-gc-heap leaves them out)")
    p.add_argument('-l', '--log', default='info')
    return p.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    utils.setup_logging(args.log)
    resolve(args.input, args.sysdir, args.output, args.package,
            bridges_file=args.bridges_file, extra_paths=args.extra_path,
            static_scan=args.static_scan, gc_heap=args.gc_heap)


if __name__ == '__main__':
    main()
