"""Defects of the two bridge enumerations measured by the stitching review.

All Docker-free: the ctypes views of CPython objects work on any interpreter,
the filters are pure functions of paths.
"""
import ctypes
import json
import os
import subprocess
import sys
import textwrap
import types
from pathlib import Path

import pytest

from pyxray import analyze_candidates as ac


# ---- (a) a hop under the target is the target's, whatever tool prefix it is also under

def test_target_tree_wins_over_a_tool_prefix_that_contains_it(monkeypatch):
    """A scan's data/ lives under the checkout, which is a tool prefix: every
    bridge into a grafted library was discarded, silently (Pillow 37 -> 0)."""
    monkeypatch.setattr(ac, "EXCLUDE_LIBS", ["/src/pyxray", "/usr/bin/python3.11"])
    monkeypatch.setattr(ac, "TARGET_PREFIXES", ["/src/pyxray/data/runs/p/pillow/analysis"])
    assert not ac._is_toolchain_library(
        "/src/pyxray/data/runs/p/pillow/analysis/PIL/_imaging.cpython-311-x86_64-linux-gnu.so")
    assert ac._is_toolchain_library("/src/pyxray/pyxray/elf.py")
    assert ac._is_toolchain_library("/usr/bin/python3.11")


def test_target_prefixes_follow_the_symlinks_of_a_tree(tmp_path):
    real = tmp_path / "install_source" / "pillow" / "PIL"
    real.mkdir(parents=True)
    tree = tmp_path / "analysis"
    tree.mkdir()
    (tree / "PIL").symlink_to(real)
    (tree / "plain").mkdir()
    prefixes = ac.target_prefixes(str(tree))
    assert os.path.realpath(str(tree)) in prefixes
    assert os.path.realpath(str(real)) in prefixes


# ---- (d) a symlinked top-level is imported from the directory it really lives in

def test_symlinked_package_is_imported_from_its_real_parent(tmp_path, monkeypatch):
    """OpenCV's loader re-imports itself unless realpath(sys.path[0]) is the
    package's real directory; in a tree of symlinks that recursion fails and
    every cv2 name gives no object."""
    real_parent = tmp_path / "real"
    pkg = real_parent / "picky"
    pkg.mkdir(parents=True)
    (pkg / "__init__.py").write_text(textwrap.dedent("""
        import os, sys
        # what cv2/__init__.py checks: the real directory holding the package
        if os.path.realpath(sys.path[0]) != os.path.dirname(os.path.dirname(os.path.realpath(__file__))):
            raise ImportError("recursion is detected")
        def f():
            return 1
    """))
    tree = tmp_path / "tree"
    tree.mkdir()
    (tree / "picky").symlink_to(pkg)
    monkeypatch.setattr(sys, "path", [str(tree)] + sys.path)
    sys.modules.pop("picky", None)
    with pytest.raises(ImportError):
        __import__("picky")
    sys.modules.pop("picky", None)
    module = ac._import_module_from_real_parent("picky", str(tree))
    assert module.f() == 1
    assert sys.path[0] == str(tree), "sys.path is restored"
    sys.modules.pop("picky", None)


# ---- (e) a capsule's own methods are not pybind11 functions

def _capsule():
    new = ctypes.pythonapi.PyCapsule_New
    new.restype = ctypes.py_object
    new.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_void_p]
    return new(id(object()), b"__pyx_vtable__", None)


def test_capsule_methods_are_not_read_as_pybind11_records():
    cap = _capsule()
    # `cap.__dir__` is a builtin whose __self__ is the capsule: exactly what a
    # pybind11 function looks like, except for its name
    assert not ac._is_pybind11_function(cap.__dir__, cap)
    assert not ac._is_pybind11_function(cap.__reduce__, cap)

    class Fake:  # a builtin named like a bound C++ function
        __name__ = "add"
    assert ac._is_pybind11_function(Fake(), cap)
    assert not ac._is_pybind11_function(Fake(), object())


# ---- (f) a class or a getset descriptor at a call site has a bridge

class _Collector:
    def __init__(self):
        self.addrs = []

    def decide_bridge(self, pyname, addr):
        self.addrs.append((pyname, addr))
        return 0


def test_a_type_candidate_yields_its_constructor_slots():
    coll = _Collector()
    ret = ac.Analyzer.extract_cfunc_type_slots(coll, dict, "builtins.dict")
    assert ret == 0
    names = {p for p, _ in coll.addrs}
    assert names == {"builtins.dict"}
    assert 2 <= len(coll.addrs) <= 3  # tp_new, tp_init, maybe tp_call
    assert all(isinstance(a, int) and a > 0 for _, a in coll.addrs)


def test_a_getset_candidate_yields_its_getter():
    coll = _Collector()
    descr = type(sys.flags).__dict__["debug"] if isinstance(
        type(sys.flags).__dict__.get("debug"), types.GetSetDescriptorType) else None
    if descr is None:
        descr = next(v for v in vars(BaseException).values()
                     if isinstance(v, types.GetSetDescriptorType))
    assert isinstance(descr, types.GetSetDescriptorType)
    ret = ac.Analyzer.extract_cfunc_getsetdescriptor(coll, descr, "x.prop")
    assert ret == 0
    assert coll.addrs and all(a > 0 for _, a in coll.addrs)


# ---- (c) the walk keeps bridges of the analysed package only

def test_walk_owns_only_the_package_directory_and_the_module(tmp_path):
    from pyxray.object_layout import Analyzer
    pkg = tmp_path / "cryptography"
    (pkg / "hazmat" / "bindings").mkdir(parents=True)
    so = pkg / "hazmat" / "bindings" / "_rust.abi3.so"
    so.write_bytes(b"")
    other = tmp_path / "_cffi_backend.cpython-311-x86_64-linux-gnu.so"
    other.write_bytes(b"")
    a = object.__new__(Analyzer)
    a.module_path = str(so)
    a.package_path = str(pkg)
    assert a._owns_library(str(so))
    assert a._owns_library(str(pkg / "hazmat" / "bindings" / "_openssl.abi3.so"))
    assert not a._owns_library(str(other))
    # a naked module: only itself
    a.package_path = "naked"
    assert a._owns_library(str(so))
    assert not a._owns_library(str(other))


# ---- a hop into a symlinked library is still the tree's

def test_hop_into_a_symlinked_library_maps_back_into_the_tree(tmp_path):
    """gdb names the real file; the analysis tree holds a symlink to it. A
    top-level imported from its real directory (cv2) maps the real path
    too. Both used to fail the under-the-sysdir check and lose the bridge:
    on a symlink farm Pillow went 37 -> 0."""
    real = tmp_path / "install_source" / "PIL"
    real.mkdir(parents=True)
    so = real / "_imaging.cpython-311-x86_64-linux-gnu.so"
    so.write_bytes(b"")
    tree = tmp_path / "analysis"
    tree.mkdir()
    (tree / "PIL").symlink_to(real)
    a = object.__new__(ac.Analyzer)
    a.sysdir_path = str(tree)
    a._lib_index = None
    assert a.tree_relative(str(so)) == "PIL/_imaging.cpython-311-x86_64-linux-gnu.so"
    assert a.tree_relative(str(tree / "PIL" / so.name)) == "PIL/_imaging.cpython-311-x86_64-linux-gnu.so"
    assert a.tree_relative(str(tmp_path / "elsewhere.so")) is None


# ---- the walk visits the descriptors a static C type defines

def test_type_scan_visits_a_types_own_descriptors():
    """A static C type that is not a module attribute (pyaudio's
    PaDeviceInfo) is reached through object.__subclasses__(); its getset
    and method descriptors were not, so its 18 properties had no bridge."""
    from pyxray.object_layout import Analyzer
    members = dict((n, m) for m, n in Analyzer._type_members(BaseException, "BaseException"))
    assert isinstance(members["BaseException.args"], types.GetSetDescriptorType)
    assert isinstance(members["BaseException.with_traceback"], types.MethodDescriptorType)
    assert "BaseException.__init__" in members  # a wrapper descriptor
    # inherited members are not the type's own
    assert "BaseException.__class__" not in members
    assert Analyzer._type_members(int, "int")  # has its own methods


# ---- the GC heap scan: the third enumeration, named like the walk

def _gc_analyzer(tmp_path, own="pkg._ext"):
    from pyxray.object_layout import Analyzer
    so = tmp_path / "pkg" / "_ext.so"
    so.parent.mkdir(parents=True, exist_ok=True)
    so.write_bytes(b"")
    return Analyzer(str(so.parent), str(tmp_path), str(so), None,
                    pkg_uuid="pkg___1.0"), own


def test_gc_names_objects_by_introspection(tmp_path):
    """A row found by the GC heap scan must carry the name the walk or PyCG
    gives the same object, or it can never be joined (it used to be
    `PEEK_GC_<i>`)."""
    import math
    a, own = _gc_analyzer(tmp_path)
    a.mod_import_name = own
    n = a.gc_name
    assert n(len) == "builtins.len"                         # builtin function
    assert n(str.join) == "builtins.str.join"               # method descriptor
    assert n(int.__add__) == "builtins.int.__add__"         # wrapper descriptor
    assert n(BaseException.__dict__["args"]) == "builtins.BaseException.args"
    assert n("x".join) == "builtins.str.join"               # bound builtin method
    assert n((1).__add__) == "builtins.int.__add__"         # method-wrapper
    assert n(dict.fromkeys) == "builtins.dict.fromkeys"     # bound to a type
    assert n(math.cos) == "math.cos"                        # bound to a module
    assert n(dict) == "builtins.dict"
    # a static type's __module__ is its tp_name's prefix: `_ext` for
    # `pkg._ext`, `builtins` when tp_name has no dot
    Short = type("Short", (), {"__module__": "_ext"})
    Dotless = type("Dotless", (), {"__module__": "builtins"})
    assert n(Short) == "pkg._ext.Short"
    assert n(Dotless) == "pkg._ext.Dotless"
    assert n(Short.__dict__["__dict__"]) == "pkg._ext.Short.__dict__"

    class Nameless:
        __module__ = None
    assert n(Nameless()) is None


def test_gc_heap_scan_examines_every_live_object_once(tmp_path, monkeypatch):
    """No dedup against the earlier passes by id: an id the walk recorded
    may since belong to another object (a temporary bound method freed and
    its address reused by a live one). The address dedup in decide_bridge
    is what keeps the walk's name."""
    import math
    a, own = _gc_analyzer(tmp_path)
    a.mod_import_name = own
    Ext = type("Ext", (), {"__module__": "_ext"})
    instance, other = Ext(), Ext()
    keep = [math.cos, math.sin, instance, other]            # GC-tracked list
    wanted = {id(math.cos), id(math.sin), id(Ext)}
    monkeypatch.setattr(a, "_claims_foreign_module",
                        lambda o: id(o) not in wanted)
    got = []
    monkeypatch.setattr(a, "check_bingo",
                        lambda obj, pyname: got.append((obj, pyname, a._phase)))
    a.peek_gc()
    names = [p for o, p, _ in got]
    assert {"math.cos", "math.sin", "pkg._ext.Ext"} <= set(names)
    assert names.count("pkg._ext.Ext") == 1     # two instances, one type
    assert all(phase == "gc" for _, _, phase in got)
    assert all(o is not instance for o, _, _ in got)         # its type instead
    assert not hasattr(a, "_checked")
    del keep


def test_gc_heap_scan_is_on_by_default_and_runs_after_the_walk_is_posted(
        tmp_path, monkeypatch):
    """A crash in the GC heap scan must not lose the walk's rows: the
    worker posts them first. On by default; `gc_heap=False` skips it."""
    from pyxray import object_layout as A
    import queue as q
    posted, calls = q.Queue(), []

    class Fake:
        is_native_extension = True

        def __init__(self, *a, gc_heap=True, **k):
            calls.append(("init", gc_heap))

        def analyze(self):
            calls.append("walk")
            return {"walk": 1}

        def analyze_gc(self):
            calls.append("gc")
            raise RuntimeError("crashed reading a pointer")
    monkeypatch.setattr(A, "Analyzer", Fake)
    A.analyze_single("p", "s", "m.so", None, posted)
    assert calls == [("init", True), "walk", "gc"]
    assert posted.get_nowait() == {"walk": 1}
    assert posted.get_nowait() == {"gc_pass": None}
    calls.clear()
    A.analyze_single("p", "s", "m.so", None, posted, gc_heap=False)
    assert calls == [("init", False), "walk"]
    assert posted.get_nowait() == {"walk": 1}
    assert posted.empty()


def test_gc_rows_are_counted_and_lose_to_a_walk_name(tmp_path):
    from pyxray import object_layout as A
    a, own = _gc_analyzer(tmp_path)
    a._phase = "walk"
    a.decide_bridge("pkg._ext.f", 0x10)
    a._phase = "gc"
    a.decide_bridge("<gc:thing>", 0x20)
    a.decide_bridge("pkg._ext.T.g", 0x20)                   # named later
    a.decide_bridge("pkg._ext.h", 0x10)                     # walk's stays
    assert a.addr2pyname == {0x10: "pkg._ext.f", 0x20: "pkg._ext.T.g"}
    assert a.gc_addrs == {0x20}
    row = a._row({"pyname": "pkg._ext.T.g", "address": 0x20}, "g_impl", "L")
    assert row["gc"] is True
    assert "gc" not in a._row({"pyname": "pkg._ext.f", "address": 0x10},
                              "f_impl", "L")

    def res(row):
        return {"modules": [], "jump_libs": [], "objects_examined": 0,
                "callable_objects": 0, "foreign_callable_objects": 0,
                "bridges": [row]}
    big = res(dict(pyname="<gc:x>", cfunc="g_impl", library="L", gc=True))
    big = A.update_big(big, res(dict(pyname="pkg._ext.T.g", cfunc="g_impl",
                                     library="L")))
    assert big["bridges"] == [{"pyname": "pkg._ext.T.g", "cfunc": "g_impl",
                               "library": "L"}]
    assert big["gc_rows"] == 0 and big["gc_unnamed"] == 0


def test_an_object_claiming_to_be_a_type_is_not_read_as_one(tmp_path,
                                                            monkeypatch):
    """`isinstance(obj, type)` believes `__class__`; reading a PyTypeObject
    out of such an object read garbage slots and crashed Python 3.10."""
    from pyxray import object_layout as A

    class Liar:
        @property
        def __class__(self):
            return type
    liar = Liar()
    assert isinstance(liar, type) and not A._is_type(liar)
    a, _ = _gc_analyzer(tmp_path)
    read = []
    monkeypatch.setattr(a, "extract_cfunc_auxfuncs",
                        lambda obj, pyname: read.append(obj) or 0)
    monkeypatch.setattr(a, "extract_cfunc_tp_methods", lambda obj, p: 0)
    a.check_bingo(liar, "liar")
    assert read == [Liar]                    # the real type's slots only
    assert a._gc_examines(liar) is Liar


def test_gc_heap_scan_skips_another_modules_objects(tmp_path):
    import json as json_mod
    a, own = _gc_analyzer(tmp_path)
    a.mod_import_name = own
    assert a._claims_foreign_module(json_mod.JSONDecoder)     # a .py elsewhere
    assert a._claims_foreign_module(len)                       # CPython's
    assert a._claims_foreign_module(dict)
    Dotless = type("Dotless", (), {"__module__": "builtins"})
    assert not a._claims_foreign_module(Dotless)
    assert not a._claims_foreign_module(type("T", (), {"__module__": own}))
    assert not a._claims_foreign_module(type("T", (), {"__module__": "_ext"}))


def test_gc_names_submodules_and_skips_python_classes(tmp_path, monkeypatch):
    a, own = _gc_analyzer(tmp_path, own="nacl._sodium")
    a.mod_import_name = own
    ext = types.ModuleType(own)
    ext.asn1 = types.ModuleType("asn1")
    monkeypatch.setitem(sys.modules, own, ext)
    assert a._canon_module("_sodium.lib") == "nacl._sodium.lib"      # cffi
    assert a._canon_module("asn1") == "nacl._sodium.asn1"            # PyO3
    assert a._canon_module("elsewhere") == "elsewhere"
    py = types.ModuleType("nacl.pure")
    py.__file__ = str(tmp_path / "pkg" / "pure.py")
    monkeypatch.setitem(sys.modules, "nacl.pure", py)
    Sub = type("Sub", (BaseException,), {"__module__": "nacl.pure"})
    assert a._python_class(Sub) and a._python_class(Sub())
    assert not a._python_class(BaseException)
    assert not a._python_class(type("T", (), {"__module__": "_ext"}))


def test_gc_heap_scan_defaults_on(monkeypatch):
    import inspect
    from pyxray import object_layout as A
    assert inspect.signature(A.Analyzer.__init__).parameters["gc_heap"].default is True
    assert inspect.signature(A.analyze_single).parameters["gc_heap"].default is True
    monkeypatch.setattr(sys, "argv", ["object_layout", "-p", "d"])
    assert A.parse_args().gc_heap is True
    monkeypatch.setattr(sys, "argv", ["object_layout", "-p", "d", "--no-gc-heap"])
    assert A.parse_args().gc_heap is False


# ---- the GC heap scan through bridges, xlcg, bridge-reach and the resolver

def _detector(tmp_path, monkeypatch, **kw):
    from pyxray import utils
    from pyxray.installer import PackageInstaller
    from pyxray.bridges import BridgeDetector
    inst = PackageInstaller(str(tmp_path / "r"))
    inst.always = False
    d = BridgeDetector("pkg", "1", inst.git_root, inst, static_scan=False,
                       **kw)
    d.top_levels = [str(tmp_path / "tree" / "pkg")]
    d.naked = None
    monkeypatch.setattr(d, "_base_dir", lambda: str(tmp_path / "tree"))
    os.makedirs(d.bridges_dir, exist_ok=True)
    cmds = []
    monkeypatch.setattr(utils, "run_cmd_checked",
                        lambda cmd, timeout=None: cmds.append(cmd))
    return d, cmds


def test_detector_runs_the_gc_heap_scan_unless_told_not_to(tmp_path,
                                                           monkeypatch):
    d, cmds = _detector(tmp_path, monkeypatch)
    d.generate_bridges()
    assert "--no-gc-heap" not in cmds[0]
    d, cmds = _detector(tmp_path, monkeypatch, gc_heap=False)
    d.generate_bridges()
    assert "--no-gc-heap" in cmds[0]


def test_a_bridges_file_made_without_the_scan_is_walked_again(tmp_path,
                                                              monkeypatch):
    """A file written before the scan was recorded, or with --no-gc-heap,
    says nothing or False: a run wanting the scan's rows walks again. A
    run with --no-gc-heap reuses either, and so does any run when the
    package has no extension module (six: the walk of a pure-Python
    package under an analysis tree fails, and used to fail on every
    run)."""
    from pyxray.bridges import made_with_gc_heap
    assert not made_with_gc_heap(str(tmp_path / "none.json"))
    d, cmds = _detector(tmp_path, monkeypatch)
    Path(d.bridges_path).write_text(json.dumps({"bridges": []}))
    assert made_with_gc_heap(d.bridges_path)        # no module: complete
    d.generate_bridges()
    assert cmds == []
    Path(d.bridges_path).write_text(json.dumps({
        "bridges": [], "modules": [{"path": "pkg/_m.so"}],
        "lib_shas": {"pkg___1/pkg/_m.so": "0" * 64}}))
    assert not made_with_gc_heap(d.bridges_path)
    d.generate_bridges()
    assert len(cmds) == 1
    Path(d.bridges_path).write_text(json.dumps({
        "bridges": [], "lib_shas": {"pkg___1/pkg/_m.so": "0" * 64},
        "gc_heap": True}))
    assert made_with_gc_heap(d.bridges_path)
    d.generate_bridges()
    assert len(cmds) == 1
    d, cmds = _detector(tmp_path, monkeypatch, gc_heap=False)
    Path(d.bridges_path).write_text(json.dumps({
        "bridges": [], "lib_shas": {"pkg___1/pkg/_m.so": "0" * 64}}))
    d.generate_bridges()
    assert cmds == []


def test_resolver_leaves_the_gc_rows_out_with_no_gc_heap(tmp_path):
    from pyxray.resolve_bridges import load_rows
    f = tmp_path / "bridges.json"
    f.write_text(json.dumps({"bridges": [
        {"pyname": "pkg._m.f", "cfunc": "f", "library": "pkg___1/pkg/_m.so"},
        {"pyname": "pkg._m.g", "cfunc": "g", "library": "pkg___1/pkg/_m.so",
         "gc": True}]}))
    assert [r["cfunc"] for r in load_rows(str(f))] == ["f", "g"]
    assert [r["cfunc"] for r in load_rows(str(f), gc_rows=False)] == ["f"]


def _stitcher(tmp_path):
    from pyxray.installer import PackageInstaller
    from pyxray.xlcg import XlcgPipeline
    inst = PackageInstaller(str(tmp_path / "g"))
    inst.always = False
    s = XlcgPipeline.__new__(XlcgPipeline)
    s.installer = inst
    s.git_root = inst.git_root
    s.bridges_from = "bridges"
    s.static_scan = True
    s.gc_heap = True
    s.analysis_tree = str(tmp_path / "tree")
    (tmp_path / "tree" / "pkg").mkdir(parents=True, exist_ok=True)
    return s


def test_xlcg_reuses_a_table_and_leaf_bridges_of_the_same_scan_only(
        tmp_path, monkeypatch):
    from pyxray import bridges, utils, paths
    s = _stitcher(tmp_path)
    leaf = tmp_path / "leaf_bridges.json"
    leaf.write_text(json.dumps({"bridges_from": "bridges",
                                "static_scan": True}))
    assert not s._leaf_bridges_current(str(leaf))     # made before the scan
    leaf.write_text(json.dumps({"bridges_from": "bridges",
                                "static_scan": True, "gc_heap": True}))
    assert s._leaf_bridges_current(str(leaf))
    s.gc_heap = False
    assert not s._leaf_bridges_current(str(leaf))
    s.gc_heap = True

    so = tmp_path / "tree" / "pkg" / "_m.so"
    so.write_bytes(b"\x7fELF built once")
    path = Path(paths.package_bridges_path(s.git_root, "pkg", "1"))
    path.parent.mkdir(parents=True)
    shas = {"pkg___1/pkg/_m.so": utils.sha256_file(str(so))}
    calls = []

    class Walk:
        def __init__(self, pkg, ver, git_root, installer, analysis_tree=None,
                     static_scan=True, gc_heap=True):
            calls.append(("new", static_scan, gc_heap))

        def ensure_static_scan(self):
            calls.append("ensure")

        def process(self, force=False, install=True):
            calls.append("walk")
    monkeypatch.setattr(bridges, "BridgeDetector", Walk)
    path.write_text(json.dumps({"bridges": [], "lib_shas": shas}))
    s.package_bridges("pkg:1", s.analysis_tree)
    assert calls == [("new", True, True), "walk"]   # same binaries, no scan
    assert not s.bridges_match_tree(str(tmp_path / "none.json"), s.analysis_tree)
    calls.clear()
    path.write_text(json.dumps({"bridges": [], "lib_shas": shas,
                                "gc_heap": True}))
    s.package_bridges("pkg:1", s.analysis_tree)
    assert calls == [("new", True, True), "ensure"]
    calls.clear()
    s.gc_heap = False
    path.write_text(json.dumps({"bridges": [], "lib_shas": shas}))
    s.package_bridges("pkg:1", s.analysis_tree)
    assert calls == [("new", True, True), "ensure"]  # no scan wanted: reused


def test_xlcg_tells_the_resolver_to_leave_the_gc_rows_out(tmp_path,
                                                          monkeypatch):
    from pyxray import utils
    s = _stitcher(tmp_path)
    cmds = []
    monkeypatch.setattr(utils, "run_cmd",
                        lambda cmd: (cmds.append(cmd), (0, "", ""))[1])
    s.do_resolve_bridges_single("cg.json", "/tree", "out.json", "pkg",
                                "/b.json")
    assert "--no-gc-heap" not in cmds[0]
    s.gc_heap = False
    s.do_resolve_bridges_single("cg.json", "/tree", "out.json", "pkg",
                                "/b.json")
    assert "--no-gc-heap" in cmds[1]


def test_cli_takes_no_gc_heap_on_every_command_that_finds_bridges():
    from pyxray.cli import build_parser
    for cmd in ("bridges", "bridge-reach", "xlcg"):
        assert build_parser().parse_args([cmd, "pkg:1"]).gc_heap is True
        assert build_parser().parse_args(
            [cmd, "pkg:1", "--no-gc-heap"]).gc_heap is False


# ---- loading a submodule: the real parent before a stub

def _loader(tmp_path, monkeypatch, pkg, init, ext):
    from pyxray.object_layout import Analyzer
    site = tmp_path / "site"
    (site / pkg).mkdir(parents=True)
    (site / pkg / "__init__.py").write_text(textwrap.dedent(init))
    mod = site / pkg / "_ext.py"
    mod.write_text(textwrap.dedent(ext))
    monkeypatch.syspath_prepend(str(site))
    for name in (pkg, pkg + "._ext"):
        monkeypatch.delitem(sys.modules, name, raising=False)
    a = Analyzer(str(site / pkg), str(site), str(mod), None,
                 pkg_uuid=pkg + "___1")
    return a, site


def test_submodule_loads_under_its_real_parent(tmp_path, monkeypatch):
    """`yaml._yaml`'s init reads `yaml.error`; under a planted stub that
    failed, and the bare-name retry named every row `_yaml.X`."""
    a, site = _loader(tmp_path, monkeypatch, "ypk", "ERROR = 'real'\n",
                      "import ypk\nSEEN = ypk.ERROR\n")
    try:
        m = a._load_module_as("ypk._ext")
        assert m.SEEN == "real"
        assert sys.modules["ypk"].__file__ == str(site / "ypk" / "__init__.py")
    finally:
        for name in ("ypk", "ypk._ext"):
            sys.modules.pop(name, None)


def test_stub_parent_when_the_real_one_cannot_import(tmp_path, monkeypatch):
    """igraph's __init__ imports texttable, absent from the solo dir: the
    stub still lets the extension load."""
    a, site = _loader(tmp_path, monkeypatch, "spk",
                      "import dep_that_is_not_installed_xyz\n", "X = 1\n")
    try:
        m = a._load_module_as("spk._ext")
        assert m.X == 1
        assert not hasattr(sys.modules["spk"], "__file__")   # the stub
    finally:
        for name in ("spk", "spk._ext"):
            sys.modules.pop(name, None)


def test_a_cached_module_of_another_file_is_not_taken(tmp_path, monkeypatch):
    """The bare-name retry for `foo/_json.so` must not hand back the
    stdlib's `_json`, already in sys.modules."""
    a, site = _loader(tmp_path, monkeypatch, "cpk", "", "WHO = 'file'\n")
    other = types.ModuleType("_ext")
    other.__file__ = "/elsewhere/_ext.py"
    other.WHO = "other"
    monkeypatch.setitem(sys.modules, "_ext", other)
    try:
        m = a._load_module_as("_ext")
        assert m.WHO == "file"
    finally:
        sys.modules.pop("cpk", None)


def test_submodule_the_parent_already_imported_is_not_loaded_twice(
        tmp_path, monkeypatch):
    counter = tmp_path / "loads"
    a, site = _loader(tmp_path, monkeypatch, "tpk", "from . import _ext\n",
                      f"open({str(counter)!r}, 'a').write('x')\nN = 3\n")
    try:
        m = a._load_module_as("tpk._ext")
        assert m.N == 3 and m is sys.modules["tpk._ext"]
        assert counter.read_text() == "x"
    finally:
        for name in ("tpk", "tpk._ext"):
            sys.modules.pop(name, None)


# ---- gdb that cannot attach must stop the walk, not name everything FUN_

def _fake_gdb(stderr_text, returncode):
    def run(cmd, shell, stdout, stderr, text):
        stderr.write(stderr_text.encode())
        return subprocess.CompletedProcess(cmd, returncode)
    return run


def test_gdb_attach_failure_raises(monkeypatch):
    from pyxray import object_layout as A
    from pyxray.utils import PyXrayError
    monkeypatch.setattr(A.subprocess, "run",
                        _fake_gdb("ptrace: Operation not permitted.\n", 1))
    with pytest.raises(PyXrayError, match="SYS_PTRACE"):
        A.run_gdb(["0x1000"])


def test_gdb_ptrace_message_raises_even_with_exit_zero(monkeypatch):
    from pyxray import object_layout as A
    from pyxray.utils import PyXrayError
    monkeypatch.setattr(A.subprocess, "run",
                        _fake_gdb("ptrace: Operation not permitted.\n", 0))
    with pytest.raises(PyXrayError):
        A.run_gdb(["0x1000"])


def test_gdb_warnings_on_stderr_are_not_failures(monkeypatch):
    from pyxray import object_layout as A
    monkeypatch.setattr(A.subprocess, "run",
                        _fake_gdb("warning: Error disabling address space "
                                  "randomization\n", 0))
    assert A.run_gdb(["0x1000"]) == ""
