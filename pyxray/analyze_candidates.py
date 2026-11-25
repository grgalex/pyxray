import os
import re
import sys
import ctypes
import types
import logging
import argparse
import importlib
import json

import subprocess
import tempfile

from pathlib import Path

from pyxray import objects
from pyxray import utils
from pyxray import ghidra

log = logging.getLogger(__name__)

# Libraries that are part of the analysis toolchain rather than the target.
# A hop into one of these is not a bridge of the analysed package; it means an
# import resolved to our own environment instead of the target's.
EXCLUDE_LIBS = []
# Realpaths of the analysed tree and of what its entries link to: a hop under
# one of these is the target's, whatever tool prefix it also sits under.
TARGET_PREFIXES = []


def tool_prefixes():
    """Directories belonging to the analysis toolchain, never to the target.

    The interpreter itself, its standard library, and the environment PyXray's
    own dependencies live in (a venv beside the deployment, or wherever this
    module was imported from).
    """
    import sysconfig
    prefixes = {os.path.realpath(sys.prefix), os.path.realpath(sys.base_prefix)}
    for key in ('stdlib', 'platstdlib', 'purelib', 'platlib'):
        path = sysconfig.get_paths().get(key)
        if path:
            prefixes.add(os.path.realpath(path))
    prefixes.add(os.path.realpath(os.path.dirname(os.path.dirname(__file__))))
    env = os.environ.get('PYXRAY_TOOL_PREFIX')
    if env:
        prefixes.add(os.path.realpath(env))
    return sorted(prefixes)


def isolate_import_path(sysdir, extra_paths):
    """Make the target's files the only place an import can come from.

    PyXray's own dependencies sit on sys.path (it has to import them to run),
    so a module that exists both there and in the target resolves to ours: the
    bridge is then attributed to a file the deployment does not contain, and is
    silently dropped. Narrow sys.path to the analysed tree plus the standard
    library, and forget every already-imported module that came from the
    toolchain, so imports below can only find the target's code.

    Returns the modules that were unloaded, for the record.
    """
    import sysconfig
    stdlib = [p for p in (sysconfig.get_paths().get('stdlib'),
                          sysconfig.get_paths().get('platstdlib'))
              if p and os.path.isdir(p)]
    dynload = os.path.join(stdlib[0], 'lib-dynload') if stdlib else None
    if dynload and os.path.isdir(dynload):
        stdlib.append(dynload)
    sys.path[:] = [sysdir] + list(extra_paths) + stdlib

    # Anything already imported from outside the narrowed path is stale: it
    # came from somewhere this analysis no longer trusts. Forget it, so a
    # later import of the same name finds the target's copy. PyXray's own
    # modules stay, because they are running.
    keep = ('pyxray', 'gdb')
    allowed = tuple(os.path.realpath(p) + os.sep for p in sys.path if p)
    unloaded = []
    for name, module in list(sys.modules.items()):
        if name.split('.')[0] in keep or name in sys.builtin_module_names:
            continue
        origin = getattr(module, '__file__', None)
        if not origin:
            continue
        if not os.path.realpath(origin).startswith(allowed):
            del sys.modules[name]
            unloaded.append(name)
    return sorted(unloaded)

GDB_PYTHON_SCRIPT_HEADER = """
import gdb

def addr2symbol(address):
    try:
        gdb_address = gdb.parse_and_eval(f'({address})')

        # Use GDB's `info symbol` to get the symbol at the address
        symbol_info = gdb.execute(f'info symbol {gdb_address}', to_string=True).strip()

        if symbol_info:
            print(f'___ADDRESS___{address}___ADDRESS______FUNC___{symbol_info}___FUNC___')
        else:
            print(f'___ADDRESS___{address}___ADDRESS______FUNC___NOTFOUND___FUNC___')
    except gdb.error as e:
        print(f'___ADDRESS___{address}___ADDRESS______ERROR___{e}___ERROR___')
"""

GDB_NO_DEMANGLE_INVOKE = "gdb.execute('set print demangle off')\n"
GDB_ADDR2SYMBOL_INVOKE = "addr2symbol(%s)\n"
GDB_QUIT_INVOKE = "gdb.execute('quit')\n"


def setup_logging(args):
    levels = {
        "critical": logging.CRITICAL,
        "error": logging.ERROR,
        "warn": logging.WARNING,
        "warning": logging.WARNING,
        "info": logging.INFO,
        "debug": logging.DEBUG,
    }
    level = levels.get(args.log.lower())
    if level is None:
        raise ValueError(
            f"log level given: {args.log}"
            f" -- must be one of: {' | '.join(levels.keys())}"
        )

    fmt = "%(asctime)s "
    fmt += "%(module)s:%(lineno)s [%(levelname)s] "
    fmt += "%(message)s"
    datefmt='%Y-%m-%dT%H:%M:%S'

    logging.basicConfig(level=level, format=fmt, datefmt=datefmt)

def parse_args():
    p = argparse.ArgumentParser(description='Process a single Python-aware shared library, produce bridges')
    p.add_argument(
        "-l",
        "--log",
        default="info",
        help=("Provide logging level. Example --log debug"),
    )
    p.add_argument(
        "-o",
        "--output",
        default=None,
        help=("Output file. Example --output leaf_bridges.json"),
    )
    p.add_argument(
        "-s",
        "--sysdir",
        default=None,
        help=("Optionally extend sys.path with this path. Example -s /tmp/mypackages"),
    )
    p.add_argument(
        "-x",
        "--extra-path",
        action="append",
        default=[],
        help=("Additional sys.path entries needed to import the candidates "
              "(e.g. a deployed application directory); libraries found "
              "under these paths are NOT treated as part of --sysdir"),
    )
    p.add_argument(
        "-p",
        "--package",
        default=None,
        help=("Package name. Used to construct FQNs when missing info."),
    )
    p.add_argument(
        "-i",
        "--input",
        default=None,
        help=("Absolute path to the candidates JSON file."),
    )

    return p.parse_args()

def run_gdb(symbol_addresses):
    with tempfile.NamedTemporaryFile(suffix=".py", mode='w') as cmd_file:
        cmd_file_path = cmd_file.name
        script = GDB_PYTHON_SCRIPT_HEADER
        script += GDB_NO_DEMANGLE_INVOKE
        for addr in symbol_addresses:
            script += GDB_ADDR2SYMBOL_INVOKE % addr
        script += GDB_QUIT_INVOKE

        cmd_file.write(script)
        cmd_file.flush()

        pid_self_str = str(os.getpid())

        gdb_launch_cmd = f'sudo gdb --batch -ex "source {cmd_file_path}" --pid {pid_self_str}'

        try:
            fout = tempfile.NamedTemporaryFile(delete=False)
            ferr = tempfile.NamedTemporaryFile(delete=False)
            p = subprocess.run(
                gdb_launch_cmd,
                shell=True,  # Run the command through the shell
                stdout=fout,
                stderr=ferr,
                text=True,  # Return output as a string (available in Python 3.7+)
            )
        except subprocess.CalledProcessError as e:
            print("subprocess run failed: %s" % e)
            raise
        fout.close()
        ferr.close()
        fout = open(fout.name, 'r')
        ferr = open(ferr.name, 'r')
        stdout = fout.read()
        stderr = ferr.read()
        log.debug(fout.name)
        log.debug(ferr.name)
        fout.close()
        ferr.close()
        try:
            os.remove(fout.name)
            os.remove(ferr.name)
        except Exception as e:
            log.warning(e)
        return stdout


class PyObject(ctypes.Structure):
    _fields_ = [
        ('ob_refcnt', ctypes.c_size_t),
        ('ob_type', ctypes.py_object),
    ]

class FunctionRecord(ctypes.Structure):
    _fields_ = [
        ("name", ctypes.c_char_p),  # char*
        ("doc", ctypes.c_char_p),  # char*
        ("signature", ctypes.c_char_p),  # char*
        ("args", ctypes.c_void_p * 3),
        ("impl", ctypes.c_void_p),  # function pointer
        ("data", ctypes.c_void_p * 3),  # void* data[3]
        ("free_data", ctypes.c_void_p),  # void (*free_data)(function_record*)
        ("policy", ctypes.c_int),  # pybind11::return_value_policy
        ("is_constructor", ctypes.c_uint8, 1),
        ("is_new_style_constructor", ctypes.c_uint8, 1),
        ("is_stateless", ctypes.c_uint8, 1),
        ("is_operator", ctypes.c_uint8, 1),
        ("is_method", ctypes.c_uint8, 1),
        ("is_setter", ctypes.c_uint8, 1),
        ("has_args", ctypes.c_uint8, 1),
        ("has_kwargs", ctypes.c_uint8, 1),
        ("prepend", ctypes.c_uint8, 1),
        ("nargs", ctypes.c_uint16),
        ("nargs_pos", ctypes.c_uint16),
        ("nargs_pos_only", ctypes.c_uint16),
        ("def_ptr", ctypes.c_void_p),  # PyMethodDef*
        ("scope", ctypes.c_void_p),  # pybind11::handle
        ("sibling", ctypes.c_void_p),  # pybind11::handle
        ("next", ctypes.c_void_p)  # function_record* (linked list)
    ]

class PyCapsule(ctypes.Structure):
    _fields_ = [
        ('ob_base', PyObject),
        ("pointer", ctypes.c_void_p),  # void* (stores the actual C pointer)
        ("name", ctypes.c_char_p),     # const char* (optional name)
        ("context", ctypes.c_void_p),  # void* (optional context)
        ("destructor", ctypes.c_void_p)  # void (*destructor)(PyObject*)
    ]


# from Include/methodobject.h:
class PyMethodDef(ctypes.Structure):
    _fields_ = [
        ('ml_name', ctypes.c_char_p),
        ('ml_meth', ctypes.c_void_p),
        ('ml_flags', ctypes.c_int),
        ('ml_doc', ctypes.c_char_p),
    ]

# from Include/cpython/methodobject.h:
class PyCFunctionObject(ctypes.Structure):
    _fields_ = [
        ('ob_base', PyObject),
        ('m_ml', ctypes.POINTER(PyMethodDef)),
        ('m_self', ctypes.py_object),
        ('m_module', ctypes.py_object),
        # (other fields aren't interesting here)
    ]

class PyDescrObject(ctypes.Structure):
    _fields_ = [
        ('ob_base', PyObject),
        ('d_type', ctypes.c_void_p),
        ('d_name', ctypes.c_void_p),
        ('d_qualname', ctypes.c_void_p),
        # (other fields aren't interesting here)
    ]

class PyMethodDescrObject(ctypes.Structure):
    _fields_ = [
        ('descr_common', PyDescrObject),
        ('d_method', ctypes.POINTER(PyMethodDef)),
        ('vectorcall', ctypes.c_void_p),
        # (other fields aren't interesting here)
    ]

class PyWrapperDescrObject(ctypes.Structure):
    _fields_ = [
        ('descr_common', PyDescrObject),
        ('d_base', ctypes.c_void_p),
        ('d_wrapped', ctypes.c_void_p),
        # (other fields aren't interesting here)
    ]

class PyMethodWrapperObject(ctypes.Structure):
    _fields_ = [
        ('ob_base', PyObject),
        ('descr', ctypes.POINTER(PyWrapperDescrObject)),
        # (other fields aren't interesting here)
    ]

class PyUFuncObject(ctypes.Structure):
    _fields_ = [
        ('ob_base', PyObject),
        ('nin', ctypes.c_int),
        ('nout', ctypes.c_int),
        ('nargs', ctypes.c_int),
        ('identity', ctypes.c_int),
        ('functions', ctypes.POINTER(ctypes.c_void_p)),
        ("data", ctypes.POINTER(ctypes.c_void_p)),
        ("ntypes", ctypes.c_int),
        # (other fields aren't interesting here)
    ]

def _is_pybind11_function(func, capsule):
    """A pybind11 function is a builtin whose __self__ is the capsule that
    holds its function record. A capsule's own methods (`cap.__dir__`,
    `cap.__reduce__`) also have a capsule as __self__: Cython stores a
    class's vtable in a `__pyx_vtable__` capsule, and reading that as a
    function record produced rows of cdef functions, differently on each
    run. The method's name tells them apart: pybind11 names are not
    attributes of the capsule type."""
    if type(capsule).__name__ != 'PyCapsule':
        return False
    return not hasattr(type(capsule), getattr(func, '__name__', '') or '')


def _under(real, prefix):
    return real == prefix or real.startswith(prefix.rstrip(os.sep) + os.sep)


def _is_toolchain_library(library):
    """True when a gdb hop landed in the analysis toolchain, not the target.

    The target is decided first: a scan's data directory lives under the
    pyxray checkout, and a `--syms-from-source` graft under data/install_source,
    so "under a tool prefix" alone would discard every bridge into them (and
    everything for a deployment under /usr). It did, silently: Pillow 37 -> 0.
    """
    real = os.path.realpath(library)
    for entry in TARGET_PREFIXES:
        if _under(real, entry):
            return False
    for entry in EXCLUDE_LIBS:
        if _under(real, entry):
            return True
    return False


def target_prefixes(sysdir):
    """The analysed tree and, for a tree of symlinks, what they point at."""
    prefixes = {os.path.realpath(sysdir)}
    try:
        entries = os.listdir(sysdir)
    except OSError:
        entries = []
    for name in entries:
        path = os.path.join(sysdir, name)
        if os.path.islink(path):
            real = os.path.realpath(path)
            prefixes.add(real if os.path.isdir(real) else os.path.dirname(real))
    return sorted(prefixes)


def configure_library_filters(sysdir):
    """Set TARGET_PREFIXES and EXCLUDE_LIBS for an analysis of `sysdir`,
    which is what `_is_toolchain_library` decides by."""
    global EXCLUDE_LIBS, TARGET_PREFIXES
    TARGET_PREFIXES = target_prefixes(sysdir)
    # a tool prefix that contains the target (the checkout holding data/)
    # says nothing about a hop: it would exclude the target itself
    target_real = os.path.realpath(sysdir)
    EXCLUDE_LIBS = [str(Path(sys.executable).resolve())] + [
        p for p in tool_prefixes() if not _under(target_real, p)]


def _import_module_from_real_parent(name, sysdir):
    """import_module(name), with a symlinked top-level imported from the
    directory it really lives in.

    OpenCV's loader compares realpath(sys.path[0]) with the real directory
    of cv2 and, when they differ, inserts the latter and re-imports: in a
    tree of symlinks that recursion fails ("recursion is detected") and
    every cv2 name yields no object. Put the real parent first for the
    duration of the import.
    """
    top = os.path.join(sysdir, name.split('.')[0])
    if not os.path.islink(top):
        return importlib.import_module(name)
    real_parent = os.path.dirname(os.path.realpath(top))
    saved = list(sys.path)
    sys.path.insert(0, real_parent)
    try:
        return importlib.import_module(name)
    finally:
        sys.path[:] = saved


def parse_gdb_line(line):
    ret = None

    notfound_pattern = r"___ADDRESS___(.*?)___ADDRESS______FUNC___NOTFOUND___FUNC___"
    match = re.search(notfound_pattern, line)

    if match:
        address = match.group(1)
        log.debug("Address: %s | NOTFOUND" % address)
        return ret

    pattern = r"___ADDRESS___(.*?)___ADDRESS______FUNC___(\S+)\s+in section\s+(\S+)\s+of\s+(.+)___FUNC___"
    match = re.search(pattern, line)

    if match:
        address = match.group(1)
        c_name = match.group(2)
        section = match.group(3)
        library = match.group(4)
        log.debug("Address: %s" % address)
        log.debug("C Name: %s" % c_name)
        log.debug("Library: %s" % library)

        ret = objects.PyCHop(None, address, c_name, section, library)
    else:
        log.debug(f"Could not match pat for line: {line}")

    return ret

def get_import_name_pairs(import_name):
    parts = import_name.split(".")
    pairs = []

    for i in range(1, len(parts)):
        prefix = ".".join(parts[:i])
        suffix = ".".join(parts[i:])
        pairs.append((prefix, suffix))
    return pairs

class Analyzer():
    def __init__(self, candidates_path, sysdir_path, output_file, package,
                 extra_paths=()):
        self.extra_paths = list(extra_paths)
        with open(candidates_path, 'r') as infile:
            self.candidates = json.loads(infile.read())
        log.info(f"SYSDIR_PATH = {sysdir_path}")
        self.package = package
        self.sysdir_path = sysdir_path
        self.output_file = output_file
        self.symbol_addresses = set()
        self.pyname_addr_pairs = []
        self.hops = []
        self.jump_libs = set()
        self.ignored_libs = set()
        self._lib_index = None

    def tree_relative(self, library):
        """The tree-relative path of a library a hop landed in, or None.

        gdb names the file the kernel mapped. In an analysis tree of
        symlinks that is the symlink's target, and a top-level imported
        from its real directory (cv2) maps its real path too; neither is
        "under the sysdir", yet both are the tree's files. Look the real
        path up in the index of the tree's libraries.
        """
        root = os.path.normpath(self.sysdir_path)
        lib = os.path.normpath(library)
        if os.path.commonpath([root, lib]) == root:
            return os.path.relpath(lib, start=root)
        return self.lib_index().get(os.path.realpath(lib))

    def lib_index(self):
        """realpath -> path relative to the analysed tree, for every .so in it.

        /proc/self/maps names the file the kernel mapped; in a run's analysis
        tree that is the symlink's target, while a bridge must carry the
        tree-relative path Ghidra keyed its graph by.
        """
        if self._lib_index is None:
            index = {}
            for dirpath, _dirs, files in os.walk(self.sysdir_path,
                                                 followlinks=True):
                for fn in files:
                    if not (fn.endswith('.so') or '.so.' in fn):
                        continue
                    full = os.path.join(dirpath, fn)
                    index.setdefault(
                        os.path.realpath(full),
                        os.path.relpath(full, self.sysdir_path))
            self._lib_index = index
            log.debug(f"Indexed {len(index)} shared libraries under "
                      f"{self.sysdir_path}")
        return self._lib_index

    def address_target(self, addr, maps):
        """(library, call-graph node name) for an address gdb cannot name.

        A stripped extension module keeps no symbol for its generated
        bindings, so `info symbol` answers nothing and the bridge used to be
        dropped. Ghidra names such a function after its address, which the
        live mapping still gives us.
        """
        resolved = maps.resolve(addr)
        if resolved is None:
            return None
        mapped_path, vaddr = resolved
        if _is_toolchain_library(mapped_path):
            self.ignored_libs.add(os.path.normpath(mapped_path))
            return None
        rel = self.lib_index().get(os.path.realpath(mapped_path))
        if rel is None:
            return None
        delta = ghidra.address_delta(
            os.path.join(self.sysdir_path, rel))
        if delta is None:
            return None
        return rel, ghidra.fun_node_name(vaddr, rel, delta)

    def check_bingo(self, obj, pyname):
        ret = 0
        if type(obj) == types.BuiltinFunctionType:
            ret = self.extract_cfunc_pycfunction(obj, pyname)
            x = getattr(obj, '__self__', None) # PyCapsule Object (if bingo)
            if x is not None and _is_pybind11_function(obj, x):
                ret = self.extract_cfunc_pybind11(x, pyname)
        elif isinstance(obj, type):
            # a class called at the site: its constructor slots
            ret = self.extract_cfunc_type_slots(obj, pyname)
        elif type(obj) == types.GetSetDescriptorType:
            ret = self.extract_cfunc_getsetdescriptor(obj, pyname)
        elif type(obj) == types.MethodDescriptorType:
            ret = self.extract_cfunc_pymethoddescr(obj, pyname)
        elif type(obj) == types.MethodWrapperType:
            ret = self.extract_cfunc_pymethodwrapper(obj, pyname)
        elif type(obj) == types.WrapperDescriptorType:
            ret = self.extract_cfunc_pywrapperdescr(obj, pyname)
        elif type(obj).__name__ == 'cython_function_or_method':
            ret = self.extract_cfunc_pycfunction(obj, pyname)
        elif type(obj).__name__ == 'ufunc' and (hasattr(obj, 'nin') and hasattr(obj, 'nout')):
            ret = self.extract_cfunc_numpy_ufunc(obj, pyname)

        return ret

    def extract_cfunc_type_slots(self, obj, pyname):
        """tp_new, tp_init and tp_call of a type: what a call of it runs."""
        from pyxray.object_layout import PyTypeObject
        type_struct = PyTypeObject.from_address(id(obj))
        found = False
        for slot in (type_struct.tp_new, type_struct.tp_init, type_struct.tp_call):
            if slot is not None and self.decide_bridge(pyname, slot) == 0:
                found = True
        return 0 if found else -1

    def extract_cfunc_getsetdescriptor(self, obj, pyname):
        from pyxray.object_layout import PyGetSetDescrObject
        gsd = PyGetSetDescrObject.from_address(id(obj)).d_getset[0]
        found = False
        for slot in (gsd.get, gsd.set) if gsd is not None else ():
            if slot is not None and self.decide_bridge(pyname, slot) == 0:
                found = True
        return 0 if found else -1

    def decide_bridge(self, pyname, addr):
        self.symbol_addresses.add(addr)
        pyname_addr = {"pyname": pyname, "address": addr}
        if pyname_addr not in self.pyname_addr_pairs:
            self.pyname_addr_pairs.append(pyname_addr)
        else:
            pass
        return 0

    def extract_cfunc_pycfunction(self, obj, pyname):
        func = PyCFunctionObject.from_address(id(obj))
        addr = func.m_ml[0].ml_meth
        return self.decide_bridge(pyname, addr)

    def extract_cfunc_pymethoddescr(self, obj, pyname):
        func = PyMethodDescrObject.from_address(id(obj))
        addr = func.d_method[0].ml_meth
        return self.decide_bridge(pyname, addr)

    def extract_cfunc_pymethodwrapper(self, obj, pyname):
        wrap = PyMethodWrapperObject.from_address(id(obj))
        addr = wrap.descr[0].d_wrapped
        return self.decide_bridge(pyname, addr)

    def extract_cfunc_pywrapperdescr(self, obj, pyname):
        descr = PyWrapperDescrObject.from_address(id(obj))
        addr = descr.d_wrapped
        return self.decide_bridge(pyname, addr)

    def extract_cfunc_numpy_ufunc(self, obj, pyname):
        ufunc = PyUFuncObject.from_address(id(obj))
        func_array_ptr = ufunc.functions
        num_funcs = ufunc.ntypes
        function_pointers = []
        i = 0
        while i < num_funcs:
            function_pointers.append(func_array_ptr[i])
            i += 1

        log.debug(f'pyname = {pyname}, len_pointers = {len(function_pointers)}, pointers = {function_pointers}')

        ret = 0
        for addr in function_pointers:
            ret += self.decide_bridge(pyname, addr)

        return ret

    def extract_cfunc_pybind11(self, obj, pyname):
        capsule = ctypes.cast(id(obj), ctypes.POINTER(PyCapsule))
        func_record = ctypes.cast(capsule[0].pointer, ctypes.POINTER(FunctionRecord))

        ret1 = -1
        ret2 = -1

        impl = func_record[0].impl
        ret1 = self.decide_bridge(pyname, impl)

        data = func_record[0].data[0]
        if data is not None:
            ret2 = self.decide_bridge(pyname, data)

        if ret1 < 0 and ret2 < 0:
            return -1
        else:
            return 0


    def try_import(self, name):
        pairs = get_import_name_pairs(name)
        found = []
        for m, rest in pairs:
            log.debug(f'm = {m}, rest = {rest}')
            obj = None
            module = None
            success = True
            babushka = rest.split('.')
            try:
                module = _import_module_from_real_parent(m, self.sysdir_path)
            except Exception as e:
                success = False
                log.debug(e)
                continue
            obj = module
            for o in babushka:
                try:
                    obj = getattr(obj, o)
                except Exception as e:
                    obj = None
                    success = False
                    log.debug(e)
                    break
            if success:
                found.append(obj)
        if len(found) == 0:
            log.warn(f"No object for pyname {name} found")
        return found

    def internal_analyze_single(self, candidate):
        log.debug(f"internal candidate = {candidate}")
        clean = candidate.replace('/', '.')
        clean = clean.lstrip('.')
        try:
            objs = self.try_import(clean)
        except Exception as e:
            log.error("analyze_single: %s" % e)
            raise

        for obj in objs:
            self.check_bingo(obj, candidate)

    def external_analyze_single(self, candidate):
        if '.builtin' in candidate:
            return
        clean = candidate.split("//")[-1]
        try:
            objs = self.try_import(clean)
        except Exception as e:
            log.error("analyze_single: %s" % e)
            raise
        for obj in objs:
            self.check_bingo(obj, candidate)


    def process(self):
        # From here on, an import must resolve inside the analysed tree.
        saved_path = list(sys.path)
        unloaded = isolate_import_path(self.sysdir_path, self.extra_paths)
        configure_library_filters(self.sysdir_path)
        log.info(f"TARGET_PREFIXES = {TARGET_PREFIXES}")
        log.info(f'Import path narrowed to the analysed tree; '
                 f'{len(unloaded)} toolchain module(s) unloaded')
        log.debug(f'ANALYZE_CANDIDATES, PROCESSING {self.package}')
        try:
            for c in self.candidates['internal']:
                self.internal_analyze_single(c)
            for c in self.candidates['external']:
                self.external_analyze_single(c)
        finally:
            sys.path[:] = saved_path
        log.info('Running GDB')
        gdb_output = run_gdb(self.symbol_addresses)
        for line in gdb_output.splitlines():
            hop = parse_gdb_line(line)
            if hop is not None:
                self.hops.append(hop)
        if (len(self.symbol_addresses) != len(self.hops)):
            log.info(("len(symbol_addresses) = %s != %s = len(hops)"
                   % (len(self.symbol_addresses), len(self.hops))))
        else:
            log.info("len(hops) = %s" % len(self.hops))

        log.info("len(pyname_addr_pairs) = %s" % len(self.pyname_addr_pairs))

        log.info(f"EXCLUDE_LIBS = {EXCLUDE_LIBS}")

        bridges = []

        addr2hop = {}
        for h in self.hops:
            addr2hop.setdefault(h.address, h)

        maps = utils.ProcessMaps()
        by_symbol = by_address = unresolved = 0

        for p in self.pyname_addr_pairs:
            h = addr2hop.get(p["address"])
            if h is not None:
                if not _is_toolchain_library(h.library) \
                        and h.library not in self.ignored_libs:
                    jl_clean = self.tree_relative(h.library)
                    if jl_clean is not None:
                        bridges.append(objects.PyCBridge(p['pyname'], h.cfunc, jl_clean))
                        self.jump_libs.add(jl_clean)
                        by_symbol += 1
                    else:
                        lib_norm = os.path.normpath(h.library)
                        log.debug(f"{lib_norm} is not in the tree under {self.sysdir_path}. Ignoring...")
                        self.ignored_libs.add(lib_norm)
                h.pyname = p["pyname"]
                continue

            # gdb knew no symbol for this address: the target is a static
            # function of a stripped extension module. Name it the way the
            # binary call graph does, after its address.
            target = self.address_target(p["address"], maps)
            if target is None:
                unresolved += 1
                log.warning(f"No symbol and no address match for pyname "
                            f"{p['pyname']}")
                continue
            jl_clean, cfunc = target
            log.debug(f"ADDRESS MATCH: {p['pyname']} -> {cfunc} in {jl_clean}")
            bridges.append(objects.PyCBridge(p['pyname'], cfunc, jl_clean))
            self.jump_libs.add(jl_clean)
            by_address += 1

        log.info(f"Bridges by symbol: {by_symbol}, by address: {by_address}, "
                 f"unresolved: {unresolved}")

        result = {'count_internal': None, 'count_external': None, 'jump_libs': list(self.jump_libs),
                  'ignored_libs': list(self.ignored_libs), 'internal': [], 'external': []}
        for b in bridges:
            if b.pyname.startswith('//'):
                result['external'].append(b.to_dict())
            else:
                result['internal'].append(b.to_dict())
        result['count_internal'] = len(result['internal'])
        result['count_external'] = len(result['external'])
        if self.output_file is None:
            log.info(json.dumps(result, indent=2))
        else:
            with open(self.output_file, 'w') as outfile:
                outfile.write(json.dumps(result, indent=2))

def do_one(candidates_path, sysdir_path, output_file, pkg):
    analyzer = Analyzer(candidates_path, sysdir_path, output_file, pkg)
    analyzer.process()


def main():
    args = parse_args()
    setup_logging(args)
    if args.input is None:
        log.error("Must give input file path")
        sys.exit(1)
    json_path = args.input
    if not os.path.exists(json_path):
        log.error(f"Input file {json_path} does not exist")
        sys.exit(1)
    output_file = args.output
    if args.package is None:
        log.warning("No package name given. Candidate resolution might fail...")
    analyzer = Analyzer(args.input, args.sysdir, output_file, args.package,
                        extra_paths=args.extra_path)
    analyzer.process()

if __name__ == "__main__":
    main()
