import os
import gc
import time
import re
import sys
import queue
import ctypes
import types
import logging
import argparse
import importlib
import json
import multiprocessing

from pathlib import Path

import subprocess
import tempfile

from pyxray import objects
from pyxray import utils
from pyxray import paths
from pyxray import ghidra

# Placeholder for missing variable referenced in original code
PACKAGES_3 = []

EXCLUDE_LIBS = [str(Path(sys.executable).resolve())]

log = logging.getLogger(__name__)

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
    p = argparse.ArgumentParser(description='Process a Python package, produce bridges.')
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
        help=("Output file. Example --output bridges.json"),
    )
    p.add_argument(
        "-p",
        "--packages",
        nargs='+',
        help=("Package names. Used to construct FQNs when missing info."),
    )
    p.add_argument(
        "-n",
        "--naked",
        nargs='+',
        help=("Naked modules under sysdir. Sometimes happens."),
    )
    p.add_argument(
        "-s",
        "--sysdir",
        default=None,
        help=("Optionally extend sys.path with this path. Example -s /tmp/mypackages"),
    )
    p.add_argument(
        "-u",
        "--pkg-uuid",
        default=None,
        help=("The <name>/<version> label to prefix reported library paths "
              "with (paths.pkg_label). Defaults to the sysdir's last two "
              "path components, which is only right when the sysdir is an "
              "install tree; pass it explicitly when analysing a run's "
              "analysis tree."),
    )
    p.add_argument(
        "--no-gc-heap",
        dest="gc_heap",
        action="store_false",
        help=("Skip the GC heap scan: the enumeration of every object the "
              "garbage collector tracks, run after each module's walk rows "
              "are posted. On by default; the output records `gc_heap`."),
    )
    return p.parse_args()


def run_gdb(symbol_addresses):
    if not symbol_addresses:
        log.info("No symbol addresses to resolve with GDB.")
        return ""

    log.info(f"Preparing to run GDB for {len(symbol_addresses)} addresses.")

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

        # XXX: Need sudo, because otherwise can't trace process.
        gdb_launch_cmd = f'sudo gdb --batch -ex "source {cmd_file_path}" --pid {pid_self_str}'
        log.debug(f"GDB Launch Command: {gdb_launch_cmd}")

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
            log.error("subprocess run failed: %s" % e)
            raise
        fout.close()
        ferr.close()

        fout = open(fout.name, 'r')
        ferr = open(ferr.name, 'r')
        stdout = fout.read()
        stderr = ferr.read()

        if stderr:
            log.debug(f"GDB STDERR: {stderr}")

        fout.close()
        ferr.close()
        try:
            os.remove(fout.name)
            os.remove(ferr.name)
        except Exception as e:
            log.debug(f"Failed to remove temp files: {e}")

        # gdb that cannot attach prints "ptrace: Operation not permitted."
        # and exits; the walk went on, named every bridge FUN_<address>,
        # and those names matched neither the static scan nor a binary
        # call graph of an unstripped file. A missing sudo fails the same
        # way.
        if p.returncode != 0 or re.search(
                r'ptrace: |Could not attach|sudo: ', stderr):
            raise utils.PyXrayError(
                f"gdb could not attach to the walk's process (exit "
                f"{p.returncode}): {stderr.strip()[:200] or 'no output'}. "
                f"The walk needs ptrace: in Docker add --cap-add=SYS_PTRACE; "
                f"on a host set kernel.yama.ptrace_scope=0 or run as root.")

        log.info("GDB execution completed.")
        return stdout

# from Include/object.h:
class PyObject(ctypes.Structure):
    _fields_ = [
        ('ob_refcnt', ctypes.c_size_t),
        ('ob_type', ctypes.py_object),
    ]


# XXX: Pybind11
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

class PyGetSetDef(ctypes.Structure):
    _fields_ = [
        ('name', ctypes.c_char_p),
        ('get', ctypes.c_void_p),
        ('set', ctypes.c_void_p),
        ('doc', ctypes.c_char_p),
        ('closure', ctypes.c_void_p),
    ]

class PyGetSetDescrObject(ctypes.Structure):
    _fields_ = [
        ('descr_common', PyDescrObject),
        ('d_getset', ctypes.POINTER(PyGetSetDef)),
    ]

PyObject_p = ctypes.py_object
Py_ssize_t = ctypes.c_ssize_t
class PyTypeObject(ctypes.Structure):
    _fields_ = [
    ('ob_base', PyObject),
    ('ob_size', Py_ssize_t),
    ('tp_name', ctypes.c_char_p),
    ('tp_basicsize', ctypes.c_void_p),
    ('tp_itemsize', Py_ssize_t),
    ('tp_dealloc', ctypes.c_void_p),
    ('tp_vectorcall_offset', Py_ssize_t),
    ('tp_getattr', ctypes.c_void_p),
    ('tp_setattr', ctypes.c_void_p),
    ('tp_as_async', ctypes.c_void_p),
    ('tp_repr', ctypes.c_void_p),
    ('tp_as_number', ctypes.c_void_p),
    ('tp_as_sequence', ctypes.c_void_p),
    ('tp_as_mapping', ctypes.c_void_p),
    ('tp_hash', ctypes.c_void_p),
    ('tp_call', ctypes.c_void_p),
    ('tp_str', ctypes.c_void_p),
    ('tp_getattro', ctypes.c_void_p),
    ('tp_setattro', ctypes.c_void_p),
    ('tp_as_buffer', ctypes.c_void_p),
    ('tp_flags', ctypes.c_ulong),
    ('tp_doc', ctypes.c_char_p),
    ('tp_traverse', ctypes.c_void_p),
    ('tp_clear', ctypes.c_void_p),
    ('tp_richcompare', ctypes.c_void_p),
    ('tp_weaklistoffset', Py_ssize_t),
    ('tp_iter', ctypes.c_void_p),
    ('tp_iternext', ctypes.c_void_p),
    ('tp_methods', ctypes.c_void_p),
    ('tp_members', ctypes.c_void_p),
    ('tp_getset', ctypes.POINTER(PyGetSetDef)),
    ('tp_base', ctypes.c_void_p),
    ('tp_dict', ctypes.c_void_p),
    ('tp_descr_get', ctypes.c_void_p),
    ('tp_descr_set', ctypes.c_void_p),
    ('tp_dictoffset', Py_ssize_t),
    ('tp_init', ctypes.c_void_p),
    ('tp_alloc', ctypes.c_void_p),
    ('tp_new', ctypes.c_void_p),
    ('tp_free', ctypes.c_void_p),
    ('tp_is_gc', ctypes.c_void_p),
    ('tp_bases', ctypes.c_void_p),
    ('tp_mro', ctypes.c_void_p),
    ('tp_cache', ctypes.c_void_p),
    ('tp_subclasses', ctypes.c_void_p),
    ('tp_weaklist', ctypes.c_void_p),
    ('tp_del', ctypes.c_void_p),
    ('tp_version_tag', ctypes.c_uint),
    ('tp_finalize', ctypes.c_void_p),
    ('tp_vectorcall', ctypes.c_void_p),]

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
        log.debug(f"Parsed GDB Line -> Address: {address}, C Name: {c_name}, Lib: {library}")

        ret = objects.PyCHop(None, address, c_name, section, library)
    else:
        log.debug("Could not match pat for line:\n %s" % line)

    return ret

SLOT_PREFIX = 'slot:'
# the name of a GC-found object nothing could name: `<gc:<type name>>`
GC_PLACEHOLDER = '<gc:'


def type_name(t):
    try:
        return f"{t.__module__}.{t.__qualname__}"
    except Exception:
        return repr(t)


def chain_attrs(pyname, kind, module_name):
    """The attribute names under which the walk reached a pointer as an
    attribute of an object: what the resolver's `<M>**.z` may match.

    A slot is named after its type and a module-level function after the
    module (`M.f` is resolved by identity, not as a chain), so neither
    counts; a pybind11 method reached through its instancemethod does."""
    if not pyname or (kind or '').startswith(SLOT_PREFIX):
        return set()
    parts = pyname.split('.')
    while parts and parts[-1] in ('__func__', '__wrapped__'):
        parts.pop()
    if len(parts) < 2:
        return set()
    if module_name and '.'.join(parts[:-1]) == module_name:
        return set()
    return {parts[-1]}


def _is_type(obj):
    """`obj` really is a type object. `isinstance` also believes an object
    whose `__class__` attribute says so, and reading a PyTypeObject out of
    such an object read garbage pointers until the process crashed (the GC
    heap scan, Python 3.10, in a process that had imported numpy)."""
    return issubclass(type(obj), type)


def is_dunder(attr):
    return attr.startswith('__') and attr.endswith('__')

class Analyzer():
    def __init__(self, package_path, sysdir_path, module_path, output_file,
                 pkg_uuid=None, gc_heap=True):
        log.info(f"Initializing Analyzer for module: {module_path}")
        self.is_native_extension = False
        self.module_path = module_path
        self.package_path = package_path
        self.mod_import_name = None
        self.sysdir_path = sysdir_path
        # The `<normalized name>/<version>` label every reported library path
        # is prefixed with (paths.pkg_label). It used to be read off the
        # sysdir's own path, which only works while the sysdir is an install
        # tree; a run's analysis tree (the binaries Ghidra really reads) is
        # not named that way, so the caller passes the label instead.
        self.pkg_uuid = pkg_uuid or '/'.join(
            os.path.normpath(self.sysdir_path).split(os.sep)[-2:])
        if '/' in self.pkg_uuid:
            self.package_name, self.package_version = self.pkg_uuid.rsplit('/', 1)
        else:
            self.package_name, self.package_version = self.pkg_uuid, ''
        self.relimp_name = os.path.basename(package_path)
        self._lib_index = None
        self.visited = set()
        self.output_file = output_file
        self.symbol_addresses = set()
        self.addr2pyname = {}
        self.pyname_addr_pairs = []
        self.hops = []
        self.mod_pointers = []
        self.jump_libs = set()
        self.modules = []
        self.max_recurse_depth = 1000000
        self.types_encountered = {}

        self.objects_examined = 0
        self.callable_objects = 0
        self.foreign_callable_objects = 0

        # Every path that reached an address, with what kind of pointer it
        # was and the type that owns it. decide_bridge keeps one name per
        # address; the resolver's `<M>**.z` rule needs all the attributes.
        self.paths = {}
        self._kind = None
        self._owner = None

        # Which enumeration is running ('walk', 'types', 'gc') and the
        # addresses only the GC heap scan found. The scan runs unless
        # `--no-gc-heap` says not to, after the walk's rows are posted.
        self.gc_heap = gc_heap
        self._phase = 'walk'
        self.gc_addrs = set()

    def _pointer(self, kind, owner_of=None, obj=None):
        """Say what the next decide_bridge calls record."""
        self._kind = kind
        try:
            self._owner = owner_of(obj) if owner_of else None
        except Exception:
            self._owner = None

    def row_facts(self, addr):
        """`attrs`, `owners` and `kinds` of one address, for its bridge."""
        attrs, owners, kinds = set(), set(), set()
        for pyname, kind, owner in self.paths.get(addr, ()):
            kinds.add(kind or '?')
            if owner:
                owners.add(owner)
            attrs.update(chain_attrs(pyname, kind, self.mod_import_name))
        return {'attrs': sorted(attrs), 'owners': sorted(owners),
                'kinds': sorted(kinds)}

    def check_bingo(self, obj, pyname):
        self.foreign_callable_objects += 1
        ret = 0
        obj_type = type(obj)

        # Verbose logging for bingo checking
        # log.debug(f"Checking bingo for {pyname} (Type: {obj_type})")

        if obj_type == types.BuiltinFunctionType:
            log.debug(f"Found BuiltinFunctionType: {pyname}")
            ret = self.extract_cfunc_pycfunction(obj, pyname)
            x = getattr(obj, '__self__', None) # PyCapsule Object (if bingo)
            if x is not None:
                from pyxray.analyze_candidates import _is_pybind11_function
                if _is_pybind11_function(obj, x):
                    log.debug(f"Found PyCapsule inside BuiltinFunction: {pyname}")
                    ret = self.extract_cfunc_pybind11(x, pyname)
        elif obj_type == types.MethodDescriptorType:
            log.debug(f"Found MethodDescriptorType: {pyname}")
            ret = self.extract_cfunc_pymethoddescr(obj, pyname)
        elif obj_type == types.MethodWrapperType:
            log.debug(f"Found MethodWrapperType: {pyname}")
            ret = self.extract_cfunc_pymethodwrapper(obj, pyname)
        elif obj_type == types.WrapperDescriptorType:
            log.debug(f"Found WrapperDescriptorType: {pyname}")
            ret = self.extract_cfunc_pywrapperdescr(obj, pyname)
        elif obj_type.__name__ == 'cython_function_or_method':
            log.debug(f"Found Cython Function: {pyname}")
            ret = self.extract_cfunc_pycfunction(obj, pyname)
        elif "cython_function" in obj_type.__name__:
            log.debug(f"Found Cython-like Function: {pyname}")
            ret = self.extract_cfunc_pycfunction(obj, pyname)
        elif obj_type.__name__ == 'ufunc' and (hasattr(obj, 'nin') and hasattr(obj, 'nout')):
            log.debug(f"Found NumPy ufunc: {pyname}")
            ret = self.extract_cfunc_numpy_ufunc(obj, pyname)
        elif obj_type == types.GetSetDescriptorType:
            if not self.package_name == 'grpcio':
                log.debug(f"Found GetSetDescriptorType: {pyname}")
                ret = self.extract_cfunc_getsetdescriptor(obj, pyname)
        else:
            try:
                if _is_type(obj):
                    # log.debug(f"Inspecting TYPE object: {pyname}")
                    ret = self.extract_cfunc_auxfuncs(obj, pyname)
                    # Also extract methods defined in tp_methods
                    ret += self.extract_cfunc_tp_methods(obj, pyname)
                else:
                    x = getattr(obj, '__self__', None)
                    if _is_type(x):
                        # log.debug(f"Inspecting TYPE object via __self__: {pyname}")
                        ret = self.extract_cfunc_auxfuncs(x, pyname)
                        ret += self.extract_cfunc_tp_methods(x, pyname)

                    ret = self.extract_cfunc_auxfuncs(type(obj), pyname)
                    ret += self.extract_cfunc_tp_methods(type(obj), pyname)
            except Exception as e:
                log.error(f"Error checking bingo for {pyname}: {e}")

        return ret

    def recursive_inspect(self, obj, pyname, current_module, depth):
        log.info(f"Starting recursive inspect on {pyname}")
        pending = [[obj, pyname]]
        cur_dotlength = len(pyname.split('.'))
        already_seen = 0
        self.seen = set()
        self.types_encountered = {}
        pending_ptypes = {}
        ignore_types = set()
        visited = 0

        prev_toptype = None

        default_types = [types.FunctionType,
                     types.GeneratorType, types.CoroutineType,
                     types.AsyncGeneratorType, types.CodeType,
                     types.CellType, types.MethodType,
                     types.BuiltinFunctionType, types.WrapperDescriptorType,
                     types.MethodWrapperType,
                     types.MethodDescriptorType, types.ClassMethodDescriptorType,
                     types.ModuleType,
                     types.GenericAlias,
                     types.FrameType,
                     types.MemberDescriptorType, types.MappingProxyType]


        while len(pending) > 0:
            obj, pyname = pending.pop(0)
            if 'np.ma' in pyname:
                continue
            if 'Timestamp' in pyname:
                continue

            tobj = type(obj)
            if tobj in ignore_types:
                continue

            visited += 1
            if visited % 10000 == 0:
                log.debug(f"Recursive Inspect Visited Count: {visited}. Pending: {len(pending)}")

            dotlength = len(pyname.split('.'))
            if dotlength > cur_dotlength:
                cur_dotlength = dotlength
                log.debug(f"Reached new max dot-depth: {cur_dotlength} at {pyname}")

            ret = self.check_bingo(obj, pyname)
            if ret < 0:
                continue

            for k in dir(obj):
                try:
                    v = getattr(obj, k)
                except Exception as e:
                    continue
                ident = (id(v), type(v))
                self.objects_examined += 1
                if callable(v):
                    self.callable_objects += 1
                if ident in self.seen:
                    already_seen += 1
                    continue
                else:
                    self.seen.add(ident)
                vtype = type(v)
                if vtype == types.ModuleType:
                    if hasattr(v, '__file__'):
                        p = getattr(v, '__file__')
                        try:
                            # log.debug(f"Checking module file path: {p}")
                            if os.path.commonpath([self.package_path, p]) != self.package_path:
                                # log.debug(f"Ignoring module {k} (external path: {p})")
                                continue
                            else:
                                if p not in self.seen:
                                    log.debug(f"Accepting internal module {k}: {p}")
                                    self.seen.add(p)
                                else:
                                    continue
                        except Exception as e:
                            log.debug(f"Error checking path for module {k}: {e}")
                            continue

                if vtype in ignore_types:
                    continue
                if tobj not in default_types and v.__class__.__module__ != 'builtins':
                    if tobj not in pending_ptypes.keys():
                        pending_ptypes[tobj] = 1
                    else:
                        pending_ptypes[tobj] += 1

                pending.append([v, pyname + '.' + k])

                # Dynamic Logging for queue health
                if len(pending) > 0 and len(pending) % 100000 == 0:
                    log.info(f"Queue Size Warning: {len(pending)} items pending.")
                if len(pending) % 200000 == 0:
                    log.info(f"Analyzing dominant types in pending queue...")
                    stotal = sum(pending_ptypes.values())
                    if stotal > 0:
                        pcts = []
                        for tk, tv in pending_ptypes.items():
                            pct = round((tv/stotal) * 100, 2)
                            pcts.append([tk, pct])
                        pcts = sorted(pcts, key=lambda x: x[1], reverse=True)
                        for pct in pcts[:10]:
                            log.debug(f"  Type {pct[0]}: {pct[1]}%")
                        curr_toptype = pcts[0][0]
                        if curr_toptype == prev_toptype:
                            log.warning(f"Auto-ignoring type due to high volume: {curr_toptype}")
                            ignore_types.add(curr_toptype)
                            del pending_ptypes[curr_toptype]
                        else:
                            prev_toptype = curr_toptype

            self.seen.add((id(obj), type(obj)))

        log.info(f"Recursive inspection finished. Total visited: {visited}")

    def decide_bridge(self, pyname, addr):
        if addr is None:
            return -1
        if addr:
            self.paths.setdefault(addr, set()).add(
                (pyname, self._kind, self._owner))

        if addr not in self.symbol_addresses:
            log.debug(f"NEW BRIDGE CANDIDATE: {pyname} at {hex(addr)}")
            self.symbol_addresses.add(addr)
            self.addr2pyname[addr] = pyname
            if self._phase == 'gc':
                self.gc_addrs.add(addr)
            return 0
        else:
            # A GC object nothing could name, then a named one with the
            # same pointer: keep the name
            if not pyname.startswith(GC_PLACEHOLDER) \
                    and self.addr2pyname[addr].startswith(GC_PLACEHOLDER):
                log.debug(f"UPDATING BRIDGE NAME: {hex(addr)} from {self.addr2pyname[addr]} to {pyname}")
                self.addr2pyname[addr] = pyname
            else:
                log.debug(f"DUPLICATE ADDRESS: {hex(addr)} already seen as {self.addr2pyname[addr]}")
            return -1

    def extract_cfunc_pycfunction(self, obj, pyname):
        self._pointer('function')
        func = PyCFunctionObject.from_address(id(obj))
        addr = func.m_ml[0].ml_meth
        log.debug(f"Extracting PyCFunction: {pyname} -> {hex(addr) if addr else 'None'}")
        return self.decide_bridge(pyname, addr)

    def extract_cfunc_pymethoddescr(self, obj, pyname):
        self._pointer('method', lambda o: type_name(o.__objclass__), obj)
        func = PyMethodDescrObject.from_address(id(obj))
        addr = func.d_method[0].ml_meth
        return self.decide_bridge(pyname, addr)

    def extract_cfunc_pymethodwrapper(self, obj, pyname):
        self._pointer('method-wrapper', lambda o: type_name(type(o.__self__)),
                      obj)
        wrap = PyMethodWrapperObject.from_address(id(obj))
        addr = wrap.descr[0].d_wrapped
        return self.decide_bridge(pyname, addr)

    def extract_cfunc_pywrapperdescr(self, obj, pyname):
        self._pointer('wrapper', lambda o: type_name(o.__objclass__), obj)
        descr = PyWrapperDescrObject.from_address(id(obj))
        addr = descr.d_wrapped
        return self.decide_bridge(pyname, addr)

    def extract_cfunc_numpy_ufunc(self, obj, pyname):
        self._pointer('ufunc')
        ufunc = PyUFuncObject.from_address(id(obj))
        func_array_ptr = ufunc.functions
        num_funcs = ufunc.ntypes
        function_pointers = []
        i = 0
        while i < num_funcs:
            function_pointers.append(func_array_ptr[i])
            i += 1

        log.debug(f'Numpy UFunc {pyname}: Found {len(function_pointers)} function pointers.')

        ret = 0
        for addr in function_pointers:
            ret += self.decide_bridge(pyname, addr)

        return ret

    def extract_cfunc_pybind11(self, obj, pyname):
        self._pointer('pybind11')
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

    def extract_cfunc_getsetdescriptor(self, obj, pyname):
        self._pointer('getset', lambda o: type_name(o.__objclass__), obj)
        function_pointers = []
        descr = PyGetSetDescrObject.from_address(id(obj))
        gsd = descr.d_getset[0]
        if gsd is not None:
            if gsd.get is not None:
                function_pointers.append(gsd.get)
            if gsd.set is not None:
                function_pointers.append(gsd.set)

        found_one = False
        for f in function_pointers:
            ret = self.decide_bridge(pyname, f)
            if ret == 0:
                found_one = True
        if found_one:
            return 0
        else:
            return -1

    def extract_cfunc_tp_methods(self, obj, pyname):
        """
        Iterates over the tp_methods slot of a PyTypeObject.
        """
        if not _is_type(obj):
            return 0

        # Create a ctypes structure for the Type
        type_struct = PyTypeObject.from_address(id(obj))

        # tp_methods is defined as c_void_p in your structure
        if not type_struct.tp_methods:
            # log.debug(f"No tp_methods for {pyname}")
            return 0

        self._pointer('tp_method', type_name, obj)
        # Cast the void* to a pointer to PyMethodDef
        # We assume it points to an array, so we can index into it.
        methods_ptr = ctypes.cast(type_struct.tp_methods, ctypes.POINTER(PyMethodDef))

        count = 0
        i = 0
        # log.debug(f"Scanning tp_methods for {pyname}...")
        while True:
            # Access the PyMethodDef at index i
            method_def = methods_ptr[i]

            # The array is terminated by an entry with ml_name == NULL
            if not method_def.ml_name:
                break

            try:
                method_name = method_def.ml_name.decode('utf-8', errors='ignore')
            except:
                method_name = "UNKNOWN"

            method_addr = method_def.ml_meth

            # Construct the bridge name: Module.Class.MethodName
            full_pyname = f"{pyname}.{method_name}"

            # Use INFO log level as requested to clearly show the methods
            log.debug(f"  [Method] {method_name} -> {hex(method_addr)} in {pyname}")

            # Send to bridge decision logic
            self.decide_bridge(full_pyname, method_addr)

            count += 1
            i += 1

        # log.debug(f"Finished scanning tp_methods for {pyname}. Found {count} methods.")
        return count

    def extract_cfunc_auxfuncs(self, obj, pyname):
        if not _is_type(obj):
            return

        self.objects_examined += 22

        addr = id(obj)
        type_struct = PyTypeObject.from_address(addr)
        function_pointers = []

        # Helper to safely append and log
        def check_and_append(func_ptr, name_suffix):
            if func_ptr is not None:
                function_pointers.append((func_ptr, name_suffix))
                # log.debug(f"  Found auxfunc {name_suffix} for {pyname}")

        try:
            name = type_struct.tp_name.decode('utf-8', errors='ignore')
            # Use INFO log level to explicitly print the tp_name found
            log.debug(f"Inspecting Type: {pyname} | tp_name: {name}")
        except:
            name = "UNKNOWN_TYPE"
            log.debug(f"Inspecting Type: {pyname} | tp_name: <DECODE ERROR>")

        if self.package_name not in PACKAGES_3:
            check_and_append(type_struct.tp_dealloc, "tp_dealloc")

        check_and_append(type_struct.tp_getattr, "tp_getattr")
        check_and_append(type_struct.tp_setattr, "tp_setattr")
        check_and_append(type_struct.tp_repr, "tp_repr")
        check_and_append(type_struct.tp_hash, "tp_hash")
        check_and_append(type_struct.tp_call, "tp_call")
        check_and_append(type_struct.tp_getattro, "tp_getattro")
        check_and_append(type_struct.tp_setattro, "tp_setattro")
        check_and_append(type_struct.tp_traverse, "tp_traverse")
        check_and_append(type_struct.tp_clear, "tp_clear")
        check_and_append(type_struct.tp_richcompare, "tp_richcompare")
        check_and_append(type_struct.tp_iter, "tp_iter")
        check_and_append(type_struct.tp_iternext, "tp_iternext")
        check_and_append(type_struct.tp_descr_get, "tp_descr_get")
        check_and_append(type_struct.tp_descr_set, "tp_descr_set")
        check_and_append(type_struct.tp_init, "tp_init")
        check_and_append(type_struct.tp_alloc, "tp_alloc")
        check_and_append(type_struct.tp_new, "tp_new")
        check_and_append(type_struct.tp_free, "tp_free")
        check_and_append(type_struct.tp_is_gc, "tp_is_gc")
        check_and_append(type_struct.tp_del, "tp_del")
        check_and_append(type_struct.tp_finalize, "tp_finalize")
        check_and_append(type_struct.tp_vectorcall, "tp_vectorcall")

        self.callable_objects += len(function_pointers)

        if len(function_pointers) > 0:
            log.debug(f"Found {len(function_pointers)} auxfuncs for type {pyname}")

        found_one = False
        for f, slot in function_pointers:
            self._pointer(SLOT_PREFIX + slot, type_name, obj)
            ret = self.decide_bridge(pyname, f)
            if ret == 0:
                found_one = True
        return 0

    def lib_index(self):
        """realpath -> path relative to the analysed tree, for every .so in it.

        /proc/self/maps names the file the kernel mapped, which is the
        symlink's target when the analysed tree is a symlink farm (a run's
        analysis tree is exactly that). The tree-relative path is what a
        bridge must carry, so the two have to be joined by realpath.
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
        """(library, call-graph node name) for an address with no symbol."""
        resolved = maps.resolve(addr)
        if resolved is None:
            return None
        mapped_path, vaddr = resolved
        rel = self.lib_index().get(os.path.realpath(mapped_path))
        if rel is None:
            return None
        delta = ghidra.address_delta(
            os.path.join(self.sysdir_path, rel))
        if delta is None:
            return None
        return (os.path.join(self.pkg_uuid, rel),
                ghidra.fun_node_name(vaddr, rel, delta))

    def _row(self, pair, cfunc, library):
        row = dict(objects.PyCBridge(pair['pyname'], cfunc, library).to_dict(),
                   **self.row_facts(pair['address']))
        if pair['address'] in self.gc_addrs:
            row['gc'] = True
        return row

    def _canon_module(self, module, of_type=False):
        """The module a C object says it belongs to, as the walk names it.

        A static type's `__module__` is whatever precedes the last dot of
        its tp_name: `_portaudio` for `pyaudio._portaudio`, or `builtins`
        when tp_name has no dot at all (`of_type`). A row only survives the
        foreign filter when its pointer is in the analysed file, so both
        mean the module being analysed. A function's `__module__` is the
        name its module was created under."""
        own = self.mod_import_name
        if not module or not own:
            return module or own
        if module == own or own.endswith('.' + module):
            return own
        if module == 'builtins' and of_type:
            return own
        first, _, rest = module.partition('.')
        if rest and own.endswith('.' + first):
            # cffi's `_sodium.lib` is `nacl._sodium.lib`
            return own + '.' + rest
        if self._is_submodule(module):
            # a PyO3 submodule is created as `asn1` and attached to the
            # module as an attribute: `<own>.asn1`
            return own + '.' + module
        return module

    def _is_submodule(self, module):
        obj = sys.modules.get(self.mod_import_name)
        for part in module.split('.'):
            obj = getattr(obj, part, None)
            if not isinstance(obj, types.ModuleType):
                return False
        return True

    def _owner_name(self, cls, attr):
        import builtins
        qual = getattr(cls, '__qualname__', None) or getattr(
            cls, '__name__', None)
        if not isinstance(qual, str):
            return None
        mod = getattr(cls, '__module__', None)
        if mod == 'builtins' and getattr(builtins, qual, None) is cls:
            pass        # a real builtin type: int.__add__ is int.__add__
        else:
            mod = self._canon_module(mod, of_type=True)
        return f"{mod}.{qual}.{attr}" if mod else f"{qual}.{attr}"

    def gc_name(self, obj):
        """The name the walk or PyCG would give `obj`, from the object
        alone, or None.

        - builtin function, Cython or pybind11 function, ufunc, type:
          `__module__` + `__qualname__` (a pybind11 function's qualname is
          the capsule's, so its `__name__`);
        - method, wrapper, classmethod or getset descriptor:
          `__objclass__` + `__name__`;
        - bound builtin method or method-wrapper: `type(__self__)` +
          `__name__`; bound to a module: the module's name + `__name__`.
        """
        name = getattr(obj, '__name__', None)
        try:
            if _is_type(obj):
                import builtins
                qual = getattr(obj, '__qualname__', None) or name
                mod = getattr(obj, '__module__', None)
                if not (mod == 'builtins'
                        and getattr(builtins, qual, None) is obj):
                    mod = self._canon_module(mod, of_type=True)
                return f"{mod}.{qual}" if mod else qual
            if isinstance(obj, (types.MethodDescriptorType,
                                types.WrapperDescriptorType,
                                types.GetSetDescriptorType,
                                types.MemberDescriptorType,
                                types.ClassMethodDescriptorType)):
                return self._owner_name(obj.__objclass__, name)
            if isinstance(obj, (types.BuiltinFunctionType,
                                types.MethodWrapperType)):
                owner = getattr(obj, '__self__', None)
                if isinstance(obj, types.BuiltinFunctionType) and (
                        owner is None or self._is_capsule(owner)):
                    mod = self._canon_module(getattr(obj, '__module__', None))
                    return f"{mod}.{name}" if mod else name
                if isinstance(owner, types.ModuleType):
                    # cffi's `lib` is a module too, named `_sodium.lib`
                    return f"{self._canon_module(owner.__name__)}.{name}"
                if _is_type(owner):     # a classmethod, bound
                    return self._owner_name(owner, name)
                return self._owner_name(type(owner), name)
            if not isinstance(name, str):
                return None
            qual = getattr(obj, '__qualname__', None)
            mod = getattr(obj, '__module__', None)
            if not isinstance(mod, str):
                return None
            mod = self._canon_module(mod)
            return f"{mod}.{qual if isinstance(qual, str) else name}"
        except Exception:
            return None

    @staticmethod
    def _is_capsule(obj):
        return type(obj).__name__ == 'PyCapsule'

    #: What the GC heap scan examines itself; any other object is examined
    #: through its type (its C side is the type's slots and methods).
    GC_CALLABLES = (types.BuiltinFunctionType, types.MethodDescriptorType,
                    types.MethodWrapperType, types.WrapperDescriptorType,
                    types.GetSetDescriptorType,
                    types.ClassMethodDescriptorType, type)

    @staticmethod
    def _instrumentation(obj):
        """The analyser's own objects: this module (run as `__main__`),
        pyxray, and ctypes types, which the extractors create on the fly.
        Python 3.10 crashed reading `tp_methods` of one of them
        (`__main__.c_void_p_Array_3`, slots 0x45 and 0x12)."""
        t = obj if _is_type(obj) else type(obj)
        mod = t.__dict__.get('__module__', '') if hasattr(t, '__dict__') \
            else ''
        if not isinstance(mod, str):
            # a C type's __module__ is a getset computed from tp_name
            mod = getattr(t, '__module__', '')
            mod = mod if isinstance(mod, str) else ''
        if mod == '__main__' or mod == 'ctypes' or mod.startswith(
                ('pyxray', 'ctypes.', '_ctypes')):
            return True
        return type(t).__module__ == '_ctypes'

    def _claims_foreign_module(self, obj):
        """True when `obj` says it belongs to a module that is loaded from
        a file outside the analysed package, or to CPython itself. Its
        pointers are another file's, which the foreign filter would drop
        anyway, and reading them is not free: Python 3.10 crashed reading
        the slots of numpy's dtype objects while analysing trace-cruncher.
        A C type whose tp_name has no dot claims `builtins`; it is kept
        unless `builtins` really holds it."""
        import builtins
        try:
            mod = getattr(obj, '__module__', None)
        except Exception:
            return False
        if not isinstance(mod, str) or mod == self.mod_import_name:
            return False
        if mod == 'builtins':
            name = getattr(obj, '__name__', None)
            if _is_type(obj):
                return isinstance(name, str) and \
                    getattr(builtins, name, None) is obj
            return True
        m = sys.modules.get(mod)
        if m is None:
            return False
        f = getattr(m, '__file__', None)
        if not isinstance(f, str):
            return True         # a module compiled into the interpreter
        return not self._owns_library(f)

    @staticmethod
    def _python_class(obj):
        """A class defined in Python source: its slots are CPython's
        slot wrappers or inherited from a C base, which the base itself
        answers for (pyyaml's `yaml.cyaml.CBaseDumper` carries
        `_yaml.CEmitter`'s tp_new)."""
        t = obj if _is_type(obj) else type(obj)
        if not (getattr(t, '__flags__', 0) & (1 << 9)):     # HEAPTYPE
            return False
        mod = sys.modules.get(t.__dict__.get('__module__') or '')
        f = getattr(mod, '__file__', None)
        return isinstance(f, str) and f.endswith('.py')

    def _gc_examines(self, obj):
        if issubclass(type(obj), self.GC_CALLABLES):
            return obj
        tname = type(obj).__name__
        if 'cython_function' in tname or (
                tname == 'ufunc' and hasattr(obj, 'nin')):
            return obj
        return type(obj)

    def peek_gc(self):
        """The GC heap scan, the third enumeration: every object the
        garbage collector tracks. On by default, `--no-gc-heap` skips it.

        It can reach what the walk and the type scan cannot: a function or
        descriptor stored nowhere a `dir()` reaches, a Cython closure, a
        method of a type the module creates but does not export. Each is
        named by introspection (`gc_name`) the way the walk or PyCG would
        name it, so its row lands on the same (library, cfunc, name); an
        object without a usable name keeps the placeholder `<gc:kind>`.

        Nothing is skipped for having been seen by the earlier passes: an
        id recorded then may since belong to another object, and
        `decide_bridge` already keeps the earlier name of every address.
        Within this pass the objects are alive (the list holds them), so
        their ids are."""
        self._phase = 'gc'
        objects = gc.get_objects()
        log.info(f"GC heap scan: {len(objects)} tracked objects")
        examined = unnamed = foreign = 0
        done = set()
        for obj in objects:
            try:
                obj = self._gc_examines(obj)
                if id(obj) in done:
                    continue
                done.add(id(obj))
                if self._instrumentation(obj) \
                        or self._claims_foreign_module(obj) \
                        or self._python_class(obj):
                    foreign += 1
                    continue
            except Exception:
                continue
            self.objects_examined += 1
            if callable(obj):
                self.callable_objects += 1
            pyname = self.gc_name(obj)
            if not pyname:
                pyname = f"{GC_PLACEHOLDER}{type(obj).__name__}>"
                unnamed += 1
            examined += 1
            try:
                self.check_bingo(obj, pyname)
            except Exception as e:
                log.debug(f"GC heap scan: {pyname}: {e}")
            if _is_type(obj):
                for member, pyname_m in self._type_members(obj, pyname):
                    try:
                        self.check_bingo(member, pyname_m)
                    except Exception:
                        pass
        del objects
        log.info(f"GC heap scan: examined {examined} objects ({unnamed} without "
                 f"a name), skipped {foreign} "
                 f"of another module, of Python source or of the analyser; "
                 f"{len(self.gc_addrs)} new addresses")

    def _owns_library(self, library):
        """True when `library` is a file of the package being analysed: under
        the package directory given with -p, or the naked module itself."""
        real = os.path.realpath(library)
        roots = [os.path.realpath(self.module_path)]
        if self.package_path:
            roots.append(os.path.realpath(self.package_path))
        for root in roots:
            if real == root or real.startswith(root.rstrip(os.sep) + os.sep):
                return True
        return False

    @staticmethod
    def _type_members(cls, pyname):
        """The descriptors a C type defines itself: getset descriptors,
        method and wrapper descriptors. Inherited ones belong to the base
        and are reached there; Python-level attributes have no C side."""
        out = []
        try:
            own = dict(vars(cls))
        except TypeError:
            return out
        wanted = (types.GetSetDescriptorType, types.MethodDescriptorType,
                  types.WrapperDescriptorType, types.BuiltinFunctionType,
                  classmethod, staticmethod)
        for name, member in own.items():
            if isinstance(member, (classmethod, staticmethod)):
                member = getattr(cls, name, member)
            if isinstance(member, wanted) or type(member).__name__ in (
                    'classmethod_descriptor', 'builtin_function_or_method'):
                out.append((member, f"{pyname}.{name}"))
        return out

    def scan_all_types(self):
        """
        Traverse the entire type hierarchy starting from object.
        This finds static C-types (like AvifEncoder) that are registered
        via PyType_Ready but not exposed directly in the module dict
        or tracked by GC.
        """
        log.debug("Scanning object.__subclasses__() for static C-types...")
        self._phase = 'types'

        # We use a set to avoid infinite recursion on cyclic structures
        seen_types = set()
        queue = [object]

        count = 0
        while queue:
            cls = queue.pop(0)
            if cls in seen_types:
                continue
            seen_types.add(cls)

            # Check if this type belongs to the module we are analyzing
            # (or if it looks like the type we want based on name)
            try:
                # We check if the type's module matches our package
                # OR if the type name indicates it is relevant (heuristic)
                mod_name = getattr(cls, '__module__', '')
                type_name = getattr(cls, '__name__', '')

                # Check for relevant types
                # is_relevant = False
                # if self.mod_import_name and mod_name and self.mod_import_name in mod_name:
                #     is_relevant = True
                # elif "Avif" in type_name: # Heuristic for your specific case
                #     is_relevant = True

                # if is_relevant:
                pyname = f"{type_name}"
                # log.debug(f"Type Scan found candidate: {type_name} ({mod_name})")
                self.check_bingo(cls, pyname)
                count += 1
                # The type's own slots are read above; its methods and
                # getset descriptors are separate objects that nothing
                # else reaches when the type is not a module attribute
                # (pyaudio's PaDeviceInfo, Pillow's ImagingCore). Visit
                # them under the type's name.
                for member, pyname_m in self._type_members(cls, pyname):
                    try:
                        self.check_bingo(member, pyname_m)
                    except Exception:
                        pass
            except Exception as e:
                pass

            # Add subclasses to queue
            try:
                subs = cls.__subclasses__()
                queue.extend(subs)
            except:
                pass

        log.info(f"Type hierarchy scan completed. Checked relevant types: {count}")

    def _load_module_as(self, import_name):
        """Load the .so under `import_name`, planting stub parent packages.

        Loading the .so directly via spec_from_file_location bypasses the
        parent package's __init__.py. Many packages eagerly import pure-Python
        deps from __init__.py (e.g. igraph imports texttable), and those deps
        are absent from the deps-less install_solo/install_source dirs. We
        only need the C extension's PyTypeObject / PyMethodDef layout, not the
        package's Python wrappers, so this skip is safe.
        """
        import importlib
        import importlib.util
        planted = []
        parts = import_name.split('.')
        for i in range(1, len(parts)):
            parent_name = '.'.join(parts[:i])
            if parent_name in sys.modules:
                continue
            # The real parent first: a submodule's init may read it
            # (`yaml._yaml` reads `yaml.error`, `numpy.random._common`
            # reads `numpy.dtype`). Under an empty stub those inits
            # failed; the bare-name retry then named every row of
            # pyyaml `_yaml.X`, and lost seven numpy.random modules
            # altogether. The stub remains the fallback for a parent
            # whose __init__ cannot run here (a missing pure-Python dep).
            try:
                importlib.import_module(parent_name)
                continue
            except Exception as e:
                log.debug(f"Importing parent {parent_name} failed ({e}); "
                          f"planting a stub")
            stub = types.ModuleType(parent_name)
            stub.__path__ = [os.path.join(self.sysdir_path, *parts[:i])]
            sys.modules[parent_name] = stub
            planted.append(parent_name)
        cached = sys.modules.get(import_name)
        if cached is not None and os.path.realpath(
                getattr(cached, '__file__', None) or '') == \
                os.path.realpath(self.module_path):
            # the parent's __init__ imported this very file
            return cached
        if cached is not None:
            # another module of that name (a stdlib `_json` when the
            # bare-name retry asks for `foo/_json.so`): not this file's
            sys.modules.pop(import_name, None)
        spec = importlib.util.spec_from_file_location(
            import_name, self.module_path)
        if spec is None or spec.loader is None:
            raise ImportError(
                f"Cannot create import spec for {self.module_path}")
        module = importlib.util.module_from_spec(spec)
        sys.modules[import_name] = module
        try:
            spec.loader.exec_module(module)
        except BaseException:
            sys.modules.pop(import_name, None)
            for name in planted:
                sys.modules.pop(name, None)
            raise
        return module

    def inspect_module(self):
        log.info(f"Inspecting Module: {self.module_path}")
        derived = utils.get_mod_import_name(self.module_path, self.package_path)
        log.debug(f"Resolved import name: {derived}")

        # A module named after its path is not always a name the module
        # accepts. opencv-python's cv2/cv2.abi3.so comes out as `cv2.cv2`,
        # and its generated bindings refuse to initialise under it —
        # "Submodule name should always start with a parent module name.
        # Parent name: cv2.cv2. Submodule name: cv2" — so the whole module
        # walk was skipped and the package contributed no bridges at all.
        # The module's own top-level name is the second thing to try.
        candidates = [derived]
        bare = derived.split('.')[-1]
        if bare != derived:
            candidates.append(bare)

        module = None
        for name in candidates:
            try:
                module = self._load_module_as(name)
                self.mod_import_name = name
                break
            except Exception as e:
                log.warning(f"Importing {self.module_path} as '{name}' "
                            f"failed: {e}")
        if module is None:
            log.error(f"Could not import {self.module_path} under any of "
                      f"{candidates}; no bridges from this module.")
            return

        try:
            self.is_native_extension = True
            self.mod_basename = self.mod_import_name.split(".")[-1]
            self.recursive_inspect(module, self.mod_import_name, self.module_path, 0)

            self.modules.append({'path': self.module_path, 'import_name': self.mod_import_name})
            sorted_types = {k: v for k, v in sorted(self.types_encountered.items(), key=lambda item: item[1], reverse=True)}
            log.debug(f"Top Types Encountered: {sorted_types}")
            log.info(f"TOTAL VISITED UNIQUE OBJECTS: {len(self.seen)}")
        except Exception as e:
            log.error(f"Exception {e} while processing Module {self.module_path} with import name {self.mod_import_name}.", exc_info=True)


    def analyze(self):
        """The walk and the type scan, each pointer deduplicated by address
        (`decide_bridge`): the rows a caller posts before anything else
        runs in this process."""
        sys.path.insert(0, self.sysdir_path)
        self.inspect_module()
        self.scan_all_types()
        return self._result(set(self.symbol_addresses), with_init=True)

    def analyze_gc(self):
        """The GC heap scan, after `analyze()`: the rows of the addresses only
        it found. Run it only after the walk's rows are posted, so that a
        crash here (it reads pointers out of every object the interpreter
        tracks) cannot lose them."""
        counters = ('objects_examined', 'callable_objects',
                    'foreign_callable_objects')
        before = {k: getattr(self, k) for k in counters}
        self.peek_gc()
        res = self._result(set(self.gc_addrs), with_init=False)
        for k in counters:      # the walk's result already counted those
            res[k] -= before[k]
        return res

    def _result(self, addresses, with_init):
        log.info(f"Total Unique Addresses identified for GDB resolution: {len(addresses)}")

        hops = []
        gdb_output = run_gdb(addresses)
        for line in gdb_output.splitlines():
            hop = parse_gdb_line(line)
            if hop is not None:
                hops.append(hop)
        self.hops.extend(hops)

        if (len(addresses) != len(hops)):
            log.warning(("Mismatch: len(symbol_addresses) = %s != %s = len(hops)"
                    % (len(addresses), len(hops))))
        else:
            log.info("Successfully resolved all symbols via GDB.")

        pairs = [{"pyname": self.addr2pyname[addr], "address": addr}
                 for addr in self.addr2pyname if addr in addresses]
        self.pyname_addr_pairs.extend(pairs)
        jump_libs = set()

        bridges = []
        all_libs = set()
        addr2hop = {}
        for h in hops:
            all_libs.add(h.library)
            addr2hop.setdefault(h.address, h)

        maps = utils.ProcessMaps()
        by_symbol = by_address = unresolved = foreign = 0

        log.info("Matching Python names to Library symbols...")
        for p in pairs:
            h = addr2hop.get(p["address"])
            if h is not None:
                lib_path = os.path.abspath(h.library)
                if os.path.commonpath([lib_path, self.sysdir_path]) == self.sysdir_path:
                    jl_clean = os.path.join(self.pkg_uuid, os.path.relpath(h.library, start=self.sysdir_path))
                    if not self._owns_library(h.library):
                        # object.__subclasses__() reaches every type in the
                        # interpreter: a type of _cffi_backend seen while
                        # analysing cryptography is not cryptography's bridge
                        foreign += 1
                        log.debug(f"FOREIGN: {p['pyname']} -> {h.cfunc} in {jl_clean}")
                        continue

                    log.debug(f"MATCH: {p['pyname']} -> {h.cfunc} in {jl_clean}")
                    bridges.append(self._row(p, h.cfunc, jl_clean))
                    jump_libs.add(jl_clean)
                    by_symbol += 1
                # else: a hop into a library outside the analysed tree
                h.pyname = p["pyname"]
                continue

            # gdb knew no symbol: a static function in a stripped module.
            # Fall back to the address, which the binary call graph still
            # names.
            target = self.address_target(p["address"], maps)
            if target is None:
                unresolved += 1
                log.debug(f"No symbol and no address match for pyname "
                          f"{p['pyname']}")
                continue
            jl_clean, cfunc = target
            if not self._owns_library(os.path.join(self.sysdir_path, jl_clean.split(os.sep, 1)[-1])):
                foreign += 1
                log.debug(f"FOREIGN: {p['pyname']} -> {cfunc} in {jl_clean}")
                continue
            log.debug(f"ADDRESS MATCH: {p['pyname']} -> {cfunc} in {jl_clean}")
            bridges.append(self._row(p, cfunc, jl_clean))
            jump_libs.add(jl_clean)
            by_address += 1

        log.info(f"Bridges by symbol: {by_symbol}, by address: {by_address}, "
                 f"unresolved: {unresolved}, foreign (another package's file): {foreign}")
        gc_rows = [b for b in bridges if b.get('gc')]
        gc_unnamed = sum(1 for b in gc_rows
                         if b['pyname'].startswith(GC_PLACEHOLDER))
        if not with_init:
            log.info(f"GC heap scan of {self.mod_import_name}: {len(gc_rows)} "
                     f"rows found only by the GC heap scan, {gc_unnamed} of them "
                     f"unnamed")

        if with_init and self.is_native_extension:
            pkg_ver_uuid = self.pkg_uuid
            jl_clean = os.path.join(pkg_ver_uuid, os.path.relpath(self.module_path, start=self.sysdir_path))
            log.info(f"Adding Init Bridge: PyInit_{self.mod_basename}")
            bridges.append(objects.PyCBridge("___IMPORT___", "PyInit_" + self.mod_basename, jl_clean).to_dict())

        log.debug(f"ALL LIBS WITH HOPS = {all_libs}")

        # An address-named target (FUN_<addr>) is only meaningful for the
        # exact file whose addresses were read, so record what that file was.
        # A consumer holding a different build of the same library must not
        # believe a FUN_ name that came from another one.
        lib_shas = {}
        self.jump_libs |= jump_libs
        for jl in jump_libs:
            rel = jl[len(self.pkg_uuid) + 1:] if jl.startswith(self.pkg_uuid + os.sep) else jl
            full = os.path.join(self.sysdir_path, rel)
            try:
                lib_shas[jl] = utils.sha256_file(full)
            except OSError:
                pass

        result = {'count': len(bridges), 'modules': self.modules,
                  'gc_rows': len(gc_rows), 'gc_unnamed': gc_unnamed,
                  'jump_libs': sorted(jump_libs), 'lib_shas': lib_shas,
                  'bridges': bridges,
                  'objects_examined': self.objects_examined,
                  'callable_objects': self.callable_objects,
                  'foreign_callable_objects': self.foreign_callable_objects}
        return result

def locate_somodules(package_path):
    so_files = []
    # followlinks: a run's analysis tree is a symlink farm — only the
    # directories along a substituted binary's path are real, so a plain walk
    # never sees the extension modules under the symlinked ones.
    for root, _, files in os.walk(package_path, followlinks=True):
        for file in files:
            if file.endswith(".so"):
                so_files.append(os.path.join(root, file))
    return so_files

def update_big(big, res):
    rm = res['modules']
    bm = big['modules']
    for m in rm:
        if m not in bm:
            bm.append(m)
    big['modules'] = bm
    rjl = res['jump_libs']
    bjl = big['jump_libs']
    for jl in rjl:
        if jl not in bjl:
            bjl.append(jl)
    big['jump_libs'] = bjl
    big.setdefault('lib_shas', {}).update(res.get('lib_shas', {}))
    rb = res['bridges']
    bb = big['bridges']
    for new in rb:
        found = False
        for old in bb:
            if (new['cfunc'] == old['cfunc'] and new['library'] == old['library']):
                found = True
                if old.get('gc') and not new.get('gc'):
                    # another module's walk reached what this one's GC
                    # heap scan found: the walk's name is the row's
                    old['pyname'] = new['pyname']
                    del old['gc']
                # one row, reached from several modules: keep every fact
                for k in ('attrs', 'owners', 'kinds'):
                    if k in new or k in old:
                        old[k] = sorted(set(old.get(k, [])) | set(new.get(k, [])))
        if not found:
            bb.append(new)
    big['bridges'] = bb
    big['objects_examined'] += res['objects_examined']
    big['callable_objects'] += res['callable_objects']
    big['foreign_callable_objects'] += res['foreign_callable_objects']
    big['gc_rows'] = sum(1 for b in bb if b.get('gc'))
    big['gc_unnamed'] = sum(1 for b in bb if b.get('gc') and
                            b['pyname'].startswith(GC_PLACEHOLDER))

    return big


def analyze_single(pkg, sysdir, so_file, output, queue, pkg_uuid=None,
                   gc_heap=True):
    """Post the walk's result, then (unless `gc_heap` is off) the GC heap
    scan's: a crash in the second loses only the second."""
    try:
        analyzer = Analyzer(pkg, sysdir, so_file, output, pkg_uuid=pkg_uuid,
                            gc_heap=gc_heap)
        res = analyzer.analyze()
        queue.put(res)
    except Exception as e:
        log.critical(f"Process failed for {so_file}: {e}", exc_info=True)
        return
    if not gc_heap:
        return
    gc_res = None
    try:
        if analyzer.is_native_extension:
            gc_res = analyzer.analyze_gc()
    except Exception as e:
        log.critical(f"GC heap scan failed for {so_file}: {e}", exc_info=True)
    queue.put({'gc_pass': gc_res})


def main():
    start_time = time.time()

    args = parse_args()
    setup_logging(args)
    log.info("Starting Analysis Tool")

    if args.packages is None and args.naked is None:
        log.error("Must give at least one package root path or naked")
        sys.exit(1)

    packages_so_map = {}
    if args.packages is not None:
        for p in args.packages:
            if not os.path.exists(p):
                log.warning(f"No directory for package {p} found. Ignoring...")
                continue
            so_files = locate_somodules(p)
            log.info(f"Shared object files in package {p}: {so_files}")
            packages_so_map[p] = so_files

    if args.naked is not None:
        packages_so_map['naked'] = args.naked

    big = {'objects_examined': 0, 'callable_objects': 0, 'foreign_callable_objects': 0,
           'duration_sec': 0,
           'count': 0, 'modules': [], 'jump_libs': [], 'lib_shas': {},
           'bridges': [],
           # whether the GC heap scan ran: a reader wanting its rows
           # walks a file that says otherwise again
           'gc_heap': args.gc_heap}
    mpq = multiprocessing.Queue()

    processes = []

    for pkg, so_files in packages_so_map.items():
        for so_file in so_files:
            log.info(f"Launching process for {so_file}")
            p = multiprocessing.Process(target=analyze_single, args=(pkg, args.sysdir, so_file, args.output, mpq,
                                        args.pkg_uuid, args.gc_heap))
            p.start()
            processes.append(p)

            # the walk's result, then (unless --no-gc-heap) the scan's
            expected = ['walk'] + (['GC heap scan'] if args.gc_heap else [])
            while expected:
                try:
                    res = mpq.get(timeout=30)
                except queue.Empty:
                    if not p.is_alive():
                        log.error(f"Process for {so_file} died unexpectedly "
                                  f"before posting its {expected[0]} rows"
                                  + ("; the walk's rows are kept"
                                     if expected[0] == 'GC heap scan' else ''))
                        break
                    log.debug("Waiting for worker process...")
                    continue
                expected.pop(0)
                if 'gc_pass' in res:
                    res = res['gc_pass']
                    if res is None:
                        continue
                big = update_big(big, res)
            p.join()
            log.info(f"Process for {so_file} finished.")

    end_time = time.time()

    duration = end_time - start_time
    duration_sec = round(duration)
    big['duration_sec'] = duration_sec

    log.info(f"Duration (seconds): {big['duration_sec']}")
    log.info(f"Total Bridges Found: {len(big['bridges'])} "
             f"({big.get('gc_rows', 0)} only by the GC heap scan, "
             f"{big.get('gc_unnamed', 0)} of them unnamed)")
    log.info(f"Objects Examined: {big['objects_examined']}")
    log.info(f"Callable Objects Examined: {big['callable_objects']}")
    log.info(f"Foreign-callable Objects Examined: {big['foreign_callable_objects']}")
    big['count'] = len(big['bridges'])

    if args.output is None:
        log.info(json.dumps(big, indent=2))
    else:
        with open(args.output, 'w') as outfile:
            outfile.write(json.dumps(big, indent=2))
        log.info(f"Results written to {args.output}")

if __name__ == "__main__":
    main()
