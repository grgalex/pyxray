"""What Ghidra does to a binary, as the rest of PyXray needs to know it.

How Ghidra rebases an object and names an unnamed function, so a runtime
address can be turned into the binary call graph's node name, the suffix
that keeps `FUN_` names of different libraries apart, and the one warm-up
start that keeps parallel first starts from racing.
"""
import json
import logging

from pyxray import utils

log = logging.getLogger(__name__)


_STARTED = False


def warm_up(pending, workers):
    """Start Ghidra once, alone, before `workers` instances start at once.

    pyhidra's first start on a machine writes the user settings directory:
    it creates it, saves the JDK it found and installs its plugin there.
    Several first starts race on those writes and the losers die on
    startup ("Failed to create directory ...", LaunchSupport exit 1), so
    a scan's first parallel batch lost libraries at random. With fewer
    than two uncached libraries, or one worker, nothing races. Returns
    whether a warm-up ran; a failed one is a warning, the per-library
    retry still stands."""
    global _STARTED
    if _STARTED or pending < 2 or workers < 2:
        return False
    import sys
    log.info("Starting Ghidra once before the parallel binary call graphs")
    try:
        utils.run_cmd_checked([sys.executable, '-c',
                         'import pyhidra; pyhidra.start()'], timeout=900)
    except utils.PyXrayError as e:
        log.warning(f"Ghidra warm-up failed; parallel starts may race: "
                    f"{str(e)[:200]}")
        return False
    _STARTED = True
    return True


def add_fun_suffix(lib, bincg_path):
    """Suffix every FUN_<addr> node of a binary call graph with its library,
    so address-named functions of different binaries never collide when
    stitching.

    Rewrites the file only when a name changed, and atomically. The file
    is a cache entry every run that uses the library reads, concurrently
    with other runs: it used to be rewritten in place on every visit when
    the graph had no FUN_ node at all (the early return sat inside the
    loop), truncating a file another run may have been reading."""
    suffix = lib.replace('/', '_')
    with open(bincg_path, 'r') as infile:
        cg = json.load(infile)
    changed = False
    for node in cg["nodes"].values():
        name = node["name"]
        if name.startswith("FUN_") and suffix not in name:
            node["name"] = name + '_' + suffix
            changed = True
    if changed:
        utils.write_json_atomic(bincg_path, cg)


# Ghidra rebases an object whose lowest PT_LOAD vaddr is 0 — every shared
# library, and every PIE — onto this image base, so a function at file vaddr
# 0xcd0 is `FUN_00100cd0`. A non-PIE executable keeps its own vaddrs.
DEFAULT_IMAGE_BASE = 0x100000


def elf_min_load_vaddr(path):
    """Lowest p_vaddr among the PT_LOAD segments, or None if not an ELF."""
    from pyxray.elf import read_or_none
    elf = read_or_none(path)
    return elf.min_load_vaddr() if elf is not None else None


def address_delta(path):
    """What Ghidra adds to a file vaddr of this binary, or None if unknown."""
    min_vaddr = elf_min_load_vaddr(path)
    if min_vaddr is None:
        return None
    return DEFAULT_IMAGE_BASE if min_vaddr == 0 else 0


def fun_node_name(vaddr, lib, delta=DEFAULT_IMAGE_BASE):
    """Name of the call-graph node for the unnamed function at `vaddr`.

    Ghidra labels it `FUN_<8 hex digits>` of its rebased address;
    `add_fun_suffix` then appends the library path so that two binaries
    cannot collide. Producing the final name here means an address-matched
    bridge needs no special case in any consumer: it is an ordinary
    symbol-named bridge whose symbol happens to be Ghidra's label.
    """
    return "FUN_%08x_%s" % (vaddr + delta, lib.replace('/', '_'))


def is_address_derived_target(cfunc):
    """Was this bridge target named after an address rather than a symbol?"""
    return isinstance(cfunc, str) and cfunc.startswith('FUN_')
