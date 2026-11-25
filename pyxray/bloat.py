import argparse
import json
import os
import re
import sys
from pathlib import Path

from pyxray import utils

from pyxray import paths
from pyxray.utils import normalize_name, namesnip


def normalize_namespace(ns):
    ns = ns.replace('/', '.')
    if ns.endswith('()'):
        ns = ns[:-2]
    return ns.strip('.')


def find_cg_path(pkg_name, version):
    git_root = paths.find_git_root()
    base_dir = os.path.join(git_root, "data", "partial_callgraphs") \
        if git_root else "/pyxray/data/partial_callgraphs"
    if not pkg_name:
        return None

    # Use normalized path first (new layout)
    snip = namesnip(pkg_name, version)
    candidate = os.path.join(base_dir, snip, "cg.json")
    if os.path.exists(candidate):
        return candidate

    # Fallback: scan for case-insensitive match (old layout compat)
    target_norm = normalize_name(pkg_name)
    first_letters = {pkg_name[0].upper(), pkg_name[0].lower()}

    for letter in first_letters:
        letter_dir = os.path.join(base_dir, letter)
        if not os.path.isdir(letter_dir):
            continue
        try:
            for folder_name in os.listdir(letter_dir):
                if normalize_name(folder_name) == target_norm:
                    candidate_path = os.path.join(
                        letter_dir, folder_name, version, "cg.json")
                    if os.path.exists(candidate_path):
                        return candidate_path
        except OSError:
            pass

    return None


def load_extended_node_data(filepath):
    with open(filepath, 'r') as f:
        data = json.load(f)

    pkg_data = {}
    for node in data.get("nodes", {}).values():
        pkg_raw = node.get("package")
        if not pkg_raw:
            continue

        # package field may be "name:version" or just "name"
        pkg = normalize_name(pkg_raw.split(':')[0])

        if pkg not in pkg_data:
            pkg_data[pkg] = {
                "python_funcs": set(),
                "bin_funcs": set(),
                "bin_files": set(),
                "binaries": {}
            }

        func_name = node.get("name")

        if "library" in node:
            lib = node["library"]
            pkg_data[pkg]["bin_funcs"].add(func_name)
            pkg_data[pkg]["bin_files"].add(lib)
            if lib not in pkg_data[pkg]["binaries"]:
                pkg_data[pkg]["binaries"][lib] = set()
            pkg_data[pkg]["binaries"][lib].add(func_name)
        else:
            pkg_data[pkg]["python_funcs"].add(func_name)

    return pkg_data


def calculate_app_dir_sizes(app_dir):
    """Sizes of an application directory target (no RECORD available)."""
    py_size, bin_size = 0, 0
    for root, dirs, files in os.walk(app_dir):
        dirs[:] = [d for d in dirs if d != '__pycache__']
        for fn in files:
            full = os.path.join(root, fn)
            try:
                size = os.path.getsize(full)
            except OSError:
                continue
            if fn.endswith('.py'):
                py_size += size
            elif fn.endswith(('.so', '.pyd', '.dll')) or '.so.' in fn:
                bin_size += size
    return py_size, bin_size


def calculate_package_sizes(install_dir, pkg_name, version):
    py_size, bin_size = 0, 0
    if not install_dir:
        return py_size, bin_size

    norm_pkg_name = normalize_name(pkg_name)
    # Find RECORD file via normalized dist-info matching
    record_path = None
    try:
        for d in os.listdir(install_dir):
            if d.endswith('.dist-info'):
                stem = d[:-len('.dist-info')]
                parts = stem.split('-')
                if len(parts) >= 2:
                    di_name = normalize_name('-'.join(parts[:-1]))
                    if di_name == norm_pkg_name:
                        candidate = os.path.join(install_dir, d, "RECORD")
                        if os.path.exists(candidate):
                            record_path = candidate
                            break
    except OSError:
        pass

    if record_path and os.path.exists(record_path):
        try:
            with open(record_path, 'r', encoding='utf-8') as f:
                for line in f:
                    if not line.strip():
                        continue
                    parts = line.split(',')
                    rel_path = parts[0]
                    abs_path = os.path.join(install_dir, rel_path)

                    if os.path.exists(abs_path):
                        size = os.path.getsize(abs_path)
                        if rel_path.endswith('.py'):
                            py_size += size
                        elif rel_path.endswith(('.so', '.pyd', '.dll')):
                            bin_size += size
        except Exception:
            pass

    return py_size, bin_size


def process_bloat(dependencies_path, reachable_path, total_funcs_path,
                  install_dir, output_path, log_path, target=None,
                  app_dir=None):
    with open(dependencies_path, 'r') as f:
        deps_data = json.load(f)

    reachable_by_pkg = load_extended_node_data(reachable_path)
    total_by_pkg = load_extended_node_data(total_funcs_path)

    results = {
        "target_package": {},
        "direct_dependencies": {},
        "transitive_dependencies": {}
    }

    # Target package self-bloat
    if target:
        target_name, target_ver = target.split(':', 1)
        norm_target = normalize_name(target_name)
        empty_data = {
            "python_funcs": set(), "bin_funcs": set(),
            "bin_files": set(), "binaries": {}
        }
        t_data = total_by_pkg.get(norm_target, empty_data)
        r_data = reachable_by_pkg.get(norm_target, empty_data)
        if app_dir:
            py_sz, bin_sz = calculate_app_dir_sizes(app_dir)
        else:
            py_sz, bin_sz = calculate_package_sizes(
                install_dir, target_name, target_ver)
        results["target_package"] = {
            "name": target_name,
            "version": target_ver,
            "python_functions": len(t_data["python_funcs"]),
            "reachable_python_functions": len(r_data["python_funcs"]),
            "binary_files": len(t_data["bin_files"]),
            "binary_functions": len(t_data["bin_funcs"]),
            "reachable_binary_files": len(r_data["bin_files"]),
            "reachable_binary_functions": len(r_data["bin_funcs"]),
            "python_size_bytes": py_sz,
            "binary_size_bytes": bin_sz,
        }

    missing_packages = []
    fallback_packages = []

    for dep_type in ["direct_dependencies", "transitive_dependencies"]:
        for pkg_name, pkg_info in deps_data.get(dep_type, {}).items():
            version = pkg_info.get("version")
            cg_path = find_cg_path(pkg_name, version)

            norm_pkg_name = normalize_name(pkg_name)

            if norm_pkg_name not in total_by_pkg:
                missing_packages.append(
                    (pkg_name, norm_pkg_name, dep_type))

            empty_data = {
                "python_funcs": set(), "bin_funcs": set(),
                "bin_files": set(), "binaries": {}
            }
            r_data = reachable_by_pkg.get(norm_pkg_name, empty_data)
            t_data = total_by_pkg.get(norm_pkg_name, empty_data)

            reach_python_funcs = r_data["python_funcs"]

            stats = {
                "version": version,
                "cg_found": False,
                "reachable": (len(reach_python_funcs)
                              + len(r_data["bin_funcs"])) > 0,
                "python_files": 0,
                "python_functions": len(t_data["python_funcs"]),
                "reachable_python_files": 0,
                "reachable_python_functions": len(reach_python_funcs),
                "binary_files": len(t_data["bin_files"]),
                "binary_functions": len(t_data["bin_funcs"]),
                "reachable_binary_files": len(r_data["bin_files"]),
                "reachable_binary_functions": len(r_data["bin_funcs"]),
                "python_size_bytes": 0,
                "binary_size_bytes": 0,
            }

            # Per-library binary breakdown
            binaries = {}
            for lib, funcs in t_data["binaries"].items():
                reached_funcs = r_data["binaries"].get(lib, set())
                binaries[lib] = {
                    "reachable": len(reached_funcs) > 0,
                    "total_functions": len(funcs),
                    "reachable_functions": len(reached_funcs)
                }
            if binaries:
                stats["binaries"] = binaries

            reachable_files = set()
            if cg_path:
                stats["cg_found"] = True
                with open(cg_path, 'r') as f:
                    cg_data = json.load(f)

                func_to_file = {}
                total_files = set()

                internal_modules = cg_data.get(
                    "modules", {}).get("internal", {})
                for _, file_data in internal_modules.items():
                    source_file = file_data.get("sourceFile")
                    if source_file is not None:
                        total_files.add(source_file)

                    namespaces = file_data.get("namespaces", {})
                    for _, ns_data in namespaces.items():
                        ns_raw = ns_data.get("namespace", "")
                        norm_ns = normalize_namespace(ns_raw)
                        func_to_file[norm_ns] = source_file

                stats["python_files"] = len(total_files)

                for rf in reach_python_funcs:
                    src_file = func_to_file.get(rf)
                    if src_file is not None:
                        reachable_files.add(src_file)

                stats["reachable_python_files"] = len(reachable_files)

            if (stats["reachable_python_functions"] > 0
                    and stats["reachable_python_files"] == 0):
                print(f"WARNING: Package '{pkg_name}' has "
                      f"{stats['reachable_python_functions']} reachable "
                      f"Python functions but 0 reachable Python files.")
                print(f"LOG: Defaulting to 1 reachable Python file for "
                      f"{pkg_name}.")
                stats["reachable_python_files"] = 1
                reachable_files.add("__init__.py")
                fallback_packages.append(pkg_name)

            py_sz, bin_sz = calculate_package_sizes(
                install_dir, pkg_name, version)

            stats["python_size_bytes"] = py_sz
            stats["binary_size_bytes"] = bin_sz

            results[dep_type][pkg_name] = stats

    with open(output_path, 'w') as f:
        json.dump(results, f, indent=2)

    if missing_packages or fallback_packages:
        with open(log_path, 'w') as f:
            if missing_packages:
                f.write("Missing dependency packages in node data:\n")
                f.write("-" * 80 + "\n")
                for orig, searched, dtype in missing_packages:
                    f.write(f"Original: {orig:<25} | Normalized: "
                            f"{searched:<25} | Type: {dtype}\n")
                f.write("\n")
            if fallback_packages:
                f.write("Packages using __init__.py fallback:\n")
                f.write("-" * 80 + "\n")
                for pkg in fallback_packages:
                    f.write(f"{pkg}\n")
        print(f"Logs written to {log_path}")


def _fmt_size(n):
    """Format byte count as human-readable string."""
    if n >= 1_000_000:
        return f"{n / 1_000_000:.1f}M"
    if n >= 1_000:
        return f"{n / 1_000:.1f}K"
    return f"{n}B"


def _bar(fraction, width=20):
    """Render a fraction as an ASCII bar."""
    filled = round(fraction * width)
    return '\u2588' * filled + '\u2591' * (width - filled)


def format_bloat_table(bloat_path):
    """Print ASCII tables summarising bloat from a bloat.json file."""
    with open(bloat_path, 'r') as f:
        data = json.load(f)

    # Target package summary
    tp = data.get("target_package", {})
    if tp:
        py_total = tp.get("python_functions", 0)
        py_reach = tp.get("reachable_python_functions", 0)
        bin_total = tp.get("binary_functions", 0)
        bin_reach = tp.get("reachable_binary_functions", 0)
        total = py_total + bin_total
        reach = py_reach + bin_reach
        py_sz = tp.get("python_size_bytes", 0)
        bin_sz = tp.get("binary_size_bytes", 0)
        total_sz = py_sz + bin_sz
        frac = reach / total if total > 0 else 0

        print(f"\n{'=' * 78}")
        print(f" Target: {tp.get('name', '?')}:{tp.get('version', '?')}")
        print(f"{'=' * 78}")
        print(f"  Python:  {py_reach}/{py_total} funcs reachable"
              f"  ({_fmt_size(py_sz)})")
        print(f"  Binary:  {bin_reach}/{bin_total} funcs reachable"
              f"  ({_fmt_size(bin_sz)}, "
              f"{tp.get('reachable_binary_files', 0)}/"
              f"{tp.get('binary_files', 0)} files)")
        print(f"  Total:   {reach}/{total} funcs reachable"
              f"  ({_fmt_size(total_sz)})"
              f"  {_bar(frac)} {frac * 100:.0f}%")

    for dep_type, label in [("direct_dependencies", "Direct Dependencies"),
                            ("transitive_dependencies",
                             "Transitive Dependencies")]:
        deps = data.get(dep_type, {})
        if not deps:
            continue

        # Sort: unreachable first, then by total functions descending
        sorted_deps = sorted(
            deps.items(),
            key=lambda kv: (kv[1].get("reachable", False),
                            -(kv[1].get("python_functions", 0)
                              + kv[1].get("binary_functions", 0))))

        print(f"\n{'=' * 78}")
        print(f" {label} ({len(deps)} packages)")
        print(f"{'=' * 78}")

        # Header
        print(f"{'Package':<24} {'Py Files':>10}  {'Py Funcs':>14}  "
              f"{'Bin Files':>10}  {'Bin Funcs':>14}  "
              f"{'Total':>7} {'Py':>7} {'Bin':>7}  "
              f"{'Reach':>20}")
        print(f"{'-' * 24} {'-' * 10}  {'-' * 14}  "
              f"{'-' * 10}  {'-' * 14}  "
              f"{'-' * 7} {'-' * 7} {'-' * 7}  {'-' * 20}")

        unreachable = []
        for pkg_name, s in sorted_deps:
            py_files = s.get("python_files", 0)
            py_files_reach = s.get("reachable_python_files", 0)
            py_total = s.get("python_functions", 0)
            py_reach = s.get("reachable_python_functions", 0)
            bin_files = s.get("binary_files", 0)
            bin_files_reach = s.get("reachable_binary_files", 0)
            bin_total = s.get("binary_functions", 0)
            bin_reach = s.get("reachable_binary_functions", 0)
            total = py_total + bin_total
            reach = py_reach + bin_reach
            py_sz = s.get("python_size_bytes", 0)
            bin_sz = s.get("binary_size_bytes", 0)
            total_sz = py_sz + bin_sz

            if not s.get("reachable", False):
                unreachable.append((pkg_name, s.get("version", "?"),
                                    py_files, py_total, bin_files,
                                    bin_total, total_sz, py_sz, bin_sz))
                continue

            frac = reach / total if total > 0 else 0
            pyf_str = (f"{py_files_reach}/{py_files}" if py_files > 0
                       else "-")
            py_str = (f"{py_reach}/{py_total}" if py_total > 0
                      else "-")
            binf_str = (f"{bin_files_reach}/{bin_files}" if bin_files > 0
                        else "-")
            bin_str = (f"{bin_reach}/{bin_total}" if bin_total > 0
                       else "-")
            print(f"{pkg_name:<24} {pyf_str:>10}  {py_str:>14}  "
                  f"{binf_str:>10}  {bin_str:>14}  "
                  f"{_fmt_size(total_sz):>7} "
                  f"{_fmt_size(py_sz):>7} "
                  f"{_fmt_size(bin_sz):>7}  "
                  f"{_bar(frac)} {frac * 100:4.0f}%")

        if unreachable:
            print(f"\n  Unreachable ({len(unreachable)} packages):")
            for (pkg, ver, pyf, pyfn, binf, binfn,
                 sz, py_sz, bin_sz) in unreachable:
                print(f"    {pkg}:{ver}  "
                      f"({pyf} py files, {pyfn} py funcs, "
                      f"{binf} bin files, {binfn} bin funcs, "
                      f"{_fmt_size(sz)} "
                      f"[py {_fmt_size(py_sz)}, bin {_fmt_size(bin_sz)}])")

    print()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('-d', required=True)
    parser.add_argument('-r', required=True)
    parser.add_argument('-u', required=True)
    parser.add_argument('-i', required=True)
    parser.add_argument('-o', required=True)
    parser.add_argument('-t', '--target', default=None,
                        help='Target package (name:version)')
    parser.add_argument('-l', '--log', default='missing_packages.log')
    parser.add_argument('--app-dir', default=None,
                        help='Application directory of the target '
                             '(size accounting without a RECORD)')

    args = parser.parse_args()
    process_bloat(args.d, args.r, args.u, args.i, args.o, args.log,
                  target=args.target, app_dir=args.app_dir)


if __name__ == "__main__":
    main()
