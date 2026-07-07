import argparse
import json
import os
import subprocess
import sys
from pathlib import Path
from email.parser import HeaderParser

IGNORE_PKGS = ['pkg-resources']

def get_dist_info_data(directory):
    metadata_map = {}
    parser = HeaderParser()
    
    for path in Path(directory).glob('*.dist-info'):
        metadata_file = path / 'METADATA'
        if metadata_file.exists():
            with open(metadata_file, 'r', encoding='utf-8') as f:
                headers = parser.parse(f)
                
                name = headers.get('Name', '').lower().replace('_', '-')
                if name in IGNORE_PKGS:
                    continue
                version = headers.get('Version', '')
                
                requires = {}
                for req in headers.get_all('Requires-Dist', []):
                    parts = req.split(';', 1)[0].split('(', 1)
                    dep_name = parts[0].strip().lower().replace('_', '-')
                    if dep_name in IGNORE_PKGS:
                        continue
                    constraint = parts[1].replace(')', '').strip() if len(parts) > 1 else '*'
                    requires[dep_name] = constraint
                    
                metadata_map[name] = {
                    'version': version,
                    'constraints': requires
                }
    return metadata_map

def run_pipdeptree(directory):
    env = os.environ.copy()
    env['PYTHONPATH'] = directory
    result = subprocess.run(
        [os.sys.executable, '-m', 'pipdeptree', '--json'],
        env=env,
        capture_output=True,
        text=True,
        check=True
    )
    return json.loads(result.stdout)

def build_dependency_structures(pipdeptree_output, metadata_map, target):
    target_pkg, target_ver = target.split(':', 1)
    target_pkg = target_pkg.lower().replace('_', '-')
    
    all_packages = {pkg['package']['key']: pkg for pkg in pipdeptree_output if pkg['package']['key'] not in IGNORE_PKGS}
    
    required_by_map = {}
    for pkg in pipdeptree_output:
        parent_key = pkg['package']['key']
        if parent_key in IGNORE_PKGS:
            continue
        for dep in pkg.get('dependencies', []):
            dep_key = dep['key']
            if dep_key in IGNORE_PKGS:
                continue
            if dep_key not in required_by_map:
                required_by_map[dep_key] = []
            constraint = metadata_map.get(parent_key, {}).get('constraints', {}).get(dep_key, dep.get('required_version', '*'))
            required_by_map[dep_key].append({
                "package": parent_key,
                "constraint": constraint
            })
    
    target_node = all_packages.get(target_pkg)
    if not target_node:
        target_node = {"package": {"key": target_pkg}, "dependencies": []}
        all_packages[target_pkg] = target_node

    if target_pkg not in metadata_map:
        metadata_map[target_pkg] = {'version': target_ver, 'constraints': {}}

    for pkg_name, pkg_data in metadata_map.items():
        if pkg_name != target_pkg and pkg_name not in required_by_map and pkg_name not in IGNORE_PKGS:
            target_node['dependencies'].append({
                'key': pkg_name,
                'installed_version': pkg_data['version'],
                'required_version': '*'
            })
            if pkg_name not in required_by_map:
                required_by_map[pkg_name] = []
            required_by_map[pkg_name].append({
                "package": target_pkg,
                "constraint": "*"
            })
            metadata_map[target_pkg]['constraints'][pkg_name] = '*'

    direct_dependencies = {}
    transitive_dependencies = {}
    
    if target_node:
        for dep in target_node.get('dependencies', []):
            dep_key = dep['key']
            if dep_key in IGNORE_PKGS:
                continue
            dep_actual_version = metadata_map.get(dep_key, {}).get('version', dep.get('installed_version', '*'))
            constraint = metadata_map.get(target_pkg, {}).get('constraints', {}).get(dep_key, dep.get('required_version', '*'))
            
            direct_dependencies[dep_key] = {
                "version": dep_actual_version,
                "constraint": constraint
            }

        queue = [(dep['key'], target_pkg) for dep in target_node.get('dependencies', []) if dep['key'] not in IGNORE_PKGS]
        visited_edges = set()
        
        while queue:
            current_key, parent_key = queue.pop(0)
            edge = (parent_key, current_key)
            if edge in visited_edges:
                continue
            visited_edges.add(edge)
            
            current_pkg = all_packages.get(current_key)
            if current_pkg:
                for dep in current_pkg.get('dependencies', []):
                    dep_key = dep['key']
                    if dep_key in IGNORE_PKGS:
                        continue
                    dep_actual_version = metadata_map.get(dep_key, {}).get('version', dep.get('installed_version', '*'))
                    
                    if dep_key not in direct_dependencies and dep_key != target_pkg:
                        transitive_dependencies[dep_key] = {
                            "version": dep_actual_version,
                            "required_by": required_by_map.get(dep_key, [])
                        }
                    
                    queue.append((dep_key, current_key))

    def build_tree(pkg_key, visited):
        pkg = all_packages.get(pkg_key)
        node = {}
        if pkg_key in visited:
            node["circular_dependency"] = True
            return node
            
        visited.add(pkg_key)
        node["dependencies"] = {}
        
        if pkg:
            for dep in pkg.get('dependencies', []):
                dep_key = dep['key']
                if dep_key in IGNORE_PKGS:
                    continue
                dep_actual_version = metadata_map.get(dep_key, {}).get('version', dep.get('installed_version', '*'))
                constraint = metadata_map.get(pkg_key, {}).get('constraints', {}).get(dep_key, dep.get('required_version', '*'))
                
                child_node = build_tree(dep_key, visited.copy())
                
                dep_info = {
                    "version": dep_actual_version,
                    "constraint": constraint,
                    "required_by": required_by_map.get(dep_key, [])
                }
                if "dependencies" in child_node:
                    dep_info["dependencies"] = child_node["dependencies"]
                if child_node.get("circular_dependency"):
                    dep_info["circular_dependency"] = True
                    
                node["dependencies"][dep_key] = dep_info
                
        return node

    dependency_tree = {
        target_pkg: {
            "version": target_ver,
            "required_by": required_by_map.get(target_pkg, []),
            **build_tree(target_pkg, set())
        }
    }

    return {
        "direct_dependencies": direct_dependencies,
        "transitive_dependencies": transitive_dependencies,
        "dependency_tree": dependency_tree
    }

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('-d', '--directory', required=True)
    parser.add_argument('-o', '--output', required=True)
    parser.add_argument('-t', '--target', required=True)
    parser.add_argument('--raw', required=True)
    parser.add_argument('--reference', required=False)
    args = parser.parse_args()

    metadata_map = get_dist_info_data(args.directory)
    pipdeptree_output = run_pipdeptree(args.directory)
    
    result = build_dependency_structures(pipdeptree_output, metadata_map, args.target)
    
    raw_dependencies = set()
    for dep_key, dep_info in result.get('direct_dependencies', {}).items():
        raw_dependencies.add(f"{dep_key}:{dep_info['version']}")
    for dep_key, dep_info in result.get('transitive_dependencies', {}).items():
        raw_dependencies.add(f"{dep_key}:{dep_info['version']}")

    if args.reference:
        with open(args.reference, 'r', encoding='utf-8') as f:
            reference_data = json.load(f)
            
        reference_deps = set()
        for item in reference_data:
            if ':' in item:
                pkg, ver = item.split(':', 1)
                pkg = pkg.lower().replace('_', '-')
                if pkg not in IGNORE_PKGS:
                    reference_deps.add(f"{pkg}:{ver}")
            else:
                pkg = item.lower().replace('_', '-')
                if pkg not in IGNORE_PKGS:
                    reference_deps.add(pkg)
                
        missing_deps = sorted(list(reference_deps - raw_dependencies))
        extra_deps = sorted(list(raw_dependencies - reference_deps))
        
        if missing_deps:
            print("Missing dependencies (in reference but not found in calculation):", file=sys.stderr)
            for dep in missing_deps:
                print(f"  - {dep}", file=sys.stderr)
                
        if extra_deps:
            print("Extra dependencies (found in calculation but not in reference):", file=sys.stderr)
            for dep in extra_deps:
                print(f"  - {dep}", file=sys.stderr)

    with open(args.output, 'w', encoding='utf-8') as f:
        json.dump(result, f, indent=2)

    with open(args.raw, 'w', encoding='utf-8') as f:
        for item in sorted(raw_dependencies):
            f.write(f"{item}\n")

if __name__ == '__main__':
    main()
