import os
import copy
import json
import logging
import subprocess
from pathlib import Path

from pyxray import stitch
from pyxray import utils
from pyxray.utils import PyXrayError, normalize_name, namesnip
from pyxray.installer import PackageInstaller

log = logging.getLogger(__name__)


class PartialCallgraphGenerator:
    def __init__(self, package, is_app, git_root, installer):
        self.package = package
        self.is_app = is_app
        if ':' not in self.package:
            raise PyXrayError(f'Unrecognized package format: {package}')
        self.product = self.package.split(':')[0]
        self.version = self.package.split(':')[1]
        self.git_root = git_root
        self.installer = installer

        snip = namesnip(self.product, self.version)
        self.partial_cg_root = os.path.join(git_root, 'data/partial_callgraphs')
        self.partial_cg_dir = os.path.join(self.partial_cg_root, snip)
        self.partial_cg_path = os.path.join(self.partial_cg_dir, 'cg.json')

    def install_solo(self):
        self.installer.install_solo(self.product, self.version)

    def find_toplevel_dir(self):
        solo_d = self.installer.solo_dir(self.product, self.version)
        top_levels = PackageInstaller.find_top_levels(solo_d, self.product)

        if not top_levels:
            return None

        tl = top_levels[0]
        candidate = os.path.join(solo_d, tl)
        if os.path.exists(candidate):
            return candidate

        # Check if it's a file (e.g. single .py or .so)
        for item in os.listdir(solo_d):
            base = item.split('.')[0]
            if base == tl:
                return os.path.join(solo_d, item)

        return None

    def generate_callgraph(self):
        log.info(f'Generating partial callgraph for package {self.package}')

        utils.create_dir(self.partial_cg_dir)
        package_path = Path(self.top_level_dir)
        if not package_path.name.endswith(".py"):
            files_list = self._get_python_files(package_path)
        else:
            files_list = [package_path.as_posix()]

        if (package_path / "__init__.py").exists():
            package_path = package_path.parent

        max_iter = '-1' if self.is_app else '1'

        cmd_base = [
            'python3', '-u', '-m', 'pycg',
            '--fasten',
            '--package', package_path.as_posix(),
            '--product', self.product,
            '--version', self.version,
            '--forge', 'PyPI',
            '--max-iter', max_iter,
            '--timestamp', '0',
            '--output', self.partial_cg_path,
        ]
        cmd = cmd_base + files_list

        log.info(cmd)
        process = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True
        )
        for line in process.stdout:
            log.info(line)

        out, err = process.communicate(timeout=None)
        ret = process.returncode

        log.info(f'OUT: {out}')
        log.info(f'ERR: {err}')
        log.info(f'RET: {ret}')

        if not os.path.exists(self.partial_cg_path):
            raise PyXrayError(
                f'PyCG failed to produce callgraph for {self.package} (exit {ret})')

        log.info(f'Wrote partial callgraph to {self.partial_cg_path}')

    def _should_include(self, file_path, excluded_dirs):
        return not any(excluded_dir in file_path.parts[:-1]
                       for excluded_dir in excluded_dirs)

    def _get_python_files(self, package):
        excluded_dirs = []
        return [x.resolve().as_posix().strip()
                for x in package.glob("**/*.py")
                if self._should_include(x, excluded_dirs)]

    def fix_externals(self, so_search_dir=None):
        scan_dir = so_search_dir if so_search_dir else self.top_level_dir
        tl = Path(scan_dir)
        tl_name = os.path.basename(scan_dir)
        if not tl.is_dir():
            return

        files = [str(x) for x in tl.rglob('*')]

        with open(self.partial_cg_path, 'r') as infile:
            cg_orig = json.loads(infile.read())

        cg = copy.deepcopy(cg_orig)

        must_convert_idxs = []
        for km, vm in cg_orig['modules']['external'].items():
            for kn, vn in vm['namespaces'].items():
                ns = vn['namespace']
                extname = ns.split("//")[-1]
                parts = extname.split('.')
                pn = parts[0]
                possible_namesnips = ['/' + pn + '.']
                for p in parts[1:]:
                    pn += '/' + p
                    possible_namesnips.append(pn + '.')

                found = False
                f = None
                for n in possible_namesnips:
                    for f in files:
                        if n in f and f.endswith('.so'):
                            found = True
                            break
                    if found:
                        break

                if found:
                    mod_path = f
                    root_dir = scan_dir
                    mod_fqn = stitch.mod_path_to_fqn(mod_path, root_dir)

                    log.info(f'External ns {ns}, namesnip {n} matches file {f}')
                    newname = '/' + tl_name + '/' + mod_fqn + '.' + \
                              ".".join(extname.split('.')[1:])
                    new_ns = {"namespace": newname, "metadata": vn['metadata']}
                    log.info(f'Adding {new_ns} to internals')
                    if 'FFI' in cg['modules']['internal']:
                        cg['modules']['internal']['FFI']['namespaces'][kn] = new_ns
                    else:
                        cg['modules']['internal']['FFI'] = {
                            'namespaces': {kn: new_ns}}

                    must_convert_idxs.append(kn)
                    log.info(f'Deleting ns {vn}')
                    del cg['modules']['external'][km]['namespaces'][kn]

        new_internal_calls = cg['graph']['internalCalls']
        orig_external_calls = cg['graph']['externalCalls']
        new_ext_calls = []

        for call in orig_external_calls:
            dst = call[1]
            if dst in must_convert_idxs:
                new_internal_calls.append(call)
            else:
                new_ext_calls.append(call)

        cg['graph']['internalCalls'] = new_internal_calls
        cg['graph']['externalCalls'] = new_ext_calls

        with open(self.partial_cg_path, 'w') as outfile:
            outfile.write(json.dumps(cg, indent=2))

    def process(self, source_base_dir=None):
        if os.path.exists(self.partial_cg_path) and not self.installer.always:
            log.info(f'Callgraph for {self.package} already exists at '
                     f'{self.partial_cg_path}')
            return

        self.install_solo()

        self.top_level_dir = self.find_toplevel_dir()
        log.info(f'Top-level dir: {self.top_level_dir}')
        if self.top_level_dir is None:
            raise PyXrayError(
                f'No top-level dir/file found for {self.package}')

        self.generate_callgraph()

        so_search_dir = None
        if source_base_dir:
            tl_name = os.path.basename(self.top_level_dir)
            candidate = os.path.join(source_base_dir, tl_name)
            if os.path.isdir(candidate):
                so_search_dir = candidate
                log.info(f'Using source-built .so files from {so_search_dir}')
            else:
                log.info(f'Source dir {candidate} not found, '
                         f'falling back to solo dir')
        self.fix_externals(so_search_dir=so_search_dir)


def do_single(package, git_root, installer, is_app=False,
              source_base_dir=None):
    PartialCallgraphGenerator(
        package, is_app, git_root, installer
    ).process(source_base_dir=source_base_dir)
