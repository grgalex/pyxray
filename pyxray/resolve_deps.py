import os
import json
import logging

from pyxray import utils
from pyxray.utils import PyXrayError, normalize_name, namesnip
from pyxray.installer import PackageInstaller

log = logging.getLogger(__name__)


class DependencyResolver:
    def __init__(self, package, git_root, installer):
        self.package = package
        if ':' not in self.package:
            raise PyXrayError(f'Unrecognized package format: {package}')
        self.name = self.package.split(':')[0]
        self.version = self.package.split(':')[1]
        self.git_root = git_root
        self.installer = installer

        self.deps_dir = getattr(installer, 'run_dir', None) and os.path.join(
            installer.run_dir(self.name, self.version), 'dependencies') or os.path.join(
            git_root, 'data', 'dependencies', namesnip(self.name, self.version))
        self.deps_all_path = os.path.join(self.deps_dir, 'deps.json')
        self.deps_direct_path = os.path.join(self.deps_dir, 'direct.json')

        self.deps_direct = {}
        self.deps_all = []

    def install(self):
        self.installer.install_full(self.name, self.version)

    def resolve_deps(self):
        log.info(f'Resolving dependencies for {self.package}')
        install_dir = self.installer.full_dir(self.name, self.version)
        out, _ = utils.run_cmd_checked(
            ['pipdeptree', '--path', install_dir, '--json'])

        deps_raw = json.loads(out)
        deps_direct = {}
        deps_all = set()
        name_norm = normalize_name(self.name)
        for entry in deps_raw:
            p = entry['package']
            dependencies = entry['dependencies']
            if normalize_name(p['package_name']) == name_norm \
               and p['installed_version'] == self.version:
                deps_direct = [
                    {'name': d['package_name'],
                     'required_version': d['required_version']}
                    for d in dependencies
                ]
        for entry in deps_raw:
            p = entry['package']
            pname = p['package_name']
            if normalize_name(pname) == name_norm:
                continue
            version = p['installed_version']
            deps_all.add(f"{pname}:{version}")

        self.deps_all = list(deps_all)
        self.deps_direct = deps_direct

    def save_deps(self):
        utils.create_dir(self.deps_dir)
        with open(self.deps_direct_path, 'w') as outfile:
            outfile.write(json.dumps(self.deps_direct, indent=2))
        log.info(f'Wrote direct deps to {self.deps_direct_path}')

        with open(self.deps_all_path, 'w') as outfile:
            outfile.write(json.dumps(self.deps_all, indent=2))
        log.info(f'Wrote all deps to {self.deps_all_path}')

    def process(self):
        self.install()
        if os.path.exists(self.deps_direct_path) \
           and os.path.exists(self.deps_all_path) \
           and not self.installer.always:
            return
        self.resolve_deps()
        self.save_deps()


def do_single(package, git_root, installer):
    DependencyResolver(package, git_root, installer).process()
