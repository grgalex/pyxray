import os
import json
import logging
import re
import subprocess
from pathlib import Path

from pyxray import utils
from pyxray.utils import PyXrayError, normalize_name, namesnip
from pyxray.installer import PackageInstaller

log = logging.getLogger(__name__)


class PyCGRunner:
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

    def find_toplevel_dirs(self):
        """Return the solo-dir paths of every top-level import name.

        A distribution may ship several top-level packages (e.g. a Django
        project with apps as sibling directories); all of them belong to
        the product and must be analysed.
        """
        solo_d = self.installer.solo_dir(self.product, self.version)
        top_levels = PackageInstaller.find_top_levels(solo_d, self.product)

        paths = []
        for tl in top_levels or []:
            candidate = os.path.join(solo_d, tl)
            if os.path.exists(candidate):
                paths.append(candidate)
                continue
            # Check if it's a file (e.g. single .py or .so)
            for item in os.listdir(solo_d):
                if item.split('.')[0] == tl:
                    paths.append(os.path.join(solo_d, item))
                    break
        return paths

    def find_toplevel_dir(self):
        dirs = self.find_toplevel_dirs()
        return dirs[0] if dirs else None

    def generate_callgraph(self):
        log.info(f'Generating partial callgraph for package {self.package}')

        utils.create_dir(self.partial_cg_dir)
        if len(self.top_level_dirs) > 1:
            # Several top-level packages: the solo dir is the package root
            # so PyCG names modules `<toplevel>.<module>` for each of them.
            package_path = Path(
                self.installer.solo_dir(self.product, self.version))
            files_list = []
            for d in self.top_level_dirs:
                dp = Path(d)
                if dp.name.endswith(".py"):
                    files_list.append(dp.as_posix())
                else:
                    files_list.extend(self._get_python_files(dp))
            log.info(f'{len(self.top_level_dirs)} top-level packages, '
                     f'{len(files_list)} python files')
        else:
            package_path = Path(self.top_level_dir)
            if not package_path.name.endswith(".py"):
                files_list = self._get_python_files(package_path)
            else:
                files_list = [package_path.as_posix()]

            if (package_path / "__init__.py").exists():
                package_path = package_path.parent

        if self.is_app:
            max_iter = str(getattr(self.installer, 'app_max_iter', 1))
        else:
            max_iter = '1'
        log.info(f'PyCG max-iter for {self.product}: {max_iter}')

        cmd_base = [
            'python3', '-u', '-m', 'pycg',
            '--fasten',
            '--package', package_path.as_posix(),
            '--product', self.product,
            '--version', self.version,
            '--forge', 'PyPI',
            '--max-iter', max_iter,
            '--timestamp', '0',
            # written next to the cache entry and moved into place when PyCG
            # is done: another run reading the cache never sees a partial file
            '--output', self.partial_cg_path + '.tmp',
        ]
        # 0 (the default) means no limit; PyCG only ever stops iterating
        # early, it always writes a cg.json, and it records `incomplete` in
        # the FASTEN output when it did stop early.
        budget = getattr(self.installer, 'pycg_time_budget', 0) or 0
        if budget > 0:
            cmd_base += ['--time-budget', str(budget)]
            log.info(f'PyCG time budget for {self.product}: {budget}s')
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

        if not os.path.exists(self.partial_cg_path + '.tmp'):
            raise PyXrayError(
                f'PyCG failed to produce callgraph for {self.package} (exit {ret})')
        os.replace(self.partial_cg_path + '.tmp', self.partial_cg_path)

        log.info(f'Wrote partial callgraph to {self.partial_cg_path}')
        self.check_incomplete()
        self.check_module_coverage(package_path)

    def check_incomplete(self):
        """Warn when PyCG stopped iterating because its budget ran out.

        The graph is still sound -- PyCG's iterative phases only ever add
        names and edges -- but it is a fixpoint-in-progress, so calls that
        another iteration would have resolved are simply missing.
        """
        try:
            with open(self.partial_cg_path) as f:
                incomplete = json.load(f).get('incomplete')
        except (OSError, ValueError):
            return None
        if incomplete:
            log.warning(
                f'PyCG hit its time budget of '
                f'{incomplete.get("timeBudgetSeconds")}s on {self.package} '
                f'during {incomplete.get("phase")} after '
                f'{incomplete.get("iterations")} iteration(s): the call graph '
                f'is a sound but less precise fixpoint-in-progress')
        return incomplete

    # PyCG analyses one entry point at a time and used to swallow every
    # exception per entry point, so a module that crashed mid-analysis still
    # appeared in the FASTEN output -- holding nothing but its own namespace,
    # with no error anywhere. The only sign left is the shape of the result:
    # a source file full of `def`s whose module declares none. Count them.
    EMPTY_MODULE_MIN_DEFS = 3
    _DEF_RE = re.compile(r'^[ \t]*(?:async[ \t]+)?def[ \t]|^[ \t]*class[ \t]',
                         re.M)

    def check_module_coverage(self, package_path):
        """Warn about internal modules that kept only the module namespace.

        Returns the list of `(module uri, number of def/class lines)` found,
        worst first. Purely diagnostic: nothing is raised, because a module
        legitimately may define nothing.
        """
        try:
            with open(self.partial_cg_path) as f:
                cg = json.load(f)
        except (OSError, ValueError) as exc:
            log.warning(f'Cannot re-read {self.partial_cg_path} for the '
                        f'coverage check: {exc}')
            return []

        internal = (cg.get('modules') or {}).get('internal') or {}
        root = str(package_path)
        dropped = []
        for uri, mod in internal.items():
            if len(mod.get('namespaces') or {}) > 1:
                continue
            src = mod.get('sourceFile')
            if not src:
                continue
            path = src if os.path.isabs(src) else os.path.join(root, src)
            try:
                with open(path, errors='replace') as f:
                    text = f.read()
            except OSError:
                continue
            ndefs = len(self._DEF_RE.findall(text))
            if ndefs >= self.EMPTY_MODULE_MIN_DEFS:
                dropped.append((uri, ndefs))

        dropped.sort(key=lambda item: -item[1])
        for uri, ndefs in dropped:
            log.warning(
                f'PyCG kept only the module namespace for {uri} of '
                f'{self.package}, but its source defines {ndefs} '
                f'functions/classes: its analysis failed and the call graph '
                f'has no edge into it (check PyCG WARNINGs above)')
        if dropped:
            log.warning(
                f'{len(dropped)} of {len(internal)} internal modules of '
                f'{self.package} lost all their definitions')
        return dropped

    def _should_include(self, file_path, excluded_dirs):
        return not any(excluded_dir in file_path.parts[:-1]
                       for excluded_dir in excluded_dirs)

    def _get_python_files(self, package):
        excluded_dirs = []
        # Do not resolve symlinks: solo dirs created from --install-dir are
        # symlinks into the user's site-packages, and PyCG derives module
        # names from the path relative to --package.
        #
        # Sorted: PyCG visits the files in the order given, and under
        # --max-iter 1 a name resolves only if its definition was visited
        # first. glob() returns directory order, which differs between
        # two copies of the same install.
        return sorted(x.absolute().as_posix().strip()
                      for x in package.glob("**/*.py")
                      if self._should_include(x, excluded_dirs))

    def process(self):
        if os.path.exists(self.partial_cg_path) and not self.installer.always:
            log.info(f'Callgraph for {self.package} already exists at '
                     f'{self.partial_cg_path}')
            return

        self.install_solo()

        self.top_level_dirs = self.find_toplevel_dirs()
        self.top_level_dir = (self.top_level_dirs[0]
                              if self.top_level_dirs else None)
        log.info(f'Top-level dirs: {self.top_level_dirs}')
        if self.top_level_dir is None:
            raise PyXrayError(
                f'No top-level dir/file found for {self.package}')

        self.generate_callgraph()


def do_single(package, git_root, installer, is_app=False):
    PyCGRunner(
        package, is_app, git_root, installer
    ).process()
