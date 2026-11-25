"""Integration tests for PyXray.

These tests run the full pipeline and verify outputs.
They auto-detect the execution environment:

- **Inside the Docker container**: runs pyxray commands directly.
- **Outside Docker**: spawns a container with the pyxray image.
- **No Docker available**: tests are skipped.

Run with:
    pytest tests/test_integration.py -v -s -m integration
    pytest tests/test_integration.py -v -s --force-regen   # pass -A to pyxray
"""

import json
import logging
import glob
import os
import shutil
import subprocess
import pytest

log = logging.getLogger(__name__)

DOCKER_IMAGE = os.environ.get('PYXRAY_TEST_IMAGE', 'pyxray:latest')
REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FORCE_REGEN = False


@pytest.fixture(autouse=True, scope="session")
def _set_force_regen(request):
    global FORCE_REGEN
    FORCE_REGEN = request.config.getoption("--force-regen", default=False)


def _inside_pyxray_docker():
    """Detect if we are running inside the pyxray Docker container.

    Checks for GHIDRA_INSTALL_DIR (set in pyxray Dockerfile) AND
    that Ghidra actually exists there. This avoids false positives
    on hosts that happen to have /.dockerenv.
    """
    ghidra_dir = os.environ.get('GHIDRA_INSTALL_DIR')
    return ghidra_dir is not None and os.path.isdir(ghidra_dir)


def _docker_available():
    """Check if docker is available and the image exists."""
    if _inside_pyxray_docker():
        return True
    try:
        r = subprocess.run(
            ['sudo', 'docker', 'image', 'inspect', DOCKER_IMAGE],
            capture_output=True, timeout=10)
        return r.returncode == 0
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return False



def _run_artifact(name, version, *parts):
    """The one file at data/runs/<snip>/<label>/<parts...>, whatever the
    run's label. Fails the test when there is none or several."""
    found = glob.glob(os.path.join(
        REPO_ROOT, 'data', 'runs', name[0], name, version, '*', *parts))
    assert len(found) == 1, \
        f"expected one {'/'.join(parts)} under the runs of {name}:{version}, " \
        f"found {found}"
    return found[0]

def _run_cmd(cmd, timeout=600):
    """Run a pyxray command, dispatching to Docker or local execution.

    Returns (returncode, stdout, stderr).
    If --force-regen was passed to pytest, appends -A to the command.
    """
    if FORCE_REGEN and ' -A' not in cmd:
        cmd += ' -A'
    log.info(f"Running: {cmd}")
    if _inside_pyxray_docker():
        # Run directly
        r = subprocess.run(
            cmd, shell=True, capture_output=True, text=True, timeout=timeout)
    else:
        # Run inside a fresh Docker container
        full_cmd = (
            'pip install --quiet "setuptools<82" '
            '/pyxray/ /pyxray/ghidra-callgraph/ '
            f'&& {cmd}'
        )
        docker_cmd = [
            'sudo', 'docker', 'run', '--rm',
            '-e', 'GHIDRA_INSTALL_DIR=/ghidra',
            '--cap-add=SYS_PTRACE',
            '--security-opt', 'seccomp=unconfined',
            '-v', f'{REPO_ROOT}:/pyxray',
            '-w', '/pyxray',
            DOCKER_IMAGE,
            '-c', full_cmd,
        ]
        r = subprocess.run(
            docker_cmd, capture_output=True, text=True, timeout=timeout)

    if r.returncode != 0:
        log.error(f"Command failed (rc={r.returncode})")
    else:
        log.info(f"Command succeeded (rc=0)")
    if r.stderr:
        for line in r.stderr.strip().splitlines()[-50:]:
            log.info(f"  stderr: {line}")
    if r.stdout:
        for line in r.stdout.strip().splitlines()[-20:]:
            log.info(f"  stdout: {line}")
    return r.returncode, r.stdout, r.stderr


skip_no_docker = pytest.mark.skipif(
    not _docker_available(),
    reason=f"Docker not available or image '{DOCKER_IMAGE}' not found"
)


@pytest.mark.integration
@skip_no_docker
class TestBridgesSingle:
    """Test: pyxray bridges for a single package.

    markupsafe is chosen because its native extension (_speedups.so) is pure
    C with no external system-lib build dependencies, so the test can run on
    a minimal pyxray image.
    """

    PACKAGE = 'markupsafe:3.0.2'
    PKG_NAME = 'markupsafe'
    PKG_VERSION = '3.0.2'

    def test_bridges_complete(self):
        """Bridge detection completes successfully."""
        ret, out, err = _run_cmd(
            f'pyxray --log debug bridges {self.PACKAGE}',
            timeout=300)
        assert ret == 0, f"pyxray bridges failed:\n{out + err}"

    def test_bridges_file_exists(self):
        """bridges.json is created and non-empty."""
        ret, out, err = _run_cmd(
            f'pyxray --log debug bridges {self.PACKAGE}',
            timeout=300)
        assert ret == 0, f"pyxray bridges failed:\n{out + err}"

        bridges_file = os.path.join(
            REPO_ROOT, 'data', 'bridges',
            self.PKG_NAME[0], self.PKG_NAME, self.PKG_VERSION,
            'bridges.json')
        assert os.path.exists(bridges_file), \
            f"bridges.json not found at {bridges_file}"

        with open(bridges_file) as f:
            data = json.load(f)
        assert 'bridges' in data, "bridges.json missing 'bridges' key"
        assert 'count' in data, "bridges.json missing 'count' key"
        assert data['count'] > 0, \
            f"Expected bridges for {self.PACKAGE}, got count={data['count']}"

    def test_bridges_live_in_data_bridges(self):
        """the walk's output is the package's bridges, in data/bridges/."""
        _run_cmd(
            f'pyxray --log debug bridges {self.PACKAGE}',
            timeout=300)

        bridges_file = os.path.join(
            REPO_ROOT, 'data', 'bridges',
            self.PKG_NAME[0], self.PKG_NAME, self.PKG_VERSION,
            'bridges.json')
        assert os.path.exists(bridges_file), \
            f"bridges.json should be in data/bridges/, not found"


@pytest.mark.integration
@skip_no_docker
class TestBridgesMultiple:
    """Test: pyxray bridges for two packages at once."""

    PACKAGES = ['markupsafe:3.0.2', 'markupsafe:2.1.5']

    def test_both_complete(self):
        """Bridge detection for both packages completes."""
        pkg_str = ' '.join(self.PACKAGES)
        ret, out, err = _run_cmd(
            f'pyxray --log debug bridges {pkg_str}',
            timeout=600)
        assert ret == 0, f"pyxray bridges failed:\n{out + err}"

    def test_both_have_bridges(self):
        """Both packages produce bridges.json."""
        pkg_str = ' '.join(self.PACKAGES)
        ret, out, err = _run_cmd(
            f'pyxray --log debug bridges {pkg_str}',
            timeout=600)
        assert ret == 0, f"pyxray bridges failed:\n{out + err}"

        for pkg_spec in self.PACKAGES:
            name, version = pkg_spec.split(':')
            bridges_file = os.path.join(
                REPO_ROOT, 'data', 'bridges',
                name[0], name, version,
                'bridges.json')
            assert os.path.exists(bridges_file), \
                f"bridges.json not found for {pkg_spec} at {bridges_file}"

            with open(bridges_file) as f:
                data = json.load(f)
            assert isinstance(data.get('count'), int), \
                f"Invalid bridges for {pkg_spec}"


@pytest.mark.integration
@skip_no_docker
class TestZeroBridges:
    """A pure-Python package must complete with zero bridges, not crash."""

    PACKAGE = 'six:1.17.0'

    def test_zero_bridges(self):
        ret, out, err = _run_cmd(
            f'pyxray --log debug bridges {self.PACKAGE}', timeout=300)
        assert ret == 0, f"pyxray bridges failed:\n{out + err}"

        bridges_file = os.path.join(
            REPO_ROOT, 'data', 'bridges',
            's', 'six', '1.17.0', 'bridges.json')
        assert os.path.exists(bridges_file)
        with open(bridges_file) as f:
            data = json.load(f)
        assert data['count'] == 0, \
            f"expected 0 bridges for pure-Python six, got {data['count']}"


@pytest.mark.integration
@skip_no_docker
class TestBridgeReach:
    """End-to-end bridge-reach: native reachability from all bridges."""

    PACKAGE = 'markupsafe:3.0.2'

    def test_bridge_reach_complete(self):
        ret, out, err = _run_cmd(
            f'pyxray --log debug bridge-reach {self.PACKAGE}', timeout=1200)
        assert ret == 0, f"pyxray bridge-reach failed:\n{out + err}"

        br_path = os.path.join(
            REPO_ROOT, 'data', 'bridge_reach',
            'm', 'markupsafe', '3.0.2', 'bridge_reach.json')
        assert os.path.exists(br_path), \
            f"bridge_reach.json not found at {br_path}"

        with open(br_path) as f:
            data = json.load(f)
        assert data['package'] == self.PACKAGE
        assert data['bridge_count'] > 0, "expected at least one bridge"
        assert data['reachable_node_count'] > 0, \
            "expected native functions reachable from bridges"


@pytest.mark.integration
@skip_no_docker
class TestBloatThumbor:
    """End-to-end bloat on a real application with a dependency tree.

    thumbor 7.7.4 pulls in webcolors as a direct dependency but never
    reaches its code, so bloat must report it as unused. NOTE: the first
    (uncached) run of this test is slow — it builds thumbor's full XLCG,
    including source builds and Ghidra analysis of its native deps.
    """

    PACKAGE = 'thumbor:7.7.4'

    def test_bloat_reports_webcolors_unused(self):
        ret, out, err = _run_cmd(
            f'pyxray --log debug xlcg {self.PACKAGE}', timeout=5400)
        assert ret == 0, f"pyxray xlcg failed:\n{out + err}"

        ret, out, err = _run_cmd(
            f'pyxray --log debug bloat {self.PACKAGE}', timeout=600)
        assert ret == 0, f"pyxray bloat failed:\n{out + err}"

        bloat_path = _run_artifact('thumbor', '7.7.4', 'bloat', 'bloat.json')

        with open(bloat_path) as f:
            data = json.load(f)
        direct = data['direct_dependencies']
        assert 'webcolors' in direct, \
            f"webcolors not among direct dependencies: {sorted(direct)}"
        assert direct['webcolors']['reachable'] is False, \
            "webcolors should be reported as unused (not reachable)"


@pytest.mark.integration
@skip_no_docker
class TestXLCG:
    """Test: pyxray xlcg for a single package.

    markupsafe is chosen because its native extension (_speedups.so) is pure
    C with no external system-lib build dependencies, so the test can run on
    a minimal pyxray image.
    """

    PACKAGE = 'markupsafe:3.0.2'
    PKG_NAME = 'markupsafe'
    PKG_VERSION = '3.0.2'

    def test_xlcg_complete(self):
        """Full XLCG pipeline completes successfully."""
        ret, out, err = _run_cmd(
            f'pyxray --log debug xlcg {self.PACKAGE}',
            timeout=1200)
        assert ret == 0, f"pyxray xlcg failed:\n{out + err}"

    def test_unified_cg_exists(self):
        """The run's xlcg.json is created."""
        ret, out, err = _run_cmd(
            f'pyxray --log debug xlcg {self.PACKAGE}',
            timeout=1200)
        assert ret == 0, f"pyxray xlcg failed:\n{out + err}"

        unified_path = _run_artifact(
            self.PKG_NAME, self.PKG_VERSION, 'xlcg', 'xlcg.json')

        with open(unified_path) as f:
            data = json.load(f)
        assert 'nodes' in data or 'edges' in data, \
            "xlcg.json missing expected structure"

    def test_reached_cg_exists(self):
        """The run's reached.json is created."""
        ret, out, err = _run_cmd(
            f'pyxray --log debug xlcg {self.PACKAGE}',
            timeout=1200)
        assert ret == 0

        _run_artifact(
            self.PKG_NAME, self.PKG_VERSION, 'reached_cg', 'reached.json')

    def test_leaf_bridges_exist(self):
        """xlcg writes each package's leaf bridges into its run directory."""
        ret, out, err = _run_cmd(
            f'pyxray --log debug xlcg {self.PACKAGE}',
            timeout=1200)
        assert ret == 0

        found = glob.glob(os.path.join(
            REPO_ROOT, 'data', 'runs',
            self.PKG_NAME[0], self.PKG_NAME, self.PKG_VERSION, '*',
            'leaf_bridges', self.PKG_NAME[0], self.PKG_NAME,
            self.PKG_VERSION, 'leaf_bridges.json'))
        assert found, "leaf_bridges.json not found in any run"

    def test_unified_cg_package_attribution(self):
        """Native extensions are attributed to their package, not 'system'."""
        ret, out, err = _run_cmd(
            f'pyxray --log debug xlcg {self.PACKAGE}',
            timeout=1200)
        assert ret == 0, f"pyxray xlcg failed:\n{out + err}"

        unified_path = _run_artifact(
            self.PKG_NAME, self.PKG_VERSION, 'xlcg', 'xlcg.json')
        with open(unified_path) as f:
            data = json.load(f)

        # Check that nodes with _speedups .so libraries are attributed to markupsafe
        misattributed = []
        for idx, node in data.get('nodes', {}).items():
            lib = node.get('library', '')
            pkg = node.get('package', '')
            if '_speedups' in lib and 'cpython' in lib:
                if pkg == 'system':
                    misattributed.append(node)

        if misattributed:
            log.error(f"Found {len(misattributed)} misattributed _speedups nodes:")
            for n in misattributed[:5]:
                log.error(f"  {n}")
        assert len(misattributed) == 0, \
            f"{len(misattributed)} _speedups nodes attributed to 'system' instead of '{self.PKG_NAME}'"

    def test_batch_csv_parallel(self):
        """Batch mode (-i FILE) with parallel workers (-j 2) completes."""
        cmd = (
            "printf 'markupsafe:3.0.2\\nmarkupsafe:2.1.5\\n' "
            "> /tmp/pyxray_batch.csv && "
            "pyxray --log debug bridges -i /tmp/pyxray_batch.csv -j 2"
        )
        ret, out, err = _run_cmd(cmd, timeout=600)
        assert ret == 0, f"batch bridges failed:\n{out + err}"

        for version in ('3.0.2', '2.1.5'):
            bridges_file = os.path.join(
                REPO_ROOT, 'data', 'bridges',
                'm', 'markupsafe', version, 'bridges.json')
            assert os.path.exists(bridges_file), \
                f"bridges.json missing for markupsafe:{version}"

    def test_source_dir_bare_clone(self):
        """xlcg --source-dir works on a bare git clone of a pip-installable
        project, auto-detecting name and version.

        Uses a different markupsafe version than the other tests so cached
        artifacts of 3.0.2 cannot mask a broken --source-dir path.
        """
        clone_dir = '/tmp/pyxray_srcdir_test'
        cmd = (
            f'rm -rf {clone_dir} && '
            f'git clone --quiet --depth 1 --branch 3.0.3 '
            f'https://github.com/pallets/markupsafe.git {clone_dir} && '
            f'pyxray --log debug xlcg --source-dir {clone_dir}'
        )
        ret, out, err = _run_cmd(cmd, timeout=1200)
        assert ret == 0, f"xlcg --source-dir failed:\n{out + err}"

        _run_artifact('markupsafe', '3.0.3', 'xlcg', 'xlcg.json')

        _run_artifact('markupsafe', '3.0.3', 'reached_cg', 'reached.json')

    def test_dual_install_strategy(self):
        """Default mode produces install/ + install_source/; -W skips source build.

        We don't assert install_wheel/ because it only gets populated for
        packages with dependencies (markupsafe has none) — that path is
        deps-only by design.
        """
        from pyxray.utils import normalize_name
        norm = normalize_name(self.PKG_NAME)
        uuid = f"{norm}___{self.PKG_VERSION}"
        full_dir   = os.path.join(REPO_ROOT, 'data', 'install',        uuid)
        source_dir = os.path.join(REPO_ROOT, 'data', 'install_source', uuid)

        # Default mode: source_dir is created (alongside full_dir).
        shutil.rmtree(source_dir, ignore_errors=True)
        ret, _, _ = _run_cmd(
            f'pyxray --log debug xlcg -A {self.PACKAGE}',
            timeout=1200)
        assert ret == 0
        assert os.path.exists(full_dir), \
            f"Full install dir not found at {full_dir} after default run"
        assert os.path.exists(source_dir), \
            f"Source-build install dir not found at {source_dir} after default run"

        # Wheel-only mode: source build is skipped → source_dir absent.
        shutil.rmtree(source_dir, ignore_errors=True)
        ret, _, _ = _run_cmd(
            f'pyxray --log debug xlcg -W -A {self.PACKAGE}',
            timeout=1200)
        assert ret == 0
        assert os.path.exists(full_dir), \
            f"Full install dir not found at {full_dir} after -W run"
        assert not os.path.exists(source_dir), \
            f"Source-build install dir unexpectedly created at {source_dir} under -W"
