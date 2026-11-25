import os
import sys
import tempfile
import subprocess

import pytest


class TestCLI:
    def test_help(self):
        result = subprocess.run(
            [sys.executable, '-m', 'pyxray', '--help'],
            capture_output=True, text=True)
        assert result.returncode == 0
        assert 'bridges' in result.stdout
        assert 'bridge-reach' in result.stdout
        assert 'xlcg' in result.stdout
        assert 'bloat' in result.stdout

    def test_version(self):
        result = subprocess.run(
            [sys.executable, '-m', 'pyxray', '--version'],
            capture_output=True, text=True)
        assert result.returncode == 0
        assert 'pyxray' in result.stdout

    def test_bridges_help(self):
        result = subprocess.run(
            [sys.executable, '-m', 'pyxray', 'bridges', '--help'],
            capture_output=True, text=True)
        assert result.returncode == 0
        assert '--input-file' in result.stdout
        assert '--jobs' in result.stdout

    def test_bridge_reach_help(self):
        result = subprocess.run(
            [sys.executable, '-m', 'pyxray', 'bridge-reach', '--help'],
            capture_output=True, text=True)
        assert result.returncode == 0
        assert '--binary-always' in result.stdout
        assert '--jobs' in result.stdout

    def test_xlcg_help(self):
        result = subprocess.run(
            [sys.executable, '-m', 'pyxray', 'xlcg', '--help'],
            capture_output=True, text=True)
        assert result.returncode == 0
        assert '--binary-always' in result.stdout

    def test_static_bridges_subcommand(self):
        from pyxray.cli import build_parser
        args = build_parser().parse_args(
            ['--log', 'debug', 'static-bridges', 'a.so', 'b', '-o',
             'out.json', '-u', 'p___1'])
        assert args.command == 'static-bridges'
        assert args.paths == ['a.so', 'b'] and args.output == 'out.json'
        assert args.pkg_uuid == 'p___1' and args.log == 'debug'

    def test_no_command_fails(self):
        result = subprocess.run(
            [sys.executable, '-m', 'pyxray'],
            capture_output=True, text=True)
        assert result.returncode != 0

    def test_bad_package_format(self):
        """A completely invalid name should fail (PyPI lookup fails)."""
        result = subprocess.run(
            [sys.executable, '-m', 'pyxray', 'bridges',
             'not-a-real-package-zzz999'],
            capture_output=True, text=True, timeout=30)
        assert result.returncode != 0
        assert 'could not resolve latest version' in result.stderr


class TestDetectSourceProject:
    def test_pip_install_detection(self):
        from pyxray.cli import detect_source_project
        with tempfile.TemporaryDirectory() as tmp:
            # Create a minimal installable package
            with open(os.path.join(tmp, 'pyproject.toml'), 'w') as f:
                f.write('[project]\nname = "mypkg"\nversion = "0.1.0"\n'
                        '[build-system]\n'
                        'requires = ["setuptools"]\n'
                        'build-backend = "setuptools.build_meta"\n')
            pkg_dir = os.path.join(tmp, 'mypkg')
            os.makedirs(pkg_dir)
            with open(os.path.join(pkg_dir, '__init__.py'), 'w') as f:
                f.write('')
            name, version = detect_source_project(tmp)
            assert name == "mypkg"
            assert version == "0.1.0"

    def test_uninstallable_fails(self):
        from pyxray.cli import detect_source_project
        with tempfile.TemporaryDirectory() as tmp:
            # Empty dir — pip will fail
            with pytest.raises(SystemExit):
                detect_source_project(tmp)


class TestLoadPackagesCsv:
    def test_loads_packages(self):
        from pyxray.cli import load_packages_csv
        with tempfile.NamedTemporaryFile(mode='w', suffix='.csv', delete=False) as f:
            f.write("numpy:1.26.4\npillow:10.2.0\n")
            f.flush()
            path = f.name

        try:
            result = load_packages_csv(path)
            assert result == ["numpy:1.26.4", "pillow:10.2.0"]
        finally:
            os.unlink(path)

    def test_skips_empty_lines(self):
        from pyxray.cli import load_packages_csv
        with tempfile.NamedTemporaryFile(mode='w', suffix='.csv', delete=False) as f:
            f.write("numpy:1.26.4\n\npillow:10.2.0\n")
            f.flush()
            path = f.name

        try:
            result = load_packages_csv(path)
            assert result == ["numpy:1.26.4", "pillow:10.2.0"]
        finally:
            os.unlink(path)
