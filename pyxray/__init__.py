"""PyXray: Cross-Language Call Graph Construction for Python Packages."""

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("pyxray")
except PackageNotFoundError:
    # Running from a source tree without an installed distribution.
    __version__ = "0.0.0+unknown"
