"""ReconMatrix Recon — recon-only attack-surface discovery framework."""

from __future__ import annotations

from importlib.metadata import PackageNotFoundError, version


def package_version() -> str:
    """Installed distribution version; ``0.1.0`` when running from an uninstalled tree."""
    try:
        return version("reconmatrix-recon")
    except PackageNotFoundError:
        return "0.1.0"
