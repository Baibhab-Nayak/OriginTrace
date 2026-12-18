"""Smoke tests for the origintrace package."""

import origintrace


def test_version() -> None:
    """Verify the package exposes the expected version string."""
    assert origintrace.__version__ == "0.1.0"
