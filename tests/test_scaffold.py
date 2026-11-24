from importlib import import_module

import pytest

from minimon import __version__


@pytest.mark.parametrize(
    "module_name",
    ["actions", "aggregate", "capture", "cli", "config", "detect"],
)
def test_module_imports(module_name: str) -> None:
    assert import_module(f"minimon.{module_name}")


def test_package_version() -> None:
    assert __version__ == "0.1.0"
