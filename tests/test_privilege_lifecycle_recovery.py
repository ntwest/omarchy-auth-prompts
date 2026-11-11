"""Fake-backed recovery lifecycle contracts with no socket, polkit, or service access."""

from __future__ import annotations

import importlib.util
import sys
from dataclasses import dataclass, field
from importlib.machinery import SourceFileLoader
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from types import ModuleType


def _module() -> ModuleType:
    path = Path(__file__).resolve().parent.parent / "privilege/packaging/lifecycle.py"
    loader = SourceFileLoader("privilege_lifecycle_recovery", str(path))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[loader.name] = module
    loader.exec_module(module)
    return module


@dataclass
class _DisabledBackend:
    """The smallest fake root backend for the already-disabled recovery branch."""

    calls: list[str] = field(default_factory=list)

    def require_execution_context(self) -> None:
        self.calls.append("context")

    def secure_regular(self, path: Path) -> None:
        self.calls.append(f"secure:{path.name}")

    def read(self, path: Path) -> bytes:
        self.calls.append(f"read:{path.name}")
        if path.name == "installed":
            return b"installed\n"
        assert path.name == "mode"
        return b"disabled\n"


def test_recovery_of_a_durably_disabled_install_is_idempotent() -> None:
    """Calling settlement when disabled would mutate epoch or depend on a broker that is gone."""
    module = _module()
    backend = _DisabledBackend()

    result = module.Lifecycle(backend, module.Paths()).recover_to_disabled()

    assert result == 0
    assert backend.calls == [
        "context",
        "secure:installed",
        "secure:mode",
        "read:installed",
        "read:mode",
    ]
