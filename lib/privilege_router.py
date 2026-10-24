"""Fail-closed lifecycle decision for the pkexec wrapper.

The native broker does not yet expose authenticated scope classification. An
enabled feature therefore refuses here until that boundary is installed.
"""

from __future__ import annotations

from pathlib import Path

from privilege_root_lifecycle import RootPathProof, RoutingDecision, check_lifecycle


def classify() -> RoutingDecision:
    """Read only root-owned control files and refuse any uncertain state."""
    root = Path("/")
    status = check_lifecycle(
        root=root,
        proof=RootPathProof(root=root, required_uid=0),
        confirmation=None,
    )
    return status.routing
