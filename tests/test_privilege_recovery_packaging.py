"""Recovery stays on its fixed socket and requires fresh administrator authorization."""

from __future__ import annotations

import configparser
import xml.etree.ElementTree as ET
from pathlib import Path


def _unit(name: str) -> configparser.ConfigParser:
    path = Path(__file__).resolve().parent.parent / "privilege/packaging" / name
    parser = configparser.ConfigParser(interpolation=None)
    with path.open() as stream:
        parser.read_file(stream)
    return parser


def test_recovery_socket_activates_only_the_fixed_native_service() -> None:
    unit = _unit("omarchy-privilege-recovery.socket")
    socket = unit["Socket"]
    assert socket["ListenSequentialPacket"] == (
        "/run/omarchy-privilege-recovery/recovery.sock"
    )
    assert socket["SocketUser"] == "root"
    assert socket["SocketGroup"] == "wheel"
    assert socket["SocketMode"] == "0660"
    assert socket["DirectoryMode"] == "0755"
    assert socket["Accept"] == "no"
    assert socket["PassCredentials"] == "yes"
    assert socket["Service"] == "omarchy-privilege-recovery.service"


def test_recovery_service_has_no_caller_command_or_private_mount_namespace() -> None:
    unit = _unit("omarchy-privilege-recovery.service")
    service = unit["Service"]
    assert service["User"] == "root"
    assert service["ExecStart"] == (
        "/usr/libexec/omarchy-privilege/privilege-recovery-service"
    )
    assert service["Restart"] == "no"
    assert service["KillMode"] == "process"
    assert service["RuntimeMaxSec"] == "10min"
    assert service.get("PrivateMounts", "no") == "no"
    assert service.get("PrivateTmp", "no") == "no"
    assert unit["Unit"]["ConditionPathExists"] == "/etc/omarchy-privilege/installed"


def test_recovery_policy_requires_nonretained_admin_in_every_session_state() -> None:
    path = (
        Path(__file__).resolve().parent.parent
        / "privilege/packaging/org.omarchy.privilege.recovery.policy"
    )
    policy = ET.parse(path).getroot()
    actions = policy.findall("action")
    assert len(actions) == 1
    action = actions[0]
    assert action.attrib == {"id": "org.omarchy.privilege.recover"}
    defaults = action.find("defaults")
    assert defaults is not None
    assert {child.tag: child.text for child in defaults} == {
        "allow_any": "auth_admin",
        "allow_inactive": "auth_admin",
        "allow_active": "auth_admin",
    }
    assert action.findall("annotate") == []
