"""Immutable, public-only SSH profiles for one job's explicitly allowed destinations."""

from __future__ import annotations

import json
import os
import re
import socket
import stat
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import TYPE_CHECKING

import settings
from seat_policy import HostPin, Json, public_identity, quote_command

if TYPE_CHECKING:
    from seat_policy import JobPolicy

MAX_PROFILE = 65536


def unique_object(pairs: list[tuple[str, Json]]) -> dict[str, Json]:
    value: dict[str, Json] = {}
    for key, item in pairs:
        if key in value:
            raise ValueError("duplicate profile field")
        value[key] = item
    return value


def host_text(value: Json) -> str:
    if not isinstance(value, str) or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,252}", value) is None:
        raise ValueError("invalid profile host")
    return value


def config_path(path: Path) -> str:
    # OpenSSH expands percent tokens even in quoted paths.
    return '"' + str(path).replace("%", "%%").replace("\\", "\\\\").replace('"', '\\"') + '"'


def private_file(path: Path) -> bytes:
    parent = path.parent.lstat()
    if not stat.S_ISDIR(parent.st_mode) or parent.st_uid != os.getuid() or parent.st_mode & 0o077:
        raise ValueError("profile directory must be private and owned")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        mode = os.fstat(stream.fileno())
        if not stat.S_ISREG(mode.st_mode) or mode.st_uid != os.getuid() or mode.st_mode & 0o077:
            raise ValueError("profile must be a private owned regular file")
        raw = stream.read(MAX_PROFILE + 1)
    if len(raw) > MAX_PROFILE:
        raise ValueError("oversize profile")
    return raw


@dataclass(frozen=True)
class RemoteProfile:
    public_key: str
    hosts: tuple[HostPin, ...]
    lifetime: int

    @classmethod
    def for_job(cls, policy: JobPolicy) -> RemoteProfile:
        return cls(policy.key.public_key, tuple(dict.fromkeys(pin.host for pin in policy.destinations)),
                   max(1, min(2147483647, int(policy.deadline - time.monotonic()) + 1)))

    def encode(self) -> bytes:
        return json.dumps({"v": 1, "public_key": self.public_key, "hosts": [asdict(host) for host in self.hosts], "lifetime": self.lifetime}, separators=(",", ":")).encode()

    @classmethod
    def decode(cls, raw: bytes) -> RemoteProfile:
        if not 0 < len(raw) <= MAX_PROFILE or b"\0" in raw:
            raise ValueError("invalid profile size")
        data: Json = json.loads(raw, object_pairs_hook=unique_object)
        if not isinstance(data, dict) or set(data) != {"v", "public_key", "hosts", "lifetime"} or type(data["v"]) is not int or data["v"] != 1:
            raise ValueError("invalid profile schema")
        key = public_identity(data["public_key"], security_key=True)[0]
        lifetime = data["lifetime"]
        if type(lifetime) is not int or not 0 < lifetime <= 2147483647:
            raise ValueError("invalid profile lifetime")
        rows = data["hosts"]
        if not isinstance(rows, list) or not 1 <= len(rows) <= 3:
            raise ValueError("invalid profile destinations")
        hosts: list[HostPin] = []
        seen: set[str] = set()
        fingerprints: set[str] = set()
        for row in rows:
            if not isinstance(row, dict) or set(row) != {"id", "name", "aliases", "address", "port", "public_key", "fingerprint"}:
                raise ValueError("invalid profile host fields")
            name, aliases, port = row["name"], row["aliases"], row["port"]
            if not isinstance(name, str) or not name or len(name) > 120 or any(ord(ch) < 32 for ch in name):
                raise ValueError("invalid profile display name")
            if not isinstance(aliases, list) or type(port) is not int or not 1 <= port <= 65535:
                raise ValueError("invalid profile aliases/port")
            identity, fingerprint, _ = public_identity(row["public_key"])
            if row["fingerprint"] != fingerprint or fingerprint in fingerprints:
                raise ValueError("mismatched or repeated host pin")
            host = HostPin(host_text(row["id"]), name, tuple(host_text(alias) for alias in aliases), host_text(row["address"]), port, identity, fingerprint)
            names = {word.lower() for word in (host.id, host.name, *host.aliases)}
            if seen & names:
                raise ValueError("ambiguous profile aliases")
            seen.update(names)
            fingerprints.add(fingerprint)
            hosts.append(host)
        return cls(key, tuple(hosts), lifetime)

    def write(self, runtime: Path) -> None:
        for name, data in (("profile", self.encode()), ("identity.pub", (self.public_key + "\n").encode()),
                           ("known_hosts", "".join(f"{host.id} {host.public_key}\n" for host in self.hosts).encode())):
            with (runtime / name).open("xb") as stream:
                os.fchmod(stream.fileno(), 0o600)
                stream.write(data)
        # IdentityAgent is supplied as a separate argv option from the forwarded socket.
        common = f"Host *\n  User ntw\n  IdentityFile {config_path(runtime / 'identity.pub')}\n  IdentitiesOnly yes\n  BatchMode yes\n  PreferredAuthentications publickey\n  PasswordAuthentication no\n  KbdInteractiveAuthentication no\n  SecurityKeyProvider /dev/null\n  ForwardAgent no\n  ClearAllForwardings yes\n  ControlMaster no\n  ControlPath none\n  ControlPersist no\n  StrictHostKeyChecking yes\n  UserKnownHostsFile {config_path(runtime / 'known_hosts')}\n  GlobalKnownHostsFile /dev/null\n  UpdateHostKeys no\n  VerifyHostKeyDNS no\n  RequestTTY no\n  PermitLocalCommand no\n  ProxyCommand none\n  ProxyJump none\n  ConnectTimeout 10\n"
        text = "".join(f"Host {host.id}\n  HostName {host.address}\n  HostKeyAlias {host.id}\n  Port {host.port}\n" for host in self.hosts) + common
        with (runtime / "config").open("x") as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(text)


def remote_argv(profile: RemoteProfile, runtime: Path, agent_socket: str, args: list[str]) -> list[str]:
    words = list(args)
    # rsync emits options before the host; all policy-changing options are refused.
    if words[:1] == ["-l"]:
        if len(words) < 3 or words[1] != "ntw":
            raise ValueError("only pinned user ntw is allowed")
        words = words[2:]
    elif words[:1] == ["-lntw"]:
        words = words[1:]
    if not words or words[0].startswith("-"):
        raise ValueError("unsupported SSH option or missing destination")
    destination, *command = words
    if "@" in destination:
        user, destination = destination.split("@", 1)
        if user != "ntw":
            raise ValueError("only pinned user ntw is allowed")
    matches = [host for host in profile.hosts if destination.lower() in {name.lower() for name in (host.id, host.name, *host.aliases)}]
    if len(matches) != 1:
        raise ValueError("destination is outside the job profile")
    if command[:2] in (["rsync", "--server"], ["/usr/bin/rsync", "--server"]):
        # The short -e flag introduces rsync's compatibility suffix; its later 's'
        # character is not secluded mode. Filenames must arrive over rsync's protocol.
        options = command[3:] if command[2:3] == ["--sender"] else command[2:]
        flags = options[0] if options else ""
        secluded = (flags.startswith("-") and not flags.startswith("--")
                    and "s" in flags[1:].split("e", 1)[0])
        if not secluded:
            raise ValueError("rsync requires secluded arguments; --old-args/--no-secluded-args are unsupported")
    require_socket(agent_socket)
    ssh = settings.tool("seat-ssh")
    if ssh is None:
        raise RuntimeError("isolated SSH tool is required")
    return [ssh, "-F", str(runtime / "config"), "-o", f"IdentityAgent={agent_socket}", "--", matches[0].id, quote_command(command)]


def require_socket(agent_socket: str) -> None:
    if not agent_socket.startswith("/"):
        raise ValueError("forwarded socket must be absolute")
    mode = Path(agent_socket).lstat()
    if not stat.S_ISSOCK(mode.st_mode) or mode.st_uid != os.getuid():
        raise ValueError("forwarded agent socket is missing or not owned")
    with socket.socket(socket.AF_UNIX) as probe:
        probe.settimeout(0.2)
        probe.connect(agent_socket)
