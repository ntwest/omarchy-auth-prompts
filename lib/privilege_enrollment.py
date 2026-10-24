"""Load the public, root-owned privilege route enrollment before opening SSH."""

from __future__ import annotations

import base64
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, final

from privilege_protocol import PublicKey
from privilege_ssh import HostEnrollment
from seat_policy import public_identity

if TYPE_CHECKING:
    from collections.abc import Mapping


_MAX_DOCUMENT_BYTES = 65_536
_MACHINE_ID = re.compile(r"[a-z][a-z0-9-]{0,62}\Z")
_LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._-]{0,79}\Z")
_FINGERPRINT = re.compile(r"SHA256:[A-Za-z0-9+/]{43}\Z")
_SSH_SK_PUBLIC_KEY = re.compile(
    r"sk-(?:ssh-ed25519|ecdsa-sha2-nistp256)@openssh\.com [A-Za-z0-9+/=]{16,}\Z"
)

type JsonValue = bool | int | str | list[JsonValue] | dict[str, JsonValue] | None


class EnrollmentError(ValueError):
    """The public enrollment cannot establish an immutable privilege route."""


@dataclass(slots=True)
class _EnrollmentDecoder:
    """A duplicate-rejecting typed JSON reader for the bounded enrollment document."""

    source: str
    position: int = 0

    def decode(self) -> JsonValue:
        value = self._value()
        self._space()
        if self.position != len(self.source):
            raise EnrollmentError("enrollment is not valid JSON")
        return value

    def _value(self) -> JsonValue:
        self._space()
        if self.position == len(self.source):
            raise EnrollmentError("enrollment is not valid JSON")
        token = self.source[self.position]
        if token == "{":
            return self._mapping()
        if token == "[":
            return self._list()
        if token == '"':
            return self._string()
        if self.source.startswith("true", self.position):
            self.position += 4
            return True
        if self.source.startswith("false", self.position):
            self.position += 5
            return False
        if self.source.startswith("null", self.position):
            self.position += 4
            return None
        return self._integer()

    def _mapping(self) -> dict[str, JsonValue]:
        self.position += 1
        self._space()
        result: dict[str, JsonValue] = {}
        if self._consume("}"):
            return result
        while True:
            self._space()
            if self.position == len(self.source) or self.source[self.position] != '"':
                raise EnrollmentError("enrollment is not valid JSON")
            key = self._string()
            self._space()
            if not self._consume(":") or key in result:
                raise EnrollmentError("enrollment is not valid JSON")
            result[key] = self._value()
            self._space()
            if self._consume("}"):
                return result
            if not self._consume(","):
                raise EnrollmentError("enrollment is not valid JSON")

    def _list(self) -> list[JsonValue]:
        self.position += 1
        self._space()
        result: list[JsonValue] = []
        if self._consume("]"):
            return result
        while True:
            result.append(self._value())
            self._space()
            if self._consume("]"):
                return result
            if not self._consume(","):
                raise EnrollmentError("enrollment is not valid JSON")

    def _string(self) -> str:
        self.position += 1
        result: list[str] = []
        escapes = {"\"": "\"", "\\": "\\", "/": "/", "b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t"}
        while self.position < len(self.source):
            character = self.source[self.position]
            self.position += 1
            if character == '"':
                return "".join(result)
            if ord(character) < 0x20:
                raise EnrollmentError("enrollment is not valid JSON")
            if character != "\\":
                result.append(character)
                continue
            if self.position == len(self.source):
                raise EnrollmentError("enrollment is not valid JSON")
            escaped = self.source[self.position]
            self.position += 1
            if escaped == "u":
                encoded = self.source[self.position : self.position + 4]
                if len(encoded) != 4 or re.fullmatch(r"[0-9a-fA-F]{4}", encoded) is None:
                    raise EnrollmentError("enrollment is not valid JSON")
                result.append(chr(int(encoded, 16)))
                self.position += 4
                continue
            replacement = escapes.get(escaped)
            if replacement is None:
                raise EnrollmentError("enrollment is not valid JSON")
            result.append(replacement)
        raise EnrollmentError("enrollment is not valid JSON")

    def _integer(self) -> int:
        start = self.position
        if self._consume("-"):
            pass
        if self.position == len(self.source) or not self.source[self.position].isdigit():
            raise EnrollmentError("enrollment is not valid JSON")
        if self.source[self.position] == "0":
            self.position += 1
        else:
            while self.position < len(self.source) and self.source[self.position].isdigit():
                self.position += 1
        return int(self.source[start : self.position])

    def _space(self) -> None:
        while self.position < len(self.source) and self.source[self.position] in " \t\r\n":
            self.position += 1

    def _consume(self, token: str) -> bool:
        if self.source.startswith(token, self.position):
            self.position += len(token)
            return True
        return False


@dataclass(frozen=True, slots=True)
class MachineEnrollment:
    """One root-enrolled broker identity and safe display label."""

    machine_id: str
    label: str
    broker_public_key: PublicKey


@dataclass(frozen=True, slots=True)
class KeyEnrollment:
    """One existing owner security key usable at an approval seat."""

    fingerprint: str
    label: str
    public_key: str


@dataclass(frozen=True, slots=True)
class RouteEnrollment:
    """One exact seat/requester/target route and its dedicated SSH host pin."""

    requester: str
    target: str
    seat: str
    allowed_fingerprints: tuple[str, ...]
    address: str
    port: int
    host_public_key: str
    identity_files: Mapping[str, Path]


@dataclass(frozen=True, slots=True)
class SelectedRoute:
    """The only connection material allowed for one explicit selected key."""

    requester: MachineEnrollment
    target: MachineEnrollment
    seat: MachineEnrollment
    key: KeyEnrollment
    host: HostEnrollment


@final
class PrivilegeEnrollment:
    """An immutable parsed root enrollment with fail-closed route selection."""

    def __init__(
        self,
        *,
        machines: Mapping[str, MachineEnrollment],
        keys: Mapping[str, KeyEnrollment],
        routes: Mapping[tuple[str, str, str], RouteEnrollment],
    ) -> None:
        self._machines = dict(machines)
        self._keys = dict(keys)
        self._routes = dict(routes)

    def machine_label(self, broker_public_key: bytes) -> str | None:
        """Map only an enrolled raw broker wire key to its safe machine label."""
        for machine in self._machines.values():
            if machine.broker_public_key.value == broker_public_key:
                return machine.label
        return None

    def key_label(self, fingerprint: bytes) -> str | None:
        """Map only an enrolled wire fingerprint to its safe selected-key label."""
        try:
            text = fingerprint.decode("ascii")
        except UnicodeDecodeError:
            return None
        key = self._keys.get(text)
        return None if key is None else key.label

    def select(
        self,
        *,
        requester: str,
        target: str,
        seat: str,
        key_fingerprint: str,
    ) -> SelectedRoute:
        """Select one fully enrolled route; arbitrary names and key stubs are rejected."""
        route = self._routes.get((requester, target, seat))
        key = self._keys.get(key_fingerprint)
        if (
            route is None
            or key is None
            or key_fingerprint not in route.allowed_fingerprints
            or route.identity_files.get(key_fingerprint) is None
        ):
            raise EnrollmentError("requested privilege route or selected key is not enrolled")
        route_requester = self._machines.get(requester)
        route_target = self._machines.get(target)
        route_seat = self._machines.get(seat)
        identity_file = route.identity_files[key_fingerprint]
        if route_requester is None or route_target is None or route_seat is None:
            raise EnrollmentError("enrolled route refers to an unknown machine")
        try:
            host = HostEnrollment(
                host_id=target,
                address=route.address,
                port=route.port,
                public_key=route.host_public_key,
                identity_file=identity_file,
                identity_public_key=key.public_key,
                identity_fingerprint=key.fingerprint,
            )
        except ValueError as error:
            raise EnrollmentError("enrolled SSH host is invalid") from error
        return SelectedRoute(
            requester=route_requester,
            target=route_target,
            seat=route_seat,
            key=key,
            host=host,
        )


def _object(value: JsonValue, label: str) -> dict[str, JsonValue]:
    if not isinstance(value, dict):
        raise EnrollmentError(f"{label} must be a JSON object")
    return value


def _array(value: JsonValue, label: str) -> list[JsonValue]:
    if not isinstance(value, list):
        raise EnrollmentError(f"{label} must be a JSON array")
    return value


def _exact_fields(value: Mapping[str, JsonValue], expected: frozenset[str], label: str) -> None:
    if frozenset(value) != expected:
        raise EnrollmentError(f"{label} has missing or extra fields")


def _string(value: JsonValue, label: str) -> str:
    if not isinstance(value, str):
        raise EnrollmentError(f"{label} must be text")
    return value


def _machine_id(value: JsonValue, label: str) -> str:
    text = _string(value, label)
    if _MACHINE_ID.fullmatch(text) is None:
        raise EnrollmentError(f"{label} is invalid")
    return text


def _safe_label(value: JsonValue, label: str) -> str:
    text = _string(value, label)
    if _LABEL.fullmatch(text) is None or "unknown" in text.casefold():
        raise EnrollmentError(f"{label} is unsafe")
    return text


def _fingerprint(value: JsonValue, label: str) -> str:
    text = _string(value, label)
    if _FINGERPRINT.fullmatch(text) is None:
        raise EnrollmentError(f"{label} is invalid")
    return text


def _broker_public_key(value: JsonValue) -> PublicKey:
    text = _string(value, "broker public key")
    try:
        wire = base64.b64decode(text.encode("ascii"), validate=True)
    except (UnicodeEncodeError, ValueError) as error:
        raise EnrollmentError("broker public key is not canonical base64") from error
    if len(wire) != 51:
        raise EnrollmentError("broker public key is not an Ed25519 SSH wire blob")
    return PublicKey(wire)


def _identity_file(value: JsonValue) -> Path:
    text = _string(value, "identity file")
    path = Path(text)
    if not path.is_absolute() or "\0" in text or ".." in path.parts:
        raise EnrollmentError("identity file is invalid")
    return path


def _machine(value: JsonValue) -> MachineEnrollment:
    document = _object(value, "machine")
    _exact_fields(document, frozenset({"id", "label", "broker_public_key"}), "machine")
    return MachineEnrollment(
        machine_id=_machine_id(document["id"], "machine ID"),
        label=_safe_label(document["label"], "machine label"),
        broker_public_key=_broker_public_key(document["broker_public_key"]),
    )


def _key(value: JsonValue) -> KeyEnrollment:
    document = _object(value, "key")
    _exact_fields(document, frozenset({"fingerprint", "label", "public_key"}), "key")
    fingerprint = _fingerprint(document["fingerprint"], "key fingerprint")
    public_key = _string(document["public_key"], "key public key")
    if _SSH_SK_PUBLIC_KEY.fullmatch(public_key) is None:
        raise EnrollmentError("key public key must be an SSH Ed25519 security-key public key")
    try:
        _, derived_fingerprint, _ = public_identity(public_key, security_key=True)
    except ValueError as error:
        raise EnrollmentError("key public key is malformed") from error
    if fingerprint != derived_fingerprint:
        raise EnrollmentError("key fingerprint does not match its public key")
    return KeyEnrollment(
        fingerprint=fingerprint,
        label=_safe_label(document["label"], "key label"),
        public_key=public_key,
    )


def _route(
    value: JsonValue, machines: Mapping[str, MachineEnrollment], keys: Mapping[str, KeyEnrollment]
) -> RouteEnrollment:
    document = _object(value, "route")
    _exact_fields(
        document,
        frozenset({"requester", "target", "seat", "selected_keys", "host"}),
        "route",
    )
    requester = _machine_id(document["requester"], "requester")
    target = _machine_id(document["target"], "target")
    seat = _machine_id(document["seat"], "seat")
    if requester not in machines or target not in machines or seat not in machines:
        raise EnrollmentError("route names an unknown machine")
    raw_selected = _array(document["selected_keys"], "selected keys")
    selected = tuple(_fingerprint(item, "selected key") for item in raw_selected)
    if not selected or len(set(selected)) != len(selected) or any(item not in keys for item in selected):
        raise EnrollmentError("route selected keys are not exactly enrolled")
    host = _object(document["host"], "route host")
    _exact_fields(host, frozenset({"address", "port", "public_key", "identity_files"}), "route host")
    address = _string(host["address"], "host address")
    port = host["port"]
    if not isinstance(port, int) or isinstance(port, bool):
        raise EnrollmentError("host port must be an integer")
    host_public_key = _string(host["public_key"], "host public key")
    identity_files_object = _object(host["identity_files"], "host identity files")
    if frozenset(identity_files_object) != frozenset(selected):
        raise EnrollmentError("host identity files must cover exactly the selected keys")
    identity_files = {fingerprint: _identity_file(identity_files_object[fingerprint]) for fingerprint in selected}
    if len(set(identity_files.values())) != len(identity_files):
        raise EnrollmentError("host identity files must not select multiple keys")
    try:
        HostEnrollment(
            host_id=target,
            address=address,
            port=port,
            public_key=host_public_key,
            identity_file=identity_files[selected[0]],
            identity_public_key=keys[selected[0]].public_key,
            identity_fingerprint=keys[selected[0]].fingerprint,
        )
    except ValueError as error:
        raise EnrollmentError("route host is invalid") from error
    return RouteEnrollment(
        requester=requester,
        target=target,
        seat=seat,
        allowed_fingerprints=selected,
        address=address,
        port=port,
        host_public_key=host_public_key,
        identity_files=identity_files,
    )


def _read_root_owned(path: Path, owner_uid: int) -> bytes:
    if not path.is_absolute() or owner_uid < 0:
        raise EnrollmentError("enrollment path is invalid")
    try:
        parent = path.parent
        parent_metadata = os.lstat(parent)
        metadata = os.lstat(path)
    except OSError as error:
        raise EnrollmentError("enrollment cannot be inspected") from error
    if (
        stat.S_ISLNK(parent_metadata.st_mode)
        or not stat.S_ISDIR(parent_metadata.st_mode)
        or parent_metadata.st_uid != owner_uid
        or parent_metadata.st_mode & 0o022
        or stat.S_ISLNK(metadata.st_mode)
        or not stat.S_ISREG(metadata.st_mode)
        or metadata.st_uid != owner_uid
        or metadata.st_mode & 0o022
        or metadata.st_size < 1
        or metadata.st_size > _MAX_DOCUMENT_BYTES
    ):
        raise EnrollmentError("enrollment is not a secure root-owned regular file")
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    except OSError as error:
        raise EnrollmentError("enrollment cannot be opened safely") from error
    try:
        opened = os.fstat(descriptor)
        if (opened.st_dev, opened.st_ino) != (metadata.st_dev, metadata.st_ino):
            raise EnrollmentError("enrollment changed while opening")
        document = os.read(descriptor, _MAX_DOCUMENT_BYTES + 1)
    except OSError as error:
        raise EnrollmentError("enrollment cannot be read") from error
    finally:
        os.close(descriptor)
    if not document or len(document) > _MAX_DOCUMENT_BYTES:
        raise EnrollmentError("enrollment has an invalid size")
    return document


def load_root_owned(path: Path, *, owner_uid: int = 0) -> PrivilegeEnrollment:
    """Load one secure public enrollment before any master or signer is started."""
    raw = _read_root_owned(path, owner_uid)
    try:
        decoded = _EnrollmentDecoder(raw.decode("utf-8")).decode()
    except UnicodeDecodeError as error:
        raise EnrollmentError("enrollment is not valid UTF-8 JSON") from error
    document = _object(decoded, "enrollment")
    _exact_fields(document, frozenset({"version", "machines", "keys", "routes"}), "enrollment")
    if document["version"] != 1 or isinstance(document["version"], bool):
        raise EnrollmentError("enrollment version is unsupported")
    machines_list = [_machine(item) for item in _array(document["machines"], "machines")]
    machines = {item.machine_id: item for item in machines_list}
    if not machines or len(machines) != len(machines_list):
        raise EnrollmentError("machine enrollment has duplicate or empty IDs")
    if len({item.label for item in machines_list}) != len(machines_list):
        raise EnrollmentError("machine enrollment has duplicate display labels")
    if len({item.broker_public_key.value for item in machines_list}) != len(machines_list):
        raise EnrollmentError("machine enrollment has duplicate broker pins")
    keys_list = [_key(item) for item in _array(document["keys"], "keys")]
    keys = {item.fingerprint: item for item in keys_list}
    if not keys or len(keys) != len(keys_list):
        raise EnrollmentError("key enrollment has duplicate or empty fingerprints")
    if len({item.label for item in keys_list}) != len(keys_list):
        raise EnrollmentError("key enrollment has duplicate display labels")
    if len({item.public_key for item in keys_list}) != len(keys_list):
        raise EnrollmentError("key enrollment has duplicate public keys")
    routes_list = [_route(item, machines, keys) for item in _array(document["routes"], "routes")]
    routes = {(item.requester, item.target, item.seat): item for item in routes_list}
    if not routes or len(routes) != len(routes_list):
        raise EnrollmentError("route enrollment has duplicate or empty routes")
    return PrivilegeEnrollment(machines=machines, keys=keys, routes=routes)
