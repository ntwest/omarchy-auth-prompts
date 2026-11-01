#!/usr/bin/python3 -I
"""Controlled live fixture and review authoring for the disposable image proof."""

from __future__ import annotations

import argparse
import grp
import hashlib
import json
import os
import re
import stat
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Final

if TYPE_CHECKING:
    from collections.abc import Sequence
    from typing import TypeIs


_SHA256: Final = re.compile(r"[0-9a-f]{64}\Z")
_FIXTURE_RULE_NAME: Final = "50-omarchy-privilege-lab-true.rules"
_FIXTURE_RULE_DIRECTORY: Final = Path("/etc/polkit-1/rules.d")
_FIXTURE_RULE: Final = b"""polkit.addRule(function(action, subject) {
    if (action.id == \"org.freedesktop.policykit.exec\" &&
        action.lookup(\"program\") == \"/usr/bin/true\") {
        return polkit.Result.AUTH_ADMIN;
    }
});
"""
_OUTPUT_PROOF_RULE_NAME: Final = "51-omarchy-privilege-lab-output-proof.rules"
_OUTPUT_PROOF_RULE: Final = b"""polkit.addRule(function(action, subject) {
    if (action.id == \"org.freedesktop.policykit.exec\" &&
        action.lookup(\"program\") == \"/usr/bin/ls\") {
        return polkit.Result.AUTH_ADMIN;
    }
});
"""
_POSTCOMMIT_PROOF_RULE_NAME: Final = "52-omarchy-privilege-lab-postcommit-proof.rules"
_POSTCOMMIT_PROOF_RULE: Final = b"""polkit.addRule(function(action, subject) {
    if (action.id == \"org.freedesktop.policykit.exec\" &&
        action.lookup(\"program\") == \"/usr/bin/sleep\") {
        return polkit.Result.AUTH_ADMIN;
    }
});
"""
_BASELINE_RULE_SHA256: Final = (
    "70ce5234ed51d04321b3d313f1eaa3e9c8893a76f0b76c04744b1e07879ae5d4"
)
_KNOWN_REVIEWED_RULES: Final = {
    "1/00-usb-drive-power.rules": "5b6f7fc5f266f4d8a7ef6e5f9db94a5e076c0e0810ea8fa694636d2a21f6c4c6",
    "1/49-omarchy-privilege-lab.rules": _BASELINE_RULE_SHA256,
    f"1/{_FIXTURE_RULE_NAME}": hashlib.sha256(_FIXTURE_RULE).hexdigest(),
    f"1/{_OUTPUT_PROOF_RULE_NAME}": hashlib.sha256(_OUTPUT_PROOF_RULE).hexdigest(),
    f"1/{_POSTCOMMIT_PROOF_RULE_NAME}": hashlib.sha256(
        _POSTCOMMIT_PROOF_RULE
    ).hexdigest(),
    "7/50-default.rules": "4192b104907809623aa7ca4c58e1527da19710bae6278abe96f88d9f2d6430e9",
    "7/empower.rules": "d9a62ab1ec477a4be1657769dfd194c75d1a07a4357e7717aa19ad5c07c3fc26",
    "7/fwupd-refresh.rules": "e5a07ce6d5f2736060dfadf99639aab316e4580ef8e83fc95ce18eaefcf6f3b9",
    "7/org.freedesktop.NetworkManager.rules": "088713232069609bfc9573bbb1d8cb723963064bb6a6957933db72d0765fe31e",
    "7/org.freedesktop.bolt.rules": "24aa3870af48cb4168b59e0093df2f6148a015bbf272bc8c79a56b8dfd1058d2",
    "7/org.freedesktop.fwupd.rules": "304d1a98c5f5aaefb2ad9e31bb503644cbbac5006b8bdc10b0e3fa450bdda12b",
    "7/org.freedesktop.upower.rules": "1aa33227c8c09f21c970bb7b3db03fc10710419d7b4b2aa923762dccf38d4633",
    "7/org.gtk.vfs.file-operations.rules": "3e7c25bb299fde2e652af6e3d445d33e0d88b47b9867410f75559b78ea7c4dbf",
    "7/systemd-networkd.rules": "682272c73e766dfb6e1f45cd6e0773d57e96da4073a329c24d42d261907ba52c",
}


class FixtureError(ValueError):
    """The disposable policy fixture cannot be established safely."""


def _is_object(value: object) -> TypeIs[dict[str, object]]:
    return isinstance(value, dict)


def _is_object_list(value: object) -> TypeIs[list[object]]:
    return isinstance(value, list)


def _decode_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise FixtureError("fixture inventory has duplicate keys")
        result[key] = value
    return result


def _canonical(value: object) -> bytes:
    return (
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8") + b"\n"
    )


def _polkit_gid() -> int:
    try:
        return grp.getgrnam("polkitd").gr_gid
    except KeyError as error:
        raise FixtureError("polkitd group is unavailable") from error


def _require_lab_guest() -> None:
    if os.getuid() != 0 or os.geteuid() != 0:
        raise FixtureError("fixture operation requires root")
    try:
        marker = Path("/etc/omarchy-privilege-lab-guest").read_text(encoding="utf-8")
        product_name = Path("/sys/class/dmi/id/product_name").read_text(
            encoding="utf-8"
        )
        serial = Path("/sys/class/dmi/id/product_serial").read_text(encoding="utf-8")
    except OSError as error:
        raise FixtureError("fixture operation requires the disposable guest") from error
    expected = (
        (marker, "omarchy-privilege-lab-v1"),
        (product_name, "PrivilegeLab"),
        (serial, "omarchy-privilege-lab-v1"),
    )
    if any(value not in {required, f"{required}\n"} for value, required in expected):
        raise FixtureError("fixture operation requires the disposable guest")


def _safe_directory(path: Path, *, gid: int) -> None:
    try:
        details = path.lstat()
    except OSError as error:
        raise FixtureError("fixture rules directory is unavailable") from error
    if (
        path.is_symlink()
        or not stat.S_ISDIR(details.st_mode)
        or details.st_uid != 0
        or details.st_gid != gid
        or stat.S_IMODE(details.st_mode) != 0o750
    ):
        raise FixtureError("fixture rules directory is unsafe")


def _verify_proof_options(*, output_proof: bool, postcommit_proof: bool) -> None:
    if postcommit_proof and not output_proof:
        raise FixtureError("post-commit proof requires output proof")


def install(*, output_proof: bool = False, postcommit_proof: bool = False) -> None:
    """Install the reviewed-only rules into the disposable live source set."""
    _verify_proof_options(output_proof=output_proof, postcommit_proof=postcommit_proof)
    _require_lab_guest()
    gid = _polkit_gid()
    _safe_directory(_FIXTURE_RULE_DIRECTORY, gid=gid)
    rules = ((_FIXTURE_RULE_NAME, _FIXTURE_RULE),)
    if output_proof:
        rules += ((_OUTPUT_PROOF_RULE_NAME, _OUTPUT_PROOF_RULE),)
    if postcommit_proof:
        rules += ((_POSTCOMMIT_PROOF_RULE_NAME, _POSTCOMMIT_PROOF_RULE),)
    for rule_name, contents in rules:
        rule = _FIXTURE_RULE_DIRECTORY / rule_name
        try:
            descriptor = os.open(
                rule,
                os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_CLOEXEC | os.O_NOFOLLOW,
                0o640,
            )
        except FileExistsError as error:
            raise FixtureError("fixture rule already exists") from error
        except OSError as error:
            raise FixtureError("fixture rule cannot be created") from error
        try:
            written = os.write(descriptor, contents)
            if written != len(contents):
                raise FixtureError("fixture rule was short-written")
            os.fchmod(descriptor, 0o640)
            os.fchown(descriptor, 0, gid)
            os.fsync(descriptor)
        except OSError as error:
            raise FixtureError("fixture rule cannot be written") from error
        finally:
            os.close(descriptor)


def _read_inventory(
    path: Path,
    source_sha256: str,
    *,
    output_proof: bool,
    postcommit_proof: bool,
) -> bytes:
    try:
        contents = path.read_bytes()
    except OSError as error:
        raise FixtureError("collected inventory is unavailable") from error
    try:
        document: object = json.loads(contents, object_pairs_hook=_decode_object)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise FixtureError("collected inventory is invalid") from error
    files = document.get("files") if _is_object(document) else None
    if (
        not _is_object(document)
        or set(document) != {"files", "source_tree_sha256", "state"}
        or document.get("source_tree_sha256") != source_sha256
        or document.get("state") != "pending-review"
        or not _is_object_list(files)
    ):
        raise FixtureError("collected inventory is not pending review")
    expected = {
        "path": f"1/{_FIXTURE_RULE_NAME}",
        "sha256": hashlib.sha256(_FIXTURE_RULE).hexdigest(),
        "mode": 0o640,
        "gid": _polkit_gid(),
        "content": _FIXTURE_RULE.decode("utf-8"),
    }
    fixture_records = 0
    for item in files:
        if item == expected:
            fixture_records += 1
    if fixture_records != 1:
        raise FixtureError("collected inventory does not bind the fixture rule")
    optional_rule_names = {
        _OUTPUT_PROOF_RULE_NAME,
        _POSTCOMMIT_PROOF_RULE_NAME,
    }
    optional_records = [
        item
        for item in files
        if _is_object(item)
        and item.get("path") in {f"1/{name}" for name in optional_rule_names}
    ]
    expected_optional_records: list[dict[str, object]] = []
    if output_proof:
        expected_optional_records.append(
            {
                "path": f"1/{_OUTPUT_PROOF_RULE_NAME}",
                "sha256": hashlib.sha256(_OUTPUT_PROOF_RULE).hexdigest(),
                "mode": 0o640,
                "gid": _polkit_gid(),
                "content": _OUTPUT_PROOF_RULE.decode("utf-8"),
            }
        )
    if postcommit_proof:
        expected_optional_records.append(
            {
                "path": f"1/{_POSTCOMMIT_PROOF_RULE_NAME}",
                "sha256": hashlib.sha256(_POSTCOMMIT_PROOF_RULE).hexdigest(),
                "mode": 0o640,
                "gid": _polkit_gid(),
                "content": _POSTCOMMIT_PROOF_RULE.decode("utf-8"),
            }
        )
    if optional_records != expected_optional_records:
        raise FixtureError(
            "collected inventory does not bind the requested proof rules"
        )
    for item in files:
        if not _is_object(item):
            raise FixtureError("collected inventory has an invalid JavaScript record")
        path_value = item.get("path")
        digest = item.get("sha256")
        if not isinstance(path_value, str) or not path_value.endswith(".rules"):
            continue
        if (
            not isinstance(digest, str)
            or _KNOWN_REVIEWED_RULES.get(path_value) != digest
        ):
            raise FixtureError(f"unknown reviewed JavaScript {path_value}:{digest!s}")
    if (
        _KNOWN_REVIEWED_RULES["1/49-omarchy-privilege-lab.rules"]
        != _BASELINE_RULE_SHA256
    ):
        raise FixtureError("fixture baseline JavaScript digest is inconsistent")
    return contents


def _verify_generic_action(frozen: Path) -> None:
    matches: list[bytes] = []
    try:
        for path in frozen.joinpath("tree").rglob("*"):
            if not path.is_file() or path.is_symlink():
                continue
            contents = path.read_bytes()
            if b'<action id="org.freedesktop.policykit.exec">' in contents:
                matches.append(contents)
    except OSError as error:
        raise FixtureError("generic policy action cannot be reviewed") from error
    if len(matches) != 1:
        raise FixtureError("generic policy action is not unique")
    generic = matches[0]
    for default in (
        b"<allow_any>auth_admin</allow_any>",
        b"<allow_inactive>auth_admin</allow_inactive>",
        b"<allow_active>auth_admin</allow_active>",
    ):
        if default not in generic:
            raise FixtureError("generic policy action defaults are not reviewed")
    if (
        b"org.freedesktop.policykit.exec.path" in generic
        or b"org.freedesktop.policykit.exec.argv1" in generic
        or b"/usr/bin/true" in generic
        or b"/usr/bin/ls" in generic
        or b"/usr/bin/sleep" in generic
    ):
        raise FixtureError("generic policy action encodes the fixture mapping")


def review(
    *,
    root: Path,
    source_sha256: str,
    output_proof: bool = False,
    postcommit_proof: bool = False,
) -> str:
    """Write review evidence after the staged collector has frozen live sources."""
    if _SHA256.fullmatch(source_sha256) is None or not root.is_absolute():
        raise FixtureError("fixture review inputs are invalid")
    _verify_proof_options(output_proof=output_proof, postcommit_proof=postcommit_proof)
    _require_lab_guest()
    frozen = root / "policy" / "main" / source_sha256
    inventory = _read_inventory(
        frozen / "inventory.json",
        source_sha256,
        output_proof=output_proof,
        postcommit_proof=postcommit_proof,
    )
    _verify_generic_action(frozen)
    mappings = [
        {
            "executable_path": "/usr/bin/true",
            "action_id": "org.freedesktop.policykit.exec",
            "argv1": "/usr/bin/true",
        }
    ]
    if output_proof:
        mappings.append(
            {
                "executable_path": "/usr/bin/ls",
                "action_id": "org.freedesktop.policykit.exec",
                "argv1": "/usr/bin/ls",
            }
        )
    if postcommit_proof:
        mappings.append(
            {
                "executable_path": "/usr/bin/sleep",
                "action_id": "org.freedesktop.policykit.exec",
                "argv1": "/usr/bin/sleep",
            }
        )
    review = _canonical(
        {
            "version": 1,
            "inventory_sha256": hashlib.sha256(inventory).hexdigest(),
            "source_tree_sha256": source_sha256,
            "complete_dependency_review": True,
            "no_retained_authorization": True,
            "reviewed_mappings": mappings,
        }
    )
    review_sha256 = hashlib.sha256(review).hexdigest()
    directory = root / "policy-reviews" / "main"
    if directory.exists() or directory.is_symlink():
        raise FixtureError("fixture review destination already exists")
    try:
        directory.mkdir(mode=0o700, parents=True)
        directory.chmod(0o700)
        os.chown(directory, 0, 0)
        output = directory / f"{review_sha256}.json"
        output.write_bytes(review)
        output.chmod(0o600)
    except OSError as error:
        raise FixtureError("fixture review cannot be published") from error
    return review_sha256


def main(arguments: Sequence[str] | None = None) -> int:
    """Install a controlled live rule or author review for collected policy."""
    parser = argparse.ArgumentParser(prog="install-image-fixture")
    commands = parser.add_subparsers(dest="command", required=True)
    install_parser = commands.add_parser("install")
    install_parser.add_argument("--output-proof", action="store_true")
    install_parser.add_argument("--postcommit-proof", action="store_true")
    review_parser = commands.add_parser("review")
    review_parser.add_argument("--root", type=Path, required=True)
    review_parser.add_argument("--source-sha256", required=True)
    review_parser.add_argument("--output-proof", action="store_true")
    review_parser.add_argument("--postcommit-proof", action="store_true")
    parsed = parser.parse_args(arguments)
    try:
        if parsed.command == "install":
            install(
                output_proof=parsed.output_proof,
                postcommit_proof=parsed.postcommit_proof,
            )
        else:
            review_sha256 = review(
                root=parsed.root,
                source_sha256=parsed.source_sha256,
                output_proof=parsed.output_proof,
                postcommit_proof=parsed.postcommit_proof,
            )
            print(f"review_sha256={review_sha256}")
    except FixtureError as error:
        print(f"install-image-fixture: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
