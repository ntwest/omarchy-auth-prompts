#!/usr/bin/python3 -I
"""Install omarchy-auth-prompts for this user, as a release: nothing installed points into the repo.

  install.py install [--allow-dirty] [--session-env] [--ssh-config] [--compare-yk-has-cred]
                     [--no-restart]
  install.py install --system [--dry-run | --check | --trial]
  install.py uninstall [--ssh-config] [--no-restart]
  install.py uninstall --system [--trial]
  install.py rollback [--no-restart]
  install.py build [--seat-agent-bundle PATH] [--allow-dirty]
  install.py status

A release is a copy of the runtime files in ~/.local/share/omarchy-auth-prompts/releases/<version>/
(`git describe --dirty --always`), byte-compiled and verified in a staging directory before it is
renamed into place. ~/.local/share/omarchy-auth-prompts/current names the active one. Launchers in
~/.local/bin are small generated scripts that run the current release's program; the shell plugins
are real copies. manifest.json records every file written (with its hash) and every file replaced
(with its backup), so `uninstall` removes only what is still as installed and puts back what was
there before; `rollback` re-activates the previous release.

Opt-in steps: --session-env (SSH_ASKPASS for the session), --ssh-config (the Include line at the
top of ~/.ssh/config, only after a dry run of the gate against the user's own config passes;
`uninstall --ssh-config` takes it out again and changes nothing else), --compare-yk-has-cred
(old and new yk-has-cred side by side, with the user present, before the release is activated).
The shell is restarted only when no authentication prompt is live.

`build` stages a release without activation, installed launchers, config changes or restart.
Both `build` and `install` accept an optional --seat-agent-bundle PATH to package the exact
reviewed production signer and the ssh-seat-job/ssh-seat-remote/ssh-seat-session launchers. Ordinary releases
need no agent bundle. No roster or default agent forwarding configuration is generated.
Use --auth-card PATH with either command to package AuthCard.qml from auth-cards for local polkit.
Later releases keep using the active release's component until an explicit replacement is supplied.

The release holds a copy of this file and ~/.local/bin/omarchy-auth-prompts runs it, so status,
uninstall and rollback work without the checkout; `install` runs only from a checkout.

`--system` (C2) installs the root PAM waiter from the active release, through one pkexec-queued:
root-owned files under /usr/local/lib/omarchy-auth-prompts/ and one line in /etc/pam.d/polkit-1,
directly above the lines that ask the user (pam_u2f, or Omarchy's clamshell gate and pam_fprintd with
or without pam_u2f before or after them: pam_edit's known shapes). It refuses unless the polkit helper is socket-activated
and not setuid, Quickshell is the locally patched build, the PAM file is one known shape (a pam_u2f
with `cue`) with pam_unix right after it and our line is absent or exactly ours, the active release has the companion,
and no auth-turn gate, watchdog or wait (a C1 process, which ignores polkit entries) is running.
`--dry-run` shows the change and stops; `--check` reports drift. `uninstall --system` removes our
line (not a backup restore) and the root files. `--trial` installs the files and a throwaway PAM
service, /etc/pam.d/auth-turn-trial (polkit-1 with our line), for the pamtester check before the
real file changes; `uninstall --system --trial` removes it again.
"""

from __future__ import annotations

import argparse
import contextlib
import datetime
import difflib
import hashlib
import json
import os
import pwd
import re
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, NotRequired, TypedDict, cast

REPO = Path(__file__).resolve().parent
sys.path[:0] = [str(REPO / "lib"), str(REPO / "polkit-dialog")]

import askpass  # noqa: E402
import busy  # noqa: E402
import pam_edit  # noqa: E402
import procs  # noqa: E402
import settings  # noqa: E402
import system_apply  # noqa: E402
import system_checks  # noqa: E402
from privilege_install import PrivilegeBundleError, stage_privilege_bundle  # noqa: E402
from turns import TurnList  # noqa: E402

if TYPE_CHECKING:
    from collections.abc import Callable
NAME = "omarchy-auth-prompts"
PYTHON = "/usr/bin/python3"
LOCAL_AUTH_CARD = "polkit-dialog/AuthUi/AuthCard.qml"
LOCAL_AUTH_CARD_MARKER = "LOCAL_AUTH_CARD"

# Release contents, as globs relative to the repo. Later tasks add their files here.
RELEASE_FILES: list[str] = [
    "install.py",
    "lib/*.py",
    "polkit-dialog/fido_locks.py",
    "polkit-dialog/security-key-status.py",
    "polkit-dialog/pam-u2f-trace.py",
    "polkit-dialog/PolkitAgent.qml",
    "polkit-dialog/PolkitModel.js",
    "polkit-dialog/manifest.json",
    "auth-ui/AuthCard.qml",
    "bin/pkexec-queued",
    "bin/privilege-seat",
    "bin/privilege-test-remote",
    "bin/privilege-connection",
    "bin/privilege-refresh",
    "bin/privilege-ssh",
    "bin/privilege-ssh-entry",
    "bin/privilege-scoped-relay",
    "bin/yk-has-cred",
    "bin/auth-turn",
    "bin/omarchy-ssh-askpass",
    "bin/auth-turn-pam",
    "bin/auth-prompts-apply",
    "bin/auth-prompts-pin-off",
    "ssh/omarchy-auth-prompts.conf.in",
    "ssh-askpass/yk-ssh",
    "ssh-askpass/plugin/shell.qml",
    "ssh-askpass/plugin/manifest.json",
    "ssh-askpass/plugin/AskpassModel.js",
    "ssh-askpass/plugin/PrivilegeCard.qml",
    "ssh-askpass/plugin/PrivilegeModel.js",
    "ssh-askpass/privilege-plugin/shell.qml",
    "ssh-askpass/privilege-plugin/manifest.json",
    "ssh-askpass/privilege-plugin/TransportModel.js",
]
# Copy shared card/model sources into each plugin inside an immutable release.
PRIVILEGE_PLUGIN_SHARED: dict[str, str] = {
    "ssh-askpass/privilege-plugin/PrivilegeCard.qml": "ssh-askpass/plugin/PrivilegeCard.qml",
    "ssh-askpass/privilege-plugin/PrivilegeModel.js": "ssh-askpass/plugin/PrivilegeModel.js",
    LOCAL_AUTH_CARD: "auth-ui/AuthCard.qml",
    "ssh-askpass/plugin/AuthUi/AuthCard.qml": "auth-ui/AuthCard.qml",
    "ssh-askpass/privilege-plugin/AuthUi/AuthCard.qml": "auth-ui/AuthCard.qml",
}
# ~/.local/bin/<name> -> the release program it runs.
LAUNCHERS: dict[str, str] = {
    "ssh": "bin/privilege-ssh",
    "privilege-ssh-entry": "bin/privilege-ssh-entry",
    "privilege-connection": "bin/privilege-connection",
    "privilege-refresh": "bin/privilege-refresh",
    "privilege-seat": "bin/privilege-seat",
    "pkexec-queued": "bin/pkexec-queued",
    "yk-has-cred": "bin/yk-has-cred",
    "auth-turn": "bin/auth-turn",
    "omarchy-ssh-askpass": "bin/omarchy-ssh-askpass",
    "yk-ssh": "ssh-askpass/yk-ssh",
    "omarchy-auth-prompts": "install.py",
}
SEAT_LAUNCHERS: dict[str, str] = {"ssh-seat-job": "bin/ssh-seat-job", "ssh-seat-remote": "bin/ssh-seat-remote",
                                  "ssh-seat-session": "bin/ssh-seat-session"}
SEAT_MODULES = ("lib/diagnostics.py", "lib/seat_cli.py", "lib/seat_policy.py", "lib/seat_context.py",
                "lib/seat_supervisor.py", "lib/seat_profiles.py", "lib/seat_remote.py",
                "lib/seat_agent_wire.py", "lib/seat_job_runtime.py", "lib/seat_session.py",
                "lib/seat_session_cli.py", "lib/seat_session_protocol.py", "lib/seat_session_runtime.py",
                "lib/seat_pin.py")
SEAT_INPUTS = ("build.sh", "upstream.lock", "start.py", "context.patch")
SEAT_ARTIFACTS = ("omarchy-seat-agent", "ssh-sk-helper", "run-seat-agent", "manifest.json")
# ~/.config/omarchy/plugins/<id> -> (release directory, files copied from it).
PLUGINS: dict[str, tuple[str, list[str]]] = {
    "ntw.polkit": ("polkit-dialog", ["PolkitAgent.qml", "PolkitModel.js", "fido_locks.py",
                                     "security-key-status.py", "pam-u2f-trace.py", "manifest.json",
                                     "AuthUi/AuthCard.qml"]),
    "ntw.ssh-askpass": ("ssh-askpass/plugin", ["shell.qml", "manifest.json", "AskpassModel.js",
                                                   "AuthUi/AuthCard.qml"]),
    "ntw.privilege-seat": ("ssh-askpass/privilege-plugin", ["shell.qml", "manifest.json",
                                                      "TransportModel.js", "PrivilegeCard.qml",
                                                      "PrivilegeModel.js", "AuthUi/AuthCard.qml"]),
}
_INSTALL_PATHS_JS = "// Written by install.py: the installed launchers.\nvar authTurn = \"{bin}/auth-turn\"\n"
# Plugin files generated at install, "{bin}" replaced by ~/.local/bin: plugin id -> name -> text.
PLUGIN_GENERATED: dict[str, dict[str, str]] = {
    "ntw.ssh-askpass": {
        "InstallPaths.js": _INSTALL_PATHS_JS,
    },
    "ntw.polkit": {
        "InstallPaths.js": _INSTALL_PATHS_JS,
    },
}
# Files under HOME rendered from a release template, "@BIN@" replaced by ~/.local/bin.
HOME_TEMPLATES: dict[str, str] = {
    ".ssh/omarchy-auth-prompts.conf": "ssh/omarchy-auth-prompts.conf.in",
}
# Extra checks run against the staged release (first word: a release-relative program).
VERIFY: list[list[str]] = [
    ["bin/auth-turn", "self-test"],
]

ENV_FILE = ".config/uwsm/env.d/50-omarchy-auth-prompts"
_VERSION_OK = re.compile(r"^[A-Za-z0-9._+-]{1,64}$")


class InstallError(Exception):
    pass


class SshConfigRecord(TypedDict):
    path: str     # the file written (a symlinked ~/.ssh/config is followed)
    line: str
    hash: str     # the file right after the Include was added
    backup: str   # "" when there was no file
    mode: int


class Manifest(TypedDict):
    v: int
    current: str
    releases: list[str]
    files: dict[str, str]
    dirs: list[str]
    backups: dict[str, str]
    created_dirs: list[str]
    session_env: bool
    ssh_config: NotRequired[SshConfigRecord]


@dataclass
class Layout:
    home: Path
    share: Path = field(init=False)
    releases: Path = field(init=False)
    bin: Path = field(init=False)
    plugins: Path = field(init=False)

    def __post_init__(self) -> None:
        self.share = self.home / ".local/share" / NAME
        self.releases = self.share / "releases"
        self.bin = self.home / ".local/bin"
        self.plugins = self.home / ".config/omarchy/plugins"

    @property
    def current(self) -> Path:
        return self.share / "current"

    @property
    def manifest(self) -> Path:
        return self.share / "manifest.json"


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_atomic(path: Path, data: bytes, mode: int = 0o644) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp-{os.getpid()}")
    tmp.write_bytes(data)
    tmp.chmod(mode)
    tmp.replace(path)


def exists(path: Path) -> bool:
    return path.exists() or path.is_symlink()


def guard_home(home: Path) -> None:
    """Tests run with OMARCHY_AUTH_PROMPTS_TEST=1: never let one touch the real home."""
    if os.environ.get("OMARCHY_AUTH_PROMPTS_TEST") == "1":
        real = Path(pwd.getpwuid(os.getuid()).pw_dir).resolve()
        if home.resolve() == real:
            raise InstallError(f"test mode: refusing to install into the real home {real}")


def check_safe_paths(lay: Layout) -> None:
    """The rendered ssh `Match ... exec` line quotes these paths: refuse any that would break it."""
    for path in (lay.bin, lay.home / ".ssh/omarchy-auth-prompts.conf"):
        for ch in str(path):
            if ch in "%'\"\\*?[" or ch.isspace() or ord(ch) < 32 or 127 <= ord(ch) <= 159:
                raise InstallError(f"unsafe character {ch!r} in {path}: it would break the ssh Match "
                                   "line (and so every ssh)")


def source_version(source: Path) -> tuple[str, bool]:
    done = subprocess.run(["git", "-C", str(source), "describe", "--dirty", "--always"],
                          capture_output=True, text=True, check=False)
    if done.returncode != 0:
        raise InstallError(f"not a git checkout: {source}")
    version = done.stdout.strip()
    return version, version.endswith("-dirty")


def load_manifest(lay: Layout) -> Manifest | None:
    try:
        data = json.loads(lay.manifest.read_text())
    except (OSError, ValueError):
        return None
    return cast("Manifest", data) if isinstance(data, dict) else None


def save_manifest(lay: Layout, m: Manifest) -> None:
    write_atomic(lay.manifest, (json.dumps(m, indent=1, sort_keys=True) + "\n").encode(), 0o600)


def new_manifest() -> Manifest:
    return {"v": 1, "current": "", "releases": [], "files": {}, "dirs": [], "backups": {},
            "created_dirs": [], "session_env": False}


@dataclass
class ReleaseSpec:
    """What a release installs, stored in it (INSTALL.json), so a rollback re-installs exactly that."""

    launchers: dict[str, str]
    plugins: dict[str, tuple[str, list[str]]]
    plugin_generated: dict[str, dict[str, str]]
    home_templates: dict[str, str]

    @classmethod
    def current(cls, *, seat: bool = False) -> ReleaseSpec:
        launchers = {**LAUNCHERS, **(SEAT_LAUNCHERS if seat else {})}
        return cls(launchers, dict(PLUGINS), dict(PLUGIN_GENERATED), dict(HOME_TEMPLATES))

    def dump(self) -> str:
        return json.dumps({"launchers": self.launchers, "plugins": self.plugins,
                           "plugin_generated": self.plugin_generated,
                           "home_templates": self.home_templates}, indent=1) + "\n"

    @classmethod
    def load(cls, release: Path) -> ReleaseSpec:
        try:
            data = cast("dict[str, dict[str, object]]", json.loads((release / "INSTALL.json").read_text()))
        except (OSError, ValueError) as e:
            raise InstallError(f"{release}: unreadable INSTALL.json") from e
        plugins = cast("dict[str, list[object]]", data["plugins"])
        return cls(launchers=cast("dict[str, str]", data["launchers"]),
                   plugins={k: (cast("str", v[0]), cast("list[str]", v[1])) for k, v in plugins.items()},
                   plugin_generated=cast("dict[str, dict[str, str]]", data["plugin_generated"]),
                   home_templates=cast("dict[str, str]", data["home_templates"]))


def is_python(program: Path) -> bool:
    with program.open("rb") as fh:
        return b"python3" in fh.readline()


def validate_seat_wrapper(wrapper: Path) -> None:
    """Metadata/version checks only: --validate-only cannot start the agent or provider."""
    done = subprocess.run([PYTHON, "-I", str(wrapper), "--validate-only"], capture_output=True,
                          text=True, timeout=15, check=False, stdin=subprocess.DEVNULL)
    if done.returncode != 0:
        raise InstallError(f"seat bundle validation failed: {done.stdout}{done.stderr}")


def unique_json(pairs: list[tuple[str, object]]) -> dict[str, object]:
    data: dict[str, object] = {}
    for name, value in pairs:
        if name in data:
            raise ValueError(f"duplicate JSON field: {name}")
        data[name] = value
    return data


def stage_seat_bundle(stage: Path, source: Path, bundle: Path) -> None:
    """Accept only the production builder's exact pinned recipe and artifact set."""
    try:
        base = source.resolve() / "ssh/seat-agent"
        pins = dict(line.split("=", 1) for line in (base / "upstream.lock").read_text().splitlines()
                    if line and not line.startswith("#"))
        for name in (*SEAT_ARTIFACTS, "artifacts.sha256"):
            path = bundle / name
            if path.is_symlink() or not path.is_file():
                raise InstallError(f"missing or unsafe production artifact: {name}")
        hashes = {name: sha256(bundle / name) for name in SEAT_ARTIFACTS}
        expected_hashes = "".join(f"{digest}  {name}\n" for name, digest in hashes.items())
        if (bundle / "artifacts.sha256").read_text() != expected_hashes:
            raise InstallError("production artifact digest mismatch")
        recipe = "production\n" + "".join(f"{sha256(base / name)}  ssh/seat-agent/{name}\n" for name in SEAT_INPUTS)
        expected = {"schema": 1, "mode": "production", "version": pins["VERSION"],
                    "source_tree_sha256": pins["SOURCE_TREE_SHA256"], "archive_sha256": pins["ARCHIVE_SHA256"],
                    "recipe_sha256": hashlib.sha256(recipe.encode()).hexdigest(),
                    "patches": {"context.patch": sha256(base / "context.patch")},
                    "artifacts": {name: hashes[name] for name in SEAT_ARTIFACTS if name != "manifest.json"}}
        metadata: object = json.loads((bundle / "manifest.json").read_text(), object_pairs_hook=unique_json)
        if json.dumps(metadata, sort_keys=True) != json.dumps(expected, sort_keys=True):
            raise InstallError("incompatible production metadata, source pin or recipe")
        if hashes["run-seat-agent"] != sha256(base / "start.py"):
            raise InstallError("production wrapper differs from reviewed source")
        if any(not os.access(bundle / name, os.X_OK) for name in SEAT_ARTIFACTS if name != "manifest.json"):
            raise InstallError("production artifact is not executable")
        target = stage / "ssh/seat-agent/production"
        target.mkdir(parents=True)
        for name in (*SEAT_ARTIFACTS, "artifacts.sha256"):
            shutil.copy2(bundle / name, target / name)
        if any(sha256(target / name) != digest for name, digest in hashes.items()):
            raise InstallError("production artifact changed during staging")
        for name in (*SEAT_INPUTS, "hook-protocol.json"):
            shutil.copy2(base / name, target.parent / name)
        validate_seat_wrapper(target / "run-seat-agent")
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        raise InstallError(f"invalid production bundle: {exc}") from exc


def release_hashes(release: Path) -> dict[str, str]:
    hashes: dict[str, str] = {}
    for path in sorted(release.rglob("*")):
        if path.is_symlink():
            raise InstallError(f"unsafe release symlink: {path}")
        if path.is_dir():
            continue
        if not path.is_file():
            raise InstallError(f"unsafe nonregular release file: {path}")
        if path != release / "RELEASE.json":
            hashes[str(path.relative_to(release))] = sha256(path)
    return hashes


def verify_release_hashes(release: Path) -> None:
    try:
        recorded: object = json.loads((release / "RELEASE.json").read_text(), object_pairs_hook=unique_json)
        if recorded != release_hashes(release):
            raise InstallError("release digest mismatch; refusing activation")
    except (OSError, ValueError) as exc:
        raise InstallError(f"invalid release digest manifest: {exc}") from exc


def selected_auth_card(lay: Layout, auth_card: Path | None) -> Path | None:
    if auth_card is not None:
        return auth_card
    release = active_release(lay)
    if release is not None and exists(release / LOCAL_AUTH_CARD_MARKER):
        verify_release_hashes(release)
        return release / LOCAL_AUTH_CARD
    return None


def read_auth_card(path: Path) -> bytes:
    if path.name != "AuthCard.qml" or path.is_symlink() or not path.is_file():
        raise InstallError(f"expected an auth-cards component named AuthCard.qml: {path}")
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise InstallError(f"cannot read the auth-cards component {path}: {exc}") from exc
    if not data.strip():
        raise InstallError(f"empty auth-cards component: {path}")
    return data


@dataclass(frozen=True)
class ReleaseInputs:
    source: Path
    seat_bundle: Path | None = None
    privilege_bundle: Path | None = None
    auth_card: Path | None = None


def _copy_release_sources(stage: Path, source: Path, *, seat: bool) -> None:
    patterns = list(RELEASE_FILES)
    if seat:
        patterns.extend(SEAT_LAUNCHERS.values())
        patterns.extend(SEAT_MODULES)
    for pattern in patterns:
        matches = sorted(source.glob(pattern))
        if not matches:
            raise InstallError(f"missing from the source: {pattern}")
        for src in matches:
            if "__pycache__" in src.parts or src.suffix in {".pyc", ".pyo"}:
                raise InstallError(f"refusing preexisting source cache: {src}")
            dst = stage / src.relative_to(source)
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)
    if "ntw.privilege-seat" in PLUGINS:
        for destination, origin in PRIVILEGE_PLUGIN_SHARED.items():
            target = stage / destination
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(stage / origin, target)


def build_release(lay: Layout, version: str, inputs: ReleaseInputs) -> Path:
    """Copy, byte-compile and verify the release in a staging dir, then rename it into place."""
    lay.releases.mkdir(parents=True, exist_ok=True)
    stage = lay.releases / f".stage-{version}-{os.getpid()}"
    if exists(stage):
        shutil.rmtree(stage)
    try:
        stage.mkdir()
        (stage / ".nobackup").touch()
        _copy_release_sources(stage, inputs.source, seat=inputs.seat_bundle is not None)
        if (card := selected_auth_card(lay, inputs.auth_card)) is not None:
            (stage / LOCAL_AUTH_CARD).write_bytes(read_auth_card(card))
            (stage / LOCAL_AUTH_CARD_MARKER).touch()
        (stage / "VERSION").write_text(version + "\n")
        (stage / "INSTALL.json").write_text(ReleaseSpec.current(seat=inputs.seat_bundle is not None).dump())
        if inputs.seat_bundle is not None:
            stage_seat_bundle(stage, inputs.source, inputs.seat_bundle)
        if inputs.privilege_bundle is not None:
            try:
                stage_privilege_bundle(stage / "privilege/inactive", inputs.privilege_bundle)
            except PrivilegeBundleError as exc:
                raise InstallError(f"invalid inactive privilege bundle: {exc}") from exc
        done = subprocess.run([PYTHON, "-I", "-m", "compileall", "-q", str(stage)],
                              capture_output=True, text=True, check=False)
        if done.returncode != 0:
            raise InstallError(f"byte-compile failed: {done.stdout}{done.stderr}")
        (stage / "RELEASE.json").write_text(json.dumps(release_hashes(stage), sort_keys=True, indent=1) + "\n")
        verify(stage, version)
        verify_release_hashes(stage)
    except BaseException:
        shutil.rmtree(stage, ignore_errors=True)
        raise
    final = lay.releases / version
    old = lay.releases / f".old-{version}-{os.getpid()}"
    if exists(final):
        final.rename(old)
    stage.rename(final)
    shutil.rmtree(old, ignore_errors=True)
    return final


def verify(stage: Path, version: str) -> None:
    # Hashes cover the freshly compiled caches before any staged Python import.
    verify_release_hashes(stage)
    for name, rel in ReleaseSpec.load(stage).launchers.items():
        program = stage / rel
        if is_python(program):
            if name in SEAT_LAUNCHERS:
                # These private-job entry points have no version subcommand. Compile them
                # without invoking job admission, profiles, transport or an agent.
                compile(program.read_bytes(), str(program), "exec")
                continue
            cmd = [str(program), "--version"]
            done = subprocess.run(cmd, capture_output=True, text=True, timeout=30, check=False,
                                  stdin=subprocess.DEVNULL)
            if done.returncode != 0 or done.stdout.strip() != version:
                raise InstallError(f"{name} --version failed: {done.stdout}{done.stderr}")
        else:
            done = subprocess.run(["bash", "-n", str(program)], capture_output=True, text=True,
                                  check=False)
            if done.returncode != 0:
                raise InstallError(f"{name}: syntax check failed: {done.stderr}")
    for check in VERIFY:
        done = subprocess.run([str(stage / check[0]), *check[1:]], capture_output=True, text=True,
                              timeout=60, check=False, stdin=subprocess.DEVNULL)
        if done.returncode != 0:
            raise InstallError(f"{' '.join(check)} failed: {done.stdout}{done.stderr}")


def launcher_text(lay: Layout, program: str) -> str:
    for p in (lay.current, lay.releases):
        if "'" in str(p):
            raise InstallError(f"path contains a single quote: {p}")
    return ("#!/bin/sh\n"
            f"# {NAME} launcher, written by install.py: runs the current release's {program}.\n"
            f"IFS= read -r v < '{lay.current}' || exit 127\n"
            f"exec '{lay.releases}/'\"$v\"'/{program}' \"$@\"\n")


def _is_our_launcher(path: Path) -> bool:
    try:
        return path.is_file() and not path.is_symlink() and f"# {NAME} launcher, written by install.py" in path.read_text()[:300]
    except (OSError, ValueError):
        return False


class Installer:
    def __init__(self, lay: Layout, m: Manifest, out: Callable[[str], None]) -> None:
        self.lay: Layout = lay
        self.m: Manifest = m
        self.out: Callable[[str], None] = out
        self.stamp: str = datetime.datetime.now().strftime("%Y%m%d-%H%M%S-%f")

    def note_new_dirs(self, targets: list[Path]) -> None:
        """Remember the directories these writes will create, so uninstall can remove them."""
        for target in targets:
            for d in [target, *target.parents]:
                if d == self.lay.home or not d.is_relative_to(self.lay.home):
                    break
                if not exists(d) and str(d) not in self.m["created_dirs"]:
                    self.m["created_dirs"].append(str(d))

    @property
    def backup_dir(self) -> Path:
        return self.lay.share / "backups" / self.stamp

    def _backup_path(self, target: Path, kind: str) -> Path:
        return self.backup_dir / kind / target.relative_to(self.lay.home)

    def take(self, target: Path) -> None:
        """Before writing `target`: back up what is there unless it is ours and unchanged."""
        key = str(target)
        if not exists(target):
            return
        if key not in self.m["files"] and _is_our_launcher(target):
            return      # written by an earlier run that stopped before its manifest was saved
        if key in self.m["files"]:
            if target.is_file() and not target.is_symlink() and sha256(target) == self.m["files"][key]:
                return
            saved = self._backup_path(target, "drift")
            saved.parent.mkdir(parents=True, exist_ok=True)
            target.rename(saved)
            self.out(f"  {target} was changed by hand; kept it as {saved}")
            return
        saved = self._backup_path(target, "original")
        saved.parent.mkdir(parents=True, exist_ok=True)
        target.rename(saved)
        self.m["backups"].setdefault(key, str(saved))
        save_manifest(self.lay, self.m)         # journal: the backup is recorded before anything else is written
        self.out(f"  backed up {target} -> {saved}")

    def write_file(self, target: Path, data: bytes, mode: int) -> None:
        self.take(target)
        write_atomic(target, data, mode)
        self.m["files"][str(target)] = hashlib.sha256(data).hexdigest()
        save_manifest(self.lay, self.m)

    def keep_unmanaged(self, target: Path) -> None:
        """Copy what a plugin dir holds beyond what was installed (hand edits, added files) to the backups."""
        for path in sorted(target.rglob("*")):
            if path.is_dir() and not path.is_symlink():
                continue
            key = str(path)
            if key in self.m["files"] and path.is_file() and not path.is_symlink() \
                    and sha256(path) == self.m["files"][key]:
                continue
            if "__pycache__" in path.parts:
                continue
            saved = self._backup_path(path, "drift")
            saved.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(path, saved, follow_symlinks=False)
            what = "changed by hand" if key in self.m["files"] else "not part of the plugin"
            self.out(f"  {path} was {what}; kept a copy as {saved}")

    def retire(self, spec: ReleaseSpec) -> None:
        """Remove what an earlier release installed and this one does not, and put back what it replaced.

        Rolling back to a release older than the `omarchy-auth-prompts` launcher removes that launcher
        (its INSTALL.json does not list it): use the checkout afterwards."""
        lay = self.lay
        wanted = {str(lay.bin / n) for n in spec.launchers}
        wanted |= {str(lay.home / t) for t in spec.home_templates}
        wanted.add(str(lay.home / ENV_FILE))
        wanted_dirs = {str(lay.plugins / p) for p in spec.plugins}
        for d in [d for d in self.m["dirs"] if d not in wanted_dirs]:
            path = Path(d)
            if path.is_dir() and not path.is_symlink():
                self.keep_unmanaged(path)
                shutil.rmtree(path)
            for f in [f for f in self.m["files"] if Path(f).parent == path]:
                del self.m["files"][f]
            self.m["dirs"].remove(d)
            self._restore(d)
        for f in [f for f in self.m["files"] if f not in wanted and str(Path(f).parent) not in wanted_dirs]:
            path = Path(f)
            if exists(path):
                if path.is_file() and not path.is_symlink() and sha256(path) == self.m["files"][f]:
                    path.unlink()
                else:
                    self.out(f"  kept {f}: changed since it was installed")
            del self.m["files"][f]
            self._restore(f)
        save_manifest(self.lay, self.m)

    def _restore(self, key: str) -> None:
        saved = self.m["backups"].get(key)
        if saved is None:
            return
        target, src = Path(key), Path(saved)
        if exists(src) and not exists(target):
            target.parent.mkdir(parents=True, exist_ok=True)
            src.rename(target)
            self.out(f"  restored {key}")
            del self.m["backups"][key]

    def install_plugin(self, plugin: str, release: Path, spec: ReleaseSpec) -> None:
        rel_dir, names = spec.plugins[plugin]
        target = self.lay.plugins / plugin
        key = str(target)
        ours = key in self.m["dirs"] and target.is_dir() and not target.is_symlink()
        if exists(target) and not ours:
            saved = self._backup_path(target, "original")
            saved.parent.mkdir(parents=True, exist_ok=True)
            target.rename(saved)
            self.m["backups"].setdefault(key, str(saved))
            save_manifest(self.lay, self.m)
            self.out(f"  backed up {target} -> {saved}")
        tmp = self.lay.plugins / f".{plugin}.tmp-{os.getpid()}"
        shutil.rmtree(tmp, ignore_errors=True)
        tmp.mkdir(parents=True)
        files: dict[str, bytes] = {n: (release / rel_dir / n).read_bytes() for n in names}
        for n, text in spec.plugin_generated.get(plugin, {}).items():
            files[n] = text.format(bin=self.lay.bin).encode()
        for n, data in files.items():
            output = tmp / n
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_bytes(data)
            output.chmod(0o755 if n.endswith(".py") else 0o644)
        if ours:
            self.keep_unmanaged(target)
            for f in list(self.m["files"]):
                if Path(f).parent == target:
                    del self.m["files"][f]
            old = self.lay.plugins / f".{plugin}.old-{os.getpid()}"
            target.rename(old)
            tmp.rename(target)
            shutil.rmtree(old, ignore_errors=True)
        else:
            tmp.rename(target)
        for n, data in files.items():
            self.m["files"][str(target / n)] = hashlib.sha256(data).hexdigest()
        if key not in self.m["dirs"]:
            self.m["dirs"].append(key)
        save_manifest(self.lay, self.m)

    def activate(self, version: str) -> None:
        release = self.lay.releases / version
        spec = ReleaseSpec.load(release)
        # Older releases predate this manifest; their existing rollback interface stays supported.
        try:
            manifest = release / "RELEASE.json"
            if manifest.exists():
                verify_release_hashes(release)
            elif any(name in spec.launchers for name in SEAT_LAUNCHERS):
                raise InstallError("seat release digest manifest is missing")
            if any(name in spec.launchers for name in SEAT_LAUNCHERS):
                validate_seat_wrapper(release / "ssh/seat-agent/production/run-seat-agent")
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            raise InstallError(f"invalid release digest manifest: {exc}") from exc
        if version not in self.m["releases"]:
            self.m["releases"].append(version)
        self.retire(spec)
        for name, program in spec.launchers.items():
            self.write_file(self.lay.bin / name, launcher_text(self.lay, program).encode(), 0o755)
        for plugin in spec.plugins:
            self.install_plugin(plugin, release, spec)
        for target, template in spec.home_templates.items():
            text = (release / template).read_text().replace("@BIN@", str(self.lay.bin))
            self.write_file(self.lay.home / target, text.encode(), 0o600)
        write_atomic(self.lay.current, (version + "\n").encode())
        self.m["current"] = version
        save_manifest(self.lay, self.m)

    def session_env(self) -> None:
        text = f"export SSH_ASKPASS={self.lay.bin}/omarchy-ssh-askpass\n"
        self.write_file(self.lay.home / ENV_FILE, text.encode(), 0o644)
        self.m["session_env"] = True
        save_manifest(self.lay, self.m)
        self.out(f"  wrote {self.lay.home / ENV_FILE} (takes effect at the next login)")


INCLUDE_COMMENT = "# omarchy-auth-prompts (install.py): ssh logins take turns; Tag no-auth-turn above opts out"


def include_line(lay: Layout) -> str:
    return f"Include {lay.home}/.ssh/omarchy-auth-prompts.conf"


def config_hosts(text: str, limit: int = 5) -> list[str]:
    """Concrete host names from `Host` lines (no patterns, no negations), for the dry run."""
    found: list[str] = []
    for line in text.splitlines():
        words = line.split()
        if len(words) < 2 or words[0].lower() != "host":
            continue
        for w in words[1:]:
            if not any(c in w for c in "*?!") and w not in found:
                found.append(w)
    return found[:limit]


def _ssh(args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["/usr/bin/ssh", *args], capture_output=True, text=True, timeout=20,
                          check=False, stdin=subprocess.DEVNULL)


def gate_dry_run(lay: Layout, out: Callable[[str], None]) -> bool:
    """With the Include on top of the user's real config: ssh -G must work and resolve exactly the
    same settings as without it (the block never matches), and ssh -O check must finish. Neither
    touches a key: the gate and yk-has-cred return at once for -G and -O."""
    gate_conf = lay.home / ".ssh/omarchy-auth-prompts.conf"
    user_cfg = lay.home / ".ssh/config"
    if not gate_conf.is_file():
        out(f"  dry run: {gate_conf} is missing")
        return False
    with tempfile.TemporaryDirectory() as d:
        trial = Path(d) / "config"
        includes = [f"Include {gate_conf}"] + ([f"Include {user_cfg}"] if user_cfg.exists() else [])
        trial.write_text("\n".join(includes) + "\n")
        plain = str(user_cfg) if user_cfg.exists() else "/dev/null"
        hosts = config_hosts(user_cfg.read_text(errors="replace")) if user_cfg.exists() else []
        ok = True
        for host in hosts or ["localhost"]:
            try:
                with_gate = _ssh(["-F", str(trial), "-G", host])
                without = _ssh(["-F", plain, "-G", host])
                check = _ssh(["-F", str(trial), "-O", "check", host])
            except subprocess.TimeoutExpired:
                out(f"  dry run: {host}: ssh did not finish")
                ok = False
                continue
            if with_gate.returncode != 0:
                out(f"  dry run: {host}: ssh -G failed with the Include: {with_gate.stderr.strip()}")
                ok = False
            elif with_gate.stdout != without.stdout:
                out(f"  dry run: {host}: the Include changes the resolved settings")
                ok = False
            else:
                conf: dict[str, str] = {}
                for row in with_gate.stdout.splitlines():
                    key, _, value = row.partition(" ")
                    conf.setdefault(key, value)
                master = "a master is running" if check.returncode == 0 else "no master"
                out(f"  dry run: {host}: label {conf.get('user')}@{conf.get('hostname')}, settings "
                    f"unchanged, ssh -O check: {master}")
    return ok


def add_include(inst: Installer) -> None:
    lay, m = inst.lay, inst.m
    link = lay.home / ".ssh/config"
    target = link.resolve() if exists(link) else link
    line = include_line(lay)
    original = target.read_bytes() if target.exists() else b""
    if line in original.decode(errors="replace").splitlines():
        inst.out(f"  {target} already has the Include line")
        return
    mode = target.stat().st_mode & 0o777 if target.exists() else 0o600
    backup = ""
    if target.exists():
        saved = inst.backup_dir / "ssh-config"
        saved.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(target, saved)
        backup = str(saved)
    data = f"{INCLUDE_COMMENT}\n{line}\n\n".encode() + original
    write_atomic(target, data, mode)
    m["ssh_config"] = {"path": str(target), "line": line, "hash": hashlib.sha256(data).hexdigest(),
                       "backup": backup, "mode": mode}
    save_manifest(lay, m)
    inst.out(f"  added the Include line at the top of {target}" + (f" (backup {backup})" if backup else ""))


def remove_include(lay: Layout, m: Manifest, out: Callable[[str], None]) -> None:
    """Take the Include out again: the original file if nothing else changed, else just our lines."""
    rec = m.get("ssh_config")
    if rec is None:
        return
    target = Path(rec["path"])
    if target.is_file():
        data = target.read_bytes()
        if hashlib.sha256(data).hexdigest() == rec["hash"]:
            if rec["backup"]:
                write_atomic(target, Path(rec["backup"]).read_bytes(), rec["mode"])
                Path(rec["backup"]).unlink()
            else:
                target.unlink()
            out(f"  restored {target} as it was before the Include")
        else:
            ours = (rec["line"].encode(), INCLUDE_COMMENT.encode())
            keep = [x for x in data.splitlines(keepends=True) if x.rstrip(b"\r\n") not in ours]
            write_atomic(target, b"".join(keep), target.stat().st_mode & 0o777)
            out(f"  removed the Include line from {target}; your other edits are kept")
    del m["ssh_config"]
    save_manifest(lay, m)


def _yes(question: str) -> bool:
    try:
        return input(f"{question} [y/N] ").strip().lower() in ("y", "yes")
    except EOFError:
        return False


def compare_yk_has_cred(lay: Layout, m: Manifest, release: Path, out: Callable[[str], None]) -> None:
    """Run the old and the new yk-has-cred for every key file in ~/.ssh/yubikey-aaguids.

    Each run reads the plugged-in keys with a locking fido2-token -I: the user must be present."""
    current = lay.bin / "yk-has-cred"
    old = Path(m["backups"].get(str(current), "")) if str(current) in m["files"] else current
    new = release / "bin/yk-has-cred"
    pending = shell_busy()
    pending += [f"{e['kind']} turn {e['seq']} ({e['label']})" for e in TurnList().live()]
    pending += [f"ssh-sk-helper (pid {p.pid})" for p in busy.sk_helpers(procs.scan(), os.getuid(), set())]
    if pending:
        raise InstallError(f"finish the open authentication prompt first: {', '.join(pending)}")
    try:
        lines = (lay.home / ".ssh/yubikey-aaguids").read_text().splitlines()
    except OSError:
        out("  no ~/.ssh/yubikey-aaguids: nothing to compare")
        return
    keyfiles = [w[1] for w in (x.split() for x in lines) if len(w) == 2 and not w[0].startswith("#")]
    out("Reading the security keys now (old and new yk-has-cred)...")
    out(f"  {'key file':<40} {'old':<10} new")
    for keyfile in keyfiles:
        path = str(lay.home / keyfile[2:]) if keyfile.startswith("~/") else keyfile
        results: list[str] = []
        for program in (old, new):
            if not program.is_file():
                results.append("missing")
                continue
            done = subprocess.run([str(program), path], capture_output=True, timeout=30, check=False,
                                  stdin=subprocess.DEVNULL)
            results.append("offered" if done.returncode == 0 else "skipped")
        mark = "" if results[0] == results[1] else "   <- differs"
        out(f"  {keyfile:<40} {results[0]:<10} {results[1]}{mark}")


def _fifo_live(fifo: Path, grace: float) -> bool:
    try:
        fresh = time.time() - fifo.stat().st_mtime < grace
    except OSError:
        return False
    return fresh or procs.holds_open(fifo)


IN_FLIGHT_COMMS = frozenset({"pkexec", "polkit-agent-he", "omarchy-ssh-ask"})


def shell_busy() -> list[str]:
    """Live authentication prompts a shell restart would break (in test mode: only the test's)."""
    found: list[str] = []
    table = procs.scan()
    for p in table.procs.values():
        if p.state == "Z":
            continue
        # By process name (comm, 15 characters), never by a pattern on a command line, which would
        # also match a shell that merely mentions these names (an agent's `bash -c '...'`).
        asking = p.comm in IN_FLIGHT_COMMS
        if not asking:
            continue
        if settings.test_mode() and procs.environ_value(p.pid, settings.RUNTIME_VAR) != str(settings.runtime_dir()):
            continue
        found.append(f"{p.comm} (pid {p.pid})")
    # A FIFO nobody has open is left over from a killed askpass, not a live prompt, unless it is
    # fresh: the askpass opens it only after its summon returns (at most IPC_TIMEOUT seconds).
    grace = askpass.IPC_TIMEOUT + 5
    if any(_fifo_live(f, grace) for f in (settings.runtime_dir() / "ssh-askpass").glob("r.*")):
        found.append("an SSH askpass card")
    return found


def restart_shell(out: Callable[[str], None]) -> None:
    busy = shell_busy()
    if busy:
        out(f"Restart the shell later to load the plugins (live now: {', '.join(busy)}).")
        return
    tool = settings.tool("restart-shell")
    if tool is None:
        out("Shell restart skipped (test mode).")
        return
    subprocess.Popen([tool], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                     stderr=subprocess.DEVNULL, start_new_session=True)
    out("Restarting the shell.")


def build(version: str, *, home: Path | None = None, source: Path = REPO,
          seat_bundle: Path | None = None, privilege_bundle: Path | None = None,
          auth_card: Path | None = None,
          out: Callable[[str], None] = print) -> Path:
    """Stage a release without current, installed launchers, configuration or shell changes."""
    lay = Layout(home or Path.home())
    guard_home(lay.home)
    check_safe_paths(lay)
    if not _VERSION_OK.fullmatch(version):
        raise InstallError(f"bad version {version!r}")
    if lay.current.exists() and lay.current.read_text().strip() == version:
        raise InstallError("cannot rebuild the active release; choose a new version")
    out(f"Building inactive release {version} in {lay.releases}")
    inputs = ReleaseInputs(source, seat_bundle=seat_bundle, privilege_bundle=privilege_bundle, auth_card=auth_card)
    release = build_release(lay, version, inputs)
    out(f"Inactive release: {release}")
    return release


def install(version: str, *, home: Path | None = None, source: Path = REPO,
            seat_bundle: Path | None = None, auth_card: Path | None = None,
            session_env: bool = False, ssh_config: bool = False, compare: bool = False,
            ask: Callable[[str], bool] = _yes, restart: bool = False,
            out: Callable[[str], None] = print) -> None:
    lay = Layout(home or Path.home())
    guard_home(lay.home)
    check_safe_paths(lay)
    if not _VERSION_OK.match(version):
        raise InstallError(f"bad version {version!r}")
    refuse_while_auth_turn_runs()
    inst = Installer(lay, load_manifest(lay) or new_manifest(), out)
    inst.note_new_dirs([lay.releases, lay.bin, lay.plugins,
                        *(lay.home / t for t in HOME_TEMPLATES),
                        *([(lay.home / ENV_FILE).parent] if session_env else [])])
    out(f"Building release {version} in {lay.releases}")
    release = build_release(lay, version, ReleaseInputs(source, seat_bundle=seat_bundle, auth_card=auth_card))
    if compare:
        compare_yk_has_cred(lay, inst.m, release, out)
        if not ask(f"Activate release {version}?"):
            raise InstallError(f"release {version} built but not activated")
    inst.activate(version)
    out(f"Active release: {version}")
    if session_env:
        inst.session_env()
    if restart:
        restart_shell(out)
    if ssh_config:
        if not gate_dry_run(lay, out):
            raise InstallError("--ssh-config refused: the dry run failed; ~/.ssh/config is unchanged")
        add_include(inst)


def rollback(*, home: Path | None = None, restart: bool = False, force: bool = False,
             out: Callable[[str], None] = print) -> None:
    """The previous release. One without the polkit companion while the root waiter is installed is
    refused unless `force` (every polkit authorization would wait claim_wait before the key)."""
    lay = Layout(home or Path.home())
    guard_home(lay.home)
    m = load_manifest(lay)
    if m is None or m["current"] not in m["releases"]:
        raise InstallError("nothing installed")
    i = m["releases"].index(m["current"])
    if i == 0:
        raise InstallError(f"no release before {m['current']}")
    previous = m["releases"][i - 1]
    if not (lay.releases / previous).is_dir():
        raise InstallError(f"release {previous} is gone")
    if system_half_installed() and not has_companion(lay.releases / previous):
        if not force:
            raise InstallError(f"rollback to {previous} refused: it has no polkit companion and "
                               f"{system_half_text()}\n  or pass --force to roll back anyway")
        out(f"warning: rolling back to {previous}, which has no polkit companion; {system_half_text()}")
    Installer(lay, m, out).activate(previous)
    out(f"Active release: {previous} (was {m['releases'][i]})")
    if restart:
        restart_shell(out)


def _remove_empty_dirs(top: Path) -> None:
    if not top.is_dir() or top.is_symlink():
        return
    for d in sorted((p for p in top.rglob("*") if p.is_dir() and not p.is_symlink()), reverse=True):
        with contextlib.suppress(OSError):
            d.rmdir()
    with contextlib.suppress(OSError):
        top.rmdir()


def uninstall(*, home: Path | None = None, ssh_config_only: bool = False, restart: bool = False,
              force: bool = False, out: Callable[[str], None] = print) -> list[str]:
    """Remove what is still as installed, restore every backup; returns the paths kept.

    `ssh_config_only`: take out the Include line and nothing else. A full uninstall while the root
    waiter is installed is refused unless `force`: afterwards install.py --system is gone with the
    releases, and every polkit authorization waits claim_wait before the key."""
    lay = Layout(home or Path.home())
    guard_home(lay.home)
    m = load_manifest(lay)
    if m is None:
        out("Nothing installed.")
        return []
    if not ssh_config_only and system_half_installed():
        if not force:
            raise InstallError(f"uninstall refused: {system_half_text()}\n  or pass --force to remove "
                               "the user side anyway")
        out(f"warning: removing the user side only; {system_half_text()}")
    remove_include(lay, m, out)
    if ssh_config_only:
        return []
    kept: list[str] = []
    for f, digest in m["files"].items():
        path = Path(f)
        if not exists(path):
            continue
        if path.is_file() and not path.is_symlink() and sha256(path) == digest:
            path.unlink()
        else:
            kept.append(f)
            out(f"  kept {f}: changed since it was installed")
    for d in m["dirs"]:
        path = Path(d)
        shutil.rmtree(path / "__pycache__", ignore_errors=True)
        _remove_empty_dirs(path)
        try:
            path.rmdir()
        except FileNotFoundError:
            pass
        except OSError:
            kept.append(d)
            out(f"  kept {d}: it has files that were not installed")
    for target, saved in m["backups"].items():
        t, s = Path(target), Path(saved)
        if not exists(s):
            out(f"  backup of {target} is missing ({saved})")
        elif exists(t):
            out(f"  {target} exists; its backup stays at {saved}")
        else:
            t.parent.mkdir(parents=True, exist_ok=True)
            s.rename(t)
            out(f"  restored {target}")
    shutil.rmtree(lay.releases, ignore_errors=True)
    lay.current.unlink(missing_ok=True)
    lay.manifest.unlink(missing_ok=True)
    _remove_empty_dirs(lay.share / "backups")
    _remove_empty_dirs(lay.share)
    for d in sorted(m.get("created_dirs", []), key=lambda s: s.count("/"), reverse=True):
        with contextlib.suppress(OSError):
            Path(d).rmdir()
    out("Uninstalled." if not kept else f"Uninstalled; kept {len(kept)} changed path(s).")
    if restart:
        restart_shell(out)
    return kept


def status(*, home: Path | None = None) -> dict[str, object]:
    lay = Layout(home or Path.home())
    m = load_manifest(lay)
    if m is None:
        return {"installed": False}
    drift = [f for f, digest in m["files"].items()
             if not exists(Path(f)) or Path(f).is_symlink() or not Path(f).is_file()
             or sha256(Path(f)) != digest]
    rec = m.get("ssh_config")
    return {"installed": True, "current": m["current"], "releases": m["releases"], "drift": drift,
            "backups": m["backups"], "session_env": m["session_env"],
            "ssh_config": rec["path"] if rec else None}


# ---- C2: the root PAM waiter (--system) ------------------------------------------------------

SYSTEM_TARGET = system_apply.TARGET     # the one list of system files is system_apply.FILES (F14)
EMERGENCY = f"sudo /usr/bin/python3 -I /{SYSTEM_TARGET}/lib/system_apply.py uninstall"
C1_SUBCOMMANDS = frozenset({"ssh-gate", "watchdog", "wait"})


def system_half_installed() -> bool:
    """The root half (install.py --system) is installed: its root-owned directory exists."""
    target = settings.file("system-root") / SYSTEM_TARGET
    return target.exists() or target.is_symlink()


def has_companion(release: Path) -> bool:
    """A release with C2's polkit companion and waiter (what the root half talks to)."""
    return (release / "lib/polkit_session.py").is_file() and (release / "bin/auth-turn-pam").is_file()


def system_half_text() -> str:
    return (f"the root PAM waiter is installed (/{SYSTEM_TARGET} and a line in /etc/pam.d/polkit-1); "
            "remove it first with:\n    install.py uninstall --system\n  and if polkit itself fails:\n"
            f"    {EMERGENCY}")


def auth_turn_processes() -> list[str]:
    """Running auth-turn gates, watchdogs and waits: a C1 one ignores polkit entries, and any of
    them may hold an entry across the change (in test mode only the test's own processes count)."""
    found: list[str] = []
    for p in procs.scan().procs.values():
        argv = procs.cmdline(p.pid)
        at = next((i for i, a in enumerate(argv[:3]) if a.endswith("/auth-turn")), None)
        if at is None or p.state == "Z" or not busy.counts(p.pid):
            continue
        if at + 1 < len(argv) and argv[at + 1] in C1_SUBCOMMANDS:
            found.append(f"auth-turn {argv[at + 1]} (pid {p.pid})")
    return found


def refuse_while_auth_turn_runs() -> None:
    running = auth_turn_processes()
    if running:
        raise InstallError(f"finish these first (an older auth-turn ignores polkit requests): {', '.join(running)}")


def active_release(lay: Layout) -> Path | None:
    m = load_manifest(lay)
    if m is None or not m["current"]:
        return None
    release = lay.releases / m["current"]
    return release if release.is_dir() else None


def agent_problems() -> list[str]:
    agents = system_checks.quickshell_agents()
    if not agents:
        return ["no running Quickshell (the polkit agent) found"]
    return [f"Quickshell pid {a}: {why}" for a in agents if (why := system_checks.agent_problem(a))]


def system_problems(lay: Layout) -> list[str]:
    found: list[str] = []
    release = active_release(lay)
    if release is None or not (release / "lib/polkit_session.py").is_file() \
            or not (release / "bin/auth-turn-pam").is_file():
        found.append("install the user side first (install.py install), then restart the shell")
    if not system_checks.helper_socket_active():
        found.append("polkit-agent-helper.socket is not active: polkit runs its helper setuid here")
    if system_checks.helper_setuid() is not False:
        found.append("the polkit helper is setuid (or missing): the waiter needs the socket-activated helper")
    found += system_checks.helper_sandbox_problems()
    if not system_checks.quickshell_patched():
        found.append(f"Quickshell {system_checks.quickshell_version() or '?'} is not the patched build "
                     f"({', '.join(sorted(system_checks.PATCHED_QUICKSHELL))})")
    else:
        found += agent_problems()
    if (why := system_apply.pam_file_problem(settings.file("pam-polkit"))) is not None:
        found.append(f"/etc/pam.d/polkit-1: {why}")
    found += [f"/etc/pam.d/polkit-1: {p}" for p in pam_edit.install_problems(pam_edit.analyse(system_checks.pam_text()))]
    running = auth_turn_processes()
    if running:
        found.append(f"finish these first (an older auth-turn ignores polkit requests): {', '.join(running)}")
    return found


def _root_step(applier: Path, args: list[str], out: Callable[[str], None]) -> None:
    """Run `applier` (a release's or the root-owned system_apply.py) as root, one pkexec-queued."""
    tool = settings.tool("pkexec-queued")
    if tool is None:
        raise InstallError("test mode needs a pkexec-queued stub")
    root = settings.file("system-root")
    extra = [] if root == Path("/") else ["--root", str(root)]
    out(f"A polkit card for pkexec appears now ({PYTHON} -I {applier} {' '.join(args)}): approve it "
        "to change /etc/pam.d/polkit-1.")
    done = subprocess.run([tool, PYTHON, "-I", str(applier), *args, *extra], check=False)
    if done.returncode != 0:
        raise InstallError(f"the root step failed (exit {done.returncode}); see its lines above")


def _applier(lay: Layout, release: Path) -> Path:
    """The root-owned copy when one is installed (a reinstall runs what root already trusts), else the
    release's (a first install trusts the user's release)."""
    root = settings.file("system-root")
    if (root / SYSTEM_TARGET / "lib/system_apply.py").is_file():
        return Path("/") / SYSTEM_TARGET / "lib/system_apply.py" if root == Path("/") \
            else root / SYSTEM_TARGET / "lib/system_apply.py"
    return release / "lib/system_apply.py"


def system_trial(*, home: Path | None = None, out: Callable[[str], None] = print) -> None:
    lay = Layout(home or Path.home())
    found = system_problems(lay)
    if found:
        raise InstallError("--trial refused:\n  " + "\n  ".join(found))
    release = active_release(lay)
    assert release is not None
    _root_step(_applier(lay, release), ["trial", "--release", str(release)], out)


# What each polkit action allows, in the plan the user approves (final review 2 M-7).
ACTION_PLAN: dict[str, str] = {
    system_apply.APPLY_ACTION: ("lets any program of yours in the active session run {helper} as root without a "
                                "password (it can only change the order or turn the PIN on)"),
    system_apply.PIN_OFF_ACTION: "{helper} as root, only with an administrator's approval (turning the PIN off)",
}


def system_install(*, home: Path | None = None, dry_run: bool = False,
                   out: Callable[[str], None] = print) -> None:
    lay = Layout(home or Path.home())
    found = system_problems(lay)
    if found:
        raise InstallError("--system refused:\n  " + "\n  ".join(found))
    release = active_release(lay)
    assert release is not None
    text = system_checks.pam_text()
    diff = difflib.unified_diff(text.splitlines(keepends=True), pam_edit.insert(text).splitlines(keepends=True),
                                "/etc/pam.d/polkit-1", "/etc/pam.d/polkit-1 (new)")
    out("Dry run: /etc/pam.d/polkit-1 would change like this:" if dry_run
        else "Planned change to /etc/pam.d/polkit-1:")
    for line in diff:
        out("  " + line.rstrip("\n"))
    out(f"and {', '.join(system_apply.FILES)} would be installed root-owned under /{SYSTEM_TARGET}/ "
        f"from {release}.")
    wanted = system_apply.wanted_actions(pam_edit.insert(text))
    if wanted:
        out("and these polkit actions (/usr/share/polkit-1/actions):")
    for action, (helper, active, _) in system_apply.ACTIONS.items():
        if action in wanted:
            out(f"  /{system_apply.policy_path(action)} (allow_active {active}): {ACTION_PLAN[action].format(helper=helper)}")
    out(f"Ways back: `install.py rollback` (no polkit needed; `--force` to a release without the companion: "
        f"the waiter then finds no companion and runs pam_u2f after 2 s), `install.py uninstall --system`, "
        f"and if polkit itself fails: {EMERGENCY}")
    if dry_run:
        return
    _root_step(_applier(lay, release), ["install", "--release", str(release)], out)
    if system_check(home=home, out=out) != 0:
        raise InstallError("installed, but the check found problems (above)")


def system_uninstall(*, home: Path | None = None, trial: bool = False,
                     out: Callable[[str], None] = print) -> None:
    """Prefer the root-owned copy installed with the waiter; else the active release's. Never a
    working tree's file."""
    installed = settings.file("system-root") / SYSTEM_TARGET / "lib/system_apply.py"
    release = active_release(Layout(home or Path.home()))
    if installed.is_file():
        applier = Path("/") / SYSTEM_TARGET / "lib/system_apply.py" if settings.file("system-root") == Path("/") else installed
    elif release is not None and (release / "lib/system_apply.py").is_file():
        applier = release / "lib/system_apply.py"
    else:
        raise InstallError("no installed system_apply.py (nothing installed?); the release is gone too")
    _root_step(applier, ["trial-remove" if trial else "uninstall"], out)


def system_check(*, home: Path | None = None, out: Callable[[str], None] = print) -> int:
    """Report drift: the waiter files and directories against the active release, the helper's
    sandbox, the PAM line, the installed and the running Quickshell."""
    lay = Layout(home or Path.home())
    bad = 0
    root = settings.file("system-root")
    target = root / SYSTEM_TARGET
    release = active_release(lay)
    expected = {target / rel for rel in system_apply.FILES} | {target / "VERSION"}
    for d in (target, target / "bin", target / "lib"):
        try:
            st = d.stat()
        except OSError:
            continue
        if (st.st_uid != 0 and not settings.test_mode()) or st.st_mode & 0o022:
            out(f"FAIL {d}: not root-owned or writable by others")
            bad += 1
    if target.is_dir():
        known_dirs = {target, target / "bin", target / "lib", target / "bin/__pycache__", target / "lib/__pycache__"}
        stems = {Path(rel).stem for rel in system_apply.FILES if rel.endswith(".py")}
        for path in sorted(target.rglob("*")):
            if path.is_symlink() or not (path.is_file() or path.is_dir()):
                out(f"FAIL {path}: not installed by install.py --system")
                bad += 1
            elif path.is_dir():
                if path not in known_dirs:
                    out(f"FAIL {path}: unexpected directory")
                    bad += 1
            elif path.parent.name == "__pycache__":
                stem = path.name.split(".cpython-", 1)[0]
                if not (path.name.endswith(".pyc") and ".cpython-" in path.name and stem in stems):
                    out(f"FAIL {path}: not installed by install.py --system")
                    bad += 1
            elif path not in expected:
                out(f"FAIL {path}: not installed by install.py --system")
                bad += 1
    if (root / system_apply.TRIAL).exists():
        out(f"warn {root / system_apply.TRIAL}: the trial service is present "
            "(install.py uninstall --system --trial, or a full uninstall, removes it)")
    for rel, (src, _mode) in system_apply.FILES.items():
        path = target / rel
        try:
            st = path.stat()
            same = release is not None and path.read_bytes() == (release / src).read_bytes()
        except OSError:
            out(f"FAIL {path}: missing")
            bad += 1
            continue
        owner_ok = st.st_uid == 0 or settings.test_mode()
        writable = bool(st.st_mode & 0o022)
        if not same or not owner_ok or writable:
            out(f"FAIL {path}: {'differs from the active release' if not same else 'not root-owned or writable by others'}")
            bad += 1
        else:
            out(f"ok   {path}")
    for problem in system_checks.helper_sandbox_problems():
        out(f"FAIL {problem}")
        bad += 1
    state = pam_edit.analyse(system_checks.pam_text())
    problems = pam_edit.shape_problems(state, state.shape) if state.shape is not None else []
    if state.shape is not None and state.shape == state.planned and not problems:
        out(f"ok   /etc/pam.d/polkit-1: {pam_edit.describe(state.shape)}")
    else:
        out("FAIL /etc/pam.d/polkit-1: our line is missing or not directly above a known shape "
            f"({pam_edit.KNOWN}){': ' + '; '.join(problems) if problems else ''} (after an "
            "omarchy-remove-security-* or a new omarchy-setup-security-*: run install.py uninstall --system, "
            "then install --system)")
        bad += 1
    if state.talker_first:
        out("warn /etc/pam.d/polkit-1: a module that talks to the user, the clamshell gate or an included "
            "stack runs before our line: polkit cards never hide")
    bad += _check_apply(root, system_checks.pam_text(), out)
    if system_checks.quickshell_patched():
        out(f"ok   Quickshell {system_checks.quickshell_version()} (patched)")
        for problem in agent_problems():
            out(f"warn {problem}: polkit cards do not hide until the shell runs the patched build")
    else:
        out(f"warn Quickshell {system_checks.quickshell_version() or '?'} is not the patched build: "
            "polkit cards no longer hide while they wait")
    return 1 if bad else 0


def _check_apply(root: Path, text: str, out: Callable[[str], None]) -> int:
    """Spec v2.4, v2.6: each root helper's polkit action (present exactly while its helper has
    something to do in polkit-1) and the [polkit] settings against the file. The number of failures."""
    bad = 0
    wanted = system_apply.wanted_actions(text)
    order = pam_edit.order_of(text)
    for action in system_apply.ACTIONS:
        policy = root / system_apply.policy_path(action)
        try:
            written = policy.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            written = None
        if action not in wanted:
            if written is not None:
                out(f"warn {policy}: present, but its helper has nothing to change in polkit-1")
        elif written == system_apply.policy_text(action):
            out(f"ok   {policy} (order now: {order or 'n/a'}, PIN: {pam_edit.pin_of(text) or 'n/a'})")
        else:
            out(f"FAIL {policy}: {'missing' if written is None else 'differs'} (install.py install --system "
                "writes it; until then the polkit plugin ignores the [polkit] settings)")
            bad += 1
    setting = system_checks.auth_order_setting()
    if setting and order is not None and setting != order:
        out(f"warn [polkit] auth-order is {setting} but /etc/pam.d/polkit-1 is {order} (the polkit plugin "
            "applies it when no request is active)")
    pin, file_pin = system_checks.security_key_pin_setting(), pam_edit.pin_of(text)
    if pin == "required" and file_pin == "off":
        out("warn [polkit] security-key-pin is required but the pam_u2f line is off (the polkit plugin "
            "applies it when no request is active)")
    elif pin == "off" and file_pin == "required":
        out(f"warn [polkit] security-key-pin is off but the pam_u2f line requires the PIN: turning it off needs "
            f"an administrator: pkexec-queued {system_apply.PIN_OFF_HELPER}")
    return bad


def _parse_args(argv: list[str]) -> argparse.Namespace:
    p = argparse.ArgumentParser(prog="install.py", description=__doc__.splitlines()[0] if __doc__ else None)
    sub = p.add_subparsers(dest="cmd", required=True)
    i = sub.add_parser("install")
    i.add_argument("--allow-dirty", action="store_true")
    i.add_argument("--seat-agent-bundle", type=Path, help="explicit reviewed production bundle (optional)")
    i.add_argument("--session-env", action="store_true")
    i.add_argument("--ssh-config", action="store_true")
    i.add_argument("--compare-yk-has-cred", action="store_true")
    i.add_argument("--no-restart", action="store_true")
    i.add_argument("--system", action="store_true", help="the root PAM waiter (through pkexec-queued)")
    mode = i.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true", help="with --system: show the change, change nothing")
    mode.add_argument("--check", action="store_true", help="with --system: report drift, change nothing")
    mode.add_argument("--trial", action="store_true", help="with --system: the pamtester trial service only")
    u = sub.add_parser("uninstall")
    u.add_argument("--ssh-config", action="store_true", help="only take the Include line out")
    u.add_argument("--no-restart", action="store_true")
    u.add_argument("--system", action="store_true", help="remove our PAM line and the root files")
    u.add_argument("--trial", action="store_true", help="with --system: remove the trial service only")
    u.add_argument("--force", action="store_true", help="remove the user side even while --system is installed")
    r = sub.add_parser("rollback")
    r.add_argument("--no-restart", action="store_true")
    r.add_argument("--force", action="store_true",
                   help="roll back to a release without the polkit companion while --system is installed")
    sub.add_parser("status")
    b = sub.add_parser("build", help="stage an inactive release; never install or restart")
    b.add_argument("--allow-dirty", action="store_true")
    b.add_argument("--seat-agent-bundle", type=Path)
    b.add_argument("--privilege-bundle", type=Path,
                   help="strict inactive privilege bundle; it cannot activate routing")
    for command in (i, b):
        command.add_argument("--auth-card", type=Path, metavar="PATH",
                             help="AuthCard.qml from auth-cards for local polkit")
    args = p.parse_args(argv)
    for flag in ("dry_run", "check", "trial"):
        if getattr(args, flag, False) and not args.system:
            p.error(f"--{flag.replace('_', '-')} needs --system")
    if args.cmd == "install" and args.system and args.auth_card is not None:
        p.error("--auth-card needs a user release")
    return args


def _run_release_command(args: argparse.Namespace) -> None:
    if (REPO / "VERSION").exists():
        raise InstallError("install from a checkout: this copy is an installed release")
    version, dirty = source_version(REPO)
    if dirty and not args.allow_dirty:
        raise InstallError(f"the working tree has uncommitted changes ({version}); "
                           "commit them or pass --allow-dirty")
    auth_card = selected_auth_card(Layout(Path.home()), args.auth_card)
    if auth_card is not None:
        digest = hashlib.sha256(read_auth_card(auth_card)).hexdigest()[:12]
        version += f"-card-{digest}"
    if args.cmd == "build":
        build(version, seat_bundle=args.seat_agent_bundle,
              privilege_bundle=args.privilege_bundle, auth_card=auth_card)
    else:
        install(version, session_env=args.session_env, ssh_config=args.ssh_config,
                seat_bundle=args.seat_agent_bundle, auth_card=auth_card,
                compare=args.compare_yk_has_cred, restart=not args.no_restart)


def main(argv: list[str]) -> int:
    if argv == ["--version"]:
        print(settings.release_version())
        return 0
    args = _parse_args(argv)
    try:
        if args.cmd == "install" and args.system:
            if args.check:
                return system_check()
            if args.trial:
                system_trial()
            else:
                system_install(dry_run=args.dry_run)
        elif args.cmd == "uninstall" and args.system:
            system_uninstall(trial=args.trial)
        elif args.cmd in {"install", "build"}:
            _run_release_command(args)
        elif args.cmd == "uninstall":
            uninstall(ssh_config_only=args.ssh_config, restart=not args.no_restart and not args.ssh_config,
                      force=args.force)
        elif args.cmd == "rollback":
            rollback(restart=not args.no_restart, force=args.force)
        else:
            print(json.dumps(status(), indent=1))
    except InstallError as e:
        print(f"install.py: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
