#!/usr/bin/python3 -I
"""Install omarchy-auth-prompts for this user, as a release: nothing installed points into the repo.

  install.py install [--allow-dirty] [--session-env] [--ssh-config] [--no-restart]
  install.py install --system [--dry-run | --check | --trial]
  install.py uninstall [--ssh-config] [--no-restart]
  install.py uninstall --system [--trial]
  install.py rollback [--no-restart]
  install.py build [--allow-dirty]
  install.py status

A release is a copy of the runtime files in ~/.local/share/omarchy-auth-prompts/releases/<version>/
(`git describe --dirty --always`), byte-compiled and verified in a staging directory before it is
renamed into place. ~/.local/share/omarchy-auth-prompts/current names the active one. Launchers in
~/.local/bin are small generated scripts that run the current release's program; the shell plugins
are real copies. manifest.json records every file written (with its hash) and every file replaced
(with its backup), so `uninstall` removes only what is still as installed and puts back what was
there before; `rollback` re-activates the previous release.

Opt-in steps: --session-env (SSH_ASKPASS for the session), --ssh-config (the Include line at the
top of ~/.ssh/config, or right after remote-approval's managed block when it has one, only after a dry run of the gate against the user's own config passes;
`uninstall --ssh-config` takes it out again and changes nothing else).
The shell is restarted only when no authentication prompt is live.

`build` stages a release without activation, installed launchers, config changes or restart.
Releases no longer ship the retired privilege broker, its SSH wrapper, the old seat signer,
yk-has-cred or yk-ssh: remote approval and seat SSH logins belong to remote-approval. Activating a
newer release removes those launchers and the ntw.privilege-seat plugin from an older one.
The authentication card comes only from the sibling auth-cards repository: pass --auth-card PATH
(auth-cards/plugin/AuthCard.qml) to either command; it is packaged into both the polkit and the
ssh-askpass plugin. Later releases keep using the active release's card until a new one is supplied.
The release version always ends in -card-<digest of the card>.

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
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, cast

REPO = Path(__file__).resolve().parent
sys.path[:0] = [str(REPO), str(REPO / "lib"), str(REPO / "polkit-dialog")]

from authprompts.base import procs, settings  # noqa: E402
from authprompts.install import install_system  # noqa: E402
from authprompts.install.install_core import (  # noqa: E402
    NAME,
    PYTHON,
    InstallError,
    Layout,
    Manifest,
    active_release,
    check_safe_paths,
    exists,
    guard_home,
    load_manifest,
    new_manifest,
    save_manifest,
    sha256,
    write_atomic,
)
from authprompts.install.install_ssh_config import (  # noqa: E402
    add_include,
    config_problem,
    gate_dry_run,
    remove_include,
)
from authprompts.ssh import askpass  # noqa: E402

if TYPE_CHECKING:
    from collections.abc import Callable
LOCAL_AUTH_CARD = "polkit-dialog/AuthUi/AuthCard.qml"
LOCAL_AUTH_CARD_MARKER = "LOCAL_AUTH_CARD"

# Release contents, as globs relative to the repo. Later tasks add their files here.
RELEASE_FILES: list[str] = [
    "install.py",
    # The authprompts package, and the flat modules the root half installs (lib/, plus polkit-dialog/
    # fido_locks.py). The import-trace test in tests/test_install.py proves every file the globs match
    # is imported by an entry point.
    "authprompts/**/*.py",
    "lib/*.py",
    "polkit-dialog/fido_locks.py",
    "polkit-dialog/security-key-status.py",
    "polkit-dialog/pam-u2f-trace.py",
    "polkit-dialog/PolkitAgent.qml",
    "polkit-dialog/Companion.qml",
    "polkit-dialog/AuthSettings.qml",
    "polkit-dialog/PolkitModel.js",
    "polkit-dialog/SecurityKey.js",
    "polkit-dialog/manifest.json",
    "bin/pkexec-queued",
    "bin/auth-turn",
    "bin/omarchy-ssh-askpass",
    "bin/auth-turn-pam",
    "bin/auth-prompts-apply",
    "bin/auth-prompts-pin-off",
    "ssh/omarchy-auth-prompts.conf.in",
    "ssh-askpass/plugin/shell.qml",
    "ssh-askpass/plugin/manifest.json",
    "ssh-askpass/plugin/AskpassModel.js",
]
# The auth-cards card is copied into each plugin inside an immutable release.
SSH_AUTH_CARD = "ssh-askpass/plugin/AuthUi/AuthCard.qml"
PACKAGED_AUTH_CARDS = (LOCAL_AUTH_CARD, SSH_AUTH_CARD)
NO_AUTH_CARD_MESSAGE = (
    "no authentication card: pass --auth-card /path/to/auth-cards/plugin/AuthCard.qml "
    "(the active release has none to carry forward). On a host without an auth-cards "
    "checkout, first copy plugin/AuthCard.qml from main's auth-cards checkout to the host"
)
# ~/.local/bin/<name> -> the release program it runs.
LAUNCHERS: dict[str, str] = {
    "pkexec-queued": "bin/pkexec-queued",
    "auth-turn": "bin/auth-turn",
    "omarchy-ssh-askpass": "bin/omarchy-ssh-askpass",
    "omarchy-auth-prompts": "install.py",
}
# Launchers of the retired seat signer. A release that installs one is refused, so a rollback cannot
# bring the old signer back.
RETIRED_SEAT_LAUNCHERS = frozenset(
    {"ssh-seat-job", "ssh-seat-remote", "ssh-seat-session"}
)
# ~/.config/omarchy/plugins/<id> -> (release directory, files copied from it).
PLUGINS: dict[str, tuple[str, list[str]]] = {
    "ntw.polkit": (
        "polkit-dialog",
        [
            "PolkitAgent.qml",
            "Companion.qml",
            "AuthSettings.qml",
            "PolkitModel.js",
            "SecurityKey.js",
            "fido_locks.py",
            "security-key-status.py",
            "pam-u2f-trace.py",
            "manifest.json",
            "AuthUi/AuthCard.qml",
        ],
    ),
    "ntw.ssh-askpass": (
        "ssh-askpass/plugin",
        ["shell.qml", "manifest.json", "AskpassModel.js", "AuthUi/AuthCard.qml"],
    ),
}
_INSTALL_PATHS_JS = '// Written by install.py: the installed launchers.\nvar authTurn = "{bin}/auth-turn"\n'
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


def source_version(source: Path) -> tuple[str, bool]:
    done = subprocess.run(
        ["git", "-C", str(source), "describe", "--dirty", "--always"],
        capture_output=True,
        text=True,
        check=False,
    )
    if done.returncode != 0:
        raise InstallError(f"not a git checkout: {source}")
    version = done.stdout.strip()
    return version, version.endswith("-dirty")


@dataclass
class ReleaseSpec:
    """What a release installs, stored in it (INSTALL.json), so a rollback re-installs exactly that."""

    launchers: dict[str, str]
    plugins: dict[str, tuple[str, list[str]]]
    plugin_generated: dict[str, dict[str, str]]
    home_templates: dict[str, str]

    @classmethod
    def current(cls) -> ReleaseSpec:
        return cls(
            dict(LAUNCHERS), dict(PLUGINS), dict(PLUGIN_GENERATED), dict(HOME_TEMPLATES)
        )

    def dump(self) -> str:
        return (
            json.dumps(
                {
                    "launchers": self.launchers,
                    "plugins": self.plugins,
                    "plugin_generated": self.plugin_generated,
                    "home_templates": self.home_templates,
                },
                indent=1,
            )
            + "\n"
        )

    @classmethod
    def load(cls, release: Path) -> ReleaseSpec:
        try:
            data = cast(
                "dict[str, dict[str, object]]",
                json.loads((release / "INSTALL.json").read_text()),
            )
        except (OSError, ValueError) as e:
            raise InstallError(f"{release}: unreadable INSTALL.json") from e
        plugins = cast("dict[str, list[object]]", data["plugins"])
        return cls(
            launchers=cast("dict[str, str]", data["launchers"]),
            plugins={
                k: (cast("str", v[0]), cast("list[str]", v[1]))
                for k, v in plugins.items()
            },
            plugin_generated=cast(
                "dict[str, dict[str, str]]", data["plugin_generated"]
            ),
            home_templates=cast("dict[str, str]", data["home_templates"]),
        )


def is_python(program: Path) -> bool:
    with program.open("rb") as fh:
        return b"python3" in fh.readline()


def unique_json(pairs: list[tuple[str, object]]) -> dict[str, object]:
    data: dict[str, object] = {}
    for name, value in pairs:
        if name in data:
            raise ValueError(f"duplicate JSON field: {name}")
        data[name] = value
    return data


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
        recorded: object = json.loads(
            (release / "RELEASE.json").read_text(), object_pairs_hook=unique_json
        )
        if recorded != release_hashes(release):
            raise InstallError("release digest mismatch; refusing activation")
    except (OSError, ValueError) as exc:
        raise InstallError(f"invalid release digest manifest: {exc}") from exc


def selected_auth_card(lay: Layout, auth_card: Path | None) -> Path:
    """The explicit card, else the active release's. Only the polkit copy is carried forward: a
    release with the marker holds the auth-cards card there (its askpass copy may be older)."""
    if auth_card is not None:
        return auth_card
    release = active_release(lay)
    if release is not None and exists(release / LOCAL_AUTH_CARD_MARKER):
        verify_release_hashes(release)
        return release / LOCAL_AUTH_CARD
    raise InstallError(NO_AUTH_CARD_MESSAGE)


def read_auth_card(path: Path) -> bytes:
    if path.name != "AuthCard.qml" or path.is_symlink() or not path.is_file():
        raise InstallError(
            f"expected an auth-cards component named AuthCard.qml: {path}"
        )
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise InstallError(
            f"cannot read the auth-cards component {path}: {exc}"
        ) from exc
    if not data.strip():
        raise InstallError(f"empty auth-cards component: {path}")
    return data


@dataclass(frozen=True)
class ReleaseInputs:
    source: Path
    auth_card: Path | None = None


def _copy_release_sources(stage: Path, source: Path) -> None:
    for pattern in RELEASE_FILES:
        matches = sorted(source.glob(pattern))
        if not matches:
            raise InstallError(f"missing from the source: {pattern}")
        for src in matches:
            if "__pycache__" in src.parts or src.suffix in {".pyc", ".pyo"}:
                raise InstallError(f"refusing preexisting source cache: {src}")
            dst = stage / src.relative_to(source)
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)


def build_release(lay: Layout, version: str, inputs: ReleaseInputs) -> Path:
    """Copy, byte-compile and verify the release in a staging dir, then rename it into place."""
    lay.releases.mkdir(parents=True, exist_ok=True)
    stage = lay.releases / f".stage-{version}-{os.getpid()}"
    if exists(stage):
        shutil.rmtree(stage)
    try:
        stage.mkdir()
        (stage / ".nobackup").touch()
        _copy_release_sources(stage, inputs.source)
        card = read_auth_card(selected_auth_card(lay, inputs.auth_card))
        for packaged in PACKAGED_AUTH_CARDS:
            (stage / packaged).parent.mkdir(parents=True, exist_ok=True)
            (stage / packaged).write_bytes(card)
        (stage / LOCAL_AUTH_CARD_MARKER).touch()
        (stage / "VERSION").write_text(version + "\n")
        (stage / "INSTALL.json").write_text(ReleaseSpec.current().dump())
        done = subprocess.run(
            [PYTHON, "-I", "-m", "compileall", "-q", str(stage)],
            capture_output=True,
            text=True,
            check=False,
        )
        if done.returncode != 0:
            raise InstallError(f"byte-compile failed: {done.stdout}{done.stderr}")
        (stage / "RELEASE.json").write_text(
            json.dumps(release_hashes(stage), sort_keys=True, indent=1) + "\n"
        )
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
            cmd = [str(program), "--version"]
            done = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
                stdin=subprocess.DEVNULL,
            )
            if done.returncode != 0 or done.stdout.strip() != version:
                raise InstallError(
                    f"{name} --version failed: {done.stdout}{done.stderr}"
                )
        else:
            done = subprocess.run(
                ["bash", "-n", str(program)],
                capture_output=True,
                text=True,
                check=False,
            )
            if done.returncode != 0:
                raise InstallError(f"{name}: syntax check failed: {done.stderr}")
    for check in VERIFY:
        done = subprocess.run(
            [str(stage / check[0]), *check[1:]],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
            stdin=subprocess.DEVNULL,
        )
        if done.returncode != 0:
            raise InstallError(f"{' '.join(check)} failed: {done.stdout}{done.stderr}")


def launcher_text(lay: Layout, program: str) -> str:
    for p in (lay.current, lay.releases):
        if "'" in str(p):
            raise InstallError(f"path contains a single quote: {p}")
    return (
        "#!/bin/sh\n"
        f"# {NAME} launcher, written by install.py: runs the current release's {program}.\n"
        f"IFS= read -r v < '{lay.current}' || exit 127\n"
        f"exec '{lay.releases}/'\"$v\"'/{program}' \"$@\"\n"
    )


def _is_our_launcher(path: Path) -> bool:
    try:
        return (
            path.is_file()
            and not path.is_symlink()
            and f"# {NAME} launcher, written by install.py" in path.read_text()[:300]
        )
    except OSError, ValueError:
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
            return  # written by an earlier run that stopped before its manifest was saved
        if key in self.m["files"]:
            if (
                target.is_file()
                and not target.is_symlink()
                and sha256(target) == self.m["files"][key]
            ):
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
        save_manifest(
            self.lay, self.m
        )  # journal: the backup is recorded before anything else is written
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
            if (
                key in self.m["files"]
                and path.is_file()
                and not path.is_symlink()
                and sha256(path) == self.m["files"][key]
            ):
                continue
            if "__pycache__" in path.parts:
                continue
            saved = self._backup_path(path, "drift")
            saved.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(path, saved, follow_symlinks=False)
            what = (
                "changed by hand"
                if key in self.m["files"]
                else "not part of the plugin"
            )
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
        for f in [
            f
            for f in self.m["files"]
            if f not in wanted and str(Path(f).parent) not in wanted_dirs
        ]:
            path = Path(f)
            if exists(path):
                if (
                    path.is_file()
                    and not path.is_symlink()
                    and sha256(path) == self.m["files"][f]
                ):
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
        files: dict[str, bytes] = {
            n: (release / rel_dir / n).read_bytes() for n in names
        }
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
        if retired := sorted(RETIRED_SEAT_LAUNCHERS & spec.launchers.keys()):
            raise InstallError(
                f"release {version} installs the retired seat signer ({', '.join(retired)}); "
                "refusing to activate it"
            )
        try:
            manifest = release / "RELEASE.json"
            if manifest.exists():
                verify_release_hashes(release)
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            raise InstallError(f"invalid release digest manifest: {exc}") from exc
        if version not in self.m["releases"]:
            self.m["releases"].append(version)
        self.retire(spec)
        for name, program in spec.launchers.items():
            self.write_file(
                self.lay.bin / name, launcher_text(self.lay, program).encode(), 0o755
            )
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
        if settings.test_mode() and procs.environ_value(
            p.pid, settings.RUNTIME_VAR
        ) != str(settings.runtime_dir()):
            continue
        found.append(f"{p.comm} (pid {p.pid})")
    # A FIFO nobody has open is left over from a killed askpass, not a live prompt, unless it is
    # fresh: the askpass opens it only after its summon returns (at most IPC_TIMEOUT seconds).
    grace = askpass.IPC_TIMEOUT + 5
    if any(
        _fifo_live(f, grace)
        for f in (settings.runtime_dir() / "ssh-askpass").glob("r.*")
    ):
        found.append("an SSH askpass card")
    return found


def restart_shell(out: Callable[[str], None]) -> None:
    busy = shell_busy()
    if busy:
        out(
            f"Restart the shell later to load the plugins (live now: {', '.join(busy)})."
        )
        return
    tool = settings.tool("restart-shell")
    if tool is None:
        out("Shell restart skipped (test mode).")
        return
    subprocess.Popen(
        [tool],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    out("Restarting the shell.")


def build(
    version: str,
    *,
    home: Path | None = None,
    source: Path = REPO,
    auth_card: Path | None = None,
    out: Callable[[str], None] = print,
) -> Path:
    """Stage a release without current, installed launchers, configuration or shell changes."""
    lay = Layout(home or Path.home())
    guard_home(lay.home)
    check_safe_paths(lay)
    if not _VERSION_OK.fullmatch(version):
        raise InstallError(f"bad version {version!r}")
    if lay.current.exists() and lay.current.read_text().strip() == version:
        raise InstallError("cannot rebuild the active release; choose a new version")
    out(f"Building inactive release {version} in {lay.releases}")
    inputs = ReleaseInputs(source, auth_card=auth_card)
    release = build_release(lay, version, inputs)
    out(f"Inactive release: {release}")
    return release


def install(
    version: str,
    *,
    home: Path | None = None,
    source: Path = REPO,
    auth_card: Path | None = None,
    session_env: bool = False,
    ssh_config: bool = False,
    restart: bool = False,
    out: Callable[[str], None] = print,
) -> None:
    lay = Layout(home or Path.home())
    guard_home(lay.home)
    check_safe_paths(lay)
    if not _VERSION_OK.match(version):
        raise InstallError(f"bad version {version!r}")
    install_system.refuse_while_auth_turn_runs()
    inst = Installer(lay, load_manifest(lay) or new_manifest(), out)
    inst.note_new_dirs(
        [
            lay.releases,
            lay.bin,
            lay.plugins,
            *(lay.home / t for t in HOME_TEMPLATES),
            *([(lay.home / ENV_FILE).parent] if session_env else []),
        ]
    )
    out(f"Building release {version} in {lay.releases}")
    build_release(lay, version, ReleaseInputs(source, auth_card=auth_card))
    inst.activate(version)
    out(f"Active release: {version}")
    if session_env:
        inst.session_env()
    if restart:
        restart_shell(out)
    if ssh_config:
        if not gate_dry_run(lay, out):
            raise InstallError(
                "--ssh-config refused: the dry run failed; ~/.ssh/config is unchanged"
            )
        add_include(lay, inst.m, inst.backup_dir, out)


def rollback(
    *,
    home: Path | None = None,
    restart: bool = False,
    force: bool = False,
    out: Callable[[str], None] = print,
) -> None:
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
    if install_system.system_half_installed() and not install_system.has_companion(
        lay.releases / previous
    ):
        if not force:
            raise InstallError(
                f"rollback to {previous} refused: it has no polkit companion and "
                f"{install_system.system_half_text()}\n  or pass --force to roll back anyway"
            )
        out(
            f"warning: rolling back to {previous}, which has no polkit companion; {install_system.system_half_text()}"
        )
    Installer(lay, m, out).activate(previous)
    out(f"Active release: {previous} (was {m['releases'][i]})")
    if restart:
        restart_shell(out)


def _remove_empty_dirs(top: Path) -> None:
    if not top.is_dir() or top.is_symlink():
        return
    for d in sorted(
        (p for p in top.rglob("*") if p.is_dir() and not p.is_symlink()), reverse=True
    ):
        with contextlib.suppress(OSError):
            d.rmdir()
    with contextlib.suppress(OSError):
        top.rmdir()


def uninstall(
    *,
    home: Path | None = None,
    ssh_config_only: bool = False,
    restart: bool = False,
    force: bool = False,
    out: Callable[[str], None] = print,
) -> list[str]:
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
    if not ssh_config_only and install_system.system_half_installed():
        if not force:
            raise InstallError(
                f"uninstall refused: {install_system.system_half_text()}\n  or pass --force to remove "
                "the user side anyway"
            )
        out(
            f"warning: removing the user side only; {install_system.system_half_text()}"
        )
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
    for d in sorted(
        m.get("created_dirs", []), key=lambda s: s.count("/"), reverse=True
    ):
        with contextlib.suppress(OSError):
            Path(d).rmdir()
    out(
        "Uninstalled."
        if not kept
        else f"Uninstalled; kept {len(kept)} changed path(s)."
    )
    if restart:
        restart_shell(out)
    return kept


def _ssh_config_problem(lay: Layout, path: Path) -> str | None:
    """What keeps the Include from working next to remote-approval's block (seat logins would wait on themselves)."""
    try:
        return config_problem(path.read_bytes(), lay, path)
    except OSError:
        return None


def status(*, home: Path | None = None) -> dict[str, object]:
    lay = Layout(home or Path.home())
    m = load_manifest(lay)
    if m is None:
        return {"installed": False}
    drift = [
        f
        for f, digest in m["files"].items()
        if not exists(Path(f))
        or Path(f).is_symlink()
        or not Path(f).is_file()
        or sha256(Path(f)) != digest
    ]
    rec = m.get("ssh_config")
    return {
        "installed": True,
        "current": m["current"],
        "releases": m["releases"],
        "drift": drift,
        "backups": m["backups"],
        "session_env": m["session_env"],
        "ssh_config": rec["path"] if rec else None,
        "ssh_config_problem": _ssh_config_problem(
            lay, Path(rec["path"]) if rec else lay.home / ".ssh/config"
        ),
    }


def _parse_args(argv: list[str]) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        prog="install.py", description=__doc__.splitlines()[0] if __doc__ else None
    )
    sub = p.add_subparsers(dest="cmd", required=True)
    i = sub.add_parser("install")
    i.add_argument("--allow-dirty", action="store_true")
    i.add_argument("--session-env", action="store_true")
    i.add_argument("--ssh-config", action="store_true")
    i.add_argument("--no-restart", action="store_true")
    i.add_argument(
        "--system",
        action="store_true",
        help="the root PAM waiter (through pkexec-queued)",
    )
    mode = i.add_mutually_exclusive_group()
    mode.add_argument(
        "--dry-run",
        action="store_true",
        help="with --system: show the change, change nothing",
    )
    mode.add_argument(
        "--check",
        action="store_true",
        help="with --system: report drift, change nothing",
    )
    mode.add_argument(
        "--trial",
        action="store_true",
        help="with --system: the pamtester trial service only",
    )
    u = sub.add_parser("uninstall")
    u.add_argument(
        "--ssh-config", action="store_true", help="only take the Include line out"
    )
    u.add_argument("--no-restart", action="store_true")
    u.add_argument(
        "--system", action="store_true", help="remove our PAM line and the root files"
    )
    u.add_argument(
        "--trial",
        action="store_true",
        help="with --system: remove the trial service only",
    )
    u.add_argument(
        "--force",
        action="store_true",
        help="remove the user side even while --system is installed",
    )
    r = sub.add_parser("rollback")
    r.add_argument("--no-restart", action="store_true")
    r.add_argument(
        "--force",
        action="store_true",
        help="roll back to a release without the polkit companion while --system is installed",
    )
    sub.add_parser("status")
    b = sub.add_parser(
        "build", help="stage an inactive release; never install or restart"
    )
    b.add_argument("--allow-dirty", action="store_true")
    for command in (i, b):
        command.add_argument(
            "--auth-card",
            type=Path,
            metavar="PATH",
            help="auth-cards/plugin/AuthCard.qml (default: the active release's card)",
        )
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
        raise InstallError(
            f"the working tree has uncommitted changes ({version}); "
            "commit them or pass --allow-dirty"
        )
    auth_card = selected_auth_card(Layout(Path.home()), args.auth_card)
    digest = hashlib.sha256(read_auth_card(auth_card)).hexdigest()[:12]
    version += f"-card-{digest}"
    if args.cmd == "build":
        build(version, auth_card=auth_card)
    else:
        install(
            version,
            session_env=args.session_env,
            ssh_config=args.ssh_config,
            auth_card=auth_card,
            restart=not args.no_restart,
        )


def main(argv: list[str]) -> int:
    if argv == ["--version"]:
        print(settings.release_version())
        return 0
    args = _parse_args(argv)
    try:
        if args.cmd == "install" and args.system:
            if args.check:
                return install_system.system_check()
            if args.trial:
                install_system.system_trial()
            else:
                install_system.system_install(dry_run=args.dry_run)
        elif args.cmd == "uninstall" and args.system:
            install_system.system_uninstall(trial=args.trial)
        elif args.cmd in {"install", "build"}:
            _run_release_command(args)
        elif args.cmd == "uninstall":
            uninstall(
                ssh_config_only=args.ssh_config,
                restart=not args.no_restart and not args.ssh_config,
                force=args.force,
            )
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
