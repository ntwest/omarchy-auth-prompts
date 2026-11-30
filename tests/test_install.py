"""install.py in a temp HOME: install, re-install, upgrade, rollback, uninstall, drift, guards."""

from __future__ import annotations

import hashlib
import json
import os
import pwd
import shutil
import subprocess
import time
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

import install

if TYPE_CHECKING:
    from collections.abc import Callable


class Out:
    def __init__(self) -> None:
        self.lines: list[str] = []

    def __call__(self, line: str) -> None:
        self.lines.append(line)


@pytest.fixture
def home(tmp_path: Path) -> Path:
    h = tmp_path / "home"
    assert h != Path(pwd.getpwuid(os.getuid()).pw_dir)
    assert os.environ["HOME"] == str(h)
    return h


def snapshot(root: Path) -> dict[str, str]:
    """Every path under root: a symlink's target, a file's bytes, or "dir"."""
    found: dict[str, str] = {}
    for p in sorted(root.rglob("*")):
        rel = str(p.relative_to(root))
        if p.is_symlink():
            found[rel] = f"-> {p.readlink()}"
        elif p.is_dir():
            found[rel] = "dir"
        else:
            found[rel] = p.read_bytes().decode(errors="replace")
    return found


def pre_existing(home: Path, tmp_path: Path) -> None:
    """What a machine has before the first install: dev links, a copied plugin, a bash script."""
    dev = tmp_path / "dev-checkout"
    (dev / "plugin").mkdir(parents=True)
    (dev / "plugin/shell.qml").write_text("// dev\n")
    bindir = home / ".local/bin"
    bindir.mkdir(parents=True)
    for name in install.LAUNCHERS:
        (bindir / name).symlink_to(dev / name)
    (bindir / "yk-has-cred").unlink(missing_ok=True)
    (bindir / "yk-has-cred").write_text("#!/usr/bin/env bash\n# the old bash yk-has-cred\n")
    (bindir / "yk-has-cred").chmod(0o755)
    (bindir / "unrelated").write_text("not ours\n")
    plugins = home / ".config/omarchy/plugins"
    (plugins / "ntw.polkit").mkdir(parents=True)
    (plugins / "ntw.polkit/PolkitAgent.qml").write_text("// an older copy\n")
    (plugins / "ntw.ssh-askpass").symlink_to(dev / "plugin")
    (plugins / "someone.else").mkdir()


def test_install_builds_a_release_launchers_and_plugin_copies(home: Path) -> None:
    out = Out()
    install.install("t1", home=home, out=out)
    lay = install.Layout(home)
    assert (lay.current).read_text() == "t1\n"
    release = lay.releases / "t1"
    assert (release / "VERSION").read_text() == "t1\n"
    assert (release / "lib/__pycache__").is_dir()            # byte-compiled
    for name, program in install.LAUNCHERS.items():
        launcher = lay.bin / name
        assert os.access(launcher, os.X_OK)
        assert f"/{program}'" in launcher.read_text()
        assert str(install.REPO) not in launcher.read_text()
    for plugin, (_, names) in install.PLUGINS.items():
        d = lay.plugins / plugin
        assert d.is_dir()
        assert not d.is_symlink()
        assert sorted(str(p.relative_to(d)) for p in d.rglob("*") if p.is_file()) == sorted(
            [*names, *install.PLUGIN_GENERATED.get(plugin, {})]
        )
    m = install.load_manifest(lay)
    assert m is not None
    assert m["current"] == "t1"
    assert m["backups"] == {}
    assert not list(lay.releases.glob(".stage-*"))


def test_ssh_entry_launchers_restore_a_preexisting_user_ssh(home: Path) -> None:
    assert install.LAUNCHERS["ssh"] == "bin/privilege-ssh"
    assert install.LAUNCHERS["privilege-ssh-entry"] == "bin/privilege-ssh-entry"
    lay = install.Layout(home)
    lay.bin.mkdir(parents=True)
    prior = b"#!/bin/sh\n# existing user SSH command\nexec /usr/bin/ssh \"$@\"\n"
    (lay.bin / "ssh").write_bytes(prior)
    (lay.bin / "ssh").chmod(0o700)

    install.install("ssh-entry", home=home, out=Out())
    release = lay.releases / "ssh-entry"
    install.verify_release_hashes(release)
    assert (release / "bin/privilege-ssh").is_file()
    assert (release / "bin/privilege-ssh-entry").is_file()
    assert "bin/privilege-ssh" in (lay.bin / "ssh").read_text()
    assert "bin/privilege-ssh-entry" in (lay.bin / "privilege-ssh-entry").read_text()

    assert install.uninstall(home=home, out=Out()) == []
    assert (lay.bin / "ssh").read_bytes() == prior
    assert (lay.bin / "ssh").stat().st_mode & 0o777 == 0o700


def test_shared_auth_card_is_copied_to_each_release_and_installed_plugin(home: Path,
                                                                          monkeypatch: pytest.MonkeyPatch) -> None:
    """A later shared-card install must not alter a release built before the card inventory."""
    shared_paths = (
        "auth-ui/AuthCard.qml",
        "polkit-dialog/AuthUi/AuthCard.qml",
        "ssh-askpass/plugin/AuthUi/AuthCard.qml",
        "ssh-askpass/privilege-plugin/AuthUi/AuthCard.qml",
    )
    with monkeypatch.context() as old_release:
        old_release.setattr(install, "RELEASE_FILES", [
            path for path in install.RELEASE_FILES if path != "auth-ui/AuthCard.qml"
        ])
        old_release.setattr(install, "PRIVILEGE_PLUGIN_SHARED", {
            destination: origin for destination, origin in install.PRIVILEGE_PLUGIN_SHARED.items()
            if "AuthUi/" not in destination
        })
        old_release.setattr(install, "PLUGINS", {
            plugin: (directory, [name for name in names if name != "AuthUi/AuthCard.qml"])
            for plugin, (directory, names) in install.PLUGINS.items()
        })
        old = install.build("old", home=home, out=Out())
    old_manifest = (old / "RELEASE.json").read_bytes()
    assert all(not (old / path).exists() for path in shared_paths)

    install.install("current", home=home, out=Out())
    lay = install.Layout(home)
    current = lay.releases / "current"
    canonical = (current / "auth-ui/AuthCard.qml").read_bytes()
    assert canonical
    for path in shared_paths:
        copied = current / path
        assert copied.is_file()
        assert not copied.is_symlink()
        assert copied.read_bytes() == canonical
    for plugin in install.PLUGINS:
        copied = lay.plugins / plugin / "AuthUi/AuthCard.qml"
        assert copied.is_file()
        assert not copied.is_symlink()
        assert copied.read_bytes() == canonical
    assert (old / "RELEASE.json").read_bytes() == old_manifest
    assert all(not (old / path).exists() for path in shared_paths)


def test_local_cards_build_without_the_legacy_seat_plugin(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delitem(install.PLUGINS, "ntw.privilege-seat")
    release = install.build("local-cards", home=home, out=Out())
    expected = (release / "auth-ui/AuthCard.qml").read_bytes()
    for plugin in ("ntw.polkit", "ntw.ssh-askpass"):
        directory, _names = install.PLUGINS[plugin]
        assert (release / directory / "AuthUi/AuthCard.qml").read_bytes() == expected
    assert not (release / "ssh-askpass/privilege-plugin/AuthUi/AuthCard.qml").exists()


def test_launcher_runs_the_current_release(home: Path) -> None:
    install.install("t1", home=home, out=Out())
    lay = install.Layout(home)
    name, program = next(iter(install.LAUNCHERS.items()))
    fake = lay.releases / "t1" / program
    fake.write_text('#!/bin/sh\necho "t1 $*"\n')       # a harmless stand-in for the real program
    done = subprocess.run([str(lay.bin / name), "a b", "c"], capture_output=True, text=True, check=True)
    assert done.stdout == "t1 a b c\n"


def test_local_polkit_can_use_the_auth_cards_component(home: Path, tmp_path: Path) -> None:
    card = tmp_path / "AuthCard.qml"
    card.write_bytes((install.REPO / "auth-ui/AuthCard.qml").read_bytes() + b"\n// shared source\n")
    install.install("before", home=home, out=Out())
    install.install("shared", home=home, auth_card=card, out=Out())

    lay = install.Layout(home)
    installed = lay.plugins / "ntw.polkit/AuthUi/AuthCard.qml"
    staged = lay.releases / "shared/polkit-dialog/AuthUi/AuthCard.qml"
    assert installed.read_bytes() == staged.read_bytes() == card.read_bytes()
    assert (lay.plugins / "ntw.ssh-askpass/AuthUi/AuthCard.qml").read_bytes() != card.read_bytes()
    card.unlink()
    install.verify_release_hashes(lay.releases / "shared")
    install.install("next", home=home, out=Out())
    assert installed.read_bytes() == staged.read_bytes()
    install.rollback(home=home, out=Out())
    assert installed.read_bytes() == staged.read_bytes()
    install.rollback(home=home, out=Out())
    assert installed.read_bytes() == (install.REPO / "auth-ui/AuthCard.qml").read_bytes()


def test_local_polkit_rejects_a_missing_auth_card_before_activation(home: Path, tmp_path: Path) -> None:
    install.install("before", home=home, out=Out())
    with pytest.raises(install.InstallError, match="auth-cards component"):
        install.install("missing", home=home, auth_card=tmp_path / "AuthCard.qml", out=Out())
    assert install.Layout(home).current.read_text() == "before\n"


def test_local_polkit_does_not_carry_a_modified_release_card_forward(home: Path, tmp_path: Path) -> None:
    card = tmp_path / "AuthCard.qml"
    card.write_bytes((install.REPO / "auth-ui/AuthCard.qml").read_bytes())
    install.install("shared", home=home, auth_card=card, out=Out())
    release = install.Layout(home).releases / "shared"
    (release / install.LOCAL_AUTH_CARD).write_text("// changed after installation\n")
    with pytest.raises(install.InstallError, match="release digest mismatch"):
        install.build("next", home=home, out=Out())


def test_installed_privilege_seat_launcher_reports_its_staged_version(home: Path) -> None:
    install.install("t1", home=home, out=Out())
    launcher = install.Layout(home).bin / "privilege-seat"
    done = subprocess.run([str(launcher), "--version"], capture_output=True, text=True,
                          timeout=10, check=False)
    assert done.returncode == 0, done.stderr
    assert done.stdout == "t1\n"
    assert done.stderr == ""


def python_source(tmp_path: Path, printed: str | None) -> Path:
    """A one-program source tree whose Python launcher prints VERSION (or `printed`)."""
    src = tmp_path / "src"
    (src / "tools").mkdir(parents=True)
    body = (f"print({printed!r})" if printed else
            "import os\nprint(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "
            "'..', 'VERSION')).read().strip())")
    (src / "tools/prog").write_text(f"#!/usr/bin/python3 -I\n{body}\n")
    (src / "tools/prog").chmod(0o755)
    return src


def test_python_launchers_print_the_release_version(home: Path, tmp_path: Path,
                                                    monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(install, "RELEASE_FILES", ["tools/prog"])
    monkeypatch.setattr(install, "LAUNCHERS", {"prog": "tools/prog"})
    monkeypatch.setattr(install, "PLUGINS", {})
    monkeypatch.setattr(install, "VERIFY", [])
    monkeypatch.setattr(install, "HOME_TEMPLATES", {})
    install.install("t1", home=home, source=python_source(tmp_path, None), out=Out())
    lay = install.Layout(home)
    assert install.is_python(lay.releases / "t1/tools/prog")
    done = subprocess.run([str(lay.bin / "prog"), "--version"], capture_output=True, text=True, check=True)
    assert done.stdout == "t1\n"


def test_a_python_launcher_with_the_wrong_version_fails_verify(home: Path, tmp_path: Path,
                                                              monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(install, "RELEASE_FILES", ["tools/prog"])
    monkeypatch.setattr(install, "LAUNCHERS", {"prog": "tools/prog"})
    monkeypatch.setattr(install, "PLUGINS", {})
    monkeypatch.setattr(install, "VERIFY", [])
    monkeypatch.setattr(install, "HOME_TEMPLATES", {})
    with pytest.raises(install.InstallError):
        install.install("t1", home=home, source=python_source(tmp_path, "other"), out=Out())
    assert not install.Layout(home).bin.exists()


def test_reinstall_is_idempotent(home: Path) -> None:
    install.install("t1", home=home, out=Out())
    lay = install.Layout(home)
    first = install.load_manifest(lay)
    out = Out()
    install.install("t1", home=home, out=out)
    assert install.load_manifest(lay) == first
    assert not any("backed up" in line for line in out.lines)
    assert not (lay.share / "backups").exists()


def test_upgrade_then_rollback(home: Path) -> None:
    install.install("t1", home=home, out=Out())
    install.install("t2", home=home, out=Out())
    lay = install.Layout(home)
    assert lay.current.read_text() == "t2\n"
    assert sorted(p.name for p in lay.releases.iterdir()) == ["t1", "t2"]
    marker = lay.releases / "t1/polkit-dialog/PolkitAgent.qml"
    marker.write_text(marker.read_text() + "// t1 marker\n")
    # The fixture deliberately authors a different intact prior release.
    (lay.releases / "t1/RELEASE.json").write_text(json.dumps(install.release_hashes(lay.releases / "t1")))
    install.rollback(home=home, out=Out())
    assert lay.current.read_text() == "t1\n"
    assert (lay.plugins / "ntw.polkit/PolkitAgent.qml").read_text().endswith("// t1 marker\n")
    assert install.status(home=home)["drift"] == []
    with pytest.raises(install.InstallError):
        install.rollback(home=home, out=Out())


def test_rollback_installs_what_the_older_release_had(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    install.install("t1", home=home, out=Out())
    monkeypatch.setattr(install, "RELEASE_FILES", [*install.RELEASE_FILES, "polkit-dialog/test-model.js"])
    plugins = dict(install.PLUGINS)
    plugins["ntw.polkit"] = (plugins["ntw.polkit"][0], [*plugins["ntw.polkit"][1], "test-model.js"])
    monkeypatch.setattr(install, "PLUGINS", plugins)
    install.install("t2", home=home, out=Out())
    polkit = install.Layout(home).plugins / "ntw.polkit"
    assert (polkit / "test-model.js").exists()
    install.rollback(home=home, out=Out())
    assert not (polkit / "test-model.js").exists()
    assert install.status(home=home)["drift"] == []


def test_rollback_removes_a_launcher_only_the_newer_release_had(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bindir = home / ".local/bin"
    bindir.mkdir(parents=True)
    (bindir / "newtool").write_text("#!/bin/sh\n# the user's newtool\n")
    install.install("t1", home=home, out=Out())
    monkeypatch.setattr(install, "LAUNCHERS", {**install.LAUNCHERS, "newtool": "bin/pkexec-queued"})
    install.install("t2", home=home, out=Out())
    assert "omarchy-auth-prompts launcher" in (bindir / "newtool").read_text()
    install.rollback(home=home, out=Out())
    assert (bindir / "newtool").read_text() == "#!/bin/sh\n# the user's newtool\n"
    assert install.status(home=home)["drift"] == []
    install.uninstall(home=home, out=Out())
    assert (bindir / "newtool").read_text() == "#!/bin/sh\n# the user's newtool\n"


def test_upgrade_keeps_files_added_to_a_plugin_dir(home: Path) -> None:
    install.install("t1", home=home, out=Out())
    lay = install.Layout(home)
    polkit = lay.plugins / "ntw.polkit"
    (polkit / "notes.txt").write_text("mine\n")
    (polkit / "sub").mkdir()
    (polkit / "sub/deep.txt").write_text("deeper\n")
    out = Out()
    install.install("t2", home=home, out=out)
    saved = {p.name: p.read_text() for p in (lay.share / "backups").rglob("*.txt")}
    assert saved == {"notes.txt": "mine\n", "deep.txt": "deeper\n"}
    assert sum("not part of the plugin" in line for line in out.lines) == 2
    assert not (polkit / "notes.txt").exists()


def test_a_failed_install_keeps_the_users_file_and_uninstall_restores_it(
        home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bindir = home / ".local/bin"
    bindir.mkdir(parents=True)
    original = "#!/bin/bash\n# the user's own yk-ssh\n"
    (bindir / "yk-ssh").write_text(original)

    def boom(self: object, *args: object) -> None:
        raise OSError("disk full")

    with monkeypatch.context() as mp:
        mp.setattr(install.Installer, "install_plugin", boom)
        with pytest.raises(OSError, match="disk full"):
            install.install("t1", home=home, out=Out())
    lay = install.Layout(home)
    assert not lay.current.exists()
    assert install.load_manifest(lay) is not None       # a failed first install can still be undone
    install.install("t1", home=home, out=Out())
    install.uninstall(home=home, out=Out())
    assert (bindir / "yk-ssh").read_text() == original


def test_a_failed_first_install_can_be_uninstalled(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bindir = home / ".local/bin"
    bindir.mkdir(parents=True)
    (bindir / "yk-ssh").write_text("mine\n")

    def boom(self: object, *args: object) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(install.Installer, "install_plugin", boom)
    with pytest.raises(OSError, match="disk full"):
        install.install("t1", home=home, out=Out())
    out = Out()
    install.uninstall(home=home, out=out)
    assert "Nothing installed." not in out.lines
    assert (bindir / "yk-ssh").read_text() == "mine\n"
    assert not (home / ".local/share/omarchy-auth-prompts").exists()


def test_uninstall_restores_everything(home: Path, tmp_path: Path) -> None:
    pre_existing(home, tmp_path)
    before = snapshot(home)
    out = Out()
    install.install("t1", home=home, out=out, session_env=True)
    install.install("t2", home=home, out=Out())
    lay = install.Layout(home)
    assert (lay.plugins / "ntw.ssh-askpass").is_dir()
    assert not (lay.plugins / "ntw.ssh-askpass").is_symlink()
    assert (home / install.ENV_FILE).exists()
    assert sum("backed up" in line for line in out.lines) == len(install.LAUNCHERS) + 2
    assert install.uninstall(home=home, out=Out()) == []
    assert snapshot(home) == before


def test_uninstall_restores_a_pre_existing_env_file(home: Path) -> None:
    env = home / install.ENV_FILE
    env.parent.mkdir(parents=True)
    env.write_text("export SSH_ASKPASS=/old\n")
    install.install("t1", home=home, out=Out(), session_env=True)
    assert "omarchy-ssh-askpass" in env.read_text()
    install.uninstall(home=home, out=Out())
    assert env.read_text() == "export SSH_ASKPASS=/old\n"


def test_hand_edited_files_are_kept_and_reported(home: Path, tmp_path: Path) -> None:
    pre_existing(home, tmp_path)
    install.install("t1", home=home, out=Out())
    lay = install.Layout(home)
    name = next(iter(install.LAUNCHERS))
    edited = lay.bin / name
    edited.write_text("#!/bin/sh\n# my edit\n")
    extra = lay.plugins / "ntw.polkit/notes.txt"
    extra.write_text("mine\n")
    assert install.status(home=home)["drift"] == [str(edited)]
    out = Out()
    kept = install.uninstall(home=home, out=out)
    assert kept == [str(edited), str(lay.plugins / "ntw.polkit")]
    assert edited.read_text() == "#!/bin/sh\n# my edit\n"
    assert extra.read_text() == "mine\n"
    assert any(f"{edited} exists; its backup stays" in line for line in out.lines)


def test_reinstall_keeps_a_copy_of_a_hand_edited_file(home: Path) -> None:
    install.install("t1", home=home, out=Out())
    lay = install.Layout(home)
    name = next(iter(install.LAUNCHERS))
    (lay.bin / name).write_text("#!/bin/sh\n# my edit\n")
    out = Out()
    install.install("t1", home=home, out=out)
    assert install.status(home=home)["drift"] == []
    [saved] = (lay.share / "backups").rglob(name)
    assert saved.read_text() == "#!/bin/sh\n# my edit\n"
    assert any("changed by hand" in line for line in out.lines)


def test_failed_verify_leaves_nothing_behind(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(install, "VERIFY", [["/bin/false"]])
    monkeypatch.setattr(install, "RELEASE_FILES", [*install.RELEASE_FILES])

    def fails(stage: Path, version: str) -> None:
        raise install.InstallError(f"verify {version} in {stage.name}")

    monkeypatch.setattr(install, "verify", fails)
    with pytest.raises(install.InstallError):
        install.install("t1", home=home, out=Out())
    lay = install.Layout(home)
    assert list(lay.releases.iterdir()) == []
    assert not lay.current.exists()
    assert not lay.bin.exists()


def test_guard_refuses_the_real_home_in_test_mode() -> None:
    real = Path(pwd.getpwuid(os.getuid()).pw_dir)
    with pytest.raises(install.InstallError):
        install.guard_home(real)                    # checks only; touches nothing


def test_cli_refuses_a_dirty_tree(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    def dirty(source: Path) -> tuple[str, bool]:
        return "abc1234-dirty", True

    calls: list[str] = []

    def record(version: str, **kwargs: object) -> None:
        calls.append(version)

    monkeypatch.setattr(install, "source_version", dirty)
    monkeypatch.setattr(install, "install", record)
    assert install.main(["install"]) == 1
    assert "uncommitted changes" in capsys.readouterr().err
    assert install.main(["install", "--allow-dirty"]) == 0
    assert calls == ["abc1234-dirty"]


def test_cli_status_and_uninstall(home: Path, capsys: pytest.CaptureFixture[str]) -> None:
    run: Callable[[list[str]], int] = install.main
    assert run(["status"]) == 0
    assert '"installed": false' in capsys.readouterr().out
    install.install("t1", home=home, out=Out())
    assert run(["status"]) == 0
    assert '"current": "t1"' in capsys.readouterr().out
    assert run(["uninstall"]) == 0
    assert not (home / ".local/share/omarchy-auth-prompts").exists()


def test_ssh_conf_runs_the_installed_gate(home: Path, tmp_path: Path) -> None:
    install.install("t1", home=home, out=Out())
    conf = home / ".ssh/omarchy-auth-prompts.conf"
    text = conf.read_text()
    assert f"'{home}/.local/bin/auth-turn'" in text
    assert "@BIN@" not in text
    assert oct(conf.stat().st_mode & 0o777) == "0o600"
    assert oct((home / ".ssh").stat().st_mode & 0o777) == "0o700"
    cfg = tmp_path / "ssh_config"
    cfg.write_text(f"Include {conf}\nHost lab\n  HostName 127.0.0.9\n  User root\n")
    done = subprocess.run(["/usr/bin/ssh", "-F", str(cfg), "-G", "lab"], capture_output=True,
                          text=True, timeout=30, check=False, stdin=subprocess.DEVNULL)
    assert done.returncode == 0, done.stderr
    assert "hostname 127.0.0.9" in done.stdout.splitlines()


def test_askpass_plugin_calls_the_installed_auth_turn(home: Path) -> None:
    install.install("t1", home=home, out=Out())
    paths = home / ".config/omarchy/plugins/ntw.ssh-askpass/InstallPaths.js"
    assert paths.read_text() == f'// Written by install.py: the installed launchers.\nvar authTurn = "{home}/.local/bin/auth-turn"\n'
    shell_qml = (home / ".config/omarchy/plugins/ntw.ssh-askpass/shell.qml").read_text()
    assert 'import "InstallPaths.js" as InstallPaths' in shell_qml


def test_polkit_plugin_starts_the_installed_companion(home: Path) -> None:
    install.install("t1", home=home, out=Out())
    paths = home / ".config/omarchy/plugins/ntw.polkit/InstallPaths.js"
    assert paths.read_text() == f'// Written by install.py: the installed launchers.\nvar authTurn = "{home}/.local/bin/auth-turn"\n'
    qml = (home / ".config/omarchy/plugins/ntw.polkit/PolkitAgent.qml").read_text()
    assert 'import "InstallPaths.js" as InstallPaths' in qml
    assert '[InstallPaths.authTurn, "polkit-session"]' in qml



USER_CONFIG = "Host lab jump\n  HostName 127.0.0.9\n  User root\n\nHost *.example\n  User nobody\n"


def test_ssh_config_dry_run_then_include(home: Path) -> None:
    cfg = home / ".ssh/config"
    cfg.parent.mkdir(mode=0o700)
    cfg.write_text(USER_CONFIG)
    cfg.chmod(0o640)
    out = Out()
    install.install("t1", home=home, out=out, ssh_config=True)
    lines = cfg.read_text().splitlines()
    assert lines[:2] == [install.INCLUDE_COMMENT, f"Include {home}/.ssh/omarchy-auth-prompts.conf"]
    assert cfg.read_text().endswith(USER_CONFIG)
    assert oct(cfg.stat().st_mode & 0o777) == "0o640"
    assert any("dry run: lab: label root@127.0.0.9, settings unchanged" in line for line in out.lines)
    assert any("dry run: jump:" in line for line in out.lines)
    assert install.status(home=home)["ssh_config"] == str(cfg)
    install.install("t1", home=home, out=Out(), ssh_config=True)      # idempotent
    assert cfg.read_text().count("Include ") == 1
    install.uninstall(home=home, ssh_config_only=True, out=Out())
    assert cfg.read_text() == USER_CONFIG
    assert oct(cfg.stat().st_mode & 0o777) == "0o640"
    assert (home / ".local/bin/auth-turn").exists()                    # nothing else removed


def test_ssh_config_follows_a_symlink(home: Path, tmp_path: Path) -> None:
    real = tmp_path / "dotfiles/ssh_config"
    real.parent.mkdir()
    real.write_text(USER_CONFIG)
    link = home / ".ssh/config"
    link.parent.mkdir(mode=0o700)
    link.symlink_to(real)
    install.install("t1", home=home, out=Out(), ssh_config=True)
    assert link.is_symlink()
    assert real.read_text().startswith(install.INCLUDE_COMMENT)
    install.uninstall(home=home, out=Out())
    assert link.is_symlink()
    assert real.read_text() == USER_CONFIG


def test_ssh_config_refused_when_the_dry_run_fails(home: Path) -> None:
    cfg = home / ".ssh/config"
    cfg.parent.mkdir(mode=0o700)
    cfg.write_text("Host lab\n  NoSuchOption yes\n")
    out = Out()
    with pytest.raises(install.InstallError, match="refused"):
        install.install("t1", home=home, out=out, ssh_config=True)
    assert cfg.read_text() == "Host lab\n  NoSuchOption yes\n"
    assert any("ssh -G failed with the Include" in line for line in out.lines)
    assert "ssh_config" not in (install.load_manifest(install.Layout(home)) or {})


def test_removing_the_include_keeps_later_edits(home: Path) -> None:
    cfg = home / ".ssh/config"
    cfg.parent.mkdir(mode=0o700)
    cfg.write_text(USER_CONFIG)
    install.install("t1", home=home, out=Out(), ssh_config=True)
    cfg.write_text(cfg.read_text() + "Host added\n  User me\n")
    install.uninstall(home=home, out=Out())
    assert cfg.read_text() == "\n" + USER_CONFIG + "Host added\n  User me\n"


def test_include_into_a_new_config_file(home: Path) -> None:
    install.install("t1", home=home, out=Out(), ssh_config=True)
    cfg = home / ".ssh/config"
    assert oct(cfg.stat().st_mode & 0o777) == "0o600"
    install.uninstall(home=home, out=Out())
    assert not cfg.exists()


def test_compare_yk_has_cred_before_activation(home: Path) -> None:
    bindir = home / ".local/bin"
    bindir.mkdir(parents=True)
    old = bindir / "yk-has-cred"
    old.write_text('#!/bin/sh\ncase $1 in *yk2) exit 0 ;; esac\nexit 1\n')
    old.chmod(0o755)
    amap = home / ".ssh/yubikey-aaguids"
    amap.parent.mkdir(mode=0o700)
    amap.write_text("# map\nff4dac45ede84ec2acedcf66103f4335 ~/.ssh/id_ed25519_sk_yk1\n"
                    "d7781e5de35346aaafe23ca49f13332a ~/.ssh/id_ed25519_sk_yk2\n")
    questions: list[str] = []

    def no(question: str) -> bool:
        questions.append(question)
        return False

    out = Out()
    with pytest.raises(install.InstallError, match="not activated"):
        install.install("t1", home=home, out=out, compare=True, ask=no)
    assert questions == ["Activate release t1?"]
    assert not install.Layout(home).current.exists()
    assert old.read_text().startswith("#!/bin/sh\ncase")                  # untouched
    rows = [line for line in out.lines if "id_ed25519_sk_yk" in line]
    assert len(rows) == 2
    assert rows[1].split()[1] == "offered"                               # the old one, for yk2

    def yes(question: str) -> bool:
        return True

    install.install("t1", home=home, out=Out(), compare=True, ask=yes)
    assert install.Layout(home).current.read_text() == "t1\n"


def test_shell_restart_only_when_no_prompt_is_live(home: Path, tmp_path: Path,
                                                   monkeypatch: pytest.MonkeyPatch) -> None:
    calls = tmp_path / "restarts"
    stub = tmp_path / "restart-shell"
    stub.write_text(f"#!/bin/sh\necho restart >> {calls}\n")
    stub.chmod(0o755)
    card = tmp_path / "rt/ssh-askpass/r.0a1b2c3d4e5f"
    card.parent.mkdir(parents=True)
    os.mkfifo(card)
    out = Out()
    install.install("t1", home=home, out=out, restart=True)
    assert any("SSH askpass card" in line for line in out.lines)         # fresh: its askpass may not have opened it yet
    old = time.time() - 60
    os.utime(card, (old, old))
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_RESTART_SHELL", str(stub))
    install.install("t1", home=home, out=Out(), restart=True)            # old orphan: the restart proceeds
    for _ in range(50):
        if calls.exists():
            break
        subprocess.run(["sleep", "0.05"], check=True)
    assert calls.read_text() == "restart\n"
    calls.unlink()
    monkeypatch.delenv("OMARCHY_AUTH_PROMPTS_RESTART_SHELL")
    fd = os.open(card, os.O_RDWR)                                        # held open: a live prompt
    try:
        out = Out()
        install.install("t1", home=home, out=out, restart=True)
        assert any("Restart the shell later" in line and "SSH askpass card" in line for line in out.lines)
    finally:
        os.close(fd)
    card.unlink()
    out = Out()
    install.install("t1", home=home, out=out, restart=True)
    assert "Shell restart skipped (test mode)." in out.lines            # no stub: nothing runs
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_RESTART_SHELL", str(stub))
    install.install("t1", home=home, out=Out(), restart=True)
    for _ in range(50):
        if calls.exists():
            break
        subprocess.run(["sleep", "0.05"], check=True)
    assert calls.read_text() == "restart\n"


def test_cli_uninstall_ssh_config_only(home: Path) -> None:
    install.install("t1", home=home, out=Out(), ssh_config=True)
    assert install.main(["uninstall", "--ssh-config"]) == 0
    assert not (home / ".ssh/config").exists()
    assert (home / ".local/bin/auth-turn").exists()
    assert install.main(["uninstall", "--no-restart"]) == 0
    assert not (home / ".local/bin/auth-turn").exists()


def _compare_setup(home: Path) -> Path:
    bindir = home / ".local/bin"
    bindir.mkdir(parents=True)
    log = home / "old-calls"
    old = bindir / "yk-has-cred"
    old.write_text(f"#!/bin/sh\necho \"$1\" >> {log}\nexit 0\n")
    old.chmod(0o755)
    amap = home / ".ssh/yubikey-aaguids"
    amap.parent.mkdir(mode=0o700)
    amap.write_text("ff4dac45ede84ec2acedcf66103f4335 ~/.ssh/id_ed25519_sk_yk1\n")
    return log


def _named_sleeper(tmp_path: Path, name: str) -> subprocess.Popen[bytes]:
    d = tmp_path / f"bin-{name}"
    d.mkdir()
    prog = d / name
    prog.write_bytes(Path("/usr/bin/sleep").read_bytes())
    prog.chmod(0o755)
    return subprocess.Popen([str(prog), "60"])


def _fake_askpass(tmp_path: Path) -> subprocess.Popen[bytes]:
    d = tmp_path / "bin-askpass"
    d.mkdir()
    prog = d / "omarchy-ssh-askpass"
    prog.write_text("#!/bin/sh\nwhile true; do sleep 0.1; done\n")
    prog.chmod(0o755)
    return subprocess.Popen([str(prog)])


def _wait_for(pid: int, comm: str | None = None) -> None:
    for _ in range(100):
        try:
            data = Path(f"/proc/{pid}/comm").read_text().strip()
        except OSError:
            data = ""
        if data and (comm is None or data == comm[:15]):
            return
        subprocess.run(["sleep", "0.05"], check=True)


@pytest.mark.parametrize("busy_kind", ["pkexec", "askpass-process", "card", "turn", "sk-helper"])
def test_compare_refuses_while_an_authentication_is_pending(
        home: Path, tmp_path: Path, busy_kind: str) -> None:
    log = _compare_setup(home)
    child: subprocess.Popen[bytes] | None = None
    card_fd = -1
    try:
        if busy_kind == "pkexec":
            child = _named_sleeper(tmp_path, "pkexec")
            _wait_for(child.pid, "pkexec")
        elif busy_kind == "askpass-process":
            child = _fake_askpass(tmp_path)
            _wait_for(child.pid)
        elif busy_kind == "card":
            card = tmp_path / "rt/ssh-askpass/r.0a1b2c3d4e5f"
            card.parent.mkdir(parents=True)
            os.mkfifo(card)
            card_fd = os.open(card, os.O_RDWR)
        elif busy_kind == "turn":
            import turns
            turns.TurnList().register("ssh", os.getpid(), "lab", "me")
        else:
            child = _named_sleeper(tmp_path, "ssh-sk-helper")
            _wait_for(child.pid, "ssh-sk-helper")
        out = Out()
        with pytest.raises(install.InstallError, match="finish the open authentication prompt first"):
            install.install("t1", home=home, out=out, compare=True, ask=lambda q: True)
        assert not log.exists()
        assert not any("Reading the security keys" in x for x in out.lines)
        assert not install.Layout(home).current.exists()
    finally:
        if card_fd >= 0:
            os.close(card_fd)
        if child is not None:
            child.kill()
            child.wait()


def test_compare_runs_both_when_nothing_is_pending(home: Path) -> None:
    log = _compare_setup(home)
    out = Out()
    install.install("t1", home=home, out=out, compare=True, ask=lambda q: True)
    assert "Reading the security keys now (old and new yk-has-cred)..." in out.lines
    assert log.read_text().strip() == f"{home}/.ssh/id_ed25519_sk_yk1"
    assert any("id_ed25519_sk_yk1" in x and "offered" in x for x in out.lines)


def test_removing_the_include_is_byte_exact_with_latin1_and_crlf(home: Path) -> None:
    cfg = home / ".ssh/config"
    cfg.parent.mkdir(mode=0o700)
    cfg.write_bytes(b"Host lab\r\n  HostName 127.0.0.9\r\n  # caf\xe9\r\n")
    install.install("t1", home=home, out=Out(), ssh_config=True)
    edited = cfg.read_bytes()
    assert edited.startswith(install.INCLUDE_COMMENT.encode())
    # an editor converted our two lines to CRLF and added a Latin-1 line
    crlf = edited.replace(b"\n", b"\r\n").replace(b"\r\r\n", b"\r\n") + b"Host \xfc\r\n  User me\r\n"
    cfg.write_bytes(crlf)
    install.uninstall(home=home, out=Out())
    ours = (install.INCLUDE_COMMENT.encode() + b"\r\n", install.include_line(install.Layout(home)).encode() + b"\r\n")
    expected = crlf.replace(ours[0], b"", 1).replace(ours[1], b"", 1)
    assert cfg.read_bytes() == expected
    assert b"caf\xe9" in expected
    assert b"Include" not in expected


@pytest.mark.parametrize("who", ["pkexec", "polkit-agent-helper-1", "askpass"])
def test_restart_guard_sees_live_prompt_processes(home: Path, tmp_path: Path,
                                                  monkeypatch: pytest.MonkeyPatch, who: str) -> None:
    calls = tmp_path / "restarts"
    stub = tmp_path / "restart-shell"
    stub.write_text(f"#!/bin/sh\necho restart >> {calls}\n")
    stub.chmod(0o755)
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_RESTART_SHELL", str(stub))
    child = _fake_askpass(tmp_path) if who == "askpass" else _named_sleeper(tmp_path, who)
    try:
        _wait_for(child.pid, None if who == "askpass" else who)
        out = Out()
        install.install("t1", home=home, out=out, restart=True)
        line = next(x for x in out.lines if "Restart the shell later" in x)
        assert f"pid {child.pid}" in line
        assert ("omarchy-ssh-ask" if who == "askpass" else who[:15]) in line
        subprocess.run(["sleep", "0.3"], check=True)
        assert not calls.exists()
    finally:
        child.kill()
        child.wait()


def _installer(*args: str) -> subprocess.CompletedProcess[str]:
    """install.py as the Makefile runs it: /usr/bin/python3 -I, in this test's HOME and test mode."""
    return subprocess.run(["/usr/bin/python3", "-I", str(install.REPO / "install.py"), *args],
                          capture_output=True, text=True, timeout=120, check=False,
                          stdin=subprocess.DEVNULL)


def test_installer_runs_as_a_program(home: Path) -> None:
    done = _installer("--help")
    assert done.returncode == 0, done.stderr
    assert "install" in done.stdout
    done = _installer("status")
    assert done.returncode == 0, done.stderr
    assert '"installed": false' in done.stdout


def test_installer_program_install_then_uninstall(home: Path) -> None:
    done = _installer("install", "--allow-dirty", "--no-restart")
    assert done.returncode == 0, done.stderr
    lay = install.Layout(home)
    for name in install.LAUNCHERS:
        assert os.access(lay.bin / name, os.X_OK)
    done = _installer("status")
    assert done.returncode == 0, done.stderr
    assert '"installed": true' in done.stdout
    done = _installer("uninstall", "--no-restart")
    assert done.returncode == 0, done.stderr
    assert not (home / ".local/share/omarchy-auth-prompts").exists()


@pytest.mark.parametrize("bad", ["%", "'", '"', "\\", " ", "\t", "\x01", "*", "?", "[", "\x85"])
def test_unsafe_install_paths_are_refused_before_anything_is_written(tmp_path: Path, bad: str) -> None:
    odd = tmp_path / f"h{bad}me"
    odd.mkdir()
    with pytest.raises(install.InstallError, match="unsafe character"):
        install.install("t1", home=odd, out=Out())
    assert list(odd.iterdir()) == []


def test_a_fifo_held_by_a_child_process_is_busy_and_an_orphan_is_not(tmp_path: Path) -> None:
    fifo = tmp_path / "rt/ssh-askpass/r.0a1b2c3d4e5f"
    fifo.parent.mkdir(parents=True)
    os.mkfifo(fifo)
    assert install.shell_busy() == ["an SSH askpass card"]               # fresh orphan
    os.utime(fifo, (time.time() - 60, time.time() - 60))
    assert install.shell_busy() == []
    child = subprocess.Popen(["/usr/bin/python3", "-c", "import os,sys,time\n"
                              "fd=os.open(sys.argv[1], os.O_RDWR); print('x', flush=True); time.sleep(30)",
                              str(fifo)], stdout=subprocess.PIPE, text=True)
    try:
        assert child.stdout is not None
        child.stdout.readline()
        assert install.shell_busy() == ["an SSH askpass card"]
    finally:
        child.kill()
        child.wait()
    assert install.shell_busy() == []


def test_the_installed_launcher_runs_status_and_uninstall_without_a_checkout(home: Path) -> None:
    before = snapshot(home)
    install.install("t1", home=home, out=Out())
    lay = install.Layout(home)
    launcher = lay.bin / "omarchy-auth-prompts"
    assert os.access(launcher, os.X_OK)
    assert (lay.releases / "t1/install.py").is_file()
    assert str(install.REPO) not in launcher.read_text()
    done = subprocess.run([str(launcher), "status"], capture_output=True, text=True, cwd="/",
                          timeout=60, check=False, stdin=subprocess.DEVNULL)
    assert done.returncode == 0, done.stderr
    assert '"current": "t1"' in done.stdout
    done = subprocess.run([str(launcher), "install"], capture_output=True, text=True, cwd="/",
                          timeout=60, check=False, stdin=subprocess.DEVNULL)
    assert done.returncode == 1
    assert "install from a checkout" in done.stderr
    done = subprocess.run([str(launcher), "uninstall", "--no-restart"], capture_output=True, text=True,
                          cwd="/", timeout=60, check=False, stdin=subprocess.DEVNULL)
    assert done.returncode == 0, done.stderr
    assert snapshot(home) == before


@pytest.fixture
def seat_bundle(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Fake executable artifacts; external validation is stubbed, never start an agent."""
    bundle = tmp_path / "production"
    bundle.mkdir()
    for name in ("omarchy-seat-agent", "ssh-sk-helper"):
        (bundle / name).write_text("#!/bin/sh\nexit 99\n")
        (bundle / name).chmod(0o755)
    shutil.copy2(install.REPO / "ssh/seat-agent/start.py", bundle / "run-seat-agent")
    (bundle / "run-seat-agent").chmod(0o755)
    pins = dict(line.split("=", 1) for line in (install.REPO / "ssh/seat-agent/upstream.lock").read_text().splitlines()
                if line and not line.startswith("#"))
    inputs = [install.REPO / "ssh/seat-agent" / name for name in
              ("build.sh", "upstream.lock", "start.py", "context.patch")]
    recipe = "production\n" + "".join(f"{install.sha256(path)}  ssh/seat-agent/{path.name}\n" for path in inputs)
    metadata = {"schema": 1, "mode": "production", "version": pins["VERSION"],
                "source_tree_sha256": pins["SOURCE_TREE_SHA256"], "archive_sha256": pins["ARCHIVE_SHA256"],
                "recipe_sha256": hashlib.sha256(recipe.encode()).hexdigest(),
                "patches": {"context.patch": install.sha256(inputs[-1])},
                "artifacts": {name: install.sha256(bundle / name) for name in
                              ("omarchy-seat-agent", "ssh-sk-helper", "run-seat-agent")}}
    (bundle / "manifest.json").write_text(json.dumps(metadata))
    _seat_hashes(bundle)
    def validate_wrapper(path: Path) -> None:
        assert path.name == "run-seat-agent"
    monkeypatch.setattr(install, "validate_seat_wrapper", validate_wrapper)
    return bundle


def _seat_hashes(bundle: Path) -> None:
    names = ("omarchy-seat-agent", "ssh-sk-helper", "run-seat-agent", "manifest.json")
    (bundle / "artifacts.sha256").write_text("".join(
        f"{install.sha256(bundle / name)}  {name}\n" for name in names if (bundle / name).exists()))


@pytest.mark.parametrize("damage", ["missing", "digest", "pin", "proof", "recipe", "patch", "wrapper", "symlink", "boolean-schema", "duplicate"])
def test_seat_build_refuses_invalid_artifacts(home: Path, seat_bundle: Path, damage: str) -> None:
    if damage == "missing":
        (seat_bundle / "ssh-sk-helper").unlink()
    elif damage == "digest":
        (seat_bundle / "omarchy-seat-agent").write_text("changed")
    elif damage == "wrapper":
        (seat_bundle / "run-seat-agent").write_text("#!/bin/sh\nexit 0\n")
        _seat_hashes(seat_bundle)
    elif damage == "symlink":
        (seat_bundle / "ssh-sk-helper").unlink()
        (seat_bundle / "ssh-sk-helper").symlink_to(seat_bundle / "omarchy-seat-agent")
    else:
        metadata = json.loads((seat_bundle / "manifest.json").read_text())
        if damage == "pin":
            metadata["source_tree_sha256"] = "0" * 64
        elif damage == "proof":
            metadata["mode"] = "proof"
        elif damage == "recipe":
            metadata["recipe_sha256"] = "0" * 64
        elif damage == "patch":
            metadata["patches"]["test-provider.patch"] = "0" * 64
        elif damage == "boolean-schema":
            metadata["schema"] = True
        encoded = json.dumps(metadata)
        if damage == "duplicate":
            encoded = encoded.replace('"schema": 1', '"schema": 2, "schema": 1')
        (seat_bundle / "manifest.json").write_text(encoded)
        _seat_hashes(seat_bundle)
    with pytest.raises(install.InstallError):
        install.build("seat", home=home, seat_bundle=seat_bundle, out=Out())
    assert not install.Layout(home).current.exists()
    assert not install.Layout(home).bin.exists()


def test_session_launcher_is_feature_only(home: Path) -> None:
    feature_spec = install.ReleaseSpec.current(seat=True)
    ordinary_spec = install.ReleaseSpec.current()
    assert feature_spec.launchers["ssh-seat-session"] == "bin/ssh-seat-session"
    assert "ssh-seat-session" not in ordinary_spec.launchers
    release = install.build("ordinary", home=home, out=Out())
    assert not any(name in ordinary_spec.launchers for name in install.SEAT_LAUNCHERS)
    assert all(not (release / path).exists() for path in install.SEAT_LAUNCHERS.values())


def test_seat_build_only_hashes_all_runtime_files(home: Path, seat_bundle: Path) -> None:
    cfg = home / ".ssh/config"
    cfg.parent.mkdir()
    cfg.write_text(USER_CONFIG)
    release = install.build("seat", home=home, seat_bundle=seat_bundle, out=Out())
    lay = install.Layout(home)
    assert not lay.current.exists()
    assert not lay.manifest.exists()
    assert not lay.bin.exists()
    assert cfg.read_text() == USER_CONFIG
    spec = install.ReleaseSpec.load(release)
    assert spec.launchers["ssh-seat-job"] == "bin/ssh-seat-job"
    assert spec.launchers["ssh-seat-remote"] == "bin/ssh-seat-remote"
    assert spec.launchers["ssh-seat-session"] == "bin/ssh-seat-session"
    hashes = json.loads((release / "RELEASE.json").read_text())
    assert hashes == install.release_hashes(release)
    assert any(name.endswith(".pyc") for name in hashes)
    for name in (*install.SEAT_LAUNCHERS.values(), *install.SEAT_MODULES,
                 *("ssh/seat-agent/" + name for name in install.SEAT_INPUTS),
                 *("ssh/seat-agent/production/" + name for name in install.SEAT_ARTIFACTS)):
        assert hashes[name] == install.sha256(release / name)
    assert not any("test-provider" in name or "sk-dummy" in name for name in hashes)
    assert "ForwardAgent" not in (release / "ssh/omarchy-auth-prompts.conf.in").read_text()


def test_seat_bundle_validation_rejects_incompatible_openssh(home: Path, seat_bundle: Path,
                                                           monkeypatch: pytest.MonkeyPatch) -> None:
    def incompatible(path: Path) -> None:
        raise install.InstallError("installed OpenSSH must match reviewed 10.6p1")
    monkeypatch.setattr(install, "validate_seat_wrapper", incompatible)
    with pytest.raises(install.InstallError, match="OpenSSH"):
        install.build("seat", home=home, seat_bundle=seat_bundle, out=Out())
    assert not install.Layout(home).current.exists()


def test_seat_rollback_removes_feature_launchers_and_preserves_ssh(home: Path, seat_bundle: Path) -> None:
    cfg = home / ".ssh/config"
    cfg.parent.mkdir()
    cfg.write_text(USER_CONFIG)
    install.install("ordinary", home=home, out=Out())
    assert not (install.Layout(home).bin / "ssh-seat-job").exists()
    install.install("seat", home=home, seat_bundle=seat_bundle, out=Out())
    assert (install.Layout(home).bin / "ssh-seat-remote").exists()
    install.rollback(home=home, out=Out())
    assert install.Layout(home).current.read_text() == "ordinary\n"
    assert not (install.Layout(home).bin / "ssh-seat-job").exists()
    assert not (install.Layout(home).bin / "ssh-seat-remote").exists()
    assert not (install.Layout(home).bin / "ssh-seat-session").exists()
    assert (install.Layout(home).bin / "auth-turn").exists()
    assert cfg.read_text() == USER_CONFIG


def test_seat_rollback_restores_previous_feature_files(home: Path, seat_bundle: Path) -> None:
    cfg = home / ".ssh/config"
    cfg.parent.mkdir()
    cfg.write_text(USER_CONFIG)
    previous = install.build("previous-seat", home=home, seat_bundle=seat_bundle, out=Out())
    spec = install.ReleaseSpec.load(previous)
    del spec.launchers["ssh-seat-session"]
    (previous / "INSTALL.json").write_text(spec.dump())
    plugin = previous / "ssh-askpass/plugin/shell.qml"
    plugin.write_text(plugin.read_text() + "\n// previous feature release\n")
    (previous / "RELEASE.json").write_text(json.dumps(install.release_hashes(previous)))
    lay = install.Layout(home)
    install.Installer(lay, install.new_manifest(), Out()).activate("previous-seat")
    previous_manifest = install.load_manifest(lay)
    assert previous_manifest is not None
    old_files = {path: Path(path).read_bytes() for path in previous_manifest["files"]}
    install.install("seat", home=home, seat_bundle=seat_bundle, out=Out())
    assert (lay.bin / "ssh-seat-session").is_file()
    install.rollback(home=home, out=Out())
    assert lay.current.read_text() == "previous-seat\n"
    assert not (lay.bin / "ssh-seat-session").exists()
    restored_manifest = install.load_manifest(lay)
    assert restored_manifest is not None
    assert {path: Path(path).read_bytes() for path in restored_manifest["files"]} == old_files
    assert cfg.read_text() == USER_CONFIG


@pytest.mark.parametrize("name", ["lib/seat_policy.py", "lib/seat_session.py", "lib/seat_job_runtime.py",
                                  "lib/seat_pin.py", "bin/ssh-seat-session",
                                  "ssh/seat-agent/production/omarchy-seat-agent"])
def test_release_tampering_refused_before_activation(home: Path, seat_bundle: Path, name: str) -> None:
    release = install.build("seat", home=home, seat_bundle=seat_bundle, out=Out())
    (release / name).write_text("changed\n")
    lay = install.Layout(home)
    with pytest.raises(install.InstallError, match="release digest"):
        install.Installer(lay, install.new_manifest(), Out()).activate("seat")
    assert not lay.bin.exists()
    assert not lay.current.exists()


def test_build_preserves_active_manifest_and_refuses_active_replacement(home: Path, seat_bundle: Path) -> None:
    install.install("ordinary", home=home, out=Out())
    lay = install.Layout(home)
    manifest = lay.manifest.read_bytes()
    current = lay.current.read_bytes()
    install.build("candidate", home=home, seat_bundle=seat_bundle, out=Out())
    assert lay.manifest.read_bytes() == manifest
    assert lay.current.read_bytes() == current
    with pytest.raises(install.InstallError, match="active release"):
        install.build("ordinary", home=home, out=Out())
    assert lay.manifest.read_bytes() == manifest


def test_seat_activation_refuses_missing_hash_manifest(home: Path, seat_bundle: Path) -> None:
    release = install.build("seat", home=home, seat_bundle=seat_bundle, out=Out())
    (release / "RELEASE.json").unlink()
    lay = install.Layout(home)
    with pytest.raises(install.InstallError, match="manifest is missing"):
        install.Installer(lay, install.new_manifest(), Out()).activate("seat")
    assert not lay.current.exists()


@pytest.mark.parametrize("with_auth_card", [False, True])
def test_cli_build_never_calls_install(home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                       with_auth_card: bool) -> None:
    calls: list[tuple[str, dict[str, object]]] = []

    def stage(version: str, **kwargs: object) -> Path:
        calls.append((version, kwargs))
        return home / "candidate"

    def forbidden(*args: object, **kwargs: object) -> None:
        raise AssertionError("build attempted installation")

    def clean(source: Path) -> tuple[str, bool]:
        return "clean", False

    monkeypatch.setattr(install, "source_version", clean)
    monkeypatch.setattr(install, "build", stage)
    monkeypatch.setattr(install, "install", forbidden)
    seat_bundle = tmp_path / "seat"
    args = ["build", "--seat-agent-bundle", str(seat_bundle)]
    card = None
    version = "clean"
    if with_auth_card:
        card = tmp_path / "AuthCard.qml"
        card.write_bytes(b"import QtQuick\nItem {}\n")
        args.extend(["--auth-card", str(card)])
        version += f"-card-{hashlib.sha256(card.read_bytes()).hexdigest()[:12]}"
    assert install.main(args) == 0
    assert calls == [(version, {"seat_bundle": seat_bundle, "auth_card": card})]


def test_seat_recipe_is_independent_of_checkout_path(tmp_path: Path, seat_bundle: Path) -> None:
    source = tmp_path / "another-checkout"
    base = source / "ssh/seat-agent"
    base.mkdir(parents=True)
    for name in (*install.SEAT_INPUTS, "hook-protocol.json"):
        shutil.copy2(install.REPO / "ssh/seat-agent" / name, base / name)
    stage = tmp_path / "stage"
    stage.mkdir()
    install.stage_seat_bundle(stage, source, seat_bundle)
    assert (stage / "ssh/seat-agent/production/manifest.json").read_bytes() == (seat_bundle / "manifest.json").read_bytes()


@pytest.mark.parametrize("missing", ["seat_policy", "seat_agent_wire", "seat_job_runtime", "seat_session",
                                     "seat_session_cli", "seat_session_protocol", "seat_session_runtime", "seat_pin"])
def test_seat_release_requires_every_runtime_module(home: Path, tmp_path: Path, seat_bundle: Path,
                                                   missing: str) -> None:
    source = tmp_path / "incomplete-source"
    patterns = [*install.RELEASE_FILES, *install.SEAT_LAUNCHERS.values(), "ssh/seat-agent/*"]
    for pattern in patterns:
        for original in install.REPO.glob(pattern):
            if not original.is_file() or original == install.REPO / f"lib/{missing}.py":
                continue
            target = source / original.relative_to(install.REPO)
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(original, target)
    with pytest.raises(install.InstallError, match=f"lib/{missing}\\.py"):
        install.build("seat", home=home, source=source, seat_bundle=seat_bundle, out=Out())
    assert not install.Layout(home).current.exists()


def _cache_fixture(release: Path) -> Path:
    module = release / "lib/inert_cache_probe.py"
    module.write_text("VALUE = 'reviewed-source'\n")
    done = subprocess.run([install.PYTHON, "-I", "-c",
        "import importlib.util,py_compile,sys; py_compile.compile(sys.argv[1],doraise=True); "
        "print(importlib.util.cache_from_source(sys.argv[1]))", str(module)],
        capture_output=True, text=True, check=True, stdin=subprocess.DEVNULL)
    (release / "RELEASE.json").write_text(json.dumps(install.release_hashes(release)))
    return Path(done.stdout.strip())


def test_activation_rejects_valid_header_changed_executable_cache(home: Path) -> None:
    release = install.build("cache", home=home, out=Out())
    cache = _cache_fixture(release)
    done = subprocess.run([install.PYTHON, "-I", "-B", "-c",
        "import marshal,sys; from pathlib import Path; p=Path(sys.argv[1]); raw=p.read_bytes(); "
        "p.write_bytes(raw[:16]+marshal.dumps(compile(\"VALUE = 'untracked-cache'\\n\",sys.argv[2],'exec'))); "
        "sys.path.insert(0,str(p.parent.parent)); import inert_cache_probe; print(inert_cache_probe.VALUE)",
        str(cache), str(release / "lib/inert_cache_probe.py")],
        capture_output=True, text=True, check=True, stdin=subprocess.DEVNULL)
    assert done.stdout.strip() == "untracked-cache"
    assert (release / "lib/inert_cache_probe.py").read_text() == "VALUE = 'reviewed-source'\n"
    lay = install.Layout(home)
    with pytest.raises(install.InstallError, match="release digest"):
        install.Installer(lay, install.new_manifest(), Out()).activate("cache")
    assert not lay.current.exists()
    assert not lay.bin.exists()
    assert not lay.manifest.exists()


def test_activation_rejects_extra_runtime_created_cache(home: Path) -> None:
    release = install.build("cache", home=home, out=Out())
    cache = _cache_fixture(release)
    cache.unlink()
    (release / "RELEASE.json").write_text(json.dumps(install.release_hashes(release)))
    done = subprocess.run([install.PYTHON, "-I", "-c",
        "import sys; sys.path.insert(0,sys.argv[1]); import inert_cache_probe; print(inert_cache_probe.VALUE)",
        str(release / "lib")], capture_output=True, text=True, check=True, stdin=subprocess.DEVNULL)
    assert done.stdout.strip() == "reviewed-source"
    assert cache.is_file()
    lay = install.Layout(home)
    with pytest.raises(install.InstallError, match="release digest"):
        install.Installer(lay, install.new_manifest(), Out()).activate("cache")
    assert not lay.current.exists()
    assert not lay.bin.exists()
    assert not lay.manifest.exists()


@pytest.mark.parametrize("kind", ["symlink", "fifo"])
def test_activation_rejects_unsafe_cache_entries(home: Path, kind: str) -> None:
    release = install.build("cache", home=home, out=Out())
    cache = release / "lib/__pycache__/unexpected.pyc"
    if kind == "symlink":
        cache.symlink_to(release / "lib/settings.py")
    else:
        os.mkfifo(cache)
    lay = install.Layout(home)
    with pytest.raises(install.InstallError, match=r"unsafe.*release"):
        install.Installer(lay, install.new_manifest(), Out()).activate("cache")
    assert not lay.current.exists()


def test_staged_cache_hashes_exist_before_launcher_imports(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    original = install.verify
    def checked(stage: Path, version: str) -> None:
        hashes = json.loads((stage / "RELEASE.json").read_text())
        caches = list(stage.glob("lib/__pycache__/*.pyc"))
        assert caches
        assert all(hashes[str(path.relative_to(stage))] == install.sha256(path) for path in caches)
        original(stage, version)
    monkeypatch.setattr(install, "verify", checked)
    install.build("cache", home=home, out=Out())


def test_checkout_bytecode_is_never_copied(home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    source = python_source(tmp_path, None)
    cache = source / "tools/__pycache__/poison.pyc"
    cache.parent.mkdir()
    cache.write_bytes(b"unreviewed bytecode")
    monkeypatch.setattr(install, "RELEASE_FILES", ["tools/prog", "tools/__pycache__/*.pyc"])
    monkeypatch.setattr(install, "LAUNCHERS", {"prog": "tools/prog"})
    monkeypatch.setattr(install, "PLUGINS", {})
    monkeypatch.setattr(install, "VERIFY", [])
    monkeypatch.setattr(install, "HOME_TEMPLATES", {})
    with pytest.raises(install.InstallError, match="source cache"):
        install.build("cache", home=home, source=source, out=Out())


def test_cache_drift_refused_before_any_staged_launcher_import(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    original = install.verify
    def corrupted(stage: Path, version: str) -> None:
        cache = next(stage.glob("lib/__pycache__/settings.*.pyc"))
        cache.write_bytes(cache.read_bytes() + b"unexpected bytes")
        original(stage, version)
    def forbidden(program: Path) -> bool:
        raise AssertionError("staged launcher reached before cache verification")
    monkeypatch.setattr(install, "verify", corrupted)
    monkeypatch.setattr(install, "is_python", forbidden)
    with pytest.raises(install.InstallError, match="release digest"):
        install.build("cache", home=home, out=Out())
    lay = install.Layout(home)
    assert not lay.current.exists()
    assert not lay.bin.exists()
    assert not lay.manifest.exists()


def test_seat_wrapper_exact_source_check_precedes_execution(home: Path, seat_bundle: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    marker = home / "wrapper-executed"
    wrapper = seat_bundle / "run-seat-agent"
    wrapper.write_text(f"#!/bin/sh\ntouch '{marker}'\nexit 0\n")
    metadata = json.loads((seat_bundle / "manifest.json").read_text())
    metadata["artifacts"]["run-seat-agent"] = install.sha256(wrapper)
    (seat_bundle / "manifest.json").write_text(json.dumps(metadata))
    _seat_hashes(seat_bundle)
    validations: list[Path] = []
    monkeypatch.setattr(install, "validate_seat_wrapper", validations.append)
    install.Layout(home).releases.mkdir(parents=True)
    before = snapshot(home)
    with pytest.raises(install.InstallError, match="production wrapper differs from reviewed source"):
        install.build("seat", home=home, seat_bundle=seat_bundle, out=Out())
    assert validations == []
    assert not marker.exists()
    assert snapshot(home) == before
