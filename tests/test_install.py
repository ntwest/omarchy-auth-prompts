"""install.py in a temp HOME: install, re-install, upgrade, rollback, uninstall, drift, guards."""

from __future__ import annotations

import ast
import hashlib
import json
import os
import pwd
import subprocess
import time
from pathlib import Path
from typing import TYPE_CHECKING

import pytest
from conftest import install_flat_release

import install
from authprompts.install import install_ssh_config

if TYPE_CHECKING:
    from collections.abc import Callable


class Out:
    def __init__(self) -> None:
        self.lines: list[str] = []

    def __call__(self, line: str) -> None:
        self.lines.append(line)


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("PATH", "/usr/bin:/bin")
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
    (bindir / "yk-has-cred").write_text(
        "#!/usr/bin/env bash\n# the old bash yk-has-cred\n"
    )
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
    assert (release / "authprompts/base/__pycache__").is_dir()  # byte-compiled
    assert (release / "lib/__pycache__").is_dir()
    for name, program in install.LAUNCHERS.items():
        launcher = lay.bin / name
        assert os.access(launcher, os.X_OK)
        assert f"/{program}'" in launcher.read_text()
        assert str(install.REPO) not in launcher.read_text()
    for plugin, (_, names) in install.PLUGINS.items():
        d = lay.plugins / plugin
        assert d.is_dir()
        assert not d.is_symlink()
        assert sorted(
            str(p.relative_to(d)) for p in d.rglob("*") if p.is_file()
        ) == sorted([*names, *install.PLUGIN_GENERATED.get(plugin, {})])
    m = install.load_manifest(lay)
    assert m is not None
    assert m["current"] == "t1"
    assert m["backups"] == {}
    assert not list(lay.releases.glob(".stage-*"))


def test_launcher_runs_the_current_release(home: Path) -> None:
    install.install("t1", home=home, out=Out())
    lay = install.Layout(home)
    name, program = next(iter(install.LAUNCHERS.items()))
    fake = lay.releases / "t1" / program
    fake.write_text(
        '#!/bin/sh\necho "t1 $*"\n'
    )  # a harmless stand-in for the real program
    done = subprocess.run(
        [str(lay.bin / name), "a b", "c"], capture_output=True, text=True, check=True
    )
    assert done.stdout == "t1 a b c\n"


def test_the_selected_card_is_copied_to_each_plugin_of_the_release_and_installed(
    home: Path, tmp_path: Path
) -> None:
    card = tmp_path / "AuthCard.qml"
    card.write_bytes(b'import QtQuick\nItem { property string source: "auth-cards" }\n')
    release = install.build("one", home=home, auth_card=card, out=Out())
    assert not (install.REPO / "auth-ui").exists()
    for path in install.PACKAGED_AUTH_CARDS:
        copied = release / path
        assert copied.is_file()
        assert not copied.is_symlink()
        assert copied.read_bytes() == card.read_bytes()
        assert path in json.loads((release / "RELEASE.json").read_text())
    assert (release / install.LOCAL_AUTH_CARD_MARKER).is_file()

    install.install("two", home=home, auth_card=card, out=Out())
    lay = install.Layout(home)
    for plugin in install.PLUGINS:
        copied = lay.plugins / plugin / "AuthUi/AuthCard.qml"
        assert copied.is_file()
        assert not copied.is_symlink()
        assert copied.read_bytes() == card.read_bytes()
    assert install.status(home=home)["drift"] == []


@pytest.mark.no_default_card
def test_a_build_without_a_card_or_an_active_release_says_where_to_get_one(
    home: Path,
) -> None:
    with pytest.raises(
        install.InstallError,
        match=r"--auth-card /path/to/auth-cards/plugin/AuthCard\.qml",
    ):
        install.build("none", home=home, out=Out())
    with pytest.raises(install.InstallError, match="--auth-card"):
        install.install("none", home=home, out=Out())
    assert not (install.Layout(home).releases / "none").exists()


@pytest.mark.no_default_card
def test_the_cli_refuses_without_a_card_before_choosing_a_version(
    home: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def clean(source: Path) -> tuple[str, bool]:
        return "clean", False

    monkeypatch.setattr(install, "source_version", clean)
    assert install.main(["build"]) != 0
    assert (
        "--auth-card /path/to/auth-cards/plugin/AuthCard.qml" in capsys.readouterr().err
    )


@pytest.mark.no_default_card
def test_a_card_is_carried_forward_from_a_release_installed_before_this_change(
    home: Path, tmp_path: Path
) -> None:
    """Today's releases have the marker and the card at the polkit path; their askpass copy is the
    old in-repo card and must not be carried."""
    card = tmp_path / "AuthCard.qml"
    card.write_bytes(b'import QtQuick\nItem { property string source: "auth-cards" }\n')
    install.install("old", home=home, auth_card=card, out=Out())
    old = install.Layout(home).releases / "old"
    stale = b"// the old in-repo card\n"
    (old / install.SSH_AUTH_CARD).write_bytes(stale)
    (old / "RELEASE.json").write_text(json.dumps(install.release_hashes(old)))
    install.install("new", home=home, out=Out())
    lay = install.Layout(home)
    for path in install.PACKAGED_AUTH_CARDS:
        assert (lay.releases / "new" / path).read_bytes() == card.read_bytes()
    assert install.status(home=home)["drift"] == []


@pytest.mark.no_default_card
def test_upgrade_from_a_release_in_todays_real_layout(
    home: Path, tmp_path: Path
) -> None:
    """Built by hand as today's releases are: the in-repo card at auth-ui/ and (stale) in the askpass
    plugin, the auth-cards card plus the marker at the polkit path."""
    card = tmp_path / "AuthCard.qml"
    card.write_bytes(b'import QtQuick\nItem { property string source: "auth-cards" }\n')
    stale = b"// the old in-repo card\n"
    lay = install.Layout(home)
    old = install.build("old", home=home, auth_card=card, out=Out())
    (old / "auth-ui").mkdir()
    (old / "auth-ui/AuthCard.qml").write_bytes(stale)
    (old / install.SSH_AUTH_CARD).write_bytes(stale)
    (old / "RELEASE.json").write_text(
        json.dumps(install.release_hashes(old), sort_keys=True, indent=1) + "\n"
    )
    assert "auth-ui/AuthCard.qml" in json.loads((old / "RELEASE.json").read_text())
    spec = json.loads((old / "INSTALL.json").read_text())
    assert "AuthUi/AuthCard.qml" in spec["plugins"]["ntw.polkit"][1]
    inst = install.Installer(
        lay, install.load_manifest(lay) or install.new_manifest(), Out()
    )
    inst.activate("old")
    askpass = lay.plugins / "ntw.ssh-askpass/AuthUi/AuthCard.qml"
    polkit = lay.plugins / "ntw.polkit/AuthUi/AuthCard.qml"
    assert askpass.read_bytes() == stale
    assert install.status(home=home)["drift"] == []

    install.install("new", home=home, out=Out())
    new = lay.releases / "new"
    for path in install.PACKAGED_AUTH_CARDS:
        assert (new / path).read_bytes() == card.read_bytes()
    assert polkit.read_bytes() == askpass.read_bytes() == card.read_bytes()
    assert not (new / "auth-ui").exists()
    assert not list(lay.plugins.rglob("auth-ui"))
    assert install.status(home=home)["drift"] == []

    install.rollback(home=home, out=Out())
    assert lay.current.read_text() == "old\n"
    assert askpass.read_bytes() == stale
    assert polkit.read_bytes() == card.read_bytes()
    assert install.status(home=home)["drift"] == []
    install.uninstall(home=home, out=Out())
    assert not (home / ".local/share/omarchy-auth-prompts").exists()


@pytest.mark.no_default_card
def test_a_release_without_the_marker_is_not_a_card_source(
    home: Path, tmp_path: Path
) -> None:
    card = tmp_path / "AuthCard.qml"
    card.write_bytes(b"import QtQuick\nItem {}\n")
    install.install("old", home=home, auth_card=card, out=Out())
    old = install.Layout(home).releases / "old"
    (old / install.LOCAL_AUTH_CARD_MARKER).unlink()
    (old / "RELEASE.json").write_text(json.dumps(install.release_hashes(old)))
    with pytest.raises(install.InstallError, match="--auth-card"):
        install.build("next", home=home, out=Out())


def test_the_selected_card_is_installed_and_survives_the_source_going_away(
    home: Path, tmp_path: Path
) -> None:
    card = tmp_path / "AuthCard.qml"
    card.write_bytes(b"import QtQuick\nItem { property int n: 1 }\n")
    install.install("before", home=home, out=Out())
    lay = install.Layout(home)
    installed = lay.plugins / "ntw.polkit/AuthUi/AuthCard.qml"
    before = installed.read_bytes()
    assert before != card.read_bytes()
    install.install("shared", home=home, auth_card=card, out=Out())

    staged = lay.releases / "shared/polkit-dialog/AuthUi/AuthCard.qml"
    assert installed.read_bytes() == staged.read_bytes() == card.read_bytes()
    assert (
        lay.plugins / "ntw.ssh-askpass/AuthUi/AuthCard.qml"
    ).read_bytes() == card.read_bytes()
    card.unlink()
    install.verify_release_hashes(lay.releases / "shared")
    install.install("next", home=home, out=Out())
    assert installed.read_bytes() == staged.read_bytes()
    install.rollback(home=home, out=Out())
    assert installed.read_bytes() == staged.read_bytes()
    install.rollback(home=home, out=Out())
    assert installed.read_bytes() == before


def test_local_polkit_rejects_a_missing_auth_card_before_activation(
    home: Path, tmp_path: Path
) -> None:
    install.install("before", home=home, out=Out())
    with pytest.raises(install.InstallError, match="auth-cards component"):
        install.install(
            "missing", home=home, auth_card=tmp_path / "AuthCard.qml", out=Out()
        )
    assert install.Layout(home).current.read_text() == "before\n"


def test_local_polkit_does_not_carry_a_modified_release_card_forward(
    home: Path, tmp_path: Path
) -> None:
    card = tmp_path / "AuthCard.qml"
    card.write_bytes(b"import QtQuick\nItem {}\n")
    install.install("shared", home=home, auth_card=card, out=Out())
    release = install.Layout(home).releases / "shared"
    (release / install.LOCAL_AUTH_CARD).write_text("// changed after installation\n")
    with pytest.raises(install.InstallError, match="release digest mismatch"):
        install.build("next", home=home, out=Out())


def python_source(tmp_path: Path, printed: str | None) -> Path:
    """A one-program source tree whose Python launcher prints VERSION (or `printed`)."""
    src = tmp_path / "src"
    (src / "tools").mkdir(parents=True)
    body = (
        f"print({printed!r})"
        if printed
        else "import os\nprint(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "
        "'..', 'VERSION')).read().strip())"
    )
    (src / "tools/prog").write_text(f"#!/usr/bin/python3 -I\n{body}\n")
    (src / "tools/prog").chmod(0o755)
    return src


def test_python_launchers_print_the_release_version(
    home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(install, "RELEASE_FILES", ["tools/prog"])
    monkeypatch.setattr(install, "LAUNCHERS", {"prog": "tools/prog"})
    monkeypatch.setattr(install, "PLUGINS", {})
    monkeypatch.setattr(install, "VERIFY", [])
    monkeypatch.setattr(install, "HOME_TEMPLATES", {})
    install.install("t1", home=home, source=python_source(tmp_path, None), out=Out())
    lay = install.Layout(home)
    assert install.is_python(lay.releases / "t1/tools/prog")
    done = subprocess.run(
        [str(lay.bin / "prog"), "--version"], capture_output=True, text=True, check=True
    )
    assert done.stdout == "t1\n"


def test_a_python_launcher_with_the_wrong_version_fails_verify(
    home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(install, "RELEASE_FILES", ["tools/prog"])
    monkeypatch.setattr(install, "LAUNCHERS", {"prog": "tools/prog"})
    monkeypatch.setattr(install, "PLUGINS", {})
    monkeypatch.setattr(install, "VERIFY", [])
    monkeypatch.setattr(install, "HOME_TEMPLATES", {})
    with pytest.raises(install.InstallError):
        install.install(
            "t1", home=home, source=python_source(tmp_path, "other"), out=Out()
        )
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
    (lay.releases / "t1/RELEASE.json").write_text(
        json.dumps(install.release_hashes(lay.releases / "t1"))
    )
    install.rollback(home=home, out=Out())
    assert lay.current.read_text() == "t1\n"
    assert (
        (lay.plugins / "ntw.polkit/PolkitAgent.qml")
        .read_text()
        .endswith("// t1 marker\n")
    )
    assert install.status(home=home)["drift"] == []
    with pytest.raises(install.InstallError):
        install.rollback(home=home, out=Out())


def test_rollback_installs_what_the_older_release_had(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    install.install("t1", home=home, out=Out())
    monkeypatch.setattr(
        install,
        "RELEASE_FILES",
        [*install.RELEASE_FILES, "polkit-dialog/test-model.js"],
    )
    plugins = dict(install.PLUGINS)
    plugins["ntw.polkit"] = (
        plugins["ntw.polkit"][0],
        [*plugins["ntw.polkit"][1], "test-model.js"],
    )
    monkeypatch.setattr(install, "PLUGINS", plugins)
    install.install("t2", home=home, out=Out())
    polkit = install.Layout(home).plugins / "ntw.polkit"
    assert (polkit / "test-model.js").exists()
    install.rollback(home=home, out=Out())
    assert not (polkit / "test-model.js").exists()
    assert install.status(home=home)["drift"] == []


def test_rollback_removes_a_launcher_only_the_newer_release_had(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bindir = home / ".local/bin"
    bindir.mkdir(parents=True)
    (bindir / "newtool").write_text("#!/bin/sh\n# the user's newtool\n")
    install.install("t1", home=home, out=Out())
    monkeypatch.setattr(
        install, "LAUNCHERS", {**install.LAUNCHERS, "newtool": "bin/pkexec-queued"}
    )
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
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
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
    assert (
        install.load_manifest(lay) is not None
    )  # a failed first install can still be undone
    install.install("t1", home=home, out=Out())
    install.uninstall(home=home, out=Out())
    assert (bindir / "yk-ssh").read_text() == original


def test_a_failed_first_install_can_be_uninstalled(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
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


def test_failed_verify_leaves_nothing_behind(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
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
        install.guard_home(real)  # checks only; touches nothing


def test_cli_refuses_a_dirty_tree(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    card = tmp_path / "AuthCard.qml"
    card.write_bytes(b"import QtQuick\nItem {}\n")
    suffix = f"-card-{hashlib.sha256(card.read_bytes()).hexdigest()[:12]}"

    def dirty(source: Path) -> tuple[str, bool]:
        return "abc1234-dirty", True

    calls: list[str] = []

    def record(version: str, **kwargs: object) -> None:
        calls.append(version)

    monkeypatch.setattr(install, "source_version", dirty)
    monkeypatch.setattr(install, "install", record)
    assert install.main(["install"]) == 1
    assert "uncommitted changes" in capsys.readouterr().err
    assert install.main(["install", "--allow-dirty", "--auth-card", str(card)]) == 0
    assert calls == ["abc1234-dirty" + suffix]


def test_cli_status_and_uninstall(
    home: Path, capsys: pytest.CaptureFixture[str]
) -> None:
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
    done = subprocess.run(
        ["/usr/bin/ssh", "-F", str(cfg), "-G", "lab"],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
        stdin=subprocess.DEVNULL,
    )
    assert done.returncode == 0, done.stderr
    assert "hostname 127.0.0.9" in done.stdout.splitlines()


def test_askpass_plugin_calls_the_installed_auth_turn(home: Path) -> None:
    install.install("t1", home=home, out=Out())
    paths = home / ".config/omarchy/plugins/ntw.ssh-askpass/InstallPaths.js"
    assert (
        paths.read_text()
        == f'// Written by install.py: the installed launchers.\nvar authTurn = "{home}/.local/bin/auth-turn"\n'
    )
    shell_qml = (home / ".config/omarchy/plugins/ntw.ssh-askpass/shell.qml").read_text()
    assert 'import "InstallPaths.js" as InstallPaths' in shell_qml


def test_polkit_plugin_starts_the_installed_companion(home: Path) -> None:
    install.install("t1", home=home, out=Out())
    paths = home / ".config/omarchy/plugins/ntw.polkit/InstallPaths.js"
    assert (
        paths.read_text()
        == f'// Written by install.py: the installed launchers.\nvar authTurn = "{home}/.local/bin/auth-turn"\n'
    )
    qml = (home / ".config/omarchy/plugins/ntw.polkit/Companion.qml").read_text()
    assert 'import "InstallPaths.js" as InstallPaths' in qml
    assert '[InstallPaths.authTurn, "polkit-session"]' in qml
    assert (home / ".config/omarchy/plugins/ntw.polkit/AuthSettings.qml").is_file()


USER_CONFIG = "Host lab jump\n  HostName 127.0.0.9\n  User root\n\nHost *.example\n  User nobody\n"


def test_ssh_config_dry_run_then_include(home: Path) -> None:
    cfg = home / ".ssh/config"
    cfg.parent.mkdir(mode=0o700)
    cfg.write_text(USER_CONFIG)
    cfg.chmod(0o640)
    out = Out()
    install.install("t1", home=home, out=out, ssh_config=True)
    lines = cfg.read_text().splitlines()
    assert lines[:2] == [
        install_ssh_config.INCLUDE_COMMENT,
        f"Include {home}/.ssh/omarchy-auth-prompts.conf",
    ]
    assert cfg.read_text().endswith(USER_CONFIG)
    assert oct(cfg.stat().st_mode & 0o777) == "0o640"
    assert any(
        "dry run: lab: label root@127.0.0.9, settings unchanged" in line
        for line in out.lines
    )
    assert any("dry run: jump:" in line for line in out.lines)
    assert install.status(home=home)["ssh_config"] == str(cfg)
    install.install("t1", home=home, out=Out(), ssh_config=True)  # idempotent
    assert cfg.read_text().count("Include ") == 1
    install.uninstall(home=home, ssh_config_only=True, out=Out())
    assert cfg.read_text() == USER_CONFIG
    assert oct(cfg.stat().st_mode & 0o777) == "0o640"
    assert (home / ".local/bin/auth-turn").exists()  # nothing else removed


def test_ssh_config_follows_a_symlink(home: Path, tmp_path: Path) -> None:
    real = tmp_path / "dotfiles/ssh_config"
    real.parent.mkdir()
    real.write_text(USER_CONFIG)
    link = home / ".ssh/config"
    link.parent.mkdir(mode=0o700)
    link.symlink_to(real)
    install.install("t1", home=home, out=Out(), ssh_config=True)
    assert link.is_symlink()
    assert real.read_text().startswith(install_ssh_config.INCLUDE_COMMENT)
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
    assert cfg.read_text() == USER_CONFIG + "Host added\n  User me\n"


REMOTE_APPROVAL_BLOCK = (
    "# >>> remote-approval (managed; remote-approval-install) >>>\n"
    "Host seat\n  HostName 127.0.0.9\n  Tag no-auth-turn\n"
    "# <<< remote-approval <<<\n"
)


def _include_lines(home: Path) -> list[str]:
    return [
        install_ssh_config.INCLUDE_COMMENT,
        install_ssh_config.include_line(install.Layout(home)),
    ]


def test_include_without_a_remote_approval_block_goes_on_top(home: Path) -> None:
    cfg = home / ".ssh/config"
    cfg.parent.mkdir(mode=0o700)
    cfg.write_text(USER_CONFIG)
    out = Out()
    install.install("t1", home=home, out=out, ssh_config=True)
    assert cfg.read_text().splitlines()[:2] == _include_lines(home)
    assert any("at the top of" in line for line in out.lines)


def test_include_goes_right_after_the_remote_approval_block(home: Path) -> None:
    cfg = home / ".ssh/config"
    cfg.parent.mkdir(mode=0o700)
    original = "Host first\n  User me\n\n" + REMOTE_APPROVAL_BLOCK + USER_CONFIG
    cfg.write_text(original)
    out = Out()
    install.install("t1", home=home, out=out, ssh_config=True)
    before, after = original.split(REMOTE_APPROVAL_BLOCK)
    comment, include = _include_lines(home)
    assert (
        cfg.read_text()
        == before
        + REMOTE_APPROVAL_BLOCK
        + f"{comment}\nMatch all\n{include}\n\n"
        + after
    )
    assert any("after the remote-approval block" in line for line in out.lines)
    assert install.status(home=home)["ssh_config_problem"] is None


def test_include_after_a_block_that_ends_the_file_without_a_newline(home: Path) -> None:
    cfg = home / ".ssh/config"
    cfg.parent.mkdir(mode=0o700)
    cfg.write_text(REMOTE_APPROVAL_BLOCK.rstrip("\n"))
    install.install("t1", home=home, out=Out(), ssh_config=True)
    comment, include = _include_lines(home)
    assert (
        cfg.read_text()
        == REMOTE_APPROVAL_BLOCK + f"{comment}\nMatch all\n{include}\n\n"
    )


def test_an_include_above_the_remote_approval_block_is_left_and_warned_about(
    home: Path,
) -> None:
    cfg = home / ".ssh/config"
    cfg.parent.mkdir(mode=0o700)
    install.install(
        "t1", home=home, out=Out(), ssh_config=True
    )  # Include on top of a new file
    cfg.write_text(cfg.read_text() + REMOTE_APPROVAL_BLOCK)
    above = cfg.read_text()
    out = Out()
    install.install("t1", home=home, out=out, ssh_config=True)
    assert cfg.read_text() == above
    assert any("warning" in line and "must come after" in line for line in out.lines)
    problem = install.status(home=home)["ssh_config_problem"]
    assert isinstance(problem, str)
    assert "above the remote-approval block" in problem


def test_removing_an_include_placed_after_the_block_restores_the_original(
    home: Path,
) -> None:
    cfg = home / ".ssh/config"
    cfg.parent.mkdir(mode=0o700)
    original = REMOTE_APPROVAL_BLOCK + USER_CONFIG
    cfg.write_text(original)
    cfg.chmod(0o640)
    install.install("t1", home=home, out=Out(), ssh_config=True)
    assert cfg.read_text() != original
    install.uninstall(home=home, ssh_config_only=True, out=Out())
    assert cfg.read_text() == original
    assert oct(cfg.stat().st_mode & 0o777) == "0o640"


def test_removing_an_include_placed_after_the_block_keeps_later_edits(
    home: Path,
) -> None:
    cfg = home / ".ssh/config"
    cfg.parent.mkdir(mode=0o700)
    cfg.write_text(REMOTE_APPROVAL_BLOCK + USER_CONFIG)
    install.install("t1", home=home, out=Out(), ssh_config=True)
    cfg.write_text(cfg.read_text() + "Host added\n  User me\n")
    install.uninstall(home=home, ssh_config_only=True, out=Out())
    assert (
        cfg.read_text()
        == REMOTE_APPROVAL_BLOCK + USER_CONFIG + "Host added\n  User me\n"
    )


def test_an_include_after_the_block_applies_to_every_host_not_just_the_last_stanza(
    home: Path,
) -> None:
    cfg = home / ".ssh/config"
    cfg.parent.mkdir(mode=0o700)
    cfg.write_text(REMOTE_APPROVAL_BLOCK)
    lay = install.Layout(home)
    (home / ".ssh/omarchy-auth-prompts.conf").write_text(
        "User gated\n"
    )  # a bare option, no Match
    cfg.write_bytes(install_ssh_config.with_include(cfg.read_bytes(), lay))

    def resolved(host: str) -> dict[str, str]:
        done = subprocess.run(
            ["/usr/bin/ssh", "-F", str(cfg), "-G", host],
            capture_output=True,
            text=True,
            check=True,
            stdin=subprocess.DEVNULL,
        )
        return dict(row.split(" ", 1) for row in done.stdout.splitlines() if " " in row)

    assert resolved("other")["user"] == "gated"
    assert resolved("seat")["user"] == "gated"


def test_an_unterminated_remote_approval_block_gets_no_include(home: Path) -> None:
    cfg = home / ".ssh/config"
    cfg.parent.mkdir(mode=0o700)
    broken = "# >>> remote-approval (managed; remote-approval-install) >>>\nHost seat\n  Tag no-auth-turn\n"
    cfg.write_text(broken)
    out = Out()
    install.install("t1", home=home, out=out, ssh_config=True)
    assert cfg.read_text() == broken
    assert any("warning" in line and "never ends" in line for line in out.lines)
    assert "ssh_config" not in (install.load_manifest(install.Layout(home)) or {})
    problem = install.status(home=home)["ssh_config_problem"]
    assert isinstance(problem, str)
    assert "never ends" in problem


@pytest.mark.parametrize("block", ["", REMOTE_APPROVAL_BLOCK])
def test_a_crlf_config_gets_crlf_lines_and_loses_them_again(
    home: Path, block: str
) -> None:
    cfg = home / ".ssh/config"
    cfg.parent.mkdir(mode=0o700)
    original = (block + USER_CONFIG).replace("\n", "\r\n").encode()
    cfg.write_bytes(original)
    install.install("t1", home=home, out=Out(), ssh_config=True)
    edited = cfg.read_bytes()
    assert edited.count(b"\n") == edited.count(b"\r\n")
    cfg.write_bytes(
        edited + b"Host added\r\n  User me\r\n"
    )  # a later edit: no hash restore
    install.uninstall(home=home, ssh_config_only=True, out=Out())
    assert cfg.read_bytes() == original + b"Host added\r\n  User me\r\n"


def test_include_into_a_new_config_file(home: Path) -> None:
    install.install("t1", home=home, out=Out(), ssh_config=True)
    cfg = home / ".ssh/config"
    assert oct(cfg.stat().st_mode & 0o777) == "0o600"
    install.uninstall(home=home, out=Out())
    assert not cfg.exists()


def test_shell_restart_only_when_no_prompt_is_live(
    home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = tmp_path / "restarts"
    stub = tmp_path / "restart-shell"
    stub.write_text(f"#!/bin/sh\necho restart >> {calls}\n")
    stub.chmod(0o755)
    card = tmp_path / "rt/ssh-askpass/r.0a1b2c3d4e5f"
    card.parent.mkdir(parents=True)
    os.mkfifo(card)
    out = Out()
    install.install("t1", home=home, out=out, restart=True)
    assert any(
        "SSH askpass card" in line for line in out.lines
    )  # fresh: its askpass may not have opened it yet
    old = time.time() - 60
    os.utime(card, (old, old))
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_RESTART_SHELL", str(stub))
    install.install(
        "t1", home=home, out=Out(), restart=True
    )  # old orphan: the restart proceeds
    for _ in range(50):
        if calls.exists():
            break
        subprocess.run(["sleep", "0.05"], check=True)
    assert calls.read_text() == "restart\n"
    calls.unlink()
    monkeypatch.delenv("OMARCHY_AUTH_PROMPTS_RESTART_SHELL")
    fd = os.open(card, os.O_RDWR)  # held open: a live prompt
    try:
        out = Out()
        install.install("t1", home=home, out=out, restart=True)
        assert any(
            "Restart the shell later" in line and "SSH askpass card" in line
            for line in out.lines
        )
    finally:
        os.close(fd)
    card.unlink()
    out = Out()
    install.install("t1", home=home, out=out, restart=True)
    assert "Shell restart skipped (test mode)." in out.lines  # no stub: nothing runs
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


def test_removing_the_include_is_byte_exact_with_latin1_and_crlf(home: Path) -> None:
    cfg = home / ".ssh/config"
    cfg.parent.mkdir(mode=0o700)
    cfg.write_bytes(b"Host lab\r\n  HostName 127.0.0.9\r\n  # caf\xe9\r\n")
    install.install("t1", home=home, out=Out(), ssh_config=True)
    edited = cfg.read_bytes()
    assert edited.startswith(install_ssh_config.INCLUDE_COMMENT.encode())
    # an editor converted our two lines to CRLF and added a Latin-1 line
    crlf = (
        edited.replace(b"\n", b"\r\n").replace(b"\r\r\n", b"\r\n")
        + b"Host \xfc\r\n  User me\r\n"
    )
    cfg.write_bytes(crlf)
    install.uninstall(home=home, out=Out())
    ours = (
        install_ssh_config.INCLUDE_COMMENT.encode() + b"\r\n",
        install_ssh_config.include_line(install.Layout(home)).encode() + b"\r\n",
    )
    expected = crlf.replace(ours[0], b"", 1).replace(ours[1] + b"\r\n", b"", 1)
    assert cfg.read_bytes() == expected
    assert b"caf\xe9" in expected
    assert b"Include" not in expected


@pytest.mark.parametrize("who", ["pkexec", "polkit-agent-helper-1", "askpass"])
def test_restart_guard_sees_live_prompt_processes(
    home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, who: str
) -> None:
    calls = tmp_path / "restarts"
    stub = tmp_path / "restart-shell"
    stub.write_text(f"#!/bin/sh\necho restart >> {calls}\n")
    stub.chmod(0o755)
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_RESTART_SHELL", str(stub))
    child = (
        _fake_askpass(tmp_path) if who == "askpass" else _named_sleeper(tmp_path, who)
    )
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
    return subprocess.run(
        ["/usr/bin/python3", "-I", str(install.REPO / "install.py"), *args],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
        stdin=subprocess.DEVNULL,
    )


def test_installer_runs_as_a_program(home: Path) -> None:
    done = _installer("--help")
    assert done.returncode == 0, done.stderr
    assert "install" in done.stdout
    done = _installer("status")
    assert done.returncode == 0, done.stderr
    assert '"installed": false' in done.stdout


def test_installer_program_install_then_uninstall(home: Path, tmp_path: Path) -> None:
    card = tmp_path / "AuthCard.qml"
    card.write_bytes(b"import QtQuick\nItem {}\n")
    done = _installer(
        "install", "--allow-dirty", "--no-restart", "--auth-card", str(card)
    )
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


@pytest.mark.parametrize(
    "bad", ["%", "'", '"', "\\", " ", "\t", "\x01", "*", "?", "[", "\x85"]
)
def test_unsafe_install_paths_are_refused_before_anything_is_written(
    tmp_path: Path, bad: str
) -> None:
    odd = tmp_path / f"h{bad}me"
    odd.mkdir()
    with pytest.raises(install.InstallError, match="unsafe character"):
        install.install("t1", home=odd, out=Out())
    assert list(odd.iterdir()) == []


def test_a_fifo_held_by_a_child_process_is_busy_and_an_orphan_is_not(
    tmp_path: Path,
) -> None:
    fifo = tmp_path / "rt/ssh-askpass/r.0a1b2c3d4e5f"
    fifo.parent.mkdir(parents=True)
    os.mkfifo(fifo)
    assert install.shell_busy() == ["an SSH askpass card"]  # fresh orphan
    os.utime(fifo, (time.time() - 60, time.time() - 60))
    assert install.shell_busy() == []
    child = subprocess.Popen(
        [
            "/usr/bin/python3",
            "-c",
            "import os,sys,time\n"
            "fd=os.open(sys.argv[1], os.O_RDWR); print('x', flush=True); time.sleep(30)",
            str(fifo),
        ],
        stdout=subprocess.PIPE,
        text=True,
    )
    try:
        assert child.stdout is not None
        child.stdout.readline()
        assert install.shell_busy() == ["an SSH askpass card"]
    finally:
        child.kill()
        child.wait()
    assert install.shell_busy() == []


def test_the_installed_launcher_runs_status_and_uninstall_without_a_checkout(
    home: Path,
) -> None:
    before = snapshot(home)
    install.install("t1", home=home, out=Out())
    lay = install.Layout(home)
    launcher = lay.bin / "omarchy-auth-prompts"
    assert os.access(launcher, os.X_OK)
    assert (lay.releases / "t1/install.py").is_file()
    assert str(install.REPO) not in launcher.read_text()
    done = subprocess.run(
        [str(launcher), "status"],
        capture_output=True,
        text=True,
        cwd="/",
        timeout=60,
        check=False,
        stdin=subprocess.DEVNULL,
    )
    assert done.returncode == 0, done.stderr
    assert '"current": "t1"' in done.stdout
    done = subprocess.run(
        [str(launcher), "install"],
        capture_output=True,
        text=True,
        cwd="/",
        timeout=60,
        check=False,
        stdin=subprocess.DEVNULL,
    )
    assert done.returncode == 1
    assert "install from a checkout" in done.stderr
    done = subprocess.run(
        [str(launcher), "uninstall", "--no-restart"],
        capture_output=True,
        text=True,
        cwd="/",
        timeout=60,
        check=False,
        stdin=subprocess.DEVNULL,
    )
    assert done.returncode == 0, done.stderr
    assert snapshot(home) == before


@pytest.mark.parametrize(
    "name",
    ["authprompts/ssh/askpass.py", "authprompts/turns/turns.py", "bin/pkexec-queued"],
)
def test_release_tampering_refused_before_activation(home: Path, name: str) -> None:
    release = install.build("seat", home=home, out=Out())
    (release / name).write_text("changed\n")
    lay = install.Layout(home)
    with pytest.raises(install.InstallError, match="release digest"):
        install.Installer(lay, install.new_manifest(), Out()).activate("seat")
    assert not lay.bin.exists()
    assert not lay.current.exists()


def test_build_preserves_active_manifest_and_refuses_active_replacement(
    home: Path,
) -> None:
    install.install("ordinary", home=home, out=Out())
    lay = install.Layout(home)
    manifest = lay.manifest.read_bytes()
    current = lay.current.read_bytes()
    install.build("candidate", home=home, out=Out())
    assert lay.manifest.read_bytes() == manifest
    assert lay.current.read_bytes() == current
    with pytest.raises(install.InstallError, match="active release"):
        install.build("ordinary", home=home, out=Out())
    assert lay.manifest.read_bytes() == manifest


def test_cli_build_never_calls_install(
    home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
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
    card = tmp_path / "AuthCard.qml"
    card.write_bytes(b"import QtQuick\nItem {}\n")
    version = f"clean-card-{hashlib.sha256(card.read_bytes()).hexdigest()[:12]}"
    assert install.main(["build", "--auth-card", str(card)]) == 0
    assert calls == [(version, {"auth_card": card})]


def _cache_fixture(release: Path) -> Path:
    module = release / "lib/inert_cache_probe.py"
    module.write_text("VALUE = 'reviewed-source'\n")
    done = subprocess.run(
        [
            install.PYTHON,
            "-I",
            "-c",
            "import importlib.util,py_compile,sys; py_compile.compile(sys.argv[1],doraise=True); "
            "print(importlib.util.cache_from_source(sys.argv[1]))",
            str(module),
        ],
        capture_output=True,
        text=True,
        check=True,
        stdin=subprocess.DEVNULL,
    )
    (release / "RELEASE.json").write_text(json.dumps(install.release_hashes(release)))
    return Path(done.stdout.strip())


def test_activation_rejects_valid_header_changed_executable_cache(home: Path) -> None:
    release = install.build("cache", home=home, out=Out())
    cache = _cache_fixture(release)
    done = subprocess.run(
        [
            install.PYTHON,
            "-I",
            "-B",
            "-c",
            "import marshal,sys; from pathlib import Path; p=Path(sys.argv[1]); raw=p.read_bytes(); "
            "p.write_bytes(raw[:16]+marshal.dumps(compile(\"VALUE = 'untracked-cache'\\n\",sys.argv[2],'exec'))); "
            "sys.path.insert(0,str(p.parent.parent)); import inert_cache_probe; print(inert_cache_probe.VALUE)",
            str(cache),
            str(release / "lib/inert_cache_probe.py"),
        ],
        capture_output=True,
        text=True,
        check=True,
        stdin=subprocess.DEVNULL,
    )
    assert done.stdout.strip() == "untracked-cache"
    assert (
        release / "lib/inert_cache_probe.py"
    ).read_text() == "VALUE = 'reviewed-source'\n"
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
    done = subprocess.run(
        [
            install.PYTHON,
            "-I",
            "-c",
            "import sys; sys.path.insert(0,sys.argv[1]); import inert_cache_probe; print(inert_cache_probe.VALUE)",
            str(release / "lib"),
        ],
        capture_output=True,
        text=True,
        check=True,
        stdin=subprocess.DEVNULL,
    )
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
        cache.symlink_to(release / "lib/pam_edit.py")
    else:
        os.mkfifo(cache)
    lay = install.Layout(home)
    with pytest.raises(install.InstallError, match=r"unsafe.*release"):
        install.Installer(lay, install.new_manifest(), Out()).activate("cache")
    assert not lay.current.exists()


def test_staged_cache_hashes_exist_before_launcher_imports(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    original = install.verify

    def checked(stage: Path, version: str) -> None:
        hashes = json.loads((stage / "RELEASE.json").read_text())
        caches = list(stage.glob("lib/__pycache__/*.pyc"))
        assert caches
        assert all(
            hashes[str(path.relative_to(stage))] == install.sha256(path)
            for path in caches
        )
        original(stage, version)

    monkeypatch.setattr(install, "verify", checked)
    install.build("cache", home=home, out=Out())


def test_checkout_bytecode_is_never_copied(
    home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = python_source(tmp_path, None)
    cache = source / "tools/__pycache__/poison.pyc"
    cache.parent.mkdir()
    cache.write_bytes(b"unreviewed bytecode")
    monkeypatch.setattr(
        install, "RELEASE_FILES", ["tools/prog", "tools/__pycache__/*.pyc"]
    )
    monkeypatch.setattr(install, "LAUNCHERS", {"prog": "tools/prog"})
    monkeypatch.setattr(install, "PLUGINS", {})
    monkeypatch.setattr(install, "VERIFY", [])
    monkeypatch.setattr(install, "HOME_TEMPLATES", {})
    with pytest.raises(install.InstallError, match="source cache"):
        install.build("cache", home=home, source=source, out=Out())


def test_cache_drift_refused_before_any_staged_launcher_import(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    original = install.verify

    def corrupted(stage: Path, version: str) -> None:
        cache = next(stage.glob("authprompts/base/__pycache__/settings.*.pyc"))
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


RETIRED_LAUNCHERS = (
    "ssh",
    "privilege-ssh-entry",
    "privilege-connection",
    "privilege-refresh",
    "privilege-seat",
    "yk-has-cred",
    "yk-ssh",
)


def test_release_ships_no_retired_payload(home: Path) -> None:
    release = install.build("plain", home=home, out=Out())
    spec = install.ReleaseSpec.load(release)
    assert not set(RETIRED_LAUNCHERS) & spec.launchers.keys()
    assert not install.RETIRED_SEAT_LAUNCHERS & spec.launchers.keys()
    assert "ntw.privilege-seat" not in spec.plugins
    shipped = set(install.release_hashes(release))
    assert not [
        name
        for name in shipped
        if "privilege" in Path(name).name and not name.endswith(".qml")
    ]
    assert not [
        name
        for name in shipped
        if name.startswith(
            (
                "bin/yk-",
                "bin/ssh-seat",
                "ssh/seat-agent",
                "ssh-askpass/yk-ssh",
                "ssh-askpass/privilege-plugin",
            )
        )
    ]


def test_release_module_list_is_exactly_what_the_retained_programs_import() -> None:
    """The authprompts package, lib/ and polkit-dialog/fido_locks.py ship the modules the entry points import, no more, no fewer.
    A dotted import also needs every package above it (their __init__.py)."""
    repo = install.REPO
    seeds = [
        repo / "install.py",
        *(repo / rel for rel in install.LAUNCHERS.values()),
        *(repo / "polkit-dialog").glob("*.py"),
        *(repo / rel for rel in install.RELEASE_FILES if rel.startswith("bin/")),
    ]

    def module_files(dotted: str) -> set[Path]:
        """The files that `import dotted` runs: lib/<name>.py, polkit-dialog/<name>.py, or each package and module on the path."""
        for flat in (
            repo / "lib" / f"{dotted}.py",
            repo / "polkit-dialog" / f"{dotted}.py",
        ):
            if flat.is_file():
                return {flat}
        found: set[Path] = set()
        parts = dotted.split(".")
        for n in range(1, len(parts) + 1):
            base = repo.joinpath(*parts[:n])
            for candidate in (base / "__init__.py", base.with_suffix(".py")):
                if candidate.is_file():
                    found.add(candidate)
        return found if parts[0] == "authprompts" else set()

    def imports(path: Path) -> set[Path]:
        if (
            b"python3" not in path.read_bytes().split(b"\n", 1)[0]
            and path.suffix != ".py"
        ):
            return set()
        found: set[Path] = set()
        for node in ast.walk(ast.parse(path.read_text())):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    found |= module_files(alias.name)
            elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                found |= module_files(node.module)
                for alias in node.names:  # `from package import module`
                    found |= module_files(f"{node.module}.{alias.name}")
        return found

    needed: set[Path] = set()
    todo = [path for seed in seeds for path in imports(seed)]
    while todo:
        path = todo.pop()
        if path not in needed:
            needed.add(path)
            todo.extend(imports(path))
    shipped = {
        path
        for pattern in install.RELEASE_FILES
        if pattern.startswith(("authprompts/", "lib/", "polkit-dialog/fido_locks"))
        for path in repo.glob(pattern)
    }
    assert shipped == needed


def test_upgrade_retires_old_launchers_and_plugin_and_restores_the_users_ssh(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    lay = install.Layout(home)
    lay.bin.mkdir(parents=True)
    prior = b'#!/bin/sh\n# existing user SSH command\nexec /usr/bin/ssh "$@"\n'
    (lay.bin / "ssh").write_bytes(prior)
    (lay.bin / "ssh").chmod(0o700)
    with monkeypatch.context() as old:
        old.setitem(install.LAUNCHERS, "ssh", "bin/pkexec-queued")
        old.setitem(install.LAUNCHERS, "yk-has-cred", "bin/pkexec-queued")
        old.setitem(
            install.PLUGINS, "ntw.privilege-seat", ("polkit-dialog", ["manifest.json"])
        )
        install.install("legacy", home=home, out=Out())
    assert "bin/pkexec-queued" in (lay.bin / "ssh").read_text()
    (lay.bin / "yk-has-cred").write_text(
        (lay.bin / "yk-has-cred").read_text() + "# edited by hand\n"
    )
    assert (lay.plugins / "ntw.privilege-seat/manifest.json").is_file()

    out = Out()
    install.install("current", home=home, out=out)
    assert (lay.bin / "ssh").read_bytes() == prior
    assert (lay.bin / "ssh").stat().st_mode & 0o777 == 0o700
    assert (lay.bin / "yk-has-cred").read_text().endswith("# edited by hand\n")
    assert any("kept" in line and "yk-has-cred" in line for line in out.lines)
    assert not (lay.plugins / "ntw.privilege-seat").exists()
    assert (lay.bin / "pkexec-queued").is_file()
    m = install.load_manifest(lay)
    assert m is not None
    assert not [
        f
        for f in m["files"]
        if f.endswith(("/ssh", "/yk-has-cred")) or "privilege-seat" in f
    ]
    install.install("current-again", home=home, out=Out())
    assert install.status(home=home)["drift"] == []


def test_activation_refuses_a_release_with_the_retired_seat_signer(home: Path) -> None:
    install.install("current", home=home, out=Out())
    lay = install.Layout(home)
    old = install.build("old-seat", home=home, out=Out())
    spec = install.ReleaseSpec.load(old)
    spec.launchers["ssh-seat-job"] = "bin/pkexec-queued"
    (old / "INSTALL.json").write_text(spec.dump())
    (old / "RELEASE.json").write_text(json.dumps(install.release_hashes(old)))
    before = snapshot(home / ".local/bin")
    with pytest.raises(install.InstallError, match="retired seat signer"):
        install.Installer(
            lay, install.load_manifest(lay) or install.new_manifest(), Out()
        ).activate("old-seat")
    assert lay.current.read_text() == "current\n"
    assert snapshot(home / ".local/bin") == before


# ---- the installer matrix: a flat-lib release and a package release, both ways ----------------------


def assert_release_works(home: Path, version: str) -> None:
    """The active release is `version` and everything the user runs from it starts: each Python
    launcher answers --version, the installer launcher reports, and the polkit plugin's helper finds
    the fido_locks.py beside it."""
    lay = install.Layout(home)
    assert lay.current.read_text().strip() == version
    release = lay.releases / version
    for name, program in install.ReleaseSpec.load(release).launchers.items():
        assert (
            f"/{program}'" in (lay.bin / name).read_text()
        )  # the stub runs the *current* release's program
        if install.is_python(release / program):
            done = subprocess.run(
                [str(lay.bin / name), "--version"],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
                stdin=subprocess.DEVNULL,
            )
            assert done.returncode == 0, f"{name}: {done.stderr}"
            assert done.stdout.strip() == version
    done = subprocess.run(
        [str(lay.bin / "omarchy-auth-prompts"), "status"],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
        stdin=subprocess.DEVNULL,
    )
    assert done.returncode == 0, done.stderr
    assert install.status(home=home)["drift"] == []
    plugin = lay.plugins / "ntw.polkit"
    done = subprocess.run(
        ["/usr/bin/python3", "-I", str(plugin / "security-key-status.py"), "--help"],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
        stdin=subprocess.DEVNULL,
    )
    assert done.returncode == 0, done.stderr
    assert (plugin / "fido_locks.py").is_file()


def test_a_package_release_keeps_the_root_modules_where_the_root_half_installs_them_from(
    home: Path,
) -> None:
    release = install.build("pkg", home=home, out=Out())
    assert (release / "authprompts/turns/turns.py").is_file()
    assert sorted(p.name for p in (release / "lib").glob("*.py")) == [
        "auth_apply.py",
        "pam_edit.py",
        "pam_waiter.py",
        "system_apply.py",
    ]
    assert (release / "polkit-dialog/fido_locks.py").is_file()


def test_upgrading_from_a_flat_lib_release_to_the_package_release(
    home: Path, tmp_path: Path, flat_checkout: Path
) -> None:
    flat = install_flat_release(flat_checkout, home, tmp_path)
    assert_release_works(home, flat)
    lay = install.Layout(home)
    assert (lay.releases / flat / "lib/turns.py").is_file()
    assert not (lay.releases / flat / "authprompts").exists()
    flat_fido = (lay.releases / flat / "polkit-dialog/fido_locks.py").read_text()
    assert ast.dump(ast.parse(flat_fido)) == ast.dump(
        ast.parse((install.REPO / "polkit-dialog/fido_locks.py").read_text())
    )

    install.install("pkg", home=home, out=Out())
    assert_release_works(home, "pkg")
    assert (lay.plugins / "ntw.polkit/fido_locks.py").read_bytes() == (
        install.REPO / "polkit-dialog/fido_locks.py"
    ).read_bytes()
    assert (lay.releases / flat).is_dir()  # the flat release stays for the way back


def test_rolling_back_to_a_flat_lib_release_leaves_a_working_flat_tree(
    home: Path, tmp_path: Path, flat_checkout: Path
) -> None:
    flat = install_flat_release(flat_checkout, home, tmp_path)
    install.install("pkg", home=home, out=Out())
    out = Out()
    install.rollback(home=home, out=out)
    assert_release_works(home, flat)
    lay = install.Layout(home)
    for name, program in install.ReleaseSpec.load(
        lay.releases / flat
    ).launchers.items():
        text = (lay.bin / name).read_text()
        assert "authprompts" not in text  # nothing package-layout is left behind
        assert "/pkg" not in text
        assert f"/{program}'" in text
    for plugin in (lay.plugins / "ntw.polkit", lay.plugins / "ntw.ssh-askpass"):
        assert plugin.is_dir()
    assert (lay.plugins / "ntw.polkit/fido_locks.py").read_bytes() == (
        lay.releases / flat / "polkit-dialog/fido_locks.py"
    ).read_bytes()
    install.install("pkg-again", home=home, out=Out())  # and forward again
    assert_release_works(home, "pkg-again")
