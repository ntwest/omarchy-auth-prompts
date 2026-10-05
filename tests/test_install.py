"""install.py in a temp HOME: install, re-install, upgrade, rollback, uninstall, drift, guards."""

from __future__ import annotations

import os
import pwd
import subprocess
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
        assert sorted(p.name for p in d.iterdir()) == sorted([*names, *install.PLUGIN_GENERATED.get(plugin, {})])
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
    fake.write_text('#!/bin/sh\necho "t1 $*"\n')       # a harmless stand-in for the real program
    done = subprocess.run([str(lay.bin / name), "a b", "c"], capture_output=True, text=True, check=True)
    assert done.stdout == "t1 a b c\n"


def test_python_launchers_print_the_release_version(home: Path) -> None:
    install.install("t1", home=home, out=Out())
    lay = install.Layout(home)
    for name, program in install.LAUNCHERS.items():
        if install.is_python(lay.releases / "t1" / program):
            done = subprocess.run([str(lay.bin / name), "--version"], capture_output=True, text=True, check=True)
            assert done.stdout == "t1\n"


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
