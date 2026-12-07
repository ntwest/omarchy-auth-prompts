"""Real ssh against a throwaway localhost sshd with an ordinary key: no security key involved.

Checks what fakes cannot: when Match exec runs, double parsing, -G/-O, ControlMaster, ProxyJump,
the watchdog against real ssh states. Test mode throughout (HOME, runtime and state in temp dirs,
stub fido2-token and notifier); ssh always gets -F, never the real ~/.ssh/config. Skipped when
/usr/bin/sshd is missing or will not start as this user. Each test has its own sshd, port, HOME,
runtime and ControlPath dir; the module shares one xdist worker with the other timing tests.
"""

from __future__ import annotations

import getpass
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from functools import partial
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

REPO = Path(__file__).resolve().parent.parent
SSHD = Path("/usr/bin/sshd")
pytestmark = pytest.mark.xdist_group("timing")


@dataclass
class Lab:
    dir: Path
    config: Path
    env: dict[str, str]

    def ssh(
        self,
        *args: str,
        env: dict[str, str] | None = None,
        start_new_session: bool = False,
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["/usr/bin/ssh", "-F", str(self.config), *args],
            capture_output=True,
            text=True,
            env=env or self.env,
            timeout=30,
            check=False,
            stdin=subprocess.DEVNULL,
            start_new_session=start_new_session,
        )

    def popen(
        self, *args: str, env: dict[str, str] | None = None
    ) -> subprocess.Popen[str]:
        return subprocess.Popen(
            ["/usr/bin/ssh", "-F", str(self.config), *args],
            text=True,
            env=env or self.env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

    def registrations(self) -> list[str]:
        log = self.dir / "gate.log"
        return log.read_text().splitlines() if log.exists() else []

    def entries(self) -> list[dict[str, object]]:
        done = subprocess.run(
            [str(REPO / "bin/auth-turn"), "list", "--json"],
            capture_output=True,
            text=True,
            env=self.env,
            check=True,
        )
        data: dict[str, list[dict[str, object]]] = json.loads(done.stdout)
        return data["entries"]


def wait_for(predicate: Callable[[], bool], timeout: float) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.05)
    return predicate()


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def listening(sshd: subprocess.Popen[bytes], log: Path, port: int) -> bool:
    """sshd bound its port, or gave up (then poll() is set)."""
    if sshd.poll() is not None:
        return True
    try:
        return f"Server listening on 127.0.0.1 port {port}." in log.read_text()
    except OSError:
        return False


def start_sshd(tmp_path: Path) -> tuple[subprocess.Popen[bytes], int] | None:
    """sshd on a free port. Another test can take the port between the probe and sshd's bind;
    then sshd exits ("Address already in use") and this tries a new port."""
    for attempt in range(5):
        port = free_port()
        log = tmp_path / f"sshd-{attempt}.log"
        cfg = tmp_path / "sshd_config"
        cfg.write_text(
            f"Port {port}\nListenAddress 127.0.0.1\nHostKey {tmp_path / 'host'}\nPidFile {tmp_path / 'sshd.pid'}\n"
            f"AuthorizedKeysFile {tmp_path / 'authorized_keys'}\nUsePAM no\nStrictModes no\n"
            "PasswordAuthentication no\nKbdInteractiveAuthentication no\n"
        )
        sshd = subprocess.Popen(
            [str(SSHD), "-D", "-f", str(cfg), "-E", str(log)],
            env={k: v for k, v in os.environ.items() if k != "NOTIFY_SOCKET"},
        )
        wait_for(partial(listening, sshd, log, port), 10)
        if sshd.poll() is None and listening(sshd, log, port):
            return sshd, port
        sshd.kill()
        sshd.wait()
    return None


def stub(path: Path, text: str) -> str:
    path.write_text(text)
    path.chmod(0o755)
    return str(path)


PTY_SSH = (
    "import fcntl,os,sys,termios\n"
    "fd=int(sys.argv[1])\n"
    "os.setsid()\n"
    "fcntl.ioctl(fd,termios.TIOCSCTTY,0)\n"
    "os.dup2(fd,0);os.dup2(fd,1);os.dup2(fd,2)\n"
    "os.execv(sys.argv[2],sys.argv[2:])\n"
)


def pty_ssh(lab: Lab, *args: str, env: dict[str, str]) -> tuple[int, str]:
    """Run SSH in a fresh session that owns a private controlling terminal."""
    master, slave = os.openpty()
    command = [
        sys.executable,
        "-I",
        "-c",
        PTY_SSH,
        str(slave),
        "/usr/bin/ssh",
        "-F",
        str(lab.config),
        *args,
    ]
    process = subprocess.Popen(command, env=env, pass_fds=(slave,), close_fds=True)
    os.close(slave)
    try:
        returncode = process.wait(timeout=30)
        chunks: list[bytes] = []
        while True:
            try:
                chunk = os.read(master, 4096)
            except OSError:
                break
            if not chunk:
                break
            chunks.append(chunk)
    finally:
        os.close(master)
        if process.poll() is None:
            process.kill()
            process.wait()
    return returncode, b"".join(chunks).decode(errors="replace")


@pytest.fixture
def lab(tmp_path: Path) -> Iterator[Lab]:
    if not SSHD.exists():
        pytest.skip("no sshd")
    for name in ("host", "user"):
        subprocess.run(
            [
                "/usr/bin/ssh-keygen",
                "-q",
                "-t",
                "ed25519",
                "-N",
                "",
                "-f",
                str(tmp_path / name),
            ],
            check=True,
        )
    (tmp_path / "authorized_keys").write_text((tmp_path / "user.pub").read_text())
    (tmp_path / "authorized_keys").chmod(0o600)
    started = start_sshd(tmp_path)
    if started is None:
        pytest.skip("sshd did not start as this user")
    sshd, port = started
    conf = (
        (REPO / "ssh/omarchy-auth-prompts.conf.in")
        .read_text()
        .replace("@BIN@", str(REPO / "bin"))
    )
    (tmp_path / "gate.conf").write_text(conf)
    config = tmp_path / "ssh_config"
    config.write_text(
        f"Include {tmp_path / 'gate.conf'}\n"
        f"Host lab jump\n  HostName 127.0.0.1\n  Port {port}\n  User {getpass.getuser()}\n"
        f"  IdentityFile {tmp_path / 'user'}\n  IdentitiesOnly yes\n  StrictHostKeyChecking no\n"
        f"  UserKnownHostsFile {tmp_path / 'known_hosts'}\n  BatchMode no\n"
    )
    env = {
        **os.environ,
        "OMARCHY_AUTH_PROMPTS_TEST": "1",
        "OMARCHY_AUTH_TURN_LOG": str(tmp_path / "gate.log"),
        "OMARCHY_AUTH_TURN_GRACE": "3",
        "OMARCHY_AUTH_PROMPTS_FIDO2_TOKEN": stub(
            tmp_path / "fido2-token", "#!/bin/sh\necho 'pin retries: 8'\n"
        ),
        "OMARCHY_AUTH_PROMPTS_NOTIFY": stub(
            tmp_path / "notify", f'#!/bin/sh\necho "$@" >> {tmp_path / "notified"}\n'
        ),
    }
    try:
        yield Lab(dir=tmp_path, config=config, env=env)
    finally:
        sshd.kill()
        sshd.wait()


def test_one_turn_per_connection_released_when_ssh_exits(lab: Lab) -> None:
    done = lab.ssh("lab", "true")
    assert done.returncode == 0, done.stderr
    assert len(lab.registrations()) == 1
    assert wait_for(lambda: lab.entries() == [], 3)  # ssh exited: no grace needed


def test_batch_mode_without_tty_queues_with_askpass(lab: Lab) -> None:
    askpass = stub(lab.dir / "askpass", "#!/bin/sh\nexit 1\n")
    done = lab.ssh(
        "-o",
        "BatchMode=yes",
        "lab",
        "true",
        env={**lab.env, "SSH_ASKPASS": askpass, "DISPLAY": ":0"},
        start_new_session=True,
    )
    assert done.returncode == 0, done.stderr
    assert len(lab.registrations()) == 1
    assert wait_for(lambda: lab.entries() == [], 3)


def test_batch_mode_with_controlling_tty_refuses_without_turn(lab: Lab) -> None:
    returncode, output = pty_ssh(lab, "-o", "BatchMode=yes", "lab", "true", env=lab.env)
    assert returncode != 0
    assert "open the connection with plain ssh first" in output
    assert lab.registrations() == []
    assert lab.entries() == []


def test_batch_mode_with_controlling_tty_and_forced_askpass_queues(lab: Lab) -> None:
    askpass = stub(lab.dir / "askpass", "#!/bin/sh\nexit 1\n")
    returncode, output = pty_ssh(
        lab,
        "-o",
        "BatchMode=yes",
        "lab",
        "true",
        env={**lab.env, "SSH_ASKPASS": askpass, "SSH_ASKPASS_REQUIRE": "force"},
    )
    assert returncode == 0, output
    assert len(lab.registrations()) == 1
    assert wait_for(lambda: lab.entries() == [], 3)


def test_dash_G_dash_O_and_options_after_the_destination_take_no_turn(lab: Lab) -> None:
    assert lab.ssh("-G", "lab").returncode == 0
    lab.ssh("-O", "check", "lab")
    assert lab.ssh("lab", "-G").returncode == 0
    assert lab.registrations() == []


def test_proxyjump_shares_the_turn(lab: Lab) -> None:
    done = lab.ssh("-J", "jump", "lab", "true")
    assert done.returncode == 0, done.stderr
    assert len(lab.registrations()) == 1


def test_control_master_client_takes_no_turn(lab: Lab) -> None:
    short = tempfile.mkdtemp(dir="/tmp")  # Unix socket paths are short
    try:
        cm = [
            "-o",
            "ControlMaster=auto",
            "-o",
            f"ControlPath={short}/%C",
            "-o",
            "ControlPersist=30",
        ]
        assert lab.ssh(*cm, "-fN", "lab").returncode == 0
        assert lab.ssh(*cm, "-o", "BatchMode=yes", "lab", "true").returncode == 0
        lab.ssh(*cm, "-O", "exit", "lab")
        assert len(lab.registrations()) == 1
    finally:
        shutil.rmtree(short, ignore_errors=True)


def test_control_master_client_with_tty_and_forced_askpass_takes_no_turn(
    lab: Lab,
) -> None:
    short = tempfile.mkdtemp(dir="/tmp")
    try:
        cm = [
            "-o",
            "ControlMaster=auto",
            "-o",
            f"ControlPath={short}/%C",
            "-o",
            "ControlPersist=30",
        ]
        assert lab.ssh(*cm, "-fN", "lab").returncode == 0
        askpass = stub(lab.dir / "askpass", "#!/bin/sh\nexit 1\n")
        returncode, output = pty_ssh(
            lab,
            *cm,
            "-o",
            "BatchMode=yes",
            "lab",
            "true",
            env={**lab.env, "SSH_ASKPASS": askpass, "SSH_ASKPASS_REQUIRE": "force"},
        )
        assert returncode == 0, output
        lab.ssh(*cm, "-O", "exit", "lab")
        assert len(lab.registrations()) == 1
    finally:
        shutil.rmtree(short, ignore_errors=True)


def test_session_without_key_use_is_released_after_grace(lab: Lab) -> None:
    session = lab.popen("lab", "sleep", "8")
    try:
        assert wait_for(lambda: len(lab.entries()) == 1, 5)
        started = time.monotonic()
        assert wait_for(lambda: lab.entries() == [], 8)
        assert time.monotonic() - started >= 2.0  # grace 3 s from the turn
        assert session.poll() is None  # still logged in
    finally:
        session.kill()
        session.wait()


def test_pkexec_queued_waits_behind_a_held_ssh_turn(lab: Lab) -> None:
    out = lab.dir / "pk.log"
    env = {
        **lab.env,
        "PKEXEC": stub(lab.dir / "pkexec", f"#!/bin/sh\ndate +%s.%N >> {out}\n"),
    }
    session = lab.popen("lab", "sleep", "8")
    try:
        assert wait_for(lambda: len(lab.entries()) == 1, 5)
        asked = time.time()
        done = subprocess.run(
            [str(REPO / "bin/pkexec-queued"), "/usr/bin/true"],
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        assert done.returncode == 0, done.stderr
        assert "waiting for another authentication to finish" in done.stderr
        assert (
            float(out.read_text().split()[0]) - asked >= 1.5
        )  # held until the grace ran out
    finally:
        session.kill()
        session.wait()


def test_a_question_in_the_askpass_keeps_the_turn(lab: Lab) -> None:
    # A host-key question through a slow askpass: ssh waits on its askpass child with no key use;
    # the grace (1.5 s) must not run out while the question is open (4 s).
    asked = lab.dir / "asked"
    askpass = stub(
        lab.dir / "askpass", f'#!/bin/sh\necho "$1" > {asked}\nsleep 4\necho yes\n'
    )
    env = {
        **lab.env,
        "OMARCHY_AUTH_TURN_GRACE": "1.5",
        "SSH_ASKPASS": askpass,
        "SSH_ASKPASS_REQUIRE": "force",
    }
    session = lab.popen(
        "-o",
        "BatchMode=no",
        "-o",
        "StrictHostKeyChecking=ask",
        "-o",
        f"UserKnownHostsFile={lab.dir / 'fresh_known_hosts'}",
        "lab",
        "true",
        env=env,
    )
    try:
        assert wait_for(asked.exists, 5)
        time.sleep(2.5)  # past the grace, question still open
        assert session.poll() is None
        assert len(lab.entries()) == 1
        assert session.wait(timeout=15) == 0
        assert wait_for(lambda: lab.entries() == [], 3)
        assert "continue connecting" in asked.read_text()
    finally:
        if session.poll() is None:
            session.kill()
            session.wait()


@pytest.mark.skipif(
    shutil.which("socat") is None, reason="needs socat for a ProxyCommand"
)
def test_a_proxycommand_child_is_not_a_question(lab: Lab) -> None:
    env = {**lab.env, "OMARCHY_AUTH_TURN_GRACE": "1.5"}
    session = lab.popen(
        "-o", "ProxyCommand=socat - TCP:127.0.0.1:%p", "lab", "sleep", "8", env=env
    )
    try:
        assert wait_for(lambda: len(lab.entries()) == 1, 5)
        assert wait_for(
            lambda: lab.entries() == [], 5
        )  # released on grace, session goes on
        assert session.poll() is None
    finally:
        session.kill()
        session.wait()
