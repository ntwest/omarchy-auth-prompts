"""yk-ssh: ssh must not see a terminal on stderr, or it prints the touch notice there, not in the card."""

from __future__ import annotations

import os
import pty
import subprocess
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pathlib import Path

from conftest import REPO

YK_SSH = REPO / "ssh-askpass/yk-ssh"


def test_ssh_gets_a_non_terminal_stderr_and_errors_still_reach_the_caller(tmp_path: Path) -> None:
    fake = tmp_path / "ssh"
    fake.write_text('#!/bin/sh\n[ -t 2 ] && echo tty || echo notty\necho "$SSH_ASKPASS_REQUIRE"\n'
                    'echo "ssh: an error" >&2\n')
    fake.chmod(0o755)
    leader, follower = pty.openpty()
    try:
        env = {**os.environ, "PATH": f"{tmp_path}:/usr/bin:/bin", "HOME": str(tmp_path)}
        done = subprocess.run([str(YK_SSH), "host", "true"], stdout=subprocess.PIPE, stderr=follower,
                              env=env, text=True, timeout=10, check=False)
        os.close(follower)
        err = b""
        try:
            while chunk := os.read(leader, 1024):
                err += chunk
        except OSError:  # EIO: the pty has no writer left
            pass
    finally:
        os.close(leader)
    assert done.stdout.split() == ["notty", "force"]
    assert b"ssh: an error" in err
