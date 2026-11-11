from __future__ import annotations

import subprocess
import sys
import zipfile
from pathlib import Path


def test_launch_bundle_is_deterministic_and_passes_real_cli_arguments(
    tmp_path: Path,
) -> None:
    repository = Path(__file__).resolve().parent.parent
    builder = repository / "privilege/packaging/build-scoped-relay-launch.py"
    first = tmp_path / "first"
    second = tmp_path / "second"
    command = [sys.executable, builder, "--source-root", repository / "lib"]
    one = subprocess.run(
        [*command, first], capture_output=True, text=True, check=False, timeout=5
    )
    two = subprocess.run(
        [*command, second], capture_output=True, text=True, check=False, timeout=5
    )
    assert one.returncode == two.returncode == 0
    assert first.read_bytes() == second.read_bytes()
    assert first.stat().st_mode & 0o777 == 0o755
    with zipfile.ZipFile(first) as archive:
        assert archive.namelist() == [
            "__main__.py",
            "privilege_local_channel.py",
            "privilege_scoped_relay_client.py",
        ]
        assert (
            archive.read("__main__.py")
            == b"import sys\nfrom privilege_scoped_relay_client import main\nraise SystemExit(main(sys.argv[1:]))\n"
        )


def test_make_stages_the_scoped_relay_launcher(tmp_path: Path) -> None:
    repository = Path(__file__).resolve().parent.parent
    candidate = tmp_path / "candidate"
    completed = subprocess.run(
        [
            "make",
            "--silent",
            "build-privilege-root-relay",
            f"PRIVILEGE_ROOT_CANDIDATE={candidate}",
        ],
        cwd=repository,
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )
    assert completed.returncode == 0, completed.stderr
    assert (candidate / "root/privilege-scoped-relay-launch").is_file()
