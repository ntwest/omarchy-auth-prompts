#!/usr/bin/python3 -I
"""Launch the reviewed production agent only with its matching installed OpenSSH."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

VERSION = "10.6p1"
SOURCE_TREE_SHA256 = "47f321096c6163850d5b0827810b8cde8f98e2ab16f329503f8f18959e02f07e"

type Json = str | int | float | bool | list[Json] | dict[str, Json] | None


def validate(build: Path) -> None:
    result = subprocess.run(
        ["/usr/bin/ssh", "-V"], capture_output=True, text=True, check=False, timeout=5
    )
    banner = (result.stdout + result.stderr).split()
    if result.returncode != 0 or not banner or banner[0] != f"OpenSSH_{VERSION},":
        raise ValueError(f"installed OpenSSH must match reviewed {VERSION}")
    entries = (build / "artifacts.sha256").read_text().splitlines()
    seen: set[str] = set()
    for line in entries:
        digest, name = line.split()
        if (
            name
            not in {
                "omarchy-seat-agent",
                "ssh-sk-helper",
                "run-seat-agent",
                "manifest.json",
            }
            or name in seen
        ):
            raise ValueError("invalid production artifact manifest")
        seen.add(name)
        with (build / name).open("rb") as artifact:
            if hashlib.file_digest(artifact, "sha256").hexdigest() != digest:
                raise ValueError("production artifact digest mismatch")
    if seen != {
        "omarchy-seat-agent",
        "ssh-sk-helper",
        "run-seat-agent",
        "manifest.json",
    }:
        raise ValueError("incomplete production artifact manifest")

    metadata: Json = json.loads((build / "manifest.json").read_text())
    if (
        not isinstance(metadata, dict)
        or metadata.get("schema") != 1
        or metadata.get("mode") != "production"
        or metadata.get("version") != VERSION
        or metadata.get("source_tree_sha256") != SOURCE_TREE_SHA256
    ):
        raise ValueError("incompatible production metadata")


def main() -> None:
    build = Path(__file__).resolve().parent
    try:
        validate(build)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        print(f"seat agent refused: {exc}", file=sys.stderr)
        sys.exit(2)
    if sys.argv[1:] == ["--validate-only"]:
        return
    env = {**os.environ, "SSH_SK_HELPER": str(build / "ssh-sk-helper")}
    os.execve(
        build / "omarchy-seat-agent",
        [str(build / "omarchy-seat-agent"), *sys.argv[1:]],
        env,
    )


if __name__ == "__main__":
    main()
