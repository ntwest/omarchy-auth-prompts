#!/usr/bin/python3 -I
"""Build the factual inactive production-candidate inventory."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path


def main(argv: list[str] | None = None) -> int:
    """Build one new candidate directory from fixed local build inputs."""
    root = Path(__file__).resolve().parents[2]
    sys.path[:0] = [str(root / "lib")]
    from privilege_candidate_builder import ProductionCandidateBuilder

    parser = argparse.ArgumentParser(prog="build-production-candidate")
    parser.add_argument("destination", type=Path)
    parser.add_argument(
        "--native-build", type=Path, default=root / ".privilege-build/native"
    )
    parser.add_argument(
        "--crypto-build",
        type=Path,
        default=root / ".privilege-build/crypto/review23-production",
    )
    arguments = parser.parse_args(argv)
    ProductionCandidateBuilder(
        source_root=root,
        native_build=arguments.native_build,
        crypto_build=arguments.crypto_build,
    ).build(arguments.destination)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
