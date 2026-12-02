"""ssh argument parsing for explicit BatchMode."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from authprompts.turns import ssh_args

if TYPE_CHECKING:
    from collections.abc import Sequence


@pytest.mark.parametrize(
    "argv",
    [
        ["ssh", "-o", "BatchMode=yes", "old-tower"],
        ["ssh", "-oBatchMode=YES", "old-tower"],
        ["ssh", "old-tower", "-o", "bAtChMoDe=YeS"],
        ["ssh", "-voBaTcHmOdE=yEs", "old-tower"],
    ],
)
def test_explicit_batch_mode_yes_recognizes_ssh_options_before_and_after_destination(
    argv: Sequence[str],
) -> None:
    assert ssh_args.explicit_batch_mode_yes(argv)


@pytest.mark.parametrize(
    "argv",
    [
        ["ssh", "-o", "BatchMode=no", "old-tower"],
        ["ssh", "-o", "BatchMode=no", "-oBatchMode=yes", "old-tower"],
        ["ssh", "old-tower", "echo", "-oBatchMode=yes"],
        ["ssh", "-oBatchMode=yes", "-G", "old-tower"],
    ],
)
def test_explicit_batch_mode_yes_ignores_no_first_remote_command_and_short_circuit(
    argv: Sequence[str],
) -> None:
    assert not ssh_args.explicit_batch_mode_yes(argv)
