"""Render a second enrolled seat in the disposable guest, with its real SSH host pin."""

from __future__ import annotations

import os
import runpy
import sys
from dataclasses import replace
from pathlib import Path


def require_guest() -> None:
    """Refuse every host and every guest lacking the existing isolation markers."""
    if (
        os.geteuid() != 0
        or Path("/etc/omarchy-privilege-lab-guest").read_text().strip()
        != "omarchy-privilege-lab-v1"
        or Path("/sys/class/dmi/id/product_name").read_text().strip() != "PrivilegeLab"
        or Path("/sys/class/dmi/id/product_serial").read_text().strip()
        != "omarchy-privilege-lab-v1"
        or not Path("/var/lib/omarchy-privilege-lab-prepared").is_file()
        or Path("/sys/bus/usb/devices/usb1").exists()
        or any(path.name != "lo" for path in Path("/sys/class/net").iterdir())
    ):
        raise ValueError("inbox enrollment fixture requires the isolated guest")


def main() -> None:
    """Wrap the existing enrollment fixture without changing its installed source."""
    require_guest()
    candidate = sys.argv[-2]
    if len(candidate) != 64 or any(
        char not in "0123456789abcdef" for char in candidate
    ):
        raise ValueError("invalid candidate digest")
    sys.path.insert(0, f"/var/lib/omarchy-privilege-staging/{candidate}/user/lib")
    import privilege_enrollment_builder as builder

    original_render = builder.render_enrollment

    def render_guest_enrollment(
        request: builder.EnrollmentRenderRequest,
    ) -> builder.EnrollmentBundle:
        host_key = " ".join(
            Path("/etc/ssh/ssh_host_ed25519_key.pub").read_text().split()[:2]
        )
        updated = replace(
            request,
            routes=tuple(
                replace(route, server_host_public_key=host_key)
                for route in request.routes
            ),
        )
        main_bundle = original_render(updated)
        seat_bundle = original_render(replace(updated, local_machine="laptop"))
        root = Path("/root/inbox-cli-seat")
        root.mkdir(mode=0o700)
        (root / ".nobackup").touch()
        configuration = root / "etc"
        configuration.mkdir(mode=0o755)
        for name, contents in (
            ("public-enrollment-v2.json", seat_bundle.public_enrollment.contents),
            ("root-policy-v1.json", seat_bundle.root_policy.contents),
            ("seat-inbox-v1.json", seat_bundle.seat_inbox_configuration.contents),
        ):
            path = configuration / name
            path.write_bytes(contents)
            path.chmod(0o644)
        # Readable copy for UID1000 fixture operations; the native service uses its
        # root-only namespace mapping, and independently validates all master facts.
        public = Path("/run/inbox-cli-seat-public.json")
        public.write_bytes(seat_bundle.public_enrollment.contents)
        public.chmod(0o644)
        return main_bundle

    builder.render_enrollment = render_guest_enrollment
    runpy.run_path(
        str(Path(__file__).with_name("inbox-cli-original-enroll-fixture.py")),
        run_name="__main__",
    )


if __name__ == "__main__":
    main()
