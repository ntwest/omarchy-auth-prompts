"""Safe host-side interface for the disposable privilege proof guest."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from contextlib import contextmanager
from dataclasses import dataclass
from fcntl import LOCK_EX, LOCK_NB, LOCK_SH, LOCK_UN, flock
from pathlib import Path
from typing import TYPE_CHECKING, Protocol

if TYPE_CHECKING:
    from collections.abc import Generator, Mapping, Sequence

MAX_REPORT_BYTES = 65_536
MAX_EVENTS = 128
_BOOTSTRAP_CHECKS = frozenset(
    {"real_setuid_transition", "no_host_directory_or_usb", "guest_fs_verity_capable"}
)
_POLICY_CHECKS = frozenset(
    {
        "active_instance_reload_verified",
        "all_eight_sources_are_host_directories",
        "absent_sources_are_empty_layers",
        "escaping_symlink_refused",
        "host_edit_is_visible_to_authority",
        "retained_or_dynamic_profile_refused",
        "ambiguous_exec_mapping_refused",
        "policy_denials_and_admins_survive",
        "unrelated_retained_local_actions_preserved",
        "corrupt_image_refuses",
        "verified_stock_authority_identity",
        "maintenance_waits_for_auth_not_command",
        "maintenance_uses_live_policy",
        "reenable_requires_new_snapshot",
        "reboot_requires_fresh_capture",
        "stock_authentication_pending_observed",
    }
)
_CRYPTO_CHECKS = frozenset(
    {
        "only_up_and_uv_together_accepted",
        "invalid_shortened_utf8_before_pin",
        "enrolled_sk_application_verified",
        "modified_bound_invocation_refused",
        "broker_role_and_purpose_separated",
        "seat_inbox_controller_software_key_vectors",
        "seat_output_role_software_key_vectors",
        "proof_provider_manifest_accepted",
        "production_builtin_provider_is_internal",
        "production_manifest_rejects_proof_provider",
        "verifier_never_opens_authenticator",
    }
)
_INSTALL_PREPARE_CHECKS = frozenset(
    {
        "tampered_candidate_refused_no_publication",
        "candidate_checked_and_staged_read_only",
        "software_ed25519_identity_is_public_and_idempotent",
        "policy_collection_is_pending_review_only",
        "no_live_install_pam_ssh_or_service_changes",
        "guest_has_no_host_directory_usb_or_network",
    }
)
_INSTALL_IMAGE_CHECKS = frozenset(
    {
        "reviewed_fixture_inventory_and_source_bound",
        "generic_defaults_and_all_javascript_fixture_reviewed",
        "real_squashfs_fsverity_and_native_profile_match",
        "tampered_inventory_and_unsupported_review_refused",
        "pending_profile_not_activated_and_live_state_unchanged",
        "guest_has_no_host_directory_usb_or_network",
    }
)
_INSTALL_ENROLL_CHECKS = frozenset(
    {
        "guest_var_lib_hardlink_probe",
        "bad_candidate_hash_refused_without_publication",
        "fixed_paths_bound_private_and_profile_verity_preserved",
        "no_overwrite_and_maintenance_until_activation",
        "no_pam_ssh_or_service_activation",
        "guest_has_no_host_directory_usb_or_network",
    }
)
_INSTALL_ACTIVATE_CHECKS = frozenset(
    {
        "guest_var_lib_hardlink_probe",
        "bad_candidate_hash_refused_without_publication",
        "initial_activation_starts_broker_and_seat",
        "root_broker_control_closed_with_zero_jobs",
        "maintenance_stops_seat_and_preserves_broker",
        "guest_has_no_host_directory_usb_or_network",
    }
)
_INSTALL_DISABLE_CHECKS = frozenset(
    {
        "guest_var_lib_hardlink_probe",
        "bad_candidate_hash_refused_without_publication",
        "initial_activation_starts_broker_and_seat",
        "explicit_disable_closes_services_and_publishes_disabled",
        "postboot_kernel_boot_id_differs",
        "postboot_guard_keeps_disabled_and_services_manual",
        "postboot_local_classification_for_uid1000",
        "guest_has_no_host_directory_usb_or_network",
    }
)
_OUTCOME_CHECKS = frozenset(
    {
        "committed_result_never_becomes_not_started",
        "crash_before_commit_is_unknown",
        "crash_after_commit_remains_committed",
        "exec_before_response_remains_committed",
        "cancel_commit_race_linearized",
        "missing_or_corrupt_outcome_is_unknown",
    }
)
_SCOPE_CHECKS = frozenset(
    {
        "restart_record_refuses_until_closure",
        "child_and_grandchild_remain_remote",
        "closed_descriptors_remain_remote",
        "copied_descriptor_does_not_enroll_sibling",
        "uid_and_environment_forgery_refused",
        "unauthorized_cgroup_migration_refused",
        "missing_or_wrong_mode_refuses",
        "reparented_descendant_remains_remote",
        "explicit_closure_restores_local",
        "broker_unavailable_never_falls_back",
        "requester_submission_ledger",
        "requester_status_proof",
    }
) | _OUTCOME_CHECKS
_SCOPE_ATTACKS_CHECKS = frozenset(
    {
        "ptrace_attempt_refused",
        "memory_write_attempt_refused",
        "stale_pidfd_cannot_impersonate_scope",
    }
)
_INTERACTIVE_SCOPE_CHECKS = frozenset(
    {
        "interactive_master_pty_refused",
        "interactive_held_wrong_operation_refused",
        "interactive_held_mismatched_ack_refused",
        "interactive_held_expiry_refused",
        "interactive_replayed_ack_refused",
        "interactive_released_disconnect_closes_scope",
        "interactive_s2_tree_reparent_refuses_after_closure",
        "interactive_silent_slots_expire_before_critical_response",
        "interactive_kernel_peer",
        "interactive_factory",
        "interactive_fair_pils_pila_pilr_exit42",
        "queued_por_original_owner_submission",
        "queued_por_cancelled_owner_refused",
        "queued_por_scope_closed_owner_refused",
        "queued_por_cgroup_drifted_owner_refused",
        "queued_por_borrowed_scope_expired_owner_refused",
    }
)
_AUTHORITY_CHECKS = frozenset(
    {
        "root_sender_subject_uid_accepted",
        "real_uid_and_environment",
        "command_cwd_is_root",
        "fd9_released_at_command_start",
        "target_turn_blocks_then_releases_during_command",
        "committed_job_polls_pending_while_held_command_runs",
        "independent_job_progresses_during_committed_execution",
        "unrelated_turn_sender_rejected",
        "mutated_or_reused_approval_refused_before_commit",
        "two_jobs_one_scope_fresh_ids",
        "old_receipt_refused_for_new_job",
        "second_fresh_approval_required",
        "disallowed_identity_rejected",
        "relative_path_refused",
        "unsupported_form_refused",
        "writable_executable_refused",
        "writable_ancestor_refused",
        "invalid_permissions_refused",
        "executable_replacement_refused",
        "non_root_response_sender_rejected",
        "uid_zero_response_subject_rejected",
        "cross_job_cookie_rejected",
        "agent_death_has_no_fallback",
        "native_denial_preserved",
        "implicit_authorization_requires_approval",
        "ptrace_attempt_refused",
        "memory_write_attempt_refused",
        "pid_reuse_refused",
        "cancel_before_commit_is_not_started",
        "seat_lock_before_commit_refuses",
        "disconnect_before_commit_refuses",
        "expiry_before_commit_refuses",
        "simultaneous_reverse_routes_no_deadlock",
        "seat_death_before_commit_closes_resources",
        "seat_death_after_commit_closes_resources",
        "post_commit_cancel_never_promises_nonexecution",
        "v2_unbound_controller_refused",
    }
) | _OUTCOME_CHECKS
_AUTHORITY_ONE_CHECKS = frozenset(
    {
        "root_sender_subject_uid_accepted",
        "real_uid_and_environment",
        "command_cwd_is_root",
        "fd9_released_at_command_start",
        "target_turn_blocks_then_releases_during_command",
        "committed_job_polls_pending_while_held_command_runs",
        "independent_job_progresses_during_committed_execution",
        "committed_result_never_becomes_not_started",
        "unrelated_turn_sender_rejected",
        "mutated_or_reused_approval_refused_before_commit",
    }
)
_CALLBACK_CHECKS = frozenset(
    {
        "non_root_response_sender_rejected",
        "uid_zero_response_subject_rejected",
        "disallowed_identity_rejected",
        "cross_job_cookie_rejected",
    }
)
_ADMISSION_CHECKS = frozenset(
    {
        "relative_path_refused",
        "unsupported_form_refused",
        "writable_executable_refused",
        "writable_ancestor_refused",
        "invalid_permissions_refused",
        "executable_replacement_refused",
        "broker_wrong_route_binding_refused",
        "broker_wrong_uid_refused",
        "broker_wrong_cgroup_refused",
        "broker_legacy_prepare_refused",
        "broker_accepts_exact_scoped_kernel_peer",
        "broker_duplicate_request_refused",
        "broker_invalid_authority_refused",
        "broker_second_pending_job_accepted",
        "broker_pending_cap_refused",
        "broker_fixture_cancels_prepared_request",
        "broker_fixture_cancels_second_request",
        "broker_terminal_pending_request_retires",
        "broker_onward_precommit_binds_before_challenge",
        "broker_target_close_cancels_prepared_request",
        "v2_unbound_controller_refused",
        "v2_pap1_receipt_refused_at_commit",
        "v2_claimed_origin_sidecar_bound_and_pap2_receipt_commits_attested_owner",
        "requester_origin_proof_scoped_once",
        "requester_origin_proof_root_path",
        "broker_requester_proof_rpc_success_and_replay_refused",
        "broker_requester_status_proof_rpc_recovers_after_original_caller_exits",
        "broker_requester_status_proof_rpc_modified_target_signature_refused",
        "broker_requester_status_proof_rpc_scoped_requester_refused",
        "broker_requester_proof_rpc_invalid_policy_refused_before_submission",
        "broker_scoped_relay_rpc_socket_tamper_refused",
        "broker_scoped_relay_rpc_launches_after_ack",
        "broker_scoped_relay_rpc_returns_exactly_one_pidfd_and_streams",
        "broker_scoped_relay_rpc_close_reaps_unclaimed_relay",
        "broker_scoped_relay_rpc_expiry_reaps_unclaimed_relay",
        "broker_scoped_relay_rpc_root_artifact_launches",
        "broker_target_admission_probe_live_scoped_precommit",
        "v4_signed_seat_proof_commits_and_finishes_zero",
        "v4_removed_key_refuses_at_authority_before_verify",
        "v4_lowered_flag_settles_pending_job_not_started",
        "controller_invalid_capability_reaps_relay_before_return",
        "broker_route_rpc_open_launch_and_close",
        "broker_route_rpc_changed_enrolled_public_key_refused_at_admission",
        "broker_route_rpc_policy_drift_refuses_launch",
        "broker_route_rpc_policy_drift_refuses_classify",
        "broker_route_rpc_maintenance_closes_scope",
        "broker_route_rpc_socket_tamper_refused",
        "broker_route_rpc_unauthorized_group_refused",
        "broker_route_rpc_status_unknown_and_prepare_unavailable",
        "broker_service_legacy_prepare_refused",
    }
)
_LIFECYCLE_CHECKS = frozenset(
    {
        "agent_death_has_no_fallback",
        "native_denial_preserved",
        "implicit_authorization_requires_approval",
    }
)
_TIMING_CHECKS = frozenset(
    {"cancel_before_commit_is_not_started", "expiry_before_commit_refuses"}
)
_SEAT_LOSS_CHECKS = frozenset(
    {"seat_lock_before_commit_refuses", "disconnect_before_commit_refuses"}
)
_MULTIPLE_CHECKS = frozenset(
    {
        "two_jobs_one_scope_fresh_ids",
        "old_receipt_refused_for_new_job",
        "second_fresh_approval_required",
    }
)
_SEAT_DEATH_CHECKS = frozenset(
    {
        "seat_death_before_commit_closes_resources",
        "seat_death_after_commit_closes_resources",
        "post_commit_cancel_never_promises_nonexecution",
    }
)
_REVERSE_CHECKS = frozenset({"simultaneous_reverse_routes_no_deadlock"})
_SEPARATE_GUEST_ASSERTIONS = {
    "authority-admission": frozenset({"requester_origin_proof_root_path"}),
}
_BROKER_CHECKS = frozenset(
    {
        "root_policy_rejects_duplicate_writable_or_symlink",
        "enrolled_route_pins_requester_target_and_seat",
        "caller_uid_spoofing_refused",
        "origin_attestation_binds_route_nonce_and_invocation",
        "replayed_nonce_cannot_execute",
        "duplicate_request_id_refused",
        "implicit_auth_still_requires_fresh_signature",
        "status_does_not_resubmit",
        "crash_invalidates_pending_and_preserves_committed",
        "maintenance_refuses_new_remote_requests",
        "processed_precommit_event_is_not_started",
        "processed_postcommit_event_preserves_possible_execution",
    }
)
_SUITE = re.compile(r"[a-z0-9][a-z0-9-]{0,31}\Z")
_EVENT_TEXT = re.compile(r"[A-Za-z0-9_.:-]{1,128}\Z")
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_EVIDENCE_FIELDS = frozenset(
    {
        "image_sha256",
        "guest_source_sha256",
        "qemu_sha256",
        "qemu_package_sha256",
        "polkit_package_sha256",
        "polkit_package_source_url",
        "polkit_package_signature_status",
        "polkit_package_signer",
    }
)
_EVIDENCE_HASH_FIELDS = _EVIDENCE_FIELDS - {
    "polkit_package_source_url",
    "polkit_package_signature_status",
    "polkit_package_signer",
}
_POLICY_EVIDENCE_FIELDS = _EVIDENCE_FIELDS | {
    "policy_source_manifest_sha256",
    "policy_seed_manifest_sha256",
    "policy_seed_iso_sha256",
    "profile_image_digest",
    "profile_verity_digest",
    "authority_pid",
    "authority_start_identity",
    "authority_bus_owner",
    "authority_mount_namespace",
    "previous_boot_identity",
    "current_boot_identity",
}
_POLICY_EVIDENCE_HASH_FIELDS = {
    "policy_source_manifest_sha256",
    "policy_seed_manifest_sha256",
    "policy_seed_iso_sha256",
    "profile_image_digest",
    "profile_verity_digest",
    "authority_start_identity",
    "authority_mount_namespace",
    "previous_boot_identity",
    "current_boot_identity",
}
_CRYPTO_EVIDENCE_FIELDS = _EVIDENCE_FIELDS | {
    "crypto_source_manifest_sha256",
    "crypto_seed_manifest_sha256",
    "crypto_seed_iso_sha256",
}
_INSTALL_PREPARE_EVIDENCE_FIELDS = _EVIDENCE_FIELDS | {
    "install_prepare_source_manifest_sha256",
    "install_prepare_seed_manifest_sha256",
    "install_prepare_seed_iso_sha256",
    "install_prepare_candidate_manifest_sha256",
    "install_prepare_staged_tree_sha256",
    "install_prepare_identity_public_facts_sha256",
    "install_prepare_policy_pending_review_sha256",
}
_INSTALL_IMAGE_EVIDENCE_FIELDS = _EVIDENCE_FIELDS | {
    "install_image_source_manifest_sha256",
    "install_image_seed_manifest_sha256",
    "install_image_seed_iso_sha256",
    "install_image_candidate_manifest_sha256",
    "install_image_fixture_script_sha256",
    "install_image_collected_source_sha256",
    "install_image_fixture_review_sha256",
    "install_image_native_profile_id_sha256",
    "install_image_fsverity_measurement_sha256",
    "install_image_manifest_sha256",
}
_INSTALL_ENROLL_EVIDENCE_FIELDS = _EVIDENCE_FIELDS | {
    "install_enroll_source_manifest_sha256",
    "install_enroll_seed_manifest_sha256",
    "install_enroll_seed_iso_sha256",
    "install_enroll_candidate_manifest_sha256",
    "install_enroll_fixture_sha256",
    "install_enroll_plan_sha256",
    "install_enroll_profile_id_sha256",
    "install_enroll_profile_manifest_sha256",
}
_INSTALL_ACTIVATE_EVIDENCE_FIELDS = _EVIDENCE_FIELDS | {
    "install_activate_source_manifest_sha256",
    "install_activate_seed_manifest_sha256",
    "install_activate_seed_iso_sha256",
    "install_activate_candidate_manifest_sha256",
    "install_activate_fixture_sha256",
    "install_activate_plan_sha256",
    "install_activate_profile_id_sha256",
    "install_activate_profile_manifest_sha256",
}
_INSTALL_DISABLE_EVIDENCE_FIELDS = _EVIDENCE_FIELDS | {
    "install_disable_source_manifest_sha256",
    "install_disable_seed_manifest_sha256",
    "install_disable_seed_iso_sha256",
    "install_disable_candidate_manifest_sha256",
    "install_disable_wrapper_manifest_sha256",
    "install_disable_fixture_sha256",
    "install_disable_plan_sha256",
    "install_disable_profile_id_sha256",
    "install_disable_profile_manifest_sha256",
}
_AUTHORITY_EVIDENCE_FIELDS = _EVIDENCE_FIELDS | {
    "authority_source_manifest_sha256",
    "authority_seed_manifest_sha256",
    "authority_seed_iso_sha256",
    "authority_public_key_sha256",
}
_SCOPE_EVIDENCE_FIELDS = _EVIDENCE_FIELDS | {
    "scope_source_manifest_sha256",
    "scope_seed_manifest_sha256",
    "scope_seed_iso_sha256",
}
_SCOPE_ATTACKS_EVIDENCE_FIELDS = _EVIDENCE_FIELDS | {
    "scope_attacks_source_manifest_sha256",
    "scope_attacks_seed_manifest_sha256",
    "scope_attacks_seed_iso_sha256",
}
_INTERACTIVE_SCOPE_EVIDENCE_FIELDS = _EVIDENCE_FIELDS | {
    "interactive_scope_source_manifest_sha256",
    "interactive_scope_seed_manifest_sha256",
    "interactive_scope_seed_iso_sha256",
}
_AUTHORITY_ONE_EVIDENCE_FIELDS = _EVIDENCE_FIELDS | {
    "authority_one_source_manifest_sha256",
    "authority_one_seed_manifest_sha256",
    "authority_one_seed_iso_sha256",
    "authority_one_public_key_sha256",
}
_CALLBACK_EVIDENCE_FIELDS = _EVIDENCE_FIELDS | {
    "authority_callbacks_source_manifest_sha256",
    "authority_callbacks_seed_manifest_sha256",
    "authority_callbacks_seed_iso_sha256",
}
_ADMISSION_EVIDENCE_FIELDS = _EVIDENCE_FIELDS | {
    "authority_admission_source_manifest_sha256",
    "authority_admission_seed_manifest_sha256",
    "authority_admission_seed_iso_sha256",
    "authority_admission_public_blob_sha256",
    "authority_admission_public_key_sha256",
}
_LIFECYCLE_EVIDENCE_FIELDS = _EVIDENCE_FIELDS | {
    "authority_lifecycle_source_manifest_sha256",
    "authority_lifecycle_seed_manifest_sha256",
    "authority_lifecycle_seed_iso_sha256",
    "authority_lifecycle_public_key_sha256",
    "authority_lifecycle_death_profile_sha256",
    "authority_lifecycle_deny_profile_sha256",
    "authority_lifecycle_implicit_profile_sha256",
}
_TIMING_EVIDENCE_FIELDS = _EVIDENCE_FIELDS | {
    "authority_timing_source_manifest_sha256",
    "authority_timing_seed_manifest_sha256",
    "authority_timing_seed_iso_sha256",
    "authority_timing_public_key_sha256",
}
_SEAT_LOSS_EVIDENCE_FIELDS = _EVIDENCE_FIELDS | {
    "authority_seat_loss_source_manifest_sha256",
    "authority_seat_loss_seed_manifest_sha256",
    "authority_seat_loss_seed_iso_sha256",
    "authority_seat_loss_public_key_sha256",
}
_MULTIPLE_EVIDENCE_FIELDS = _EVIDENCE_FIELDS | {
    "authority_multiple_source_manifest_sha256",
    "authority_multiple_seed_manifest_sha256",
    "authority_multiple_seed_iso_sha256",
    "authority_multiple_public_key_sha256",
}
_SEAT_DEATH_EVIDENCE_FIELDS = _EVIDENCE_FIELDS | {
    "authority_seat_death_source_manifest_sha256",
    "authority_seat_death_seed_manifest_sha256",
    "authority_seat_death_seed_iso_sha256",
    "authority_seat_death_public_key_sha256",
}
_REVERSE_EVIDENCE_FIELDS = _EVIDENCE_FIELDS | {
    "authority_reverse_source_manifest_sha256",
    "authority_reverse_seed_manifest_sha256",
    "authority_reverse_seed_iso_sha256",
    "authority_reverse_public_key_sha256",
}
_BROKER_EVIDENCE_FIELDS = _EVIDENCE_FIELDS | {
    "broker_source_manifest_sha256",
    "broker_seed_manifest_sha256",
    "broker_seed_iso_sha256",
}
_PROOF_EVIDENCE_HASH_FIELDS = {
    "install_disable_source_manifest_sha256",
    "install_disable_seed_manifest_sha256",
    "install_disable_seed_iso_sha256",
    "install_disable_candidate_manifest_sha256",
    "install_disable_wrapper_manifest_sha256",
    "install_disable_fixture_sha256",
    "install_disable_plan_sha256",
    "install_disable_profile_id_sha256",
    "install_disable_profile_manifest_sha256",
    "install_enroll_source_manifest_sha256",
    "install_enroll_seed_manifest_sha256",
    "install_enroll_seed_iso_sha256",
    "install_enroll_candidate_manifest_sha256",
    "install_enroll_fixture_sha256",
    "install_enroll_plan_sha256",
    "install_enroll_profile_id_sha256",
    "install_enroll_profile_manifest_sha256",
    "install_prepare_source_manifest_sha256",
    "install_prepare_seed_manifest_sha256",
    "install_prepare_seed_iso_sha256",
    "install_prepare_candidate_manifest_sha256",
    "install_prepare_staged_tree_sha256",
    "install_prepare_identity_public_facts_sha256",
    "install_prepare_policy_pending_review_sha256",
    "crypto_source_manifest_sha256",
    "crypto_seed_manifest_sha256",
    "crypto_seed_iso_sha256",
    "authority_source_manifest_sha256",
    "authority_seed_manifest_sha256",
    "authority_seed_iso_sha256",
    "authority_public_key_sha256",
    "scope_source_manifest_sha256",
    "scope_seed_manifest_sha256",
    "scope_seed_iso_sha256",
    "scope_attacks_source_manifest_sha256",
    "scope_attacks_seed_manifest_sha256",
    "scope_attacks_seed_iso_sha256",
    "authority_one_source_manifest_sha256",
    "authority_one_seed_manifest_sha256",
    "authority_one_seed_iso_sha256",
    "authority_one_public_key_sha256",
    "authority_callbacks_source_manifest_sha256",
    "authority_callbacks_seed_manifest_sha256",
    "authority_callbacks_seed_iso_sha256",
    "authority_admission_source_manifest_sha256",
    "authority_admission_seed_manifest_sha256",
    "authority_admission_seed_iso_sha256",
    "authority_admission_public_blob_sha256",
    "authority_lifecycle_source_manifest_sha256",
    "authority_lifecycle_seed_manifest_sha256",
    "authority_lifecycle_seed_iso_sha256",
    "authority_lifecycle_public_key_sha256",
    "authority_lifecycle_death_profile_sha256",
    "authority_lifecycle_deny_profile_sha256",
    "authority_lifecycle_implicit_profile_sha256",
    "authority_timing_source_manifest_sha256",
    "authority_timing_seed_manifest_sha256",
    "authority_timing_seed_iso_sha256",
    "authority_timing_public_key_sha256",
    "authority_seat_loss_source_manifest_sha256",
    "authority_seat_loss_seed_manifest_sha256",
    "authority_seat_loss_seed_iso_sha256",
    "authority_seat_loss_public_key_sha256",
    "authority_multiple_source_manifest_sha256",
    "authority_multiple_seed_manifest_sha256",
    "authority_multiple_seed_iso_sha256",
    "authority_multiple_public_key_sha256",
    "authority_seat_death_source_manifest_sha256",
    "authority_seat_death_seed_manifest_sha256",
    "authority_seat_death_seed_iso_sha256",
    "authority_seat_death_public_key_sha256",
    "authority_reverse_source_manifest_sha256",
    "authority_reverse_seed_manifest_sha256",
    "authority_reverse_seed_iso_sha256",
    "authority_reverse_public_key_sha256",
    "broker_source_manifest_sha256",
    "broker_seed_manifest_sha256",
    "broker_seed_iso_sha256",
}
_SUITE_CHECKS = {
    "bootstrap": _BOOTSTRAP_CHECKS,
    "crypto": _CRYPTO_CHECKS,
    "install-image": _INSTALL_IMAGE_CHECKS,
    "install-enroll": _INSTALL_ENROLL_CHECKS,
    "install-activate": _INSTALL_ACTIVATE_CHECKS,
    "install-disable": _INSTALL_DISABLE_CHECKS,
    "install-prepare": _INSTALL_PREPARE_CHECKS,
    "policy": _POLICY_CHECKS,
    "authority": _AUTHORITY_CHECKS,
    "authority-one": _AUTHORITY_ONE_CHECKS,
    "authority-callbacks": _CALLBACK_CHECKS,
    "authority-admission": _ADMISSION_CHECKS,
    "authority-lifecycle": _LIFECYCLE_CHECKS,
    "authority-timing": _TIMING_CHECKS,
    "authority-seat-loss": _SEAT_LOSS_CHECKS,
    "authority-multiple": _MULTIPLE_CHECKS,
    "authority-seat-death": _SEAT_DEATH_CHECKS,
    "authority-reverse": _REVERSE_CHECKS,
    "broker": _BROKER_CHECKS,
    "scope": _SCOPE_CHECKS,
    "scope-attacks": _SCOPE_ATTACKS_CHECKS,
    "interactive-scope": _INTERACTIVE_SCOPE_CHECKS,
}
_SUITE_EVIDENCE_FIELDS = {
    "bootstrap": _EVIDENCE_FIELDS,
    "crypto": _CRYPTO_EVIDENCE_FIELDS,
    "install-image": _INSTALL_IMAGE_EVIDENCE_FIELDS,
    "install-enroll": _INSTALL_ENROLL_EVIDENCE_FIELDS,
    "install-activate": _INSTALL_ACTIVATE_EVIDENCE_FIELDS,
    "install-disable": _INSTALL_DISABLE_EVIDENCE_FIELDS,
    "install-prepare": _INSTALL_PREPARE_EVIDENCE_FIELDS,
    "policy": _POLICY_EVIDENCE_FIELDS,
    "authority": _AUTHORITY_EVIDENCE_FIELDS,
    "authority-one": _AUTHORITY_ONE_EVIDENCE_FIELDS,
    "authority-callbacks": _CALLBACK_EVIDENCE_FIELDS,
    "authority-admission": _ADMISSION_EVIDENCE_FIELDS,
    "authority-lifecycle": _LIFECYCLE_EVIDENCE_FIELDS,
    "authority-timing": _TIMING_EVIDENCE_FIELDS,
    "authority-seat-loss": _SEAT_LOSS_EVIDENCE_FIELDS,
    "authority-multiple": _MULTIPLE_EVIDENCE_FIELDS,
    "authority-seat-death": _SEAT_DEATH_EVIDENCE_FIELDS,
    "authority-reverse": _REVERSE_EVIDENCE_FIELDS,
    "broker": _BROKER_EVIDENCE_FIELDS,
    "scope": _SCOPE_EVIDENCE_FIELDS,
    "scope-attacks": _SCOPE_ATTACKS_EVIDENCE_FIELDS,
    "interactive-scope": _INTERACTIVE_SCOPE_EVIDENCE_FIELDS,
}
_POLKIT_PACKAGE_URLS = frozenset((
    "https://archive.archlinux.org/packages/p/polkit/polkit-128-1-x86_64.pkg.tar.zst",
    "https://umea.archive.pkgbuild.com/packages/p/polkit/polkit-128-1-x86_64.pkg.tar.zst",
))

type JsonValue = str | int | bool | list[JsonValue] | dict[str, JsonValue] | None



class ValidationError(ValueError):
    """The untrusted lab input did not match the reviewed contract."""


class LabExecutionError(RuntimeError):
    """The opt-in guest suite ended before producing a valid report."""


@dataclass(frozen=True, slots=True)
class ImageLock:
    """The reviewed image and detached-signature inputs."""

    filename: str
    sha256: str
    signature: str
    keyring: Path
    url: str = ""
    signature_url: str = ""
    trust_anchor: str = ""
    trust_anchor_sha256: str = ""
    trust_anchor_primary: str = ""
    signing_subkey: str = ""

    @classmethod
    def from_file(cls, path: Path) -> ImageLock:
        """Read the small TOML lock without accepting extra, unchecked fields."""
        import tomllib

        try:
            content = tomllib.loads(path.read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError) as exc:
            raise ValidationError("image lock cannot be read") from exc
        required = {
            "filename",
            "sha256",
            "signature",
            "keyring",
            "trust_anchor",
            "trust_anchor_sha256",
            "trust_anchor_primary",
            "signing_subkey",
            "url",
            "signature_url",
        }
        if set(content) != required:
            raise ValidationError("image lock has unexpected fields")
        values: dict[str, str] = {}
        for name in required:
            value: object = content[name]
            if not isinstance(value, str) or not value:
                raise ValidationError("image lock has an invalid value")
            values[name] = value
        return cls(
            filename=values["filename"],
            sha256=values["sha256"],
            signature=values["signature"],
            keyring=Path(values["keyring"]),
            url=values["url"],
            signature_url=values["signature_url"],
            trust_anchor=str(path.parent.resolve() / values["trust_anchor"]),
            trust_anchor_sha256=values["trust_anchor_sha256"],
            trust_anchor_primary=values["trust_anchor_primary"],
            signing_subkey=values["signing_subkey"],
        )


def _is_regular_file(path: Path) -> bool:
    return path.is_file() and not path.is_symlink()


def _digest(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        while chunk := source.read(1_048_576):
            digest.update(chunk)
    return digest.hexdigest()


def _signature_command(arguments: Sequence[str]) -> subprocess.CompletedProcess[str]:
    try:
        result = subprocess.run(
            arguments, capture_output=True, check=False, text=True, timeout=30
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ValidationError("image signature verification is unavailable") from exc
    if result.returncode != 0:
        raise ValidationError("image signature verification failed")
    return result


def verify_image(path: Path, lock: ImageLock) -> None:
    """Require the pinned image and approved private Arch Boxes signature."""
    if path.name != lock.filename or not _is_regular_file(path):
        raise ValidationError("image path does not match the lock")
    if not re.fullmatch(r"[0-9a-f]{64}", lock.sha256):
        raise ValidationError("image lock digest is invalid")
    if not hmac.compare_digest(_digest(path), lock.sha256):
        raise ValidationError("image digest verification failed")
    signature = path.with_name(lock.signature)
    if not _is_regular_file(signature):
        raise ValidationError("image signature is missing")
    anchor = Path(lock.trust_anchor)
    if (
        not _is_regular_file(anchor)
        or _SHA256.fullmatch(lock.trust_anchor_sha256) is None
        or not hmac.compare_digest(_digest(anchor), lock.trust_anchor_sha256)
    ):
        raise ValidationError("approved image trust anchor digest verification failed")
    if re.fullmatch(r"[0-9A-F]{40}", lock.trust_anchor_primary) is None:
        raise ValidationError("approved image trust anchor fingerprint is invalid")
    if re.fullmatch(r"[0-9A-F]{40}", lock.signing_subkey) is None:
        raise ValidationError("approved image signing subkey is invalid")
    # Keep image trust separate from both package trust and the caller's GPG home.
    try:
        with tempfile.TemporaryDirectory(prefix="image-verification-", dir=path.parent) as temporary:
            private_home = Path(temporary)
            (private_home / ".nobackup").touch()
            keyring = private_home / "arch-boxes.gpg"
            gpg = ["gpg", "--no-options", "--homedir", str(private_home), "--batch"]
            keys = _signature_command([*gpg, "--with-colons", "--show-keys", str(anchor)])
            fingerprints = [
                fields[9]
                for line in keys.stdout.splitlines()
                if len(fields := line.split(":")) > 9 and fields[0] == "fpr"
            ]
            if not fingerprints or fingerprints[0] != lock.trust_anchor_primary:
                raise ValidationError("approved image trust anchor primary fingerprint mismatch")
            _signature_command([*gpg, "--dearmor", "--output", str(keyring), str(anchor)])
            result = _signature_command(
                [
                    "gpgv", "--homedir", str(private_home), "--status-fd", "1",
                    "--keyring", str(keyring), str(signature), str(path),
                ]
            )
            signatures = [
                line.split()
                for line in result.stdout.splitlines()
                if line.startswith("[GNUPG:] VALIDSIG ")
            ]
            if (
                len(signatures) != 1
                or len(signatures[0]) != 12
                or signatures[0][2] != lock.signing_subkey
                or signatures[0][-1] != lock.trust_anchor_primary
            ):
                raise ValidationError("image signature did not use the approved signing subkey")
    except OSError as exc:
        raise ValidationError("image signature verification is unavailable") from exc


@dataclass(frozen=True, slots=True)
class LabEvent:
    """A bounded public event, intentionally without command arguments or secrets."""

    phase: str
    request_id: str
    outcome: str


@dataclass(frozen=True, slots=True)
class LabReport:
    """The bounded facts returned from one guest suite."""

    passed: bool
    checks: dict[str, bool]
    events: tuple[LabEvent, ...]
    evidence: dict[str, str]


class LabTransport(Protocol):
    """The one operation needed to obtain a completed guest report."""

    def run_suite(self, name: str) -> Path:
        """Run one named suite and return its report path."""
        ...


@dataclass(frozen=True, slots=True)
class ShellLabTransport:
    """The real, explicit opt-in QEMU transport."""

    repository: Path

    def run_suite(self, name: str) -> Path:
        """Start the isolated harness, never a host authentication path."""
        if os.environ.get("OMARCHY_PRIVILEGE_LAB") != "1":
            raise LabExecutionError(
                "native privilege lab requires OMARCHY_PRIVILEGE_LAB=1"
            )
        runner = self.repository / "privilege/lab/run.sh"
        result = subprocess.run(
            ["/bin/bash", str(runner), name],
            capture_output=True,
            check=False,
            text=True,
            timeout=1_200,
            cwd=self.repository,
        )
        if result.returncode != 0:
            raise LabExecutionError("native privilege lab suite failed")
        return self.repository / ".privilege-build/reports" / f"{name}.json"


@dataclass(slots=True)
class _ReportDecoder:
    """A deliberately small typed JSON reader for the bounded guest protocol."""

    source: str
    position: int = 0

    def decode(self) -> JsonValue:
        value = self._value()
        self._space()
        if self.position != len(self.source):
            raise ValidationError("guest report is malformed")
        return value

    def _value(self) -> JsonValue:
        self._space()
        if self.position == len(self.source):
            raise ValidationError("guest report is malformed")
        token = self.source[self.position]
        if token == "{":
            return self._mapping()
        if token == "[":
            return self._list()
        if token == '"':
            return self._string()
        if self.source.startswith("true", self.position):
            self.position += 4
            return True
        if self.source.startswith("false", self.position):
            self.position += 5
            return False
        if self.source.startswith("null", self.position):
            self.position += 4
            return None
        return self._integer()

    def _mapping(self) -> dict[str, JsonValue]:
        self.position += 1
        self._space()
        values: dict[str, JsonValue] = {}
        if self._consume("}"):
            return values
        while True:
            self._space()
            if self.position == len(self.source) or self.source[self.position] != '"':
                raise ValidationError("guest report is malformed")
            key = self._string()
            self._space()
            if not self._consume(":") or key in values:
                raise ValidationError("guest report is malformed")
            values[key] = self._value()
            self._space()
            if self._consume("}"):
                return values
            if not self._consume(","):
                raise ValidationError("guest report is malformed")

    def _list(self) -> list[JsonValue]:
        self.position += 1
        self._space()
        values: list[JsonValue] = []
        if self._consume("]"):
            return values
        while True:
            values.append(self._value())
            self._space()
            if self._consume("]"):
                return values
            if not self._consume(","):
                raise ValidationError("guest report is malformed")

    def _string(self) -> str:
        self.position += 1
        result: list[str] = []
        escapes = {"\"": "\"", "\\": "\\", "/": "/", "b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t"}
        while self.position < len(self.source):
            character = self.source[self.position]
            self.position += 1
            if character == '"':
                return "".join(result)
            if ord(character) < 0x20:
                raise ValidationError("guest report is malformed")
            if character != "\\":
                result.append(character)
                continue
            if self.position == len(self.source):
                raise ValidationError("guest report is malformed")
            escaped = self.source[self.position]
            self.position += 1
            if escaped == "u":
                encoded = self.source[self.position : self.position + 4]
                if len(encoded) != 4 or re.fullmatch(r"[0-9a-fA-F]{4}", encoded) is None:
                    raise ValidationError("guest report is malformed")
                result.append(chr(int(encoded, 16)))
                self.position += 4
                continue
            replacement = escapes.get(escaped)
            if replacement is None:
                raise ValidationError("guest report is malformed")
            result.append(replacement)
        raise ValidationError("guest report is malformed")

    def _integer(self) -> int:
        start = self.position
        if self._consume("-"):
            pass
        if self.position == len(self.source) or not self.source[self.position].isdigit():
            raise ValidationError("guest report is malformed")
        if self.source[self.position] == "0":
            self.position += 1
        else:
            while self.position < len(self.source) and self.source[self.position].isdigit():
                self.position += 1
        return int(self.source[start : self.position])

    def _space(self) -> None:
        while self.position < len(self.source) and self.source[self.position] in " \t\r\n":
            self.position += 1

    def _consume(self, token: str) -> bool:
        if self.source.startswith(token, self.position):
            self.position += len(token)
            return True
        return False


def _required_mapping(value: JsonValue, fields: set[str]) -> Mapping[str, JsonValue]:
    if not isinstance(value, dict) or set(value) != fields:
        raise ValidationError("guest report has an invalid schema")
    return value


def _event(value: JsonValue) -> LabEvent:
    event = _required_mapping(value, {"phase", "request_id", "outcome"})
    phase = event["phase"]
    request_id = event["request_id"]
    outcome = event["outcome"]
    if (
        not isinstance(phase, str)
        or not isinstance(request_id, str)
        or not isinstance(outcome, str)
        or _EVENT_TEXT.fullmatch(phase) is None
        or _EVENT_TEXT.fullmatch(request_id) is None
        or _EVENT_TEXT.fullmatch(outcome) is None
    ):
        raise ValidationError("guest report has an invalid event")
    return LabEvent(phase=phase, request_id=request_id, outcome=outcome)


def _read_report(path: Path, suite: str) -> LabReport:
    if not _is_regular_file(path):
        raise ValidationError("guest report is missing")
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise ValidationError("guest report cannot be read") from exc
    if len(raw) > MAX_REPORT_BYTES:
        raise ValidationError("guest report is oversized")
    try:
        decoded = _ReportDecoder(raw.decode("utf-8")).decode()
    except UnicodeDecodeError as exc:
        raise ValidationError("guest report is malformed") from exc
    report = _required_mapping(
        decoded, {"version", "passed", "checks", "events", "evidence"}
    )
    version = report["version"]
    report_passed = report["passed"]
    if type(version) is not int or version != 1 or type(report_passed) is not bool:
        raise ValidationError("guest report has an unsupported version")
    checks_value = report["checks"]
    required_checks = _SUITE_CHECKS[suite]
    if not isinstance(checks_value, dict) or frozenset(checks_value) != required_checks:
        raise ValidationError("guest report has invalid checks")
    checks: dict[str, bool] = {}
    for name, check_passed in checks_value.items():
        if not _EVENT_TEXT.fullmatch(name) or type(check_passed) is not bool:
            raise ValidationError("guest report has invalid checks")
        checks[name] = check_passed
    if report_passed is not all(checks.values()):
        raise ValidationError("guest report has inconsistent status")
    events_value = report["events"]
    if not isinstance(events_value, list) or len(events_value) > MAX_EVENTS:
        raise ValidationError("guest report has invalid events")
    evidence_value = report["evidence"]
    required_evidence = _SUITE_EVIDENCE_FIELDS[suite]
    if not isinstance(evidence_value, dict) or frozenset(evidence_value) != required_evidence:
        raise ValidationError("guest report has invalid evidence")
    evidence: dict[str, str] = {}
    for name, value in evidence_value.items():
        if (
            _EVENT_TEXT.fullmatch(name) is None
            or not isinstance(value, str)
            or (
                name in _EVIDENCE_HASH_FIELDS | _POLICY_EVIDENCE_HASH_FIELDS | _PROOF_EVIDENCE_HASH_FIELDS
                and _SHA256.fullmatch(value) is None
            )
            or (name == "polkit_package_source_url" and value not in _POLKIT_PACKAGE_URLS)
            or (name == "polkit_package_signature_status" and value != "verified")
            or (name == "polkit_package_signer" and re.fullmatch(r"[0-9A-F]{40}", value) is None)
            or (name == "authority_pid" and (not value.isdecimal() or int(value) <= 0))
            or (name == "authority_bus_owner" and re.fullmatch(r":[0-9]+\.[0-9]+", value) is None)
        ):
            raise ValidationError("guest report has invalid evidence")
        evidence[name] = value
    if (
        suite == "policy"
        and report_passed
        and evidence["previous_boot_identity"] == evidence["current_boot_identity"]
    ):
        raise ValidationError("guest reboot evidence has identical boot identities")
    if suite == "broker" and report_passed:
        raise ValidationError("broker native proof is unavailable")
    events = tuple(_event(value) for value in events_value)
    if suite != "bootstrap" and (
        len(events) != 1
        or events[0].phase != suite
        or events[0].request_id != f"{suite}-v1"
        or events[0].outcome != ("passed" if report_passed else "failed")
    ):
        raise ValidationError("guest report has invalid suite event")
    return LabReport(
        passed=report_passed,
        checks=checks,
        events=events,
        evidence=evidence,
    )


class PrivilegeVM:
    """Host-side runner for a disposable, opt-in native proof guest."""

    def __init__(self, transport: LabTransport | None = None) -> None:
        repository = Path(__file__).resolve().parent.parent
        self._transport: LabTransport = transport or ShellLabTransport(repository)

    def run_suite(self, name: str) -> LabReport:
        """Run a reviewed suite and parse only its bounded public report."""
        if _SUITE.fullmatch(name) is None or name not in _SUITE_CHECKS:
            raise ValidationError("guest suite name is invalid")
        return _read_report(self._transport.run_suite(name), name)


@dataclass(frozen=True, slots=True)
class ProofSuiteInputs:
    """The current source, seed, and stage mapping for one guest suite."""

    suite: str
    source_paths: tuple[str, ...]
    seed_paths: tuple[str, ...]
    stage_pairs: tuple[tuple[str, str], ...]


@dataclass(frozen=True, slots=True)
class SuiteSnapshot:
    """Verified public facts from one source-bound guest run."""

    suite: str
    checks: tuple[str, ...]
    report_sha256: str
    source_manifest_sha256: str
    seed_manifest_sha256: str
    seed_iso_sha256: str


@dataclass(frozen=True, slots=True)
class FrozenProofRun:
    """The exact source and artifact bytes shared by every mini-suite."""

    revision: str
    inputs: tuple[ProofSuiteInputs, ...]
    source_hashes: dict[str, str]
    locked_artifacts: dict[str, str]


def _safe_manifest_name(name: str) -> bool:
    return (
        name != ""
        and not name.startswith("/")
        and all(part not in ("", ".", "..") for part in name.split("/"))
        and re.fullmatch(r"[A-Za-z0-9_./-]+", name) is not None
    )


def _manifest_entries(path: Path, names: tuple[str, ...], label: str) -> dict[str, str]:
    if not _is_regular_file(path):
        raise ValidationError(f"{label} manifest is missing")
    if len(names) == 0 or len(set(names)) != len(names) or not all(map(_safe_manifest_name, names)):
        raise ValidationError(f"{label} paths are invalid")
    try:
        lines = path.read_text(encoding="ascii").splitlines()
    except (OSError, UnicodeError) as exc:
        raise ValidationError(f"{label} manifest cannot be read") from exc
    if len(lines) != len(names):
        raise ValidationError(f"{label} manifest has invalid paths")
    entries: dict[str, str] = {}
    for line, name in zip(lines, names, strict=True):
        match = re.fullmatch(r"([0-9a-f]{64})  ([A-Za-z0-9_./-]+)", line)
        if match is None or match.group(2) != name:
            raise ValidationError(f"{label} manifest has invalid paths")
        entries[name] = match.group(1)
    return entries


def _guest_records(path: Path) -> list[tuple[str, str]]:
    if not _is_regular_file(path):
        raise ValidationError("guest serial is missing")
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as exc:
        raise ValidationError("guest serial cannot be read") from exc
    records: list[tuple[str, str]] = []
    prefix = re.compile(
        r"^\[[ \t]*[0-9]+\.[0-9]+\] omarchy-privilege-lab-guest\[([0-9]+)\]: "
        r"OMARCHY_PRIVILEGE_LAB (.+)$"
    )
    for line in lines:
        match = prefix.fullmatch(line)
        if match is not None:
            records.append((match.group(1), match.group(2)))
    return records


def verify_guest_records(path: Path, suite: str, checks: tuple[str, ...],
                         source_hash: str, seed_hash: str) -> None:
    """Require exact main-process serial attestations for one guest suite."""
    records = _guest_records(path)
    beginning_positions = [
        index for index, (_, item) in enumerate(records) if item == "proof_seed begin"
    ]
    boots = 2 if suite == "policy" else 1
    if len(beginning_positions) != boots:
        raise ValidationError("guest boot attestation is missing or duplicated")
    selected: list[str] = []
    for boot_index, start in enumerate(beginning_positions):
        end = beginning_positions[boot_index + 1] if boot_index + 1 < boots else len(records)
        main_pid = records[start][0]
        boot_records = [item for pid, item in records[start:end] if pid == main_pid]
        if suite == "policy":
            boot_prefix = suite.replace("-", "_")
            required = (
                f"{boot_prefix}_source_manifest_sha256={source_hash}",
                f"{boot_prefix}_seed_manifest_sha256={seed_hash}",
                f"{boot_prefix}_seed_installed_verified",
            )
            if any(boot_records.count(item) != 1 for item in required) or boot_records.count(
                "policy passed"
            ) != boot_index:
                raise ValidationError("guest boot attestation is incomplete")
        selected.extend(boot_records)
    prefix = suite.replace("-", "_")
    expected = {
        f"{prefix}_source_manifest_sha256={source_hash}": boots,
        f"{prefix}_seed_manifest_sha256={seed_hash}": boots,
        f"{prefix}_seed_installed_verified": boots if suite == "policy" else 1,
        f"{suite} passed": 1,
    }
    if suite == "policy":
        expected["active_instance_reload_verified passed"] = 1
    if suite == "crypto":
        expected[f"{prefix}_seed_installed_reverified"] = 1
        expected["crypto_assertion_relay_begin"] = 1
        expected.update({f"crypto_assertion {check} passed": 1 for check in checks})
    elif suite != "policy":
        separate_assertions = _SEPARATE_GUEST_ASSERTIONS.get(suite, frozenset())
        if not separate_assertions <= frozenset(checks):
            raise ValidationError("guest separate assertion is not a suite check")
        native_checks = frozenset(checks) - separate_assertions
        expected[f"{prefix}_seed_installed_reverified"] = 1
        expected["native_assertion_relay_begin"] = {
            "scope": 4,
            "authority-lifecycle": 3,
        }.get(suite, 1)
        if suite == "authority-lifecycle":
            expected.update({
                f"authority_lifecycle_{phase}_phase_passed": 1
                for phase in ("death", "deny", "implicit")
            })
        expected.update({f"native_assertion {check} passed": 1 for check in native_checks})
        expected.update({f"{check} passed": 1 for check in separate_assertions})
    if any(selected.count(item) != count for item, count in expected.items()):
        raise ValidationError("guest installed or native attestation is incomplete")
    if suite == "crypto":
        assertions = [item for item in selected if item.startswith("crypto_assertion ")]
        if set(assertions) != {f"crypto_assertion {check} passed" for check in checks}:
            raise ValidationError("guest crypto assertion set is invalid")
    elif suite != "policy":
        native = [item for item in selected if item.startswith("native_assertion ")]
        separate_assertions = _SEPARATE_GUEST_ASSERTIONS.get(suite, frozenset())
        native_checks = frozenset(checks) - separate_assertions
        if set(native) != {f"native_assertion {check} passed" for check in native_checks}:
            raise ValidationError("guest native assertion set is invalid")


def _verify_iso_files(iso: Path, suite: str, expected: Mapping[str, str]) -> None:
    if not _is_regular_file(iso):
        raise ValidationError("seed ISO is missing")
    with tempfile.TemporaryDirectory(prefix="proof-iso-", dir=iso.parent) as temporary:
        (Path(temporary) / ".nobackup").touch()
        extracted = Path(temporary) / "contents"
        extracted.mkdir()
        try:
            result = subprocess.run(
                ["xorriso", "-osirrox", "on", "-indev", str(iso),
                 "-extract", "/", str(extracted)],
                capture_output=True, check=False, timeout=120,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise ValidationError("seed ISO extraction is unavailable") from exc
        if result.returncode != 0:
            raise ValidationError("seed ISO extraction failed")
        allowed_files = set(expected) | {
            "meta-data", "user-data", f"omarchy-privilege-lab-{suite}",
        }
        allowed_directories = {"."}
        for name in allowed_files:
            parent = Path(name).parent
            while parent != Path():
                allowed_directories.add(parent.as_posix())
                parent = parent.parent
        observed_files: set[str] = set()
        for directory, subdirectories, files in os.walk(extracted):
            for name in subdirectories:
                candidate = Path(directory) / name
                relative = candidate.relative_to(extracted).as_posix()
                if candidate.is_symlink() or not candidate.is_dir() or relative not in allowed_directories:
                    raise ValidationError(f"unmanifested ISO path: {relative}")
            for name in files:
                candidate = Path(directory) / name
                relative = candidate.relative_to(extracted).as_posix()
                if candidate.is_symlink() or not candidate.is_file() or relative not in allowed_files:
                    raise ValidationError(f"unmanifested ISO path: {relative}")
                observed_files.add(relative)
        if observed_files != allowed_files:
            raise ValidationError("seed ISO has missing or unmanifested paths")
        fixed_contents = {
            "meta-data": (
                b"instance-id: omarchy-privilege-lab-$suite-v1\n"
                b"local-hostname: omarchy-privilege-lab\n"
            ),
            "user-data": b"#cloud-config\n{}\n",
            f"omarchy-privilege-lab-{suite}": b"",
        }
        for name, content in fixed_contents.items():
            if (extracted / name).read_bytes() != content:
                raise ValidationError(f"seed ISO metadata differs: {name}")
        for name, digest in expected.items():
            destination = extracted
            for component in Path(name).parts:
                destination /= component
                if destination.is_symlink():
                    raise ValidationError(f"seed ISO has a linked path: {name}")
            if not _is_regular_file(destination) or _digest(destination) != digest:
                raise ValidationError(f"seed ISO differs from frozen seed: {name}")


_REVIEWED_ARTIFACT_LOCK = "privilege/lab/reviewed-artifacts.lock.json"


def _read_reviewed_artifact_lock(repository: Path) -> dict[str, str]:
    path = repository / _REVIEWED_ARTIFACT_LOCK
    if not _is_regular_file(path):
        raise ValidationError("reviewed artifact lock is missing")
    try:
        decoded = _ReportDecoder(path.read_text(encoding="utf-8")).decode()
    except (OSError, UnicodeDecodeError) as exc:
        raise ValidationError("reviewed artifact lock cannot be read") from exc
    document = _required_mapping(decoded, {"version", "artifacts"})
    if type(document["version"]) is not int or document["version"] != 1:
        raise ValidationError("reviewed artifact lock version is invalid")
    artifacts = document["artifacts"]
    if not isinstance(artifacts, dict) or not artifacts:
        raise ValidationError("reviewed artifact lock has invalid entries")
    checked: dict[str, str] = {}
    for name, digest in artifacts.items():
        if (
            not name.startswith(".privilege-build/")
            or not _safe_manifest_name(name)
            or not isinstance(digest, str)
            or _SHA256.fullmatch(digest) is None
        ):
            raise ValidationError("reviewed artifact lock has invalid entries")
        checked[name] = digest
    return checked


def validate_artifact_lock(repository: Path, inputs: tuple[ProofSuiteInputs, ...]) -> dict[str, str]:
    """Require an exact tracked digest set for all staged ignored artifacts."""
    expected = {
        original
        for suite in inputs
        for original, _ in suite.stage_pairs
        if original.startswith(".privilege-build/")
    }
    locked = _read_reviewed_artifact_lock(repository)
    if not expected or set(locked) != expected:
        raise ValidationError("reviewed artifact lock has missing or extra entries")
    for name, digest in locked.items():
        path = repository / name
        if not _is_regular_file(path) or _digest(path) != digest:
            raise ValidationError(f"reviewed artifact differs from lock: {name}")
    return locked


def validate_suite_snapshot(repository: Path, inputs: ProofSuiteInputs) -> SuiteSnapshot:
    """Recheck one saved guest run against current source, ISO, and guest attestations."""
    suite = inputs.suite
    if suite not in _SUITE_CHECKS or suite in ("bootstrap", "authority"):
        raise ValidationError("suite has no composite snapshot contract")
    reports = repository / ".privilege-build/reports"
    report_path = reports / f"{suite}.json"
    report = _read_report(report_path, suite)
    if not report.passed or not all(report.checks.values()):
        raise ValidationError("guest report did not pass every check")
    source_manifest = reports / f"{suite}-inputs.sha256"
    seed_manifest = reports / f"{suite}-seed.sha256"
    source_hash = _digest(source_manifest) if _is_regular_file(source_manifest) else ""
    seed_hash = _digest(seed_manifest) if _is_regular_file(seed_manifest) else ""
    prefix = suite.replace("-", "_")
    if report.evidence[f"{prefix}_source_manifest_sha256"] != source_hash:
        raise ValidationError("source manifest hash differs from guest report")
    if report.evidence[f"{prefix}_seed_manifest_sha256"] != seed_hash:
        raise ValidationError("seed manifest hash differs from guest report")
    source_entries = _manifest_entries(source_manifest, inputs.source_paths, "source")
    seed_entries = _manifest_entries(seed_manifest, inputs.seed_paths, "seed")
    if _REVIEWED_ARTIFACT_LOCK not in source_entries:
        raise ValidationError("source closure omits reviewed artifact lock")
    for name, digest in source_entries.items():
        path = repository / name
        if not _is_regular_file(path) or _digest(path) != digest:
            raise ValidationError(f"current source differs from frozen source: {name}")
    guest_source = source_entries.get("privilege/lab/guest-run.sh")
    if guest_source is None or report.evidence["guest_source_sha256"] != guest_source:
        raise ValidationError("guest source differs from frozen source")
    if len(inputs.stage_pairs) != len(seed_entries) or {staged for _, staged in inputs.stage_pairs} != set(seed_entries):
        raise ValidationError("stage mapping does not cover exact seed paths")
    for original, staged in inputs.stage_pairs:
        if source_entries.get(original) != seed_entries[staged]:
            raise ValidationError(f"staged source differs from frozen source: {staged}")
    reviewed = _read_reviewed_artifact_lock(repository)
    for original, staged in inputs.stage_pairs:
        if original.startswith(".privilege-build/") and reviewed.get(original) != seed_entries[staged]:
            raise ValidationError(f"reviewed artifact differs from lock: {staged}")
    iso = repository / ".privilege-build/seed" / f"{suite}.iso"
    iso_hash = _digest(iso) if _is_regular_file(iso) else ""
    if report.evidence[f"{prefix}_seed_iso_sha256"] != iso_hash:
        raise ValidationError("seed ISO hash differs from guest report")
    iso_entries = dict(seed_entries)
    iso_entries[f"{suite}-source.sha256"] = source_hash
    iso_entries[f"{suite}-seed.sha256"] = seed_hash
    _verify_iso_files(iso, suite, iso_entries)
    verify_guest_records(
        repository / ".privilege-build/serial" / f"{suite}.log",
        suite, tuple(sorted(report.checks)), source_hash, seed_hash,
    )
    return SuiteSnapshot(
        suite=suite, checks=tuple(sorted(report.checks)), report_sha256=_digest(report_path),
        source_manifest_sha256=source_hash, seed_manifest_sha256=seed_hash,
        seed_iso_sha256=iso_hash,
    )


_COMPOSITE_SUITES = (
    "policy", "crypto", "scope", "scope-attacks", "authority-one",
    "authority-callbacks", "authority-admission", "authority-lifecycle",
    "authority-timing", "authority-seat-loss", "authority-multiple",
    "authority-seat-death", "authority-reverse",
)
COMPOSITE_SUITES = _COMPOSITE_SUITES
COMPOSITE_SUITE_CHECKS = {suite: _SUITE_CHECKS[suite] for suite in _COMPOSITE_SUITES}
AUTHORITY_REQUIRED_CHECKS = _AUTHORITY_CHECKS
_PROVENANCE_PREFIXES = {
    "policy": "policy",
    "crypto": "crypto",
    "scope": "scope",
    "scope-attacks": "scope_attacks",
    "authority-one": "authority_one",
    "authority-callbacks": "callback",
    "authority-admission": "admission",
    "authority-lifecycle": "lifecycle",
    "authority-timing": "timing",
    "authority-seat-loss": "seat_loss",
    "authority-multiple": "multiple",
    "authority-seat-death": "seat_death",
    "authority-reverse": "reverse",
}
_PRODUCTION_VERIFIER_SHA256 = "068f65d95c75cbdbe3723bec313f1327df1b9fd72b4801dd3091f5bffce794ce"
_PRODUCTION_BROKER_SIGNER_SHA256 = "fe0be2603b9f746367f499e0cfec2aa501d38c133fdc5ed098a4c5738b49e93b"
_PROOF_SIGNER_SHA256 = "f49ac88f6bd83b958703134d5e3d7061aa7e9407490615e2e6f17c73629051a4"
_COMPOSITE_LIMITS = (
    "Uses a disposable fake SK provider and no physical authenticator.",
    "Reverse routes use two queues in one guest and one stock polkit service; cross-host transport is untested.",
    "Timing and seat loss prove ordered precommit refusal; concurrent startup races need separate evidence.",
    "Seat death after commitment is ordered and does not promise nonexecution.",
    "This composite combines small suites; it is not an integrated full-authority guest run.",
)
_COMPOSITE_COMMON_FIELDS = frozenset({
    "image_sha256", "guest_source_sha256", "qemu_sha256",
    "qemu_package_sha256", "polkit_package_sha256", "polkit_package_signer",
})
_PID_REUSE_INTERPRETATION = (
    "A captured kernel pidfd from the departed sender was refused after numeric PID reuse "
    "while a live grandchild remained remote. This is the observed scope-side meaning "
    "of the full-authority pid_reuse_refused requirement."
)
_AUTHORITY_COVERAGE_CANONICAL_SUITES = {
    "committed_result_never_becomes_not_started": "authority-one",
}
_AUTHORITY_COVERAGE_SECONDARY_SUITES = {
    "committed_result_never_becomes_not_started": frozenset({"scope"}),
}


@dataclass(frozen=True, slots=True)
class CoveredAuthorityCheck:
    """One full-authority requirement and the actual small-suite observation."""

    suite: str
    observed_check: str
    interpretation: str = ""


@dataclass(frozen=True, slots=True)
class CompositeProof:
    """A report emitted only after all frozen small-suite evidence validates."""

    source_revision: str
    suites: tuple[SuiteSnapshot, ...]
    coverage: dict[str, CoveredAuthorityCheck]
    common_evidence: dict[str, str]

    def to_json(self) -> str:
        """Return the bounded, versioned composite report schema."""
        if (
            re.fullmatch(r"[0-9a-f]{40}", self.source_revision) is None
            or len(self.suites) != len(_COMPOSITE_SUITES)
            or {entry.suite for entry in self.suites} != set(_COMPOSITE_SUITES)
            or set(self.coverage) != set(_AUTHORITY_CHECKS)
            or frozenset(self.common_evidence) != _COMPOSITE_COMMON_FIELDS
        ):
            raise ValidationError("composite report is incomplete")
        return json.dumps(
            {
                "version": 1,
                "passed": True,
                "kind": "composite-small-suites",
                "source_revision": self.source_revision,
                "suites": {
                    entry.suite: {
                        "checks": list(entry.checks),
                        "report_sha256": entry.report_sha256,
                        "source_manifest_sha256": entry.source_manifest_sha256,
                        "seed_manifest_sha256": entry.seed_manifest_sha256,
                        "seed_iso_sha256": entry.seed_iso_sha256,
                    }
                    for entry in self.suites
                },
                "authority_coverage": {
                    name: {
                        "suite": item.suite,
                        "observed_check": item.observed_check,
                        "interpretation": item.interpretation,
                    }
                    for name, item in sorted(self.coverage.items())
                },
                "common_evidence": self.common_evidence,
                "limits": list(_COMPOSITE_LIMITS),
            },
            sort_keys=True,
            separators=(",", ":"),
        ) + "\n"


def _current_provenance_inputs(repository: Path, suite: str) -> ProofSuiteInputs:
    prefix = _PROVENANCE_PREFIXES[suite]
    script = (
        'source "$1"; '
        + ('lab_init_crypto_paths; ' if suite == "crypto" else '')
        + f'for item in "${{{prefix}_input_paths[@]}}"; do printf "source:%s\\n" "$item"; done; '
        f'for item in "${{{prefix}_seed_paths[@]}}"; do printf "seed:%s\\n" "$item"; done; '
        f'for item in "${{{prefix}_stage_pairs[@]}}"; do printf "pair:%s\\n" "$item"; done'
    )
    try:
        result = subprocess.run(
            ["bash", "-c", script, "bash", str(repository / "privilege/lab/provenance.sh")],
            capture_output=True, check=False, text=True, timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ValidationError("current provenance contract is unavailable") from exc
    if result.returncode != 0:
        raise ValidationError("current provenance contract failed")
    source: list[str] = []
    seed: list[str] = []
    pairs: list[tuple[str, str]] = []
    for line in result.stdout.splitlines():
        kind, separator, value = line.partition(":")
        if separator == "" or value == "":
            raise ValidationError("current provenance contract is malformed")
        if kind == "source":
            source.append(value)
        elif kind == "seed":
            seed.append(value)
        elif kind == "pair":
            original, bar, staged = value.partition("|")
            if bar != "|" or not _safe_manifest_name(original) or not _safe_manifest_name(staged):
                raise ValidationError("current provenance stage mapping is malformed")
            pairs.append((original, staged))
        else:
            raise ValidationError("current provenance contract is malformed")
    inputs = ProofSuiteInputs(suite, tuple(source), tuple(seed), tuple(pairs))
    _required_composite_inputs(inputs)
    return inputs


def _required_composite_inputs(inputs: ProofSuiteInputs) -> None:
    common = {
        "privilege/lab/guest-run.sh", "privilege/lab/run.sh", "privilege/lab/prepare.sh",
        "privilege/lab/provenance.sh", "tests/privilege_lab.py", _REVIEWED_ARTIFACT_LOCK,
    }
    source = set(inputs.source_paths)
    seed = set(inputs.seed_paths)
    if not common <= source or "guest-run.sh" not in seed:
        raise ValidationError("current provenance omits the common lab closure")
    if inputs.suite == "policy":
        required_source = {".privilege-build/native/privilege_policy_suite"}
        required_seed = {"policy-suite", "pending-auth-agent", "policy-transition"}
    elif inputs.suite == "crypto":
        required_source = {
            "privilege/crypto/crypto_suite.sh", "privilege/crypto/build.sh",
            "privilege/crypto/build-reviewed.sh",
            "privilege/crypto/upstream.lock", "tests/test_privilege_crypto.py",
            "lib/privilege_protocol.py", ".seat-agent-build/upstream/openssh-10.6p1/ssh-sk.c",
        }
        required_seed = {
            "repository/privilege/crypto/crypto_suite.sh",
            "repository/privilege/crypto/build.sh",
            "repository/privilege/crypto/build-reviewed.sh",
            "repository/privilege/crypto/upstream.lock",
            "repository/tests/test_privilege_crypto.py",
            "repository/lib/privilege_protocol.py", "openssh-10.6p1/ssh-sk.c",
        }
    elif inputs.suite in ("scope", "scope-attacks"):
        required_source = {".privilege-build/native/privilege_scope_suite"}
        required_seed = {"scope-suite"}
        if inputs.suite == "scope":
            required_source.add(".privilege-build/native/privilege_outcomes_test")
            required_source.add(".privilege-build/native/privilege_requester_submissions_test")
            required_seed.add("outcomes-test")
            required_seed.add("requester-submissions-test")
    else:
        required_source = {".privilege-build/native/privilege_authority_suite"}
        required_seed = {"authority-suite"}
        if inputs.suite == "authority-callbacks":
            required_source.add(".privilege-build/native/privilege_callback_suite")
            required_seed.add("callback-suite")
        elif inputs.suite == "authority-admission":
            required_source.update(
                {
                    ".privilege-build/crypto/review24-production/privilege-verify",
                    ".privilege-build/crypto/review24-production/privilege-broker-sign",
                }
            )
            required_seed.update(
                {
                    "policy-suite",
                    "policy-transition",
                    "admission-public-blob",
                    "production-verifier",
                    "production-broker-signer",
                }
            )
        else:
            required_source.update({
                ".privilege-build/crypto/review24-production/privilege-verify",
                ".privilege-build/crypto/review24-proof/privilege-sign",
            })
            required_seed.update({"policy-suite", "policy-transition", "production-verifier", "proof-signer", "sk-dummy.so", "authority-one-sign"})
    if not required_source <= source or not required_seed <= seed:
        raise ValidationError("current provenance omits a required native or proof artifact")


def _authority_coverage(snapshots: tuple[SuiteSnapshot, ...]) -> dict[str, CoveredAuthorityCheck]:
    coverage: dict[str, CoveredAuthorityCheck] = {}
    for snapshot in snapshots:
        for check in snapshot.checks:
            if check in _AUTHORITY_CHECKS:
                canonical_suite = _AUTHORITY_COVERAGE_CANONICAL_SUITES.get(check)
                if canonical_suite is not None and snapshot.suite != canonical_suite:
                    if snapshot.suite in _AUTHORITY_COVERAGE_SECONDARY_SUITES[check]:
                        continue
                    raise ValidationError(
                        f"authority requirement has an unexpected evidence suite: {check}"
                    )
                if check in coverage:
                    raise ValidationError(f"authority requirement has duplicate evidence: {check}")
                coverage[check] = CoveredAuthorityCheck(snapshot.suite, check)
    stale_check = "stale_pidfd_cannot_impersonate_scope"
    if not any(item.suite == "scope-attacks" and stale_check in item.checks for item in snapshots):
        raise ValidationError("pid reuse observation is missing")
    coverage["pid_reuse_refused"] = CoveredAuthorityCheck(
        "scope-attacks", stale_check, _PID_REUSE_INTERPRETATION,
    )
    if set(coverage) != set(_AUTHORITY_CHECKS):
        raise ValidationError("full-authority requirements lack small-suite evidence")
    return coverage


def authority_coverage(snapshots: tuple[SuiteSnapshot, ...]) -> dict[str, CoveredAuthorityCheck]:
    """Map actual mini-suite markers to full-authority requirements explicitly."""
    return _authority_coverage(snapshots)


def _frozen_revision(repository: Path, expected: str) -> str:
    if re.fullmatch(r"[0-9a-f]{40}", expected) is None:
        raise ValidationError("frozen revision is invalid")
    try:
        head = subprocess.run(
            ["git", "rev-parse", "HEAD"], cwd=repository,
            capture_output=True, check=False, text=True, timeout=10,
        )
        dirty = subprocess.run(
            ["git", "status", "--porcelain", "--untracked-files=no"], cwd=repository,
            capture_output=True, check=False, text=True, timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ValidationError("frozen source revision is unavailable") from exc
    if head.returncode != 0 or dirty.returncode != 0 or head.stdout.strip() != expected or dirty.stdout:
        raise ValidationError("source revision is stale or dirty")
    return expected


def _tracked_source_paths(repository: Path) -> set[str]:
    try:
        result = subprocess.run(
            ["git", "ls-files", "-z"], cwd=repository,
            capture_output=True, check=False, timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ValidationError("tracked source inventory is unavailable") from exc
    if result.returncode != 0:
        raise ValidationError("tracked source inventory failed")
    try:
        return {name for name in result.stdout.decode("utf-8").split("\x00") if name}
    except UnicodeDecodeError as exc:
        raise ValidationError("tracked source inventory is malformed") from exc


def validate_composite_proof(repository: Path, frozen_revision: str) -> CompositeProof:
    """Require every small suite against one current reviewed source revision."""
    reports = repository / ".privilege-build/reports"
    for suite in _COMPOSITE_SUITES:
        if not _is_regular_file(reports / f"{suite}.json"):
            raise ValidationError(f"required guest report is missing: {suite}")
    revision = _frozen_revision(repository, frozen_revision)
    tracked = _tracked_source_paths(repository)
    current_inputs = tuple(
        _current_provenance_inputs(repository, suite)
        for suite in _COMPOSITE_SUITES
    )
    validate_artifact_lock(repository, current_inputs)
    inputs_by_suite = {inputs.suite: inputs for inputs in current_inputs}
    snapshots: list[SuiteSnapshot] = []
    common: dict[str, str] = {}
    observed_sources: dict[str, str] = {}
    for suite in _COMPOSITE_SUITES:
        report = _read_report(reports / f"{suite}.json", suite)
        if not report.passed or not all(report.checks.values()):
            raise ValidationError(f"required guest report did not pass: {suite}")
        for field in _COMPOSITE_COMMON_FIELDS:
            previous = common.setdefault(field, report.evidence[field])
            if previous != report.evidence[field]:
                raise ValidationError(f"guest runs disagree on common evidence: {field}")
        inputs = inputs_by_suite[suite]
        if any(name not in tracked for name in inputs.source_paths if not name.startswith((".privilege-build/", ".seat-agent-build/"))):
            raise ValidationError("source closure contains a file outside the frozen revision")
        snapshot = validate_suite_snapshot(repository, inputs)
        source_manifest = reports / f"{suite}-inputs.sha256"
        source_entries = _manifest_entries(source_manifest, inputs.source_paths, "source")
        for name, digest in source_entries.items():
            previous_source = observed_sources.setdefault(name, digest)
            if previous_source != digest:
                raise ValidationError(f"guest suites disagree on frozen source: {name}")
        verifier = source_entries.get(".privilege-build/crypto/review24-production/privilege-verify")
        broker_signer = source_entries.get(
            ".privilege-build/crypto/review24-production/privilege-broker-sign"
        )
        signer = source_entries.get(".privilege-build/crypto/review24-proof/privilege-sign")
        if verifier is not None and verifier != _PRODUCTION_VERIFIER_SHA256:
            raise ValidationError("reviewed production verifier hash differs")
        if broker_signer is not None and broker_signer != _PRODUCTION_BROKER_SIGNER_SHA256:
            raise ValidationError("reviewed production broker signer hash differs")
        if signer is not None and signer != _PROOF_SIGNER_SHA256:
            raise ValidationError("reviewed proof signer hash differs")
        snapshots.append(snapshot)
    image = ImageLock.from_file(repository / "privilege/lab/image.lock")
    if common["image_sha256"] != image.sha256:
        raise ValidationError("guest image hash differs from reviewed image lock")
    verify_image(repository / ".privilege-build/images" / image.filename, image)
    qemu = shutil.which("qemu-system-x86_64")
    if qemu is None or _digest(Path(qemu)) != common["qemu_sha256"]:
        raise ValidationError("QEMU binary differs from guest evidence")
    package = repository / ".privilege-build/downloads/qemu-img-11.1.2-1-x86_64.pkg.tar.zst"
    if not _is_regular_file(package) or _digest(package) != common["qemu_package_sha256"]:
        raise ValidationError("QEMU package differs from guest evidence")
    for name, digest in observed_sources.items():
        path = repository / name
        if not _is_regular_file(path) or _digest(path) != digest:
            raise ValidationError(f"source changed during composite validation: {name}")
    _frozen_revision(repository, revision)
    return CompositeProof(revision, tuple(snapshots), _authority_coverage(tuple(snapshots)), common)


def _head_revision(repository: Path) -> str:
    try:
        result = subprocess.run(
            ["git", "rev-parse", "HEAD"], cwd=repository,
            capture_output=True, check=False, text=True, timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ValidationError("proof source revision is unavailable") from exc
    revision = result.stdout.strip()
    if result.returncode != 0 or re.fullmatch(r"[0-9a-f]{40}", revision) is None:
        raise ValidationError("proof source revision is invalid")
    return revision


def validate_proof_helper_pins(locked: Mapping[str, str]) -> None:
    """Require the independently pinned helper bytes before a composite proof."""
    if (
        locked.get(".privilege-build/crypto/review24-production/privilege-verify")
        != _PRODUCTION_VERIFIER_SHA256
        or locked.get(".privilege-build/crypto/review24-production/privilege-broker-sign")
        != _PRODUCTION_BROKER_SIGNER_SHA256
        or locked.get(".privilege-build/crypto/review24-proof/privilege-sign")
        != _PROOF_SIGNER_SHA256
    ):
        raise ValidationError("proof helper differs from reviewed artifact")


def _capture_frozen_proof(repository: Path) -> FrozenProofRun:
    revision = _frozen_revision(repository, _head_revision(repository))
    inputs = tuple(_current_provenance_inputs(repository, suite) for suite in _COMPOSITE_SUITES)
    locked = validate_artifact_lock(repository, inputs)
    validate_proof_helper_pins(locked)
    source_hashes: dict[str, str] = {}
    for inputs_for_suite in inputs:
        for name in inputs_for_suite.source_paths:
            if name in source_hashes:
                continue
            path = repository / name
            if not _is_regular_file(path):
                raise ValidationError(f"proof source is missing: {name}")
            source_hashes[name] = _digest(path)
    _frozen_revision(repository, revision)
    return FrozenProofRun(revision, inputs, source_hashes, locked)


def _verify_frozen_proof(repository: Path, frozen: FrozenProofRun) -> None:
    _frozen_revision(repository, frozen.revision)
    current = tuple(_current_provenance_inputs(repository, suite) for suite in _COMPOSITE_SUITES)
    if current != frozen.inputs:
        raise ValidationError("proof source closure changed during proof")
    if validate_artifact_lock(repository, current) != frozen.locked_artifacts:
        raise ValidationError("reviewed artifact lock changed during proof")
    for name, digest in frozen.source_hashes.items():
        path = repository / name
        if not _is_regular_file(path) or _digest(path) != digest:
            raise ValidationError(f"source changed during proof: {name}")


def _proof_archive(repository: Path) -> Path:
    reports = repository / ".privilege-build/reports"
    reports.mkdir(mode=0o700, parents=True, exist_ok=True)
    (reports / ".nobackup").touch()
    history = reports / "proof-history"
    history.mkdir(mode=0o700, exist_ok=True)
    (history / ".nobackup").touch()
    archive = Path(tempfile.mkdtemp(prefix="run-", dir=history))
    (archive / ".nobackup").touch()
    return archive


@contextmanager
def _proof_output_lock(repository: Path, *, shared: bool = False) -> Generator[None]:
    reports = repository / ".privilege-build/reports"
    if shared:
        if not reports.is_dir() or reports.is_symlink():
            raise ValidationError("proof report directory is unavailable")
    else:
        reports.mkdir(mode=0o700, parents=True, exist_ok=True)
        if reports.is_symlink():
            raise ValidationError("proof report directory is unsafe")
        (reports / ".nobackup").touch()
    lock = reports / "proof-run.lock"
    flags = os.O_RDWR | os.O_NOFOLLOW
    if not shared:
        flags |= os.O_CREAT
    try:
        descriptor = os.open(lock, flags, 0o600)
    except OSError as exc:
        raise ValidationError("proof output lock cannot be opened") from exc
    try:
        details = os.fstat(descriptor)
        current = lock.lstat()
        if (
            not stat.S_ISREG(details.st_mode)
            or details.st_uid != os.getuid()
            or stat.S_IMODE(details.st_mode) != 0o600
            or details.st_nlink != 1
            or (details.st_dev, details.st_ino) != (current.st_dev, current.st_ino)
        ):
            raise ValidationError("proof output lock has unsafe metadata")
        try:
            flock(descriptor, (LOCK_SH if shared else LOCK_EX) | LOCK_NB)
        except BlockingIOError as exc:
            raise LabExecutionError("proof output lock is busy") from exc
        try:
            yield
        finally:
            flock(descriptor, LOCK_UN)
    finally:
        os.close(descriptor)


def _archive_proof_output(path: Path, archive: Path) -> None:
    if not path.exists() and not path.is_symlink():
        return
    if not _is_regular_file(path):
        raise ValidationError(f"saved proof output is not a regular file: {path.name}")
    destination = archive / path.parent.name
    destination.mkdir(mode=0o700, exist_ok=True)
    (destination / ".nobackup").touch()
    path.rename(destination / path.name)


def _archive_suite_outputs(repository: Path, archive: Path, suite: str) -> None:
    build = repository / ".privilege-build"
    for path in (
        build / "reports" / f"{suite}.json",
        build / "reports" / f"{suite}-inputs.sha256",
        build / "reports" / f"{suite}-seed.sha256",
        build / "serial" / f"{suite}.log",
        build / "seed" / f"{suite}.iso",
    ):
        _archive_proof_output(path, archive)
    if suite == "policy":
        _archive_proof_output(build / "serial/policy-after-reboot.log", archive)


def _publish_composite(repository: Path, composite: CompositeProof) -> Path:
    reports = repository / ".privilege-build/reports"
    output = reports / "proof.json"
    body = composite.to_json()
    if len(body.encode("utf-8")) > MAX_REPORT_BYTES:
        raise ValidationError("composite report exceeds the bounded schema")
    temporary: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", prefix=".proof-", suffix=".tmp",
            dir=reports, delete=False,
        ) as destination:
            temporary = Path(destination.name)
            destination.write(body)
            destination.flush()
            os.fsync(destination.fileno())
        temporary.chmod(0o600)
        temporary.replace(output)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
    return output


def _validate_published_proof_unlocked(
    repository: Path, *, expected_revision: str | None = None,
    expected_body: bytes | None = None,
) -> CompositeProof:
    output = repository / ".privilege-build/reports/proof.json"
    if not _is_regular_file(output):
        raise ValidationError("published proof is missing")
    try:
        body = output.read_bytes()
    except OSError as exc:
        raise ValidationError("published proof cannot be read") from exc
    if len(body) > MAX_REPORT_BYTES:
        raise ValidationError("published proof exceeds the bounded schema")
    revision = expected_revision if expected_revision is not None else _head_revision(repository)
    current = validate_composite_proof(repository, revision)
    canonical = current.to_json().encode("utf-8")
    if not hmac.compare_digest(body, canonical) or (
        expected_body is not None and not hmac.compare_digest(body, expected_body)
    ):
        raise ValidationError("published proof differs from current guest evidence")
    try:
        if not hmac.compare_digest(output.read_bytes(), body):
            raise ValidationError("published proof changed during validation")
    except OSError as exc:
        raise ValidationError("published proof cannot be reread") from exc
    return current


def validate_published_proof(repository: Path) -> CompositeProof:
    """Validate the saved aggregate against all current evidence under the reader lock."""
    with _proof_output_lock(repository, shared=True):
        return _validate_published_proof_unlocked(repository)


def run_sequential_proof(repository: Path, transport: LabTransport) -> Path:
    """Run the thirteen offline mini-suites once under one frozen source closure."""
    if os.environ.get("OMARCHY_PRIVILEGE_LAB") != "1":
        raise LabExecutionError("proof runner requires OMARCHY_PRIVILEGE_LAB=1")
    with _proof_output_lock(repository):
        return _run_sequential_proof_locked(repository, transport)


def _run_sequential_proof_locked(repository: Path, transport: LabTransport) -> Path:
    archive = _proof_archive(repository)
    output = repository / ".privilege-build/reports/proof.json"
    _archive_proof_output(output, archive)
    published = False
    try:
        frozen = _capture_frozen_proof(repository)
        snapshots: list[SuiteSnapshot] = []
        for inputs in frozen.inputs:
            suite = inputs.suite
            _verify_frozen_proof(repository, frozen)
            _archive_suite_outputs(repository, archive, suite)
            report = transport.run_suite(suite)
            expected = repository / ".privilege-build/reports" / f"{suite}.json"
            if report != expected or not _is_regular_file(expected):
                raise LabExecutionError(f"missing fresh suite report: {suite}")
            _verify_frozen_proof(repository, frozen)
            snapshot = validate_suite_snapshot(repository, inputs)
            if snapshot.suite != suite or frozenset(snapshot.checks) != _SUITE_CHECKS[suite]:
                raise ValidationError(f"suite check set differs from frozen contract: {suite}")
            snapshots.append(snapshot)
        _verify_frozen_proof(repository, frozen)
        composite = validate_composite_proof(repository, frozen.revision)
        if composite.source_revision != frozen.revision or composite.suites != tuple(snapshots):
            raise ValidationError("composite differs from the sequential guest snapshots")
        _verify_frozen_proof(repository, frozen)
        _publish_composite(repository, composite)
        published = True
        current = _validate_published_proof_unlocked(
            repository, expected_revision=frozen.revision,
            expected_body=composite.to_json().encode("utf-8"),
        )
        if current != composite or current.suites != tuple(snapshots):
            raise ValidationError("published proof differs from sequential guest snapshots")
        _verify_frozen_proof(repository, frozen)
        return output
    except (LabExecutionError, ValidationError, OSError):
        if published:
            output.unlink(missing_ok=True)
        raise


def _main(arguments: Sequence[str]) -> int:
    if len(arguments) != 3 or arguments[1] not in {"run-proof", "verify-proof"}:
        print("usage: privilege_lab.py run-proof|verify-proof <repository>", file=sys.stderr)
        return 64
    repository = Path(arguments[2]).resolve()
    try:
        if arguments[1] == "run-proof":
            report = run_sequential_proof(repository, ShellLabTransport(repository))
        else:
            validate_published_proof(repository)
            report = repository / ".privilege-build/reports/proof.json"
    except (LabExecutionError, ValidationError, OSError) as exc:
        print(f"offline proof stopped: {exc}", file=sys.stderr)
        return 70
    print(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(_main(sys.argv))
