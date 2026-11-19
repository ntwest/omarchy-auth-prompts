#!/usr/bin/env bash

set -euo pipefail
umask 077

source_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
readonly source_dir
repository_dir="$(cd -- "${source_dir}/../.." && pwd)"
readonly repository_dir
readonly build_dir="${repository_dir}/.privilege-build/native"
readonly tidy_config="/mnt/work/projects/agent-plugins/marketplace/plugins/writing-cpp/skills/writing-cpp/strict-tidy.yaml"
readonly types_test="${repository_dir}/tests/native/privilege/types_test.cpp"
readonly policy_test="${repository_dir}/tests/native/privilege/policy_image_test.cpp"
readonly policy_suite="${repository_dir}/privilege/lab/policy_suite.cpp"
readonly pending_auth_agent="${repository_dir}/privilege/lab/pending_auth_agent.cpp"
readonly policy_image="${source_dir}/policy_image.cpp"
readonly authority_instance="${source_dir}/authority_instance.cpp"
readonly authority_instance_version_test="${repository_dir}/tests/native/privilege/authority_instance_version_test.cpp"
readonly lifecycle_lock_test="${repository_dir}/tests/native/privilege/lifecycle_lock_test.cpp"
readonly admission_handoff_wire_header="${source_dir}/admission_handoff_wire.hpp"
readonly admission_handoff_wire="${source_dir}/admission_handoff_wire.cpp"
readonly admission_handoff_main="${source_dir}/admission_handoff_main.cpp"
readonly admission_handoff_wire_test="${repository_dir}/tests/native/privilege/admission_handoff_wire_test.cpp"
readonly profile_preparer_header="${source_dir}/profile_preparer.hpp"
readonly profile_preparer="${source_dir}/profile_preparer.cpp"
readonly profile_preparer_main="${source_dir}/profile_preparer_main.cpp"
readonly profile_preparer_test="${repository_dir}/tests/native/privilege/profile_preparer_test.cpp"
readonly invocation_inspect_header="${source_dir}/invocation_inspect.hpp"
readonly invocation_inspect="${source_dir}/invocation_inspect.cpp"
readonly invocation_inspect_main="${source_dir}/invocation_inspect_main.cpp"
readonly invocation_inspect_test="${repository_dir}/tests/native/privilege/invocation_inspect_test.cpp"
readonly protocol_test="${repository_dir}/tests/native/privilege/protocol_test.cpp"
readonly protocol_v4_vectors_test_header="${repository_dir}/tests/native/privilege/protocol_v4_vectors.hpp"
readonly protocol="${source_dir}/protocol.cpp"
readonly status_protocol="${source_dir}/status_protocol.cpp"
readonly status_protocol_test="${repository_dir}/tests/native/privilege/status_protocol_test.cpp"
readonly status_wire_header="${source_dir}/status_wire.hpp"
readonly status_wire="${source_dir}/status_wire.cpp"
readonly status_wire_test="${repository_dir}/tests/native/privilege/status_wire_test.cpp"
readonly status_session_header="${source_dir}/status_session.hpp"
readonly status_session="${source_dir}/status_session.cpp"
readonly status_session_test="${repository_dir}/tests/native/privilege/status_session_test.cpp"
readonly status_owner_adapter_header="${source_dir}/status_owner_adapter.hpp"
readonly status_owner_adapter="${source_dir}/status_owner_adapter.cpp"
readonly status_owner_adapter_test="${repository_dir}/tests/native/privilege/status_owner_adapter_test.cpp"
readonly status_helper_crypto_header="${source_dir}/status_helper_crypto.hpp"
readonly status_helper_crypto="${source_dir}/status_helper_crypto.cpp"
readonly status_helper_crypto_test="${repository_dir}/tests/native/privilege/status_helper_crypto_test.cpp"
readonly status_runtime_header="${source_dir}/status_runtime.hpp"
readonly status_runtime="${source_dir}/status_runtime.cpp"
readonly status_runtime_test="${repository_dir}/tests/native/privilege/status_runtime_test.cpp"
readonly origin_preflight_header="${source_dir}/origin_preflight.hpp"
readonly origin_preflight="${source_dir}/origin_preflight.cpp"
readonly origin_preflight_test="${repository_dir}/tests/native/privilege/origin_preflight_test.cpp"
readonly outcomes="${source_dir}/outcomes.cpp"
readonly outcomes_test="${repository_dir}/tests/native/privilege/outcomes_test.cpp"
readonly authentication_settlement_header="${source_dir}/authentication_settlement.hpp"
readonly authentication_settlement="${source_dir}/authentication_settlement.cpp"
readonly authentication_settlement_test="${repository_dir}/tests/native/privilege/authentication_settlement_test.cpp"
readonly requester_submissions_header="${source_dir}/requester_submissions.hpp"
readonly requester_submissions="${source_dir}/requester_submissions.cpp"
readonly requester_submissions_test="${repository_dir}/tests/native/privilege/requester_submissions_test.cpp"
readonly requester_status_proof_header="${source_dir}/requester_status_proof.hpp"
readonly requester_status_proof="${source_dir}/requester_status_proof.cpp"
readonly requester_status_proof_test="${repository_dir}/tests/native/privilege/requester_status_proof_test.cpp"
readonly requester_status_proof_wire_header="${source_dir}/requester_status_proof_wire.hpp"
readonly requester_status_proof_wire="${source_dir}/requester_status_proof_wire.cpp"
readonly requester_status_proof_wire_test="${repository_dir}/tests/native/privilege/requester_status_proof_wire_test.cpp"
readonly requester_origin_proof_header="${source_dir}/requester_origin_proof.hpp"
readonly requester_origin_proof="${source_dir}/requester_origin_proof.cpp"
readonly requester_origin_proof_test="${repository_dir}/tests/native/privilege/requester_origin_proof_test.cpp"
readonly requester_proof_wire_header="${source_dir}/requester_proof_wire.hpp"
readonly requester_proof_wire="${source_dir}/requester_proof_wire.cpp"
readonly requester_proof_wire_test="${repository_dir}/tests/native/privilege/requester_proof_wire_test.cpp"
readonly seat_observation_header="${source_dir}/seat_observation.hpp"
readonly seat_observation="${source_dir}/seat_observation.cpp"
readonly seat_observation_test="${repository_dir}/tests/native/privilege/seat_observation_test.cpp"
readonly seat_boot_proof_header="${source_dir}/seat_boot_proof.hpp"
readonly seat_boot_proof="${source_dir}/seat_boot_proof.cpp"
readonly seat_boot_proof_test="${repository_dir}/tests/native/privilege/seat_boot_proof_test.cpp"
readonly seat_observation_wire_header="${source_dir}/seat_observation_wire.hpp"
readonly seat_observation_wire="${source_dir}/seat_observation_wire.cpp"
readonly seat_observation_wire_test="${repository_dir}/tests/native/privilege/seat_observation_wire_test.cpp"
readonly seat_signing_wire_header="${source_dir}/seat_signing_wire.hpp"
readonly seat_signing_wire="${source_dir}/seat_signing_wire.cpp"
readonly seat_signing_wire_test="${repository_dir}/tests/native/privilege/seat_signing_wire_test.cpp"
readonly root_seat_signing_controller_header="${source_dir}/root_seat_signing_controller.hpp"
readonly root_seat_signing_controller="${source_dir}/root_seat_signing_controller.cpp"
readonly root_seat_signing_controller_test="${repository_dir}/tests/native/privilege/root_seat_signing_controller_test.cpp"
readonly root_seat_admission_controller_header="${source_dir}/root_seat_admission_controller.hpp"
readonly root_seat_admission_controller="${source_dir}/root_seat_admission_controller.cpp"
readonly root_seat_admission_controller_test="${repository_dir}/tests/native/privilege/root_seat_admission_controller_test.cpp"
readonly seat_activation_gate_header="${source_dir}/seat_activation_gate.hpp"
readonly seat_activation_gate="${source_dir}/seat_activation_gate.cpp"
readonly seat_activation_gate_test="${repository_dir}/tests/native/privilege/seat_activation_gate_test.cpp"
readonly seat_admission_socket_header="${source_dir}/seat_admission_socket.hpp"
readonly seat_admission_socket="${source_dir}/seat_admission_socket.cpp"
readonly seat_admission_socket_test="${repository_dir}/tests/native/privilege/seat_admission_socket_test.cpp"
readonly seat_signing_socket_header="${source_dir}/seat_signing_socket.hpp"
readonly seat_signing_socket="${source_dir}/seat_signing_socket.cpp"
readonly seat_signing_socket_test="${repository_dir}/tests/native/privilege/seat_signing_socket_test.cpp"
readonly seat_observation_issuer_header="${source_dir}/seat_observation_issuer.hpp"
readonly seat_observation_issuer="${source_dir}/seat_observation_issuer.cpp"
readonly seat_observation_issuer_test="${repository_dir}/tests/native/privilege/seat_observation_issuer_test.cpp"
readonly seat_observation_verifier_header="${source_dir}/seat_observation_verifier.hpp"
readonly seat_observation_verifier="${source_dir}/seat_observation_verifier.cpp"
readonly seat_observation_verifier_test="${repository_dir}/tests/native/privilege/seat_observation_verifier_test.cpp"
readonly seat_challenge_verifier_header="${source_dir}/seat_challenge_verifier.hpp"
readonly seat_challenge_verifier="${source_dir}/seat_challenge_verifier.cpp"
readonly seat_challenge_verifier_test="${repository_dir}/tests/native/privilege/seat_challenge_verifier_test.cpp"
readonly seat_lock_source_header="${source_dir}/seat_lock_source.hpp"
readonly seat_lock_source="${source_dir}/seat_lock_source.cpp"
readonly seat_lock_source_test="${repository_dir}/tests/native/privilege/seat_lock_source_test.cpp"
readonly seat_runtime_sources_header="${source_dir}/seat_runtime_sources.hpp"
readonly seat_runtime_sources="${source_dir}/seat_runtime_sources.cpp"
readonly seat_runtime_sources_test="${repository_dir}/tests/native/privilege/seat_runtime_sources_test.cpp"
readonly popup_admission_header="${source_dir}/popup_admission.hpp"
readonly popup_admission="${source_dir}/popup_admission.cpp"
readonly popup_admission_test="${repository_dir}/tests/native/privilege/popup_admission_test.cpp"
readonly popup_admission_issuer_header="${source_dir}/popup_admission_issuer.hpp"
readonly popup_admission_issuer="${source_dir}/popup_admission_issuer.cpp"
readonly popup_admission_issuer_test="${repository_dir}/tests/native/privilege/popup_admission_issuer_test.cpp"
readonly seat_popup_service_header="${source_dir}/seat_popup_service.hpp"
readonly seat_popup_service="${source_dir}/seat_popup_service.cpp"
readonly seat_popup_service_test="${repository_dir}/tests/native/privilege/seat_popup_service_test.cpp"
readonly seat_admission_wire_header="${source_dir}/seat_admission_wire.hpp"
readonly seat_admission_wire="${source_dir}/seat_admission_wire.cpp"
readonly seat_admission_wire_test="${repository_dir}/tests/native/privilege/seat_admission_wire_test.cpp"
readonly seat_popup_request_verifier_header="${source_dir}/seat_popup_request_verifier.hpp"
readonly seat_popup_request_verifier="${source_dir}/seat_popup_request_verifier.cpp"
readonly seat_popup_request_verifier_test="${repository_dir}/tests/native/privilege/seat_popup_request_verifier_test.cpp"
readonly root_popup_reply_endpoint_header="${source_dir}/root_popup_reply_endpoint.hpp"
readonly root_popup_reply_endpoint="${source_dir}/root_popup_reply_endpoint.cpp"
readonly root_popup_reply_endpoint_test="${repository_dir}/tests/native/privilege/root_popup_reply_endpoint_test.cpp"
readonly seat_context_socket_header="${source_dir}/seat_context_socket.hpp"
readonly seat_context_socket="${source_dir}/seat_context_socket.cpp"
readonly seat_context_socket_test="${repository_dir}/tests/native/privilege/seat_context_socket_test.cpp"
readonly seat_key_binding_header="${source_dir}/seat_key_binding.hpp"
readonly seat_key_binding="${source_dir}/seat_key_binding.cpp"
readonly seat_key_binding_test="${repository_dir}/tests/native/privilege/seat_key_binding_test.cpp"
readonly seat_fido_census_header="${source_dir}/seat_fido_census.hpp"
readonly seat_fido_census="${source_dir}/seat_fido_census.cpp"
readonly seat_fido_census_test="${repository_dir}/tests/native/privilege/seat_fido_census_test.cpp"
readonly seat_hardware_signer_header="${source_dir}/seat_hardware_signer.hpp"
readonly seat_hardware_signer="${source_dir}/seat_hardware_signer.cpp"
readonly seat_hardware_signer_test="${repository_dir}/tests/native/privilege/seat_hardware_signer_test.cpp"
readonly seat_service_configuration_header="${source_dir}/seat_service_configuration.hpp"
readonly seat_service_configuration="${source_dir}/seat_service_configuration.cpp"
readonly seat_service_configuration_test="${repository_dir}/tests/native/privilege/seat_service_configuration_test.cpp"
readonly seat_service_main="${source_dir}/seat_service_main.cpp"
readonly target_exchange_wire_header="${source_dir}/target_exchange_wire.hpp"
readonly target_exchange_wire="${source_dir}/target_exchange_wire.cpp"
readonly target_exchange_wire_test="${repository_dir}/tests/native/privilege/target_exchange_wire_test.cpp"
readonly target_authentication_turn_wire_header="${source_dir}/target_authentication_turn_wire.hpp"
readonly target_authentication_turn_wire="${source_dir}/target_authentication_turn_wire.cpp"
readonly target_authentication_turn_wire_test="${repository_dir}/tests/native/privilege/target_authentication_turn_wire_test.cpp"
readonly recovery_format_sources=(
	"${source_dir}/offline_scope_admission.hpp"
	"${source_dir}/offline_scope_admission.cpp"
	"${source_dir}/recovery_admission.hpp"
	"${source_dir}/recovery_admission.cpp"
	"${source_dir}/recovery_service_main.cpp"
	"${source_dir}/recovery_client_main.cpp"
	"${repository_dir}/tests/native/privilege/recovery_admission_test.cpp"
	"${repository_dir}/privilege/lab/recovery_scope_suite.cpp"
)
readonly recovery_tidy_sources=(
	"${source_dir}/offline_scope_admission.cpp"
	"${source_dir}/recovery_admission.cpp"
	"${source_dir}/recovery_service_main.cpp"
	"${source_dir}/recovery_client_main.cpp"
	"${repository_dir}/tests/native/privilege/recovery_admission_test.cpp"
	"${repository_dir}/privilege/lab/recovery_scope_suite.cpp"
)
readonly scope="${source_dir}/scope.cpp"
readonly scope_suite="${repository_dir}/privilege/lab/scope_suite.cpp"
readonly interactive_scope_suite="${repository_dir}/privilege/lab/interactive_scope_suite.cpp"
readonly scope_test="${repository_dir}/tests/native/privilege/scope_test.cpp"
readonly authority_suite="${repository_dir}/privilege/lab/authority_suite.cpp"
readonly callback_suite="${repository_dir}/privilege/lab/callback_suite.cpp"
readonly authority_marker_test="${repository_dir}/tests/native/privilege/authority_marker_test.cpp"
readonly scope_outcome_marker_test="${repository_dir}/tests/native/privilege/scope_outcome_marker_test.cpp"
readonly launcher="${source_dir}/launcher.cpp"
readonly offline_verifier="${source_dir}/offline_verifier.cpp"
readonly approval_verification_header="${source_dir}/approval_verification.hpp"
readonly approval_verification="${source_dir}/approval_verification.cpp"
readonly approval_verification_test="${repository_dir}/tests/native/privilege/approval_verification_test.cpp"
readonly launcher_test="${repository_dir}/tests/native/privilege/launcher_test.cpp"
readonly target_controller_header="${source_dir}/target_controller.hpp"
readonly target_controller="${source_dir}/target_controller.cpp"
readonly target_controller_test="${repository_dir}/tests/native/privilege/target_controller_test.cpp"
readonly target_seat_state_header="${source_dir}/target_seat_state.hpp"
readonly target_seat_state="${source_dir}/target_seat_state.cpp"
readonly target_seat_state_test="${repository_dir}/tests/native/privilege/target_seat_state_test.cpp"
readonly polkit_agent="${source_dir}/polkit_agent.cpp"
readonly polkit_agent_test="${repository_dir}/tests/native/privilege/polkit_agent_test.cpp"
readonly broker_header="${source_dir}/broker.hpp"
readonly broker="${source_dir}/broker.cpp"
readonly broker_test="${repository_dir}/tests/native/privilege/broker_test.cpp"
readonly broker_wire_header="${source_dir}/broker_wire.hpp"
readonly broker_wire="${source_dir}/broker_wire.cpp"
readonly broker_wire_test="${repository_dir}/tests/native/privilege/broker_wire_test.cpp"
readonly maintenance_wire_header="${source_dir}/maintenance_wire.hpp"
readonly maintenance_wire="${source_dir}/maintenance_wire.cpp"
readonly maintenance_wire_test="${repository_dir}/tests/native/privilege/maintenance_wire_test.cpp"
readonly lifecycle_settlement_wire_header="${source_dir}/lifecycle_settlement_wire.hpp"
readonly lifecycle_settlement_wire="${source_dir}/lifecycle_settlement_wire.cpp"
readonly lifecycle_settlement_wire_test="${repository_dir}/tests/native/privilege/lifecycle_settlement_wire_test.cpp"
readonly lifecycle_settlement_client_header="${source_dir}/lifecycle_settlement_client.hpp"
readonly lifecycle_settlement_client="${source_dir}/lifecycle_settlement_client.cpp"
readonly lifecycle_cold_runtime_header="${source_dir}/lifecycle_cold_runtime.hpp"
readonly lifecycle_cold_runtime="${source_dir}/lifecycle_cold_runtime.cpp"
readonly lifecycle_cold_runtime_test="${repository_dir}/tests/native/privilege/lifecycle_cold_runtime_test.cpp"
readonly stale_socket_retirement_header="${source_dir}/stale_socket_retirement.hpp"
readonly stale_socket_retirement="${source_dir}/stale_socket_retirement.cpp"
readonly upgrade_legacy_socket_test="${repository_dir}/tests/native/privilege/upgrade_legacy_socket_test.cpp"
readonly upgrade_records_header="${source_dir}/upgrade_records.hpp"
readonly upgrade_records="${source_dir}/upgrade_records.cpp"
readonly upgrade_records_test="${repository_dir}/tests/native/privilege/upgrade_records_test.cpp"
readonly upgrade_guard_header="${source_dir}/upgrade_guard.hpp"
readonly upgrade_guard="${source_dir}/upgrade_guard.cpp"
readonly upgrade_guard_main="${source_dir}/upgrade_guard_main.cpp"
readonly upgrade_guard_test="${repository_dir}/tests/native/privilege/upgrade_guard_test.cpp"
readonly upgrade_publication_header="${source_dir}/upgrade_publication.hpp"
readonly upgrade_publication="${source_dir}/upgrade_publication.cpp"
readonly upgrade_publication_test="${repository_dir}/tests/native/privilege/upgrade_publication_test.cpp"
readonly upgrade_legacy_runtime_header="${source_dir}/upgrade_legacy_runtime.hpp"
readonly upgrade_legacy_runtime="${source_dir}/upgrade_legacy_runtime.cpp"
readonly upgrade_legacy_runtime_test="${repository_dir}/tests/native/privilege/upgrade_legacy_runtime_test.cpp"
readonly maintenance_settle_main="${source_dir}/maintenance_settle_main.cpp"
readonly reactivation_quiesce_main="${source_dir}/reactivation_quiesce_main.cpp"
readonly closed_status_wire_header="${source_dir}/closed_status_wire.hpp"
readonly closed_status_wire="${source_dir}/closed_status_wire.cpp"
readonly closed_status_wire_test="${repository_dir}/tests/native/privilege/closed_status_wire_test.cpp"
readonly closed_status_client_header="${source_dir}/closed_status_client.hpp"
readonly closed_status_client="${source_dir}/closed_status_client.cpp"
readonly closed_status_client_test="${repository_dir}/tests/native/privilege/closed_status_client_test.cpp"
readonly admission_handoff_client_header="${source_dir}/admission_handoff_client.hpp"
readonly admission_handoff_client="${source_dir}/admission_handoff_main.cpp"
readonly admission_handoff_client_test="${repository_dir}/tests/native/privilege/admission_handoff_client_test.cpp"
readonly activation_transaction_header="${source_dir}/activation_transaction.hpp"
readonly activation_transaction="${source_dir}/activation_transaction.cpp"
readonly activation_transaction_begin_test="${repository_dir}/tests/native/privilege/activation_transaction_begin_test.cpp"
readonly current_policy_witness_header="${source_dir}/current_policy_witness.hpp"
readonly current_policy_witness="${source_dir}/current_policy_witness.cpp"
readonly lifecycle_lock_header="${source_dir}/lifecycle_lock.hpp"
readonly lifecycle_lock="${source_dir}/lifecycle_lock.cpp"
readonly lifecycle_records_test="${repository_dir}/tests/native/privilege/lifecycle_records_test.cpp"
readonly interactive_launch_wire_header="${source_dir}/interactive_launch_wire.hpp"
readonly interactive_launch_wire="${source_dir}/interactive_launch_wire.cpp"
readonly interactive_launch_wire_test="${repository_dir}/tests/native/privilege/interactive_launch_wire_test.cpp"
readonly interactive_exit_header="${source_dir}/interactive_exit.hpp"
readonly interactive_exit="${source_dir}/interactive_exit.cpp"
readonly interactive_exit_test="${repository_dir}/tests/native/privilege/interactive_exit_test.cpp"
readonly seat_inbox_controller_header="${source_dir}/seat_inbox_controller.hpp"
readonly seat_inbox_controller="${source_dir}/seat_inbox_controller.cpp"
readonly seat_controller_role_header="${source_dir}/seat_controller_role.hpp"
readonly seat_controller_role="${source_dir}/seat_controller_role.cpp"
readonly seat_controller_role_test="${repository_dir}/tests/native/privilege/seat_controller_role_test.cpp"
readonly interactive_command_wire_header="${source_dir}/interactive_command_wire.hpp"
readonly interactive_command_wire="${source_dir}/interactive_command_wire.cpp"
readonly interactive_command_wire_test="${repository_dir}/tests/native/privilege/interactive_command_wire_test.cpp"
readonly inbox_freshness_wire_header="${source_dir}/inbox_freshness_wire.hpp"
readonly inbox_freshness_wire="${source_dir}/inbox_freshness_wire.cpp"
readonly inbox_freshness_wire_test="${repository_dir}/tests/native/privilege/inbox_freshness_wire_test.cpp"
readonly seat_inbox_issuer_header="${source_dir}/seat_inbox_issuer.hpp"
readonly seat_inbox_issuer="${source_dir}/seat_inbox_issuer.cpp"
readonly seat_inbox_issuer_test="${repository_dir}/tests/native/privilege/seat_inbox_issuer_test.cpp"
readonly seat_inbox_signing_wire_header="${source_dir}/seat_inbox_signing_wire.hpp"
readonly seat_inbox_signing_wire="${source_dir}/seat_inbox_signing_wire.cpp"
readonly seat_inbox_signing_wire_test="${repository_dir}/tests/native/privilege/seat_inbox_signing_wire_test.cpp"
readonly seat_inbox_signing_socket_header="${source_dir}/seat_inbox_signing_socket.hpp"
readonly seat_inbox_signing_socket="${source_dir}/seat_inbox_signing_socket.cpp"
readonly seat_inbox_management_wire_header="${source_dir}/seat_inbox_management_wire.hpp"
readonly seat_inbox_management_wire="${source_dir}/seat_inbox_management_wire.cpp"
readonly seat_inbox_management_wire_test="${repository_dir}/tests/native/privilege/seat_inbox_management_wire_test.cpp"
readonly seat_inbox_master_verifier_header="${source_dir}/seat_inbox_master_verifier.hpp"
readonly seat_inbox_master_verifier="${source_dir}/seat_inbox_master_verifier.cpp"
readonly seat_inbox_master_verifier_test="${repository_dir}/tests/native/privilege/seat_inbox_master_verifier_test.cpp"
readonly seat_inbox_master_backend_header="${source_dir}/seat_inbox_master_backend.hpp"
readonly seat_inbox_master_backend="${source_dir}/seat_inbox_master_backend.cpp"
readonly seat_inbox_master_backend_test="${repository_dir}/tests/native/privilege/seat_inbox_master_backend_test.cpp"
readonly seat_inbox_supervisor_header="${source_dir}/seat_inbox_supervisor.hpp"
readonly seat_inbox_supervisor="${source_dir}/seat_inbox_supervisor.cpp"
readonly seat_inbox_supervisor_test="${repository_dir}/tests/native/privilege/seat_inbox_supervisor_test.cpp"
readonly seat_inbox_management_socket_header="${source_dir}/seat_inbox_management_socket.hpp"
readonly seat_inbox_management_socket="${source_dir}/seat_inbox_management_socket.cpp"
readonly seat_inbox_management_socket_test="${repository_dir}/tests/native/privilege/seat_inbox_management_socket_test.cpp"
readonly seat_inbox_runtime_header="${source_dir}/seat_inbox_runtime.hpp"
readonly seat_inbox_runtime="${source_dir}/seat_inbox_runtime.cpp"
readonly seat_inbox_process_supervisor_header="${source_dir}/seat_inbox_process_supervisor.hpp"
readonly seat_inbox_process_supervisor="${source_dir}/seat_inbox_process_supervisor.cpp"
readonly seat_inbox_process_supervisor_test="${repository_dir}/tests/native/privilege/seat_inbox_process_supervisor_test.cpp"
readonly seat_inbox_controller_runtime_header="${source_dir}/seat_inbox_controller_runtime.hpp"
readonly seat_inbox_controller_runtime="${source_dir}/seat_inbox_controller_runtime.cpp"
readonly seat_inbox_controller_runtime_test="${repository_dir}/tests/native/privilege/seat_inbox_controller_runtime_test.cpp"
readonly seat_inbox_fixed_signer_header="${source_dir}/seat_inbox_fixed_signer.hpp"
readonly seat_inbox_fixed_signer="${source_dir}/seat_inbox_fixed_signer.cpp"
readonly seat_inbox_controller_main="${source_dir}/seat_inbox_controller_main.cpp"
readonly seat_inbox_relay_main="${source_dir}/seat_inbox_relay_main.cpp"
readonly queued_command_header="${source_dir}/queued_command.hpp"
readonly queued_command="${source_dir}/queued_command.cpp"
readonly queued_command_test="${repository_dir}/tests/native/privilege/queued_command_test.cpp"
readonly interactive_broker_factory_test="${repository_dir}/tests/native/privilege/interactive_broker_factory_test.cpp"
readonly broker_server_header="${source_dir}/broker_server.hpp"
readonly broker_server="${source_dir}/broker_server.cpp"
readonly broker_main="${source_dir}/broker_main.cpp"
readonly policy_check_main="${source_dir}/policy_check_main.cpp"
readonly policy_check_entry="${source_dir}/policy_check_entry.cpp"
readonly policy_check_header="${source_dir}/policy_check.hpp"
readonly policy_check_test="${repository_dir}/tests/native/privilege/policy_check_test.cpp"
readonly broker_server_test="${repository_dir}/tests/native/privilege/broker_server_test.cpp"
readonly broker_executor_header="${source_dir}/broker_executor.hpp"
readonly broker_executor="${source_dir}/broker_executor.cpp"
readonly broker_executor_test="${repository_dir}/tests/native/privilege/broker_executor_test.cpp"

mkdir -p "${build_dir}"
chmod 700 "${build_dir}"
touch "${build_dir}/.nobackup"

run_format() {
	clang-format --dry-run -Werror --style="file:${source_dir}/.clang-format" \
		"${profile_preparer_header}" "${profile_preparer}" "${profile_preparer_main}" \
		"${profile_preparer_test}" \
		"${invocation_inspect_header}" "${invocation_inspect}" "${invocation_inspect_main}" \
		"${invocation_inspect_test}" \
		"${source_dir}/types.hpp" "${source_dir}/policy_image.hpp" \
		"${source_dir}/authority_instance.hpp" "${policy_image}" "${authority_instance}" \
		"${authority_instance_version_test}" \
		"${admission_handoff_wire_header}" "${admission_handoff_wire}" "${admission_handoff_main}" \
		"${admission_handoff_wire_test}" \
		"${policy_suite}" "${pending_auth_agent}" \
		"${source_dir}/protocol.hpp" "${protocol}" "${source_dir}/status_protocol.hpp" \
		"${status_protocol}" "${status_protocol_test}" "${status_wire_header}" "${status_wire}" \
		"${status_wire_test}" "${status_session_header}" \
		"${status_session}" "${status_session_test}" "${status_owner_adapter_header}" \
		"${status_owner_adapter}" "${status_owner_adapter_test}" "${status_helper_crypto_header}" \
		"${status_helper_crypto}" "${status_helper_crypto_test}" "${types_test}" "${policy_test}" \
		"${status_runtime_header}" "${status_runtime}" "${status_runtime_test}" \
		"${origin_preflight_header}" "${origin_preflight}" "${origin_preflight_test}" \
		"${protocol_test}" "${source_dir}/outcomes.hpp" "${outcomes}" "${outcomes_test}" \
		"${authentication_settlement_header}" "${authentication_settlement}" "${authentication_settlement_test}" \
		"${requester_submissions_header}" "${requester_submissions}" "${requester_submissions_test}" \
		"${requester_status_proof_header}" "${requester_status_proof}" "${requester_status_proof_test}" \
		"${requester_status_proof_wire_header}" "${requester_status_proof_wire}" "${requester_status_proof_wire_test}" \
		"${requester_origin_proof_header}" "${requester_origin_proof}" "${requester_origin_proof_test}" \
		"${requester_proof_wire_header}" "${requester_proof_wire}" "${requester_proof_wire_test}" \
		"${seat_observation_header}" "${seat_observation}" "${seat_observation_test}" \
		"${seat_boot_proof_header}" "${seat_boot_proof}" "${seat_boot_proof_test}" \
		"${seat_observation_wire_header}" "${seat_observation_wire}" "${seat_observation_wire_test}" \
		"${seat_signing_wire_header}" "${seat_signing_wire}" "${seat_signing_wire_test}" \
		"${root_seat_signing_controller_header}" "${root_seat_signing_controller}" "${root_seat_signing_controller_test}" \
		"${root_seat_admission_controller_header}" "${root_seat_admission_controller}" "${root_seat_admission_controller_test}" \
		"${seat_activation_gate_header}" "${seat_activation_gate}" "${seat_activation_gate_test}" \
		"${seat_admission_socket_header}" "${seat_admission_socket}" "${seat_admission_socket_test}" \
		"${seat_signing_socket_header}" "${seat_signing_socket}" "${seat_signing_socket_test}" \
		"${seat_observation_issuer_header}" "${seat_observation_issuer}" "${seat_observation_issuer_test}" \
		"${seat_observation_verifier_header}" "${seat_observation_verifier}" "${seat_observation_verifier_test}" \
		"${seat_challenge_verifier_header}" "${seat_challenge_verifier}" "${seat_challenge_verifier_test}" \
		"${seat_lock_source_header}" "${seat_lock_source}" "${seat_lock_source_test}" \
		"${seat_runtime_sources_header}" "${seat_runtime_sources}" "${seat_runtime_sources_test}" \
		"${popup_admission_header}" "${popup_admission}" "${popup_admission_test}" \
		"${protocol_v4_vectors_test_header}" \
		"${popup_admission_issuer_header}" "${popup_admission_issuer}" "${popup_admission_issuer_test}" \
		"${seat_popup_service_header}" "${seat_popup_service}" "${seat_popup_service_test}" \
		"${seat_admission_wire_header}" "${seat_admission_wire}" "${seat_admission_wire_test}" \
		"${seat_popup_request_verifier_header}" "${seat_popup_request_verifier}" "${seat_popup_request_verifier_test}" \
		"${root_popup_reply_endpoint_header}" "${root_popup_reply_endpoint}" "${root_popup_reply_endpoint_test}" \
		"${seat_context_socket_header}" "${seat_context_socket}" "${seat_context_socket_test}" \
		"${seat_key_binding_header}" "${seat_key_binding}" "${seat_key_binding_test}" \
		"${seat_fido_census_header}" "${seat_fido_census}" "${seat_fido_census_test}" \
		"${seat_hardware_signer_header}" "${seat_hardware_signer}" "${seat_hardware_signer_test}" \
		"${seat_service_configuration_header}" "${seat_service_configuration}" \
		"${seat_service_configuration_test}" "${seat_service_main}" \
		"${target_exchange_wire_header}" "${target_exchange_wire}" "${target_exchange_wire_test}" \
		"${target_authentication_turn_wire_header}" "${target_authentication_turn_wire}" "${target_authentication_turn_wire_test}" \
		"${recovery_format_sources[@]}" \
		"${source_dir}/scope.hpp" "${scope}" "${scope_suite}" "${interactive_scope_suite}" "${scope_test}" \
		"${authority_suite}" "${callback_suite}" "${authority_marker_test}" "${scope_outcome_marker_test}" \
		"${source_dir}/launcher.hpp" "${launcher}" "${offline_verifier}" "${launcher_test}" \
		"${approval_verification_header}" "${approval_verification}" "${approval_verification_test}" \
		"${repository_dir}/tests/native/privilege/launcher_authentication_settlement_test.cpp" \
		"${target_controller_header}" "${target_controller}" "${target_controller_test}" \
		"${target_seat_state_header}" "${target_seat_state}" "${target_seat_state_test}" \
		"${source_dir}/polkit_agent.hpp" "${polkit_agent}" "${polkit_agent_test}" \
		"${broker_header}" "${broker}" "${broker_test}" \
		"${broker_wire_header}" "${broker_wire}" "${broker_wire_test}" \
		"${maintenance_wire_header}" "${maintenance_wire}" "${maintenance_wire_test}" \
		"${lifecycle_settlement_wire_header}" "${lifecycle_settlement_wire}" "${lifecycle_settlement_wire_test}" \
		"${lifecycle_settlement_client_header}" "${lifecycle_settlement_client}" \
		"${lifecycle_cold_runtime_header}" "${lifecycle_cold_runtime}" "${lifecycle_cold_runtime_test}" \
		"${stale_socket_retirement_header}" "${stale_socket_retirement}" "${upgrade_legacy_socket_test}" \
		"${upgrade_records_header}" "${upgrade_records}" "${upgrade_records_test}" \
		"${upgrade_guard_header}" "${upgrade_guard}" "${upgrade_guard_main}" "${upgrade_guard_test}" \
		"${upgrade_publication_header}" "${upgrade_publication}" "${upgrade_publication_test}" \
		"${upgrade_legacy_runtime_header}" "${upgrade_legacy_runtime}" "${upgrade_legacy_runtime_test}" \
		"${maintenance_settle_main}" "${reactivation_quiesce_main}" \
		"${closed_status_wire_header}" "${closed_status_wire}" "${closed_status_wire_test}" \
		"${closed_status_client_header}" "${closed_status_client}" "${closed_status_client_test}" \
		"${admission_handoff_client_header}" "${admission_handoff_client}" "${admission_handoff_client_test}" \
		"${activation_transaction_header}" "${activation_transaction}" \
		"${activation_transaction_begin_test}" "${current_policy_witness_header}" "${current_policy_witness}" "${lifecycle_lock_header}" "${lifecycle_lock}" "${lifecycle_lock_test}" "${lifecycle_records_test}" \
		"${interactive_launch_wire_header}" "${interactive_launch_wire}" "${interactive_launch_wire_test}" \
		"${interactive_exit_header}" "${interactive_exit}" "${interactive_exit_test}" \
		"${seat_inbox_controller_header}" "${seat_inbox_controller}" \
		"${seat_controller_role_header}" "${seat_controller_role}" "${seat_controller_role_test}" \
		"${interactive_command_wire_header}" "${interactive_command_wire}" "${interactive_command_wire_test}" \
		"${inbox_freshness_wire_header}" "${inbox_freshness_wire}" "${inbox_freshness_wire_test}" \
		"${seat_inbox_issuer_header}" "${seat_inbox_issuer}" "${seat_inbox_issuer_test}" \
		"${seat_inbox_signing_wire_header}" "${seat_inbox_signing_wire}" "${seat_inbox_signing_wire_test}" \
		"${seat_inbox_signing_socket_header}" "${seat_inbox_signing_socket}" \
		"${seat_inbox_management_wire_header}" "${seat_inbox_management_wire}" "${seat_inbox_management_wire_test}" \
		"${seat_inbox_master_verifier_header}" "${seat_inbox_master_verifier}" "${seat_inbox_master_verifier_test}" \
		"${seat_inbox_master_backend_header}" "${seat_inbox_master_backend}" "${seat_inbox_master_backend_test}" \
		"${seat_inbox_supervisor_header}" "${seat_inbox_supervisor}" "${seat_inbox_supervisor_test}" \
		"${seat_inbox_management_socket_header}" "${seat_inbox_management_socket}" "${seat_inbox_management_socket_test}" \
		"${seat_inbox_runtime_header}" "${seat_inbox_runtime}" \
		"${seat_inbox_process_supervisor_header}" "${seat_inbox_process_supervisor}" "${seat_inbox_process_supervisor_test}" \
		"${seat_inbox_controller_runtime_header}" "${seat_inbox_controller_runtime}" "${seat_inbox_controller_runtime_test}" \
		"${seat_inbox_fixed_signer_header}" "${seat_inbox_fixed_signer}" \
		"${seat_inbox_controller_main}" "${seat_inbox_relay_main}" \
		"${queued_command_header}" "${queued_command}" "${queued_command_test}" \
		"${interactive_broker_factory_test}" \
		"${broker_server_header}" "${broker_server}" "${broker_main}" "${policy_check_header}" "${policy_check_main}" "${policy_check_entry}" "${policy_check_test}" "${broker_server_test}" \
		"${broker_executor_header}" "${broker_executor}" "${broker_executor_test}"
}

run_lint() {
	cd "${source_dir}"
	cmake --preset gate
	cmake --build --preset gate
	run-clang-tidy -p "${build_dir}" -quiet -config-file "${tidy_config}" \
		-warnings-as-errors='*' "${policy_image}" "${authority_instance}" \
		"${authority_instance_version_test}" "${profile_preparer}" "${profile_preparer_main}" \
		"${admission_handoff_wire}" "${admission_handoff_main}" "${admission_handoff_wire_test}" \
		"${profile_preparer_test}" "${types_test}" "${invocation_inspect}" \
		"${invocation_inspect_main}" "${invocation_inspect_test}" \
		"${policy_test}" "${policy_suite}" "${pending_auth_agent}" "${protocol}" \
		"${protocol_test}" "${status_protocol}" "${status_protocol_test}" "${status_wire}" \
		"${status_wire_test}" "${status_session}" \
		"${status_session_test}" "${status_owner_adapter}" "${status_owner_adapter_test}" "${outcomes}" \
		"${authentication_settlement}" "${authentication_settlement_test}" \
		"${requester_submissions}" "${requester_submissions_test}" \
		"${requester_status_proof}" "${requester_status_proof_test}" \
		"${requester_status_proof_wire}" "${requester_status_proof_wire_test}" \
		"${requester_origin_proof}" "${requester_origin_proof_test}" \
		"${requester_proof_wire}" "${requester_proof_wire_test}" \
		"${seat_observation}" "${seat_observation_test}" \
		"${seat_boot_proof}" "${seat_boot_proof_test}" \
		"${seat_observation_wire}" "${seat_observation_wire_test}" \
		"${seat_signing_wire}" "${seat_signing_wire_test}" \
		"${root_seat_signing_controller}" "${root_seat_signing_controller_test}" \
		"${root_seat_admission_controller}" "${root_seat_admission_controller_test}" \
		"${seat_activation_gate}" "${seat_activation_gate_test}" \
		"${seat_admission_socket}" "${seat_admission_socket_test}" \
		"${seat_signing_socket}" "${seat_signing_socket_test}" \
		"${seat_observation_issuer}" "${seat_observation_issuer_test}" \
		"${seat_observation_verifier}" "${seat_observation_verifier_test}" \
		"${seat_challenge_verifier}" "${seat_challenge_verifier_test}" \
		"${seat_lock_source}" "${seat_lock_source_test}" \
		"${seat_runtime_sources}" "${seat_runtime_sources_test}" \
		"${popup_admission}" "${popup_admission_test}" \
		"${popup_admission_issuer}" "${popup_admission_issuer_test}" \
		"${seat_popup_service}" "${seat_popup_service_test}" \
		"${seat_admission_wire}" "${seat_admission_wire_test}" \
		"${seat_popup_request_verifier}" "${seat_popup_request_verifier_test}" \
		"${root_popup_reply_endpoint}" "${root_popup_reply_endpoint_test}" \
		"${seat_context_socket}" "${seat_context_socket_test}" \
		"${seat_key_binding}" "${seat_key_binding_test}" \
		"${seat_fido_census_header}" "${seat_fido_census}" "${seat_fido_census_test}" \
		"${seat_hardware_signer}" "${seat_hardware_signer_test}" \
		"${seat_service_configuration}" "${seat_service_configuration_test}" "${seat_service_main}" \
		"${target_exchange_wire}" "${target_exchange_wire_test}" \
		"${target_authentication_turn_wire}" "${target_authentication_turn_wire_test}" \
		"${status_helper_crypto}" "${status_helper_crypto_test}" \
		"${status_runtime}" "${status_runtime_test}" \
		"${origin_preflight}" "${origin_preflight_test}" \
		"${recovery_tidy_sources[@]}" \
		"${outcomes_test}" "${scope}" "${scope_suite}" "${interactive_scope_suite}" \
		"${scope_test}" "${authority_suite}" "${callback_suite}" "${authority_marker_test}" \
		"${scope_outcome_marker_test}" \
		"${launcher}" "${offline_verifier}" "${launcher_test}" \
		"${approval_verification_header}" "${approval_verification}" "${approval_verification_test}" \
		"${repository_dir}/tests/native/privilege/launcher_authentication_settlement_test.cpp" \
		"${polkit_agent}" "${polkit_agent_test}" \
		"${target_controller}" "${target_controller_test}" \
		"${target_seat_state}" "${target_seat_state_test}" \
		"${broker}" "${broker_test}" "${broker_wire}" "${broker_wire_test}" \
		"${maintenance_wire}" "${maintenance_wire_test}" \
		"${lifecycle_settlement_wire}" "${lifecycle_settlement_wire_test}" \
		"${lifecycle_settlement_client}" "${lifecycle_cold_runtime}" "${lifecycle_cold_runtime_test}" \
		"${stale_socket_retirement}" "${upgrade_legacy_socket_test}" \
		"${upgrade_records}" "${upgrade_records_test}" "${upgrade_guard}" "${upgrade_guard_main}" "${upgrade_guard_test}" \
		"${upgrade_publication}" "${upgrade_publication_test}" \
		"${upgrade_legacy_runtime}" "${upgrade_legacy_runtime_test}" \
		"${maintenance_settle_main}" "${reactivation_quiesce_main}" \
		"${closed_status_wire}" "${closed_status_wire_test}" \
		"${closed_status_client}" "${closed_status_client_test}" \
		"${admission_handoff_client}" "${admission_handoff_client_test}" \
		"${activation_transaction}" "${activation_transaction_begin_test}" "${current_policy_witness}" "${lifecycle_lock}" "${lifecycle_lock_test}" "${lifecycle_records_test}" \
		"${interactive_launch_wire}" "${interactive_launch_wire_test}" \
		"${interactive_exit}" "${interactive_exit_test}" "${interactive_broker_factory_test}" \
		"${seat_inbox_controller}" "${seat_controller_role}" "${seat_controller_role_test}" \
		"${interactive_command_wire}" "${interactive_command_wire_test}" \
		"${inbox_freshness_wire}" "${inbox_freshness_wire_test}" \
		"${seat_inbox_issuer}" "${seat_inbox_issuer_test}" \
		"${seat_inbox_signing_wire}" "${seat_inbox_signing_wire_test}" \
		"${seat_inbox_signing_socket}" \
		"${seat_inbox_management_wire}" "${seat_inbox_management_wire_test}" \
		"${seat_inbox_master_verifier}" "${seat_inbox_master_verifier_test}" \
		"${seat_inbox_master_backend}" "${seat_inbox_master_backend_test}" \
		"${seat_inbox_supervisor}" "${seat_inbox_supervisor_test}" \
		"${seat_inbox_management_socket}" "${seat_inbox_management_socket_test}" \
		"${seat_inbox_runtime}" \
		"${seat_inbox_process_supervisor}" "${seat_inbox_process_supervisor_test}" \
		"${seat_inbox_controller_runtime}" "${seat_inbox_controller_runtime_test}" \
		"${seat_inbox_fixed_signer}" "${seat_inbox_controller_main}" "${seat_inbox_relay_main}" \
		"${queued_command}" "${queued_command_test}" \
		"${broker_server}" "${broker_main}" "${policy_check_main}" "${policy_check_entry}" "${policy_check_test}" "${broker_server_test}" \
		"${broker_executor}" "${broker_executor_test}"
}

run_tests() {
	cd "${source_dir}"
	ctest --preset gate --no-tests=error
}

case "${1:-all}" in
all)
	run_format
	run_lint
	run_tests
	;;
format)
	run_format
	;;
lint)
	run_lint
	;;
test)
	run_tests
	;;
*)
	printf 'usage: %s [all|format|lint|test]\n' "${0}" >&2
	exit 64
	;;
esac
