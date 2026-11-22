cmake_minimum_required(VERSION 3.25)

project(omarchy_privilege_native LANGUAGES CXX)

include(CTest)
include(CheckCXXSourceCompiles)

#The broker uses these Linux signal ABI numbers without including a signal header.
#Configure must fail if the target compiler assigns different signal numbers.
unset(OMARCHY_BROKER_SIGNAL_ABI_MATCHES CACHE)
check_cxx_source_compiles([=[
#include <csignal>
static_assert(SIGCHLD == 17 && SIGKILL == 9);
int main() { return 0; }
]=] OMARCHY_BROKER_SIGNAL_ABI_MATCHES)
if(NOT OMARCHY_BROKER_SIGNAL_ABI_MATCHES)
    message(FATAL_ERROR "Broker requires target Linux SIGCHLD=17 and SIGKILL=9")
endif()

add_library(omarchy_privilege_types INTERFACE)
add_library(omarchy::privilege_types ALIAS omarchy_privilege_types)
target_include_directories(omarchy_privilege_types INTERFACE "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_types INTERFACE cxx_std_23)
set_target_properties(omarchy_privilege_types PROPERTIES CXX_EXTENSIONS OFF)

add_library(omarchy_privilege_admission_handoff_wire
    "${CMAKE_CURRENT_SOURCE_DIR}/admission_handoff_wire.cpp"
)
add_library(omarchy::privilege_admission_handoff_wire ALIAS
    omarchy_privilege_admission_handoff_wire)
target_link_libraries(omarchy_privilege_admission_handoff_wire PUBLIC omarchy::privilege_types)
target_include_directories(omarchy_privilege_admission_handoff_wire PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_admission_handoff_wire PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_admission_handoff_wire PROPERTIES CXX_EXTENSIONS OFF)

add_library(omarchy_privilege_lifecycle_lock
    "${CMAKE_CURRENT_SOURCE_DIR}/lifecycle_lock.cpp"
)
add_library(omarchy::privilege_lifecycle_lock ALIAS omarchy_privilege_lifecycle_lock)
target_link_libraries(omarchy_privilege_lifecycle_lock PUBLIC omarchy::privilege_types)
target_include_directories(omarchy_privilege_lifecycle_lock PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_lifecycle_lock PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_lifecycle_lock PROPERTIES CXX_EXTENSIONS OFF)

if(BUILD_TESTING)
#This distinct, uninstalled target exposes fixture metadata validation only; it cannot acquire a
#lifecycle lock or construct a production capability from a caller - selected path.
    add_library(omarchy_privilege_lifecycle_lock_test_harness
        "${CMAKE_CURRENT_SOURCE_DIR}/lifecycle_lock.cpp"
    )
    target_compile_definitions(omarchy_privilege_lifecycle_lock_test_harness PUBLIC
        OMARCHY_PRIVILEGE_LIFECYCLE_LOCK_TEST_HARNESS=1
    )
    target_link_libraries(omarchy_privilege_lifecycle_lock_test_harness PUBLIC
        omarchy::privilege_types
    )
    target_include_directories(omarchy_privilege_lifecycle_lock_test_harness PUBLIC
        "${CMAKE_CURRENT_SOURCE_DIR}"
    )
    target_compile_features(omarchy_privilege_lifecycle_lock_test_harness PUBLIC cxx_std_23)
    set_target_properties(omarchy_privilege_lifecycle_lock_test_harness PROPERTIES
        CXX_EXTENSIONS OFF
    )
endif()

add_library(omarchy_privilege_policy
    "${CMAKE_CURRENT_SOURCE_DIR}/authority_instance.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/policy_image.cpp"
)
add_library(omarchy::privilege_policy ALIAS omarchy_privilege_policy)
target_link_libraries(omarchy_privilege_policy PUBLIC omarchy::privilege_types)
target_include_directories(omarchy_privilege_policy PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_policy PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_policy PROPERTIES CXX_EXTENSIONS OFF)

if(BUILD_TESTING)
#This distinct, uninstalled target exposes only a fixture seam for runtime - attestation tests.
#Production never accepts caller - supplied metadata, review, enrollment, or image measurements.
    add_library(omarchy_privilege_policy_image_test_harness
        "${CMAKE_CURRENT_SOURCE_DIR}/authority_instance.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/policy_image.cpp"
    )
    target_compile_definitions(omarchy_privilege_policy_image_test_harness
        PUBLIC OMARCHY_PRIVILEGE_POLICY_IMAGE_TEST_HARNESS=1
    )
    target_link_libraries(omarchy_privilege_policy_image_test_harness PUBLIC
        omarchy::privilege_types
    )
    target_include_directories(omarchy_privilege_policy_image_test_harness PUBLIC
        "${CMAKE_CURRENT_SOURCE_DIR}"
    )
    target_compile_features(omarchy_privilege_policy_image_test_harness PUBLIC cxx_std_23)
    set_target_properties(omarchy_privilege_policy_image_test_harness PROPERTIES
        CXX_EXTENSIONS OFF
    )
endif()

add_library(omarchy_privilege_profile_preparer_core
    "${CMAKE_CURRENT_SOURCE_DIR}/profile_preparer.cpp"
)
add_library(omarchy::privilege_profile_preparer ALIAS omarchy_privilege_profile_preparer_core)
target_link_libraries(omarchy_privilege_profile_preparer_core PUBLIC omarchy::privilege_policy)
target_include_directories(omarchy_privilege_profile_preparer_core PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_profile_preparer_core PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_profile_preparer_core PROPERTIES CXX_EXTENSIONS OFF)

add_library(omarchy_privilege_protocol "${CMAKE_CURRENT_SOURCE_DIR}/protocol.cpp")
add_library(omarchy::privilege_protocol ALIAS omarchy_privilege_protocol)
target_link_libraries(omarchy_privilege_protocol PUBLIC omarchy::privilege_types)
target_include_directories(omarchy_privilege_protocol PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_protocol PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_protocol PROPERTIES CXX_EXTENSIONS OFF)

add_library(omarchy_privilege_status_protocol "${CMAKE_CURRENT_SOURCE_DIR}/status_protocol.cpp")
add_library(omarchy::privilege_status_protocol ALIAS omarchy_privilege_status_protocol)
target_link_libraries(omarchy_privilege_status_protocol PUBLIC omarchy::privilege_types)
target_include_directories(omarchy_privilege_status_protocol PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_status_protocol PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_status_protocol PROPERTIES CXX_EXTENSIONS OFF)

add_library(omarchy_privilege_status_session "${CMAKE_CURRENT_SOURCE_DIR}/status_session.cpp")
add_library(omarchy::privilege_status_session ALIAS omarchy_privilege_status_session)
target_link_libraries(omarchy_privilege_status_session PUBLIC omarchy::privilege_status_protocol
    omarchy::privilege_scope)
target_include_directories(omarchy_privilege_status_session PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_status_session PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_status_session PROPERTIES CXX_EXTENSIONS OFF)

add_library(omarchy_privilege_status_wire "${CMAKE_CURRENT_SOURCE_DIR}/status_wire.cpp")
add_library(omarchy::privilege_status_wire ALIAS omarchy_privilege_status_wire)
target_link_libraries(omarchy_privilege_status_wire PUBLIC omarchy::privilege_status_session)
target_include_directories(omarchy_privilege_status_wire PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_status_wire PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_status_wire PROPERTIES CXX_EXTENSIONS OFF)

add_library(omarchy_privilege_outcomes "${CMAKE_CURRENT_SOURCE_DIR}/outcomes.cpp")
add_library(omarchy::privilege_outcomes ALIAS omarchy_privilege_outcomes)
target_link_libraries(omarchy_privilege_outcomes PUBLIC omarchy::privilege_types)
target_include_directories(omarchy_privilege_outcomes PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_outcomes PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_outcomes PROPERTIES CXX_EXTENSIONS OFF)

add_library(omarchy_privilege_authentication_settlement
    "${CMAKE_CURRENT_SOURCE_DIR}/authentication_settlement.cpp"
)
add_library(omarchy::privilege_authentication_settlement ALIAS
    omarchy_privilege_authentication_settlement)
target_link_libraries(omarchy_privilege_authentication_settlement PUBLIC omarchy::privilege_types
    omarchy::privilege_lifecycle_lock)
target_include_directories(omarchy_privilege_authentication_settlement PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_authentication_settlement PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_authentication_settlement PROPERTIES CXX_EXTENSIONS OFF)

target_link_libraries(omarchy_privilege_policy PUBLIC omarchy::privilege_lifecycle_lock
    omarchy::privilege_authentication_settlement)

if(BUILD_TESTING)
    add_library(omarchy_privilege_authentication_settlement_test_harness
        "${CMAKE_CURRENT_SOURCE_DIR}/authentication_settlement.cpp"
    )
    target_compile_definitions(omarchy_privilege_authentication_settlement_test_harness PUBLIC
        OMARCHY_PRIVILEGE_AUTHENTICATION_SETTLEMENT_TEST_HARNESS=1)
    target_link_libraries(omarchy_privilege_authentication_settlement_test_harness PUBLIC
        omarchy::privilege_types omarchy::privilege_lifecycle_lock)
    target_include_directories(omarchy_privilege_authentication_settlement_test_harness PUBLIC
        "${CMAKE_CURRENT_SOURCE_DIR}")
    target_compile_features(omarchy_privilege_authentication_settlement_test_harness PUBLIC cxx_std_23)
    set_target_properties(omarchy_privilege_authentication_settlement_test_harness PROPERTIES
        CXX_EXTENSIONS OFF)
    target_link_libraries(omarchy_privilege_policy_image_test_harness PUBLIC
        omarchy::privilege_lifecycle_lock omarchy_privilege_authentication_settlement_test_harness)
endif()

add_library(omarchy_privilege_seat_activation_gate
    "${CMAKE_CURRENT_SOURCE_DIR}/seat_activation_gate.cpp"
)
add_library(omarchy::privilege_seat_activation_gate ALIAS omarchy_privilege_seat_activation_gate)
target_link_libraries(omarchy_privilege_seat_activation_gate PUBLIC omarchy::privilege_types)
target_include_directories(omarchy_privilege_seat_activation_gate PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_seat_activation_gate PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_seat_activation_gate PROPERTIES CXX_EXTENSIONS OFF)

add_library(omarchy_privilege_requester_submissions
    "${CMAKE_CURRENT_SOURCE_DIR}/requester_submissions.cpp"
)
add_library(omarchy::privilege_requester_submissions ALIAS omarchy_privilege_requester_submissions)
target_link_libraries(omarchy_privilege_requester_submissions PUBLIC omarchy::privilege_types)
target_include_directories(omarchy_privilege_requester_submissions PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_requester_submissions PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_requester_submissions PROPERTIES CXX_EXTENSIONS OFF)

add_library(omarchy_privilege_requester_status_proof
    "${CMAKE_CURRENT_SOURCE_DIR}/requester_status_proof.cpp"
)
add_library(omarchy::privilege_requester_status_proof ALIAS omarchy_privilege_requester_status_proof)
target_link_libraries(omarchy_privilege_requester_status_proof PUBLIC
    omarchy::privilege_requester_submissions omarchy::privilege_status_session omarchy::privilege_broker
)
target_include_directories(omarchy_privilege_requester_status_proof PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_requester_status_proof PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_requester_status_proof PROPERTIES CXX_EXTENSIONS OFF)

add_library(omarchy_privilege_requester_status_proof_wire
    "${CMAKE_CURRENT_SOURCE_DIR}/requester_status_proof_wire.cpp"
)
add_library(omarchy::privilege_requester_status_proof_wire ALIAS omarchy_privilege_requester_status_proof_wire)
target_link_libraries(omarchy_privilege_requester_status_proof_wire PUBLIC
    omarchy::privilege_requester_status_proof omarchy::privilege_status_protocol)
target_include_directories(omarchy_privilege_requester_status_proof_wire PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_requester_status_proof_wire PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_requester_status_proof_wire PROPERTIES CXX_EXTENSIONS OFF)

add_library(omarchy_privilege_requester_origin_proof
    "${CMAKE_CURRENT_SOURCE_DIR}/requester_origin_proof.cpp"
)
add_library(omarchy::privilege_requester_origin_proof ALIAS omarchy_privilege_requester_origin_proof)
target_link_libraries(omarchy_privilege_requester_origin_proof PUBLIC
    omarchy::privilege_requester_submissions omarchy::privilege_origin_preflight
    omarchy::privilege_broker
)
target_include_directories(omarchy_privilege_requester_origin_proof PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_requester_origin_proof PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_requester_origin_proof PROPERTIES CXX_EXTENSIONS OFF)

add_library(omarchy_privilege_requester_proof_wire
    "${CMAKE_CURRENT_SOURCE_DIR}/requester_proof_wire.cpp"
)
add_library(omarchy::privilege_requester_proof_wire ALIAS omarchy_privilege_requester_proof_wire)
target_link_libraries(omarchy_privilege_requester_proof_wire PUBLIC
    omarchy::privilege_requester_origin_proof omarchy::privilege_protocol)
target_include_directories(omarchy_privilege_requester_proof_wire PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_requester_proof_wire PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_requester_proof_wire PROPERTIES CXX_EXTENSIONS OFF)

add_library(omarchy_privilege_seat_observation
    "${CMAKE_CURRENT_SOURCE_DIR}/seat_observation.cpp"
)
add_library(omarchy::privilege_seat_observation ALIAS omarchy_privilege_seat_observation)
target_link_libraries(omarchy_privilege_seat_observation PUBLIC omarchy::privilege_types)
target_include_directories(omarchy_privilege_seat_observation PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_seat_observation PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_seat_observation PROPERTIES CXX_EXTENSIONS OFF)

add_library(omarchy_privilege_seat_boot_proof
    "${CMAKE_CURRENT_SOURCE_DIR}/seat_boot_proof.cpp"
)
add_library(omarchy::privilege_seat_boot_proof ALIAS omarchy_privilege_seat_boot_proof)
target_link_libraries(omarchy_privilege_seat_boot_proof PUBLIC
    omarchy::privilege_seat_observation)
target_include_directories(omarchy_privilege_seat_boot_proof PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_seat_boot_proof PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_seat_boot_proof PROPERTIES CXX_EXTENSIONS OFF)

add_library(omarchy_privilege_seat_observation_wire
    "${CMAKE_CURRENT_SOURCE_DIR}/seat_observation_wire.cpp"
)
add_library(omarchy::privilege_seat_observation_wire ALIAS omarchy_privilege_seat_observation_wire)
target_link_libraries(omarchy_privilege_seat_observation_wire PUBLIC omarchy::privilege_seat_observation)
target_include_directories(omarchy_privilege_seat_observation_wire PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_seat_observation_wire PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_seat_observation_wire PROPERTIES CXX_EXTENSIONS OFF)

add_library(omarchy_privilege_seat_signing_wire
    "${CMAKE_CURRENT_SOURCE_DIR}/seat_signing_wire.cpp"
)
add_library(omarchy::privilege_seat_signing_wire ALIAS omarchy_privilege_seat_signing_wire)
target_link_libraries(omarchy_privilege_seat_signing_wire PUBLIC
    omarchy::privilege_seat_boot_proof omarchy::privilege_seat_observation_wire)
target_include_directories(omarchy_privilege_seat_signing_wire PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_seat_signing_wire PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_seat_signing_wire PROPERTIES CXX_EXTENSIONS OFF)

add_library(omarchy_privilege_seat_observation_signer
    "${CMAKE_CURRENT_SOURCE_DIR}/seat_observation_signer.cpp"
)
add_library(omarchy::privilege_seat_observation_signer ALIAS omarchy_privilege_seat_observation_signer)
target_link_libraries(omarchy_privilege_seat_observation_signer PUBLIC
    omarchy::privilege_seat_observation_wire)
target_include_directories(omarchy_privilege_seat_observation_signer PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_seat_observation_signer PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_seat_observation_signer PROPERTIES CXX_EXTENSIONS OFF)

add_library(omarchy_privilege_seat_observation_issuer
    "${CMAKE_CURRENT_SOURCE_DIR}/seat_observation_issuer.cpp"
)
add_library(omarchy::privilege_seat_observation_issuer ALIAS
    omarchy_privilege_seat_observation_issuer)
target_link_libraries(omarchy_privilege_seat_observation_issuer PUBLIC
    omarchy::privilege_seat_observation_signer omarchy::privilege_policy)
target_include_directories(omarchy_privilege_seat_observation_issuer PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_seat_observation_issuer PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_seat_observation_issuer PROPERTIES CXX_EXTENSIONS OFF)

add_library(omarchy_privilege_seat_observation_verifier
    "${CMAKE_CURRENT_SOURCE_DIR}/seat_observation_verifier.cpp"
)
add_library(omarchy::privilege_seat_observation_verifier ALIAS
    omarchy_privilege_seat_observation_verifier)
target_link_libraries(omarchy_privilege_seat_observation_verifier PUBLIC
    omarchy::privilege_seat_observation_wire omarchy::privilege_seat_boot_proof)
target_include_directories(omarchy_privilege_seat_observation_verifier PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_seat_observation_verifier PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_seat_observation_verifier PROPERTIES CXX_EXTENSIONS OFF)

add_library(omarchy_privilege_seat_challenge_verifier
    "${CMAKE_CURRENT_SOURCE_DIR}/seat_challenge_verifier.cpp"
)
add_library(omarchy::privilege_seat_challenge_verifier ALIAS
    omarchy_privilege_seat_challenge_verifier)
target_link_libraries(omarchy_privilege_seat_challenge_verifier PUBLIC
    omarchy::privilege_seat_observation_signer omarchy::privilege_seat_boot_proof
    omarchy::privilege_protocol)
target_link_libraries(omarchy_privilege_seat_observation_issuer PUBLIC
    omarchy::privilege_seat_challenge_verifier)
target_include_directories(omarchy_privilege_seat_challenge_verifier PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_seat_challenge_verifier PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_seat_challenge_verifier PROPERTIES CXX_EXTENSIONS OFF)

if(BUILD_TESTING)
    add_library(omarchy_privilege_seat_observation_verifier_test_harness
        "${CMAKE_CURRENT_SOURCE_DIR}/seat_observation_verifier.cpp"
    )
    target_compile_definitions(omarchy_privilege_seat_observation_verifier_test_harness
        PUBLIC OMARCHY_PRIVILEGE_SEAT_OBSERVATION_VERIFIER_TEST_ACCESS=1)
    target_link_libraries(omarchy_privilege_seat_observation_verifier_test_harness PUBLIC
        omarchy::privilege_seat_observation_wire omarchy::privilege_seat_boot_proof)
    target_include_directories(omarchy_privilege_seat_observation_verifier_test_harness PUBLIC
        "${CMAKE_CURRENT_SOURCE_DIR}")
    target_compile_features(omarchy_privilege_seat_observation_verifier_test_harness PUBLIC cxx_std_23)
    set_target_properties(omarchy_privilege_seat_observation_verifier_test_harness PROPERTIES
        CXX_EXTENSIONS OFF)

    add_library(omarchy_privilege_seat_challenge_verifier_test_harness
        "${CMAKE_CURRENT_SOURCE_DIR}/seat_challenge_verifier.cpp"
    )
    target_compile_definitions(omarchy_privilege_seat_challenge_verifier_test_harness
        PUBLIC OMARCHY_PRIVILEGE_SEAT_CHALLENGE_VERIFIER_TEST_ACCESS=1)
    target_link_libraries(omarchy_privilege_seat_challenge_verifier_test_harness PUBLIC
        omarchy::privilege_seat_observation_signer omarchy::privilege_seat_boot_proof
        omarchy::privilege_protocol)
    target_include_directories(omarchy_privilege_seat_challenge_verifier_test_harness PUBLIC
        "${CMAKE_CURRENT_SOURCE_DIR}")
    target_compile_features(omarchy_privilege_seat_challenge_verifier_test_harness PUBLIC cxx_std_23)
    set_target_properties(omarchy_privilege_seat_challenge_verifier_test_harness PROPERTIES
        CXX_EXTENSIONS OFF)
endif()

add_library(omarchy_privilege_seat_runtime_sources
    "${CMAKE_CURRENT_SOURCE_DIR}/seat_runtime_sources.cpp"
)
add_library(omarchy::privilege_seat_runtime_sources ALIAS omarchy_privilege_seat_runtime_sources)
target_link_libraries(omarchy_privilege_seat_runtime_sources PUBLIC
    omarchy::privilege_seat_observation)
target_include_directories(omarchy_privilege_seat_runtime_sources PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_seat_runtime_sources PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_seat_runtime_sources PROPERTIES CXX_EXTENSIONS OFF)

add_library(omarchy_privilege_popup_admission
    "${CMAKE_CURRENT_SOURCE_DIR}/popup_admission.cpp"
)
add_library(omarchy::privilege_popup_admission ALIAS omarchy_privilege_popup_admission)
target_link_libraries(omarchy_privilege_popup_admission PUBLIC omarchy::privilege_types
    omarchy::privilege_protocol)
target_include_directories(omarchy_privilege_popup_admission PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_popup_admission PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_popup_admission PROPERTIES CXX_EXTENSIONS OFF)

add_library(omarchy_privilege_popup_admission_issuer
    "${CMAKE_CURRENT_SOURCE_DIR}/popup_admission_issuer.cpp"
)
add_library(omarchy::privilege_popup_admission_issuer ALIAS omarchy_privilege_popup_admission_issuer)
target_link_libraries(omarchy_privilege_popup_admission_issuer PUBLIC omarchy::privilege_popup_admission)
target_include_directories(omarchy_privilege_popup_admission_issuer PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_popup_admission_issuer PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_popup_admission_issuer PROPERTIES CXX_EXTENSIONS OFF)

if(BUILD_TESTING)
#The harness compiles the same bounded - I / O implementation with one test - only entry point.
#The production target exposes no helper transport API.
    add_library(omarchy_privilege_popup_admission_issuer_test_harness
        "${CMAKE_CURRENT_SOURCE_DIR}/popup_admission_issuer.cpp"
    )
    target_compile_definitions(omarchy_privilege_popup_admission_issuer_test_harness
        PUBLIC OMARCHY_PRIVILEGE_POPUP_ADMISSION_ISSUER_TEST_ACCESS=1
    )
    target_link_libraries(omarchy_privilege_popup_admission_issuer_test_harness PUBLIC
        omarchy::privilege_popup_admission)
    target_include_directories(omarchy_privilege_popup_admission_issuer_test_harness PUBLIC
        "${CMAKE_CURRENT_SOURCE_DIR}")
    target_compile_features(omarchy_privilege_popup_admission_issuer_test_harness PUBLIC cxx_std_23)
    set_target_properties(omarchy_privilege_popup_admission_issuer_test_harness PROPERTIES
        CXX_EXTENSIONS OFF)
endif()

add_library(omarchy_privilege_seat_popup_service
    "${CMAKE_CURRENT_SOURCE_DIR}/seat_popup_service.cpp"
)
add_library(omarchy::privilege_seat_popup_service ALIAS omarchy_privilege_seat_popup_service)
target_link_libraries(omarchy_privilege_seat_popup_service PUBLIC omarchy::privilege_popup_admission)
target_include_directories(omarchy_privilege_seat_popup_service PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_seat_popup_service PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_seat_popup_service PROPERTIES CXX_EXTENSIONS OFF)

add_library(omarchy_privilege_seat_admission_wire
    "${CMAKE_CURRENT_SOURCE_DIR}/seat_admission_wire.cpp"
)
add_library(omarchy::privilege_seat_admission_wire ALIAS omarchy_privilege_seat_admission_wire)
target_link_libraries(omarchy_privilege_seat_admission_wire PUBLIC
    omarchy::privilege_seat_popup_service omarchy::privilege_protocol)
target_include_directories(omarchy_privilege_seat_admission_wire PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_seat_admission_wire PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_seat_admission_wire PROPERTIES CXX_EXTENSIONS OFF)

add_library(omarchy_privilege_seat_popup_request_verifier
    "${CMAKE_CURRENT_SOURCE_DIR}/seat_popup_request_verifier.cpp"
)
add_library(omarchy::privilege_seat_popup_request_verifier ALIAS
    omarchy_privilege_seat_popup_request_verifier)
target_link_libraries(omarchy_privilege_seat_popup_request_verifier PUBLIC
    omarchy::privilege_seat_popup_service omarchy::privilege_broker
    omarchy::privilege_protocol)
target_include_directories(omarchy_privilege_seat_popup_request_verifier PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_seat_popup_request_verifier PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_seat_popup_request_verifier PROPERTIES CXX_EXTENSIONS OFF)

add_library(omarchy_privilege_root_seat_admission_controller
    "${CMAKE_CURRENT_SOURCE_DIR}/root_seat_admission_controller.cpp"
)
add_library(omarchy::privilege_root_seat_admission_controller ALIAS
    omarchy_privilege_root_seat_admission_controller)
target_link_libraries(omarchy_privilege_root_seat_admission_controller PUBLIC
    omarchy::privilege_seat_admission_wire omarchy::privilege_seat_popup_request_verifier
    omarchy::privilege_seat_lock_source omarchy::privilege_seat_runtime_sources
    omarchy::privilege_root_popup_reply_endpoint omarchy::privilege_popup_admission_issuer)
target_include_directories(omarchy_privilege_root_seat_admission_controller PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_root_seat_admission_controller PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_root_seat_admission_controller PROPERTIES CXX_EXTENSIONS OFF)

add_library(omarchy_privilege_seat_admission_socket
    "${CMAKE_CURRENT_SOURCE_DIR}/seat_admission_socket.cpp"
)
add_library(omarchy::privilege_seat_admission_socket ALIAS omarchy_privilege_seat_admission_socket)
target_link_libraries(omarchy_privilege_seat_admission_socket PUBLIC
    omarchy::privilege_root_seat_admission_controller omarchy::privilege_seat_admission_wire
    omarchy::privilege_seat_activation_gate)
target_include_directories(omarchy_privilege_seat_admission_socket PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_seat_admission_socket PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_seat_admission_socket PROPERTIES CXX_EXTENSIONS OFF)

add_library(omarchy_privilege_seat_signing_socket
    "${CMAKE_CURRENT_SOURCE_DIR}/seat_signing_socket.cpp"
)
add_library(omarchy::privilege_seat_signing_socket ALIAS omarchy_privilege_seat_signing_socket)
target_link_libraries(omarchy_privilege_seat_signing_socket PUBLIC
    omarchy::privilege_root_seat_signing_controller omarchy::privilege_seat_signing_wire)
target_include_directories(omarchy_privilege_seat_signing_socket PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_seat_signing_socket PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_seat_signing_socket PROPERTIES CXX_EXTENSIONS OFF)

add_library(omarchy_privilege_root_popup_reply_endpoint
    "${CMAKE_CURRENT_SOURCE_DIR}/root_popup_reply_endpoint.cpp"
)
add_library(omarchy::privilege_root_popup_reply_endpoint ALIAS
    omarchy_privilege_root_popup_reply_endpoint)
target_link_libraries(omarchy_privilege_root_popup_reply_endpoint PUBLIC
    omarchy::privilege_seat_popup_service)
target_include_directories(omarchy_privilege_root_popup_reply_endpoint PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_root_popup_reply_endpoint PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_root_popup_reply_endpoint PROPERTIES CXX_EXTENSIONS OFF)

add_library(omarchy_privilege_seat_context_socket
    "${CMAKE_CURRENT_SOURCE_DIR}/seat_context_socket.cpp"
)
add_library(omarchy::privilege_seat_context_socket ALIAS omarchy_privilege_seat_context_socket)
target_link_libraries(omarchy_privilege_seat_context_socket PUBLIC omarchy::privilege_seat_popup_service)
target_include_directories(omarchy_privilege_seat_context_socket PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_seat_context_socket PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_seat_context_socket PROPERTIES CXX_EXTENSIONS OFF)

add_library(omarchy_privilege_target_exchange_wire
    "${CMAKE_CURRENT_SOURCE_DIR}/target_exchange_wire.cpp"
)
add_library(omarchy::privilege_target_exchange_wire ALIAS omarchy_privilege_target_exchange_wire)
target_link_libraries(omarchy_privilege_seat_popup_request_verifier PUBLIC
    omarchy::privilege_target_exchange_wire)
target_link_libraries(omarchy_privilege_target_exchange_wire PUBLIC omarchy::privilege_broker
    omarchy::privilege_seat_boot_proof omarchy::privilege_seat_observation_wire
    omarchy::privilege_status_protocol)
target_include_directories(omarchy_privilege_target_exchange_wire PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_target_exchange_wire PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_target_exchange_wire PROPERTIES CXX_EXTENSIONS OFF)

add_library(omarchy_privilege_target_authentication_turn_wire
    "${CMAKE_CURRENT_SOURCE_DIR}/target_authentication_turn_wire.cpp"
)
add_library(omarchy::privilege_target_authentication_turn_wire ALIAS
    omarchy_privilege_target_authentication_turn_wire)
target_link_libraries(omarchy_privilege_target_authentication_turn_wire PUBLIC
    omarchy::privilege_broker_wire)
target_include_directories(omarchy_privilege_target_authentication_turn_wire PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_target_authentication_turn_wire PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_target_authentication_turn_wire PROPERTIES CXX_EXTENSIONS OFF)

add_library(omarchy_privilege_status_owner_adapter
    "${CMAKE_CURRENT_SOURCE_DIR}/status_owner_adapter.cpp"
)
add_library(omarchy::privilege_status_owner_adapter ALIAS omarchy_privilege_status_owner_adapter)
target_link_libraries(omarchy_privilege_status_owner_adapter PUBLIC omarchy::privilege_status_session
    omarchy::privilege_outcomes omarchy::privilege_broker)
target_include_directories(omarchy_privilege_status_owner_adapter PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_status_owner_adapter PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_status_owner_adapter PROPERTIES CXX_EXTENSIONS OFF)

add_library(omarchy_privilege_status_helper_crypto
    "${CMAKE_CURRENT_SOURCE_DIR}/status_helper_crypto.cpp"
)
add_library(omarchy::privilege_status_helper_crypto ALIAS omarchy_privilege_status_helper_crypto)
target_link_libraries(omarchy_privilege_status_helper_crypto PUBLIC omarchy::privilege_status_session
    omarchy::privilege_target_exchange_wire omarchy::privilege_seat_inbox_controller)
target_include_directories(omarchy_privilege_status_helper_crypto PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_status_helper_crypto PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_status_helper_crypto PROPERTIES CXX_EXTENSIONS OFF)

add_library(omarchy_privilege_status_runtime "${CMAKE_CURRENT_SOURCE_DIR}/status_runtime.cpp")
add_library(omarchy::privilege_status_runtime ALIAS omarchy_privilege_status_runtime)
target_link_libraries(omarchy_privilege_status_runtime PUBLIC omarchy::privilege_status_helper_crypto
    omarchy::privilege_status_owner_adapter omarchy::privilege_policy)
target_include_directories(omarchy_privilege_status_runtime PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_status_runtime PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_status_runtime PROPERTIES CXX_EXTENSIONS OFF)

add_library(omarchy_privilege_origin_preflight
    "${CMAKE_CURRENT_SOURCE_DIR}/origin_preflight.cpp"
)
add_library(omarchy::privilege_origin_preflight ALIAS omarchy_privilege_origin_preflight)
target_link_libraries(omarchy_privilege_origin_preflight PUBLIC omarchy::privilege_broker)
target_include_directories(omarchy_privilege_origin_preflight PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_origin_preflight PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_origin_preflight PROPERTIES CXX_EXTENSIONS OFF)

add_library(omarchy_privilege_scope "${CMAKE_CURRENT_SOURCE_DIR}/scope.cpp")
add_library(omarchy::privilege_scope ALIAS omarchy_privilege_scope)
target_link_libraries(omarchy_privilege_scope PUBLIC omarchy::privilege_types)
target_include_directories(omarchy_privilege_scope PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_scope PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_scope PROPERTIES CXX_EXTENSIONS OFF)

add_library(omarchy_privilege_broker
    "${CMAKE_CURRENT_SOURCE_DIR}/broker.cpp"
)
add_library(omarchy::privilege_broker ALIAS omarchy_privilege_broker)
target_link_libraries(omarchy_privilege_broker PUBLIC omarchy::privilege_scope
    omarchy::privilege_protocol omarchy::privilege_types omarchy_privilege_launcher
    omarchy::privilege_origin_preflight omarchy::privilege_seat_challenge_verifier)
target_link_libraries(omarchy_privilege_broker PRIVATE OpenSSL::Crypto)
target_include_directories(omarchy_privilege_broker PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_broker PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_broker PROPERTIES CXX_EXTENSIONS OFF)

add_library(omarchy_privilege_broker_wire "${CMAKE_CURRENT_SOURCE_DIR}/broker_wire.cpp")
add_library(omarchy::privilege_broker_wire ALIAS omarchy_privilege_broker_wire)
target_link_libraries(omarchy_privilege_broker_wire PUBLIC omarchy::privilege_broker)
target_include_directories(omarchy_privilege_broker_wire PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_broker_wire PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_broker_wire PROPERTIES CXX_EXTENSIONS OFF)

add_library(omarchy_privilege_maintenance_wire "${CMAKE_CURRENT_SOURCE_DIR}/maintenance_wire.cpp")
add_library(omarchy::privilege_maintenance_wire ALIAS omarchy_privilege_maintenance_wire)
target_link_libraries(omarchy_privilege_maintenance_wire PUBLIC omarchy::privilege_broker_wire)
target_include_directories(omarchy_privilege_maintenance_wire PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_maintenance_wire PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_maintenance_wire PROPERTIES CXX_EXTENSIONS OFF)

add_library(omarchy_privilege_lifecycle_settlement_wire
    "${CMAKE_CURRENT_SOURCE_DIR}/lifecycle_settlement_wire.cpp"
)
add_library(omarchy::privilege_lifecycle_settlement_wire ALIAS
    omarchy_privilege_lifecycle_settlement_wire)
target_link_libraries(omarchy_privilege_lifecycle_settlement_wire PUBLIC omarchy::privilege_types)
target_include_directories(omarchy_privilege_lifecycle_settlement_wire PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_lifecycle_settlement_wire PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_lifecycle_settlement_wire PROPERTIES CXX_EXTENSIONS OFF)

add_library(omarchy_privilege_lifecycle_settlement_client
    "${CMAKE_CURRENT_SOURCE_DIR}/lifecycle_settlement_client.cpp"
)
add_library(omarchy::privilege_lifecycle_settlement_client ALIAS
    omarchy_privilege_lifecycle_settlement_client)
target_link_libraries(omarchy_privilege_lifecycle_settlement_client PUBLIC
    omarchy::privilege_lifecycle_settlement_wire omarchy::privilege_maintenance_wire)
target_include_directories(omarchy_privilege_lifecycle_settlement_client PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_lifecycle_settlement_client PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_lifecycle_settlement_client PROPERTIES CXX_EXTENSIONS OFF)

add_library(omarchy_privilege_lifecycle_cold_runtime
    "${CMAKE_CURRENT_SOURCE_DIR}/lifecycle_cold_runtime.cpp"
)
add_library(omarchy::privilege_lifecycle_cold_runtime ALIAS
    omarchy_privilege_lifecycle_cold_runtime)
target_link_libraries(omarchy_privilege_lifecycle_cold_runtime PUBLIC
    omarchy::privilege_lifecycle_settlement_client omarchy::privilege_authentication_settlement
    omarchy::privilege_outcomes omarchy::privilege_policy omarchy::privilege_broker
    omarchy::privilege_stale_socket_retirement)
target_include_directories(omarchy_privilege_lifecycle_cold_runtime PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_lifecycle_cold_runtime PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_lifecycle_cold_runtime PROPERTIES CXX_EXTENSIONS OFF)

add_library(omarchy_privilege_upgrade_records
    "${CMAKE_CURRENT_SOURCE_DIR}/upgrade_records.cpp"
)
add_library(omarchy::privilege_upgrade_records ALIAS omarchy_privilege_upgrade_records)
target_link_libraries(omarchy_privilege_upgrade_records PUBLIC omarchy::privilege_types)
target_include_directories(omarchy_privilege_upgrade_records PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_upgrade_records PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_upgrade_records PROPERTIES CXX_EXTENSIONS OFF)

add_library(omarchy_privilege_upgrade_guard
    "${CMAKE_CURRENT_SOURCE_DIR}/upgrade_guard.cpp"
)
add_library(omarchy::privilege_upgrade_guard ALIAS omarchy_privilege_upgrade_guard)
target_link_libraries(omarchy_privilege_upgrade_guard PUBLIC omarchy::privilege_upgrade_records)
target_include_directories(omarchy_privilege_upgrade_guard PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_upgrade_guard PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_upgrade_guard PROPERTIES CXX_EXTENSIONS OFF)

add_library(omarchy_privilege_upgrade_publication
    "${CMAKE_CURRENT_SOURCE_DIR}/upgrade_publication.cpp"
)
add_library(omarchy::privilege_upgrade_publication ALIAS omarchy_privilege_upgrade_publication)
target_link_libraries(omarchy_privilege_upgrade_publication PUBLIC omarchy::privilege_upgrade_records)
target_include_directories(omarchy_privilege_upgrade_publication PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_upgrade_publication PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_upgrade_publication PROPERTIES CXX_EXTENSIONS OFF)

add_library(omarchy_privilege_upgrade_legacy_runtime
    "${CMAKE_CURRENT_SOURCE_DIR}/upgrade_legacy_runtime.cpp"
)
add_library(omarchy::privilege_upgrade_legacy_runtime ALIAS omarchy_privilege_upgrade_legacy_runtime)
target_link_libraries(omarchy_privilege_upgrade_legacy_runtime PUBLIC
    omarchy::privilege_types omarchy::privilege_outcomes omarchy::privilege_upgrade_records
    omarchy::privilege_policy omarchy::privilege_stale_socket_retirement)
target_include_directories(omarchy_privilege_upgrade_legacy_runtime PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_upgrade_legacy_runtime PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_upgrade_legacy_runtime PROPERTIES CXX_EXTENSIONS OFF)

add_library(omarchy_privilege_stale_socket_retirement
    "${CMAKE_CURRENT_SOURCE_DIR}/stale_socket_retirement.cpp")
add_library(omarchy::privilege_stale_socket_retirement ALIAS omarchy_privilege_stale_socket_retirement)
target_link_libraries(omarchy_privilege_stale_socket_retirement PUBLIC omarchy::privilege_types)
target_include_directories(omarchy_privilege_stale_socket_retirement PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_stale_socket_retirement PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_stale_socket_retirement PROPERTIES CXX_EXTENSIONS OFF)

target_link_libraries(omarchy_privilege_upgrade_guard PUBLIC
    omarchy::privilege_upgrade_publication omarchy::privilege_upgrade_legacy_runtime
    omarchy::privilege_lifecycle_cold_runtime omarchy::privilege_lifecycle_records
    omarchy::privilege_policy omarchy::privilege_authentication_settlement
    omarchy::privilege_lifecycle_lock)

if(BUILD_TESTING)
    add_library(omarchy_privilege_lifecycle_cold_runtime_test_harness
        "${CMAKE_CURRENT_SOURCE_DIR}/lifecycle_cold_runtime.cpp"
    )
    add_library(omarchy::privilege_lifecycle_cold_runtime_test_harness ALIAS
        omarchy_privilege_lifecycle_cold_runtime_test_harness)
    target_compile_definitions(omarchy_privilege_lifecycle_cold_runtime_test_harness PUBLIC
        OMARCHY_PRIVILEGE_LIFECYCLE_COLD_RUNTIME_TEST_HARNESS=1)
    target_link_libraries(omarchy_privilege_lifecycle_cold_runtime_test_harness PUBLIC
        omarchy::privilege_lifecycle_settlement_client omarchy::privilege_authentication_settlement
        omarchy::privilege_outcomes omarchy::privilege_policy omarchy::privilege_broker
        omarchy::privilege_stale_socket_retirement)
    target_include_directories(omarchy_privilege_lifecycle_cold_runtime_test_harness PUBLIC
        "${CMAKE_CURRENT_SOURCE_DIR}")
    target_compile_features(omarchy_privilege_lifecycle_cold_runtime_test_harness PUBLIC cxx_std_23)
    set_target_properties(omarchy_privilege_lifecycle_cold_runtime_test_harness PROPERTIES
        CXX_EXTENSIONS OFF)

    add_library(omarchy_privilege_stale_socket_retirement_test_harness
        "${CMAKE_CURRENT_SOURCE_DIR}/stale_socket_retirement.cpp"
    )
    add_library(omarchy::privilege_stale_socket_retirement_test_harness ALIAS
        omarchy_privilege_stale_socket_retirement_test_harness)
    target_compile_definitions(omarchy_privilege_stale_socket_retirement_test_harness PUBLIC
        OMARCHY_PRIVILEGE_STALE_SOCKET_RETIREMENT_TEST_HARNESS=1)
    target_link_libraries(omarchy_privilege_stale_socket_retirement_test_harness PUBLIC
        omarchy::privilege_types)
    target_include_directories(omarchy_privilege_stale_socket_retirement_test_harness PUBLIC
        "${CMAKE_CURRENT_SOURCE_DIR}")
    target_compile_features(omarchy_privilege_stale_socket_retirement_test_harness PUBLIC cxx_std_23)
    set_target_properties(omarchy_privilege_stale_socket_retirement_test_harness PROPERTIES
        CXX_EXTENSIONS OFF)

    add_library(omarchy_privilege_upgrade_guard_test_harness
        "${CMAKE_CURRENT_SOURCE_DIR}/upgrade_guard.cpp"
    )
    add_library(omarchy::privilege_upgrade_guard_test_harness ALIAS
        omarchy_privilege_upgrade_guard_test_harness)
    target_compile_definitions(omarchy_privilege_upgrade_guard_test_harness PUBLIC
        OMARCHY_PRIVILEGE_UPGRADE_GUARD_TEST_HARNESS=1)
    target_link_libraries(omarchy_privilege_upgrade_guard_test_harness PUBLIC
        omarchy::privilege_upgrade_records omarchy::privilege_upgrade_publication
        omarchy::privilege_lifecycle_records omarchy::privilege_upgrade_legacy_runtime
        omarchy::privilege_lifecycle_cold_runtime)
    target_include_directories(omarchy_privilege_upgrade_guard_test_harness PUBLIC
        "${CMAKE_CURRENT_SOURCE_DIR}")
    target_compile_features(omarchy_privilege_upgrade_guard_test_harness PUBLIC cxx_std_23)
    set_target_properties(omarchy_privilege_upgrade_guard_test_harness PROPERTIES
        CXX_EXTENSIONS OFF)

    add_library(omarchy_privilege_upgrade_publication_test_harness
        "${CMAKE_CURRENT_SOURCE_DIR}/upgrade_publication.cpp"
    )
    add_library(omarchy::privilege_upgrade_publication_test_harness ALIAS
        omarchy_privilege_upgrade_publication_test_harness)
    target_compile_definitions(omarchy_privilege_upgrade_publication_test_harness PUBLIC
        OMARCHY_PRIVILEGE_UPGRADE_PUBLICATION_TEST_HARNESS=1)
    target_link_libraries(omarchy_privilege_upgrade_publication_test_harness PUBLIC
        omarchy::privilege_upgrade_records)
    target_include_directories(omarchy_privilege_upgrade_publication_test_harness PUBLIC
        "${CMAKE_CURRENT_SOURCE_DIR}")
    target_compile_features(omarchy_privilege_upgrade_publication_test_harness PUBLIC cxx_std_23)
    set_target_properties(omarchy_privilege_upgrade_publication_test_harness PROPERTIES
        CXX_EXTENSIONS OFF)

    add_library(omarchy_privilege_upgrade_legacy_runtime_test_harness
        "${CMAKE_CURRENT_SOURCE_DIR}/upgrade_legacy_runtime.cpp"
    )
    add_library(omarchy::privilege_upgrade_legacy_runtime_test_harness ALIAS
        omarchy_privilege_upgrade_legacy_runtime_test_harness)
    target_compile_definitions(omarchy_privilege_upgrade_legacy_runtime_test_harness PUBLIC
        OMARCHY_PRIVILEGE_UPGRADE_LEGACY_RUNTIME_TEST_HARNESS=1)
    target_link_libraries(omarchy_privilege_upgrade_legacy_runtime_test_harness PUBLIC
        omarchy::privilege_types)
    target_include_directories(omarchy_privilege_upgrade_legacy_runtime_test_harness PUBLIC
        "${CMAKE_CURRENT_SOURCE_DIR}")
    target_compile_features(omarchy_privilege_upgrade_legacy_runtime_test_harness PUBLIC cxx_std_23)
    set_target_properties(omarchy_privilege_upgrade_legacy_runtime_test_harness PROPERTIES
        CXX_EXTENSIONS OFF)
endif()

add_executable(omarchy_privilege_maintenance_settle
    "${CMAKE_CURRENT_SOURCE_DIR}/maintenance_settle_main.cpp"
)
target_link_libraries(omarchy_privilege_maintenance_settle PRIVATE
    omarchy::privilege_lifecycle_cold_runtime)
set_target_properties(omarchy_privilege_maintenance_settle PROPERTIES
    CXX_EXTENSIONS OFF
    OUTPUT_NAME privilege-maintenance-settle
)

add_executable(omarchy_privilege_reactivation_quiesce
    "${CMAKE_CURRENT_SOURCE_DIR}/reactivation_quiesce_main.cpp"
)
target_link_libraries(omarchy_privilege_reactivation_quiesce PRIVATE
    omarchy::privilege_lifecycle_cold_runtime omarchy::privilege_upgrade_guard)
set_target_properties(omarchy_privilege_reactivation_quiesce PROPERTIES
    CXX_EXTENSIONS OFF
    OUTPUT_NAME privilege-reactivation-quiesce
)

add_executable(omarchy_privilege_upgrade_guard_main
    "${CMAKE_CURRENT_SOURCE_DIR}/upgrade_guard_main.cpp"
)
target_link_libraries(omarchy_privilege_upgrade_guard_main PRIVATE omarchy::privilege_upgrade_guard)
set_target_properties(omarchy_privilege_upgrade_guard_main PROPERTIES
    CXX_EXTENSIONS OFF
    OUTPUT_NAME privilege-upgrade-guard
)

add_executable(privilege_lifecycle_settlement_wire_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/lifecycle_settlement_wire_test.cpp"
)
target_link_libraries(privilege_lifecycle_settlement_wire_test PRIVATE
    omarchy::privilege_lifecycle_settlement_wire)
set_target_properties(privilege_lifecycle_settlement_wire_test PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_lifecycle_cold_runtime_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/lifecycle_cold_runtime_test.cpp"
)
target_link_libraries(privilege_lifecycle_cold_runtime_test PRIVATE
    omarchy::privilege_lifecycle_cold_runtime_test_harness)
set_target_properties(privilege_lifecycle_cold_runtime_test PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_upgrade_records_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/upgrade_records_test.cpp"
)
target_link_libraries(privilege_upgrade_records_test PRIVATE omarchy::privilege_upgrade_records)
set_target_properties(privilege_upgrade_records_test PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_upgrade_guard_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/upgrade_guard_test.cpp"
)
target_link_libraries(privilege_upgrade_guard_test PRIVATE omarchy::privilege_upgrade_guard_test_harness)
set_target_properties(privilege_upgrade_guard_test PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_upgrade_publication_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/upgrade_publication_test.cpp"
)
target_link_libraries(privilege_upgrade_publication_test PRIVATE
    omarchy::privilege_upgrade_publication_test_harness)
set_target_properties(privilege_upgrade_publication_test PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_upgrade_legacy_runtime_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/upgrade_legacy_runtime_test.cpp"
)
target_link_libraries(privilege_upgrade_legacy_runtime_test PRIVATE
    omarchy::privilege_upgrade_legacy_runtime_test_harness)
set_target_properties(privilege_upgrade_legacy_runtime_test PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_upgrade_legacy_socket_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/upgrade_legacy_socket_test.cpp"
)
target_link_libraries(privilege_upgrade_legacy_socket_test PRIVATE
    omarchy::privilege_stale_socket_retirement_test_harness)
target_include_directories(privilege_upgrade_legacy_socket_test PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}")
set_target_properties(privilege_upgrade_legacy_socket_test PROPERTIES CXX_EXTENSIONS OFF)


add_library(omarchy_privilege_closed_status_wire
    "${CMAKE_CURRENT_SOURCE_DIR}/closed_status_wire.cpp")
add_library(omarchy::privilege_closed_status_wire ALIAS omarchy_privilege_closed_status_wire)
target_link_libraries(omarchy_privilege_closed_status_wire PUBLIC omarchy::privilege_types)
target_include_directories(omarchy_privilege_closed_status_wire PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_closed_status_wire PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_closed_status_wire PROPERTIES CXX_EXTENSIONS OFF)

add_library(omarchy_privilege_closed_status_client
    "${CMAKE_CURRENT_SOURCE_DIR}/closed_status_client.cpp")
add_library(omarchy::privilege_closed_status_client ALIAS omarchy_privilege_closed_status_client)
target_link_libraries(omarchy_privilege_closed_status_client PUBLIC omarchy::privilege_closed_status_wire)
target_include_directories(omarchy_privilege_closed_status_client PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_closed_status_client PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_closed_status_client PROPERTIES CXX_EXTENSIONS OFF)

if(BUILD_TESTING)
    add_library(omarchy_privilege_closed_status_client_test_harness
        "${CMAKE_CURRENT_SOURCE_DIR}/closed_status_client.cpp")
    target_compile_definitions(omarchy_privilege_closed_status_client_test_harness
        PUBLIC OMARCHY_PRIVILEGE_CLOSED_STATUS_CLIENT_TEST_HARNESS=1)
    target_link_libraries(omarchy_privilege_closed_status_client_test_harness PUBLIC
        omarchy::privilege_closed_status_wire)
    target_include_directories(omarchy_privilege_closed_status_client_test_harness PUBLIC
        "${CMAKE_CURRENT_SOURCE_DIR}")
    target_compile_features(omarchy_privilege_closed_status_client_test_harness PUBLIC cxx_std_23)
    set_target_properties(omarchy_privilege_closed_status_client_test_harness PROPERTIES
        CXX_EXTENSIONS OFF)
endif()

add_library(omarchy_privilege_lifecycle_records
    "${CMAKE_CURRENT_SOURCE_DIR}/activation_transaction.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/current_policy_witness.cpp"
)
add_library(omarchy::privilege_lifecycle_records ALIAS omarchy_privilege_lifecycle_records)
target_link_libraries(omarchy_privilege_lifecycle_records PUBLIC omarchy::privilege_broker
    omarchy::privilege_policy omarchy::privilege_closed_status_client omarchy::privilege_lifecycle_lock)
target_include_directories(omarchy_privilege_lifecycle_records PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_lifecycle_records PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_lifecycle_records PROPERTIES CXX_EXTENSIONS OFF)

target_link_libraries(omarchy_privilege_seat_activation_gate PUBLIC
    omarchy::privilege_lifecycle_records)

if(BUILD_TESTING)
    add_library(omarchy_privilege_seat_activation_gate_test_harness
        "${CMAKE_CURRENT_SOURCE_DIR}/seat_activation_gate.cpp"
    )
    target_compile_definitions(omarchy_privilege_seat_activation_gate_test_harness
        PUBLIC OMARCHY_PRIVILEGE_SEAT_ACTIVATION_GATE_TEST_HARNESS=1)
    target_link_libraries(omarchy_privilege_seat_activation_gate_test_harness PUBLIC
        omarchy_privilege_lifecycle_records_test_harness)
    target_include_directories(omarchy_privilege_seat_activation_gate_test_harness PUBLIC
        "${CMAKE_CURRENT_SOURCE_DIR}")
    target_compile_features(omarchy_privilege_seat_activation_gate_test_harness PUBLIC cxx_std_23)
    set_target_properties(omarchy_privilege_seat_activation_gate_test_harness PROPERTIES
        CXX_EXTENSIONS OFF)
endif()

add_executable(omarchy_privilege_activation_transaction_begin
    "${CMAKE_CURRENT_SOURCE_DIR}/activation_transaction_begin_main.cpp"
)
target_link_libraries(omarchy_privilege_activation_transaction_begin PRIVATE
    omarchy::privilege_lifecycle_records)
set_target_properties(omarchy_privilege_activation_transaction_begin PROPERTIES CXX_EXTENSIONS OFF)

add_executable(omarchy_privilege_admission_handoff
    "${CMAKE_CURRENT_SOURCE_DIR}/admission_handoff_main.cpp"
)
target_link_libraries(omarchy_privilege_admission_handoff PRIVATE
    omarchy::privilege_admission_handoff_wire)
set_target_properties(omarchy_privilege_admission_handoff PROPERTIES
    CXX_EXTENSIONS OFF
    OUTPUT_NAME privilege-admission-handoff
)

if(BUILD_TESTING)
    add_library(omarchy_privilege_admission_handoff_test_harness
        "${CMAKE_CURRENT_SOURCE_DIR}/admission_handoff_main.cpp"
    )
    target_compile_definitions(omarchy_privilege_admission_handoff_test_harness
        PUBLIC OMARCHY_PRIVILEGE_ADMISSION_HANDOFF_TEST_HARNESS=1
    )
    target_link_libraries(omarchy_privilege_admission_handoff_test_harness PUBLIC
        omarchy::privilege_admission_handoff_wire
    )
    target_include_directories(omarchy_privilege_admission_handoff_test_harness PUBLIC
        "${CMAKE_CURRENT_SOURCE_DIR}"
    )
    target_compile_features(omarchy_privilege_admission_handoff_test_harness PUBLIC cxx_std_23)
    set_target_properties(omarchy_privilege_admission_handoff_test_harness PROPERTIES
        CXX_EXTENSIONS OFF
    )
endif()


if(BUILD_TESTING)
    add_library(omarchy_privilege_lifecycle_records_test_harness
        "${CMAKE_CURRENT_SOURCE_DIR}/activation_transaction.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/current_policy_witness.cpp"
    )
    target_compile_definitions(omarchy_privilege_lifecycle_records_test_harness
        PUBLIC OMARCHY_PRIVILEGE_LIFECYCLE_RECORD_TEST_HARNESS=1)
    target_link_libraries(omarchy_privilege_lifecycle_records_test_harness PUBLIC
        omarchy::privilege_broker omarchy::privilege_policy
        omarchy_privilege_closed_status_client_test_harness)
    target_include_directories(omarchy_privilege_lifecycle_records_test_harness PUBLIC
        "${CMAKE_CURRENT_SOURCE_DIR}")
    target_compile_features(omarchy_privilege_lifecycle_records_test_harness PUBLIC cxx_std_23)
    set_target_properties(omarchy_privilege_lifecycle_records_test_harness PROPERTIES
        CXX_EXTENSIONS OFF)
endif()

add_library(omarchy_privilege_broker_server "${CMAKE_CURRENT_SOURCE_DIR}/broker_server.cpp")
add_library(omarchy::privilege_broker_server ALIAS omarchy_privilege_broker_server)
target_link_libraries(omarchy_privilege_broker_server PUBLIC omarchy::privilege_broker_wire
    omarchy::privilege_maintenance_wire omarchy::privilege_lifecycle_settlement_wire
    omarchy::privilege_closed_status_wire

    omarchy::privilege_admission_handoff_wire

    omarchy::privilege_lifecycle_records
    omarchy::privilege_authentication_settlement
    omarchy::privilege_interactive_command_wire
    omarchy::privilege_scope omarchy::privilege_status_runtime omarchy::privilege_status_wire
    omarchy::privilege_requester_origin_proof omarchy::privilege_requester_proof_wire
    omarchy::privilege_requester_status_proof omarchy::privilege_requester_status_proof_wire
    omarchy::privilege_status_helper_crypto omarchy::privilege_target_controller
    omarchy::privilege_target_authentication_turn_wire omarchy::privilege_target_exchange_wire
    omarchy::privilege_target_seat_state omarchy::privilege_inbox_freshness_wire
    omarchy::privilege_seat_observation_verifier omarchy::privilege_seat_runtime_sources)
target_include_directories(omarchy_privilege_broker_server PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_broker_server PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_broker_server PROPERTIES CXX_EXTENSIONS OFF)

if(BUILD_TESTING)
#The test harness is a distinct, uninstalled library.It alone compiles the injected runtime
#seam needed to exercise packet dispatch without weakening the production server's root-only
#StatusRuntime construction path.
    add_library(omarchy_privilege_broker_server_test_harness
        "${CMAKE_CURRENT_SOURCE_DIR}/broker_server.cpp"
    )
    target_compile_definitions(omarchy_privilege_broker_server_test_harness
        PUBLIC OMARCHY_PRIVILEGE_BROKER_SERVER_TEST_HARNESS=1
    )
    target_link_libraries(omarchy_privilege_broker_server_test_harness PUBLIC
        omarchy::privilege_broker_wire omarchy::privilege_maintenance_wire
        omarchy::privilege_lifecycle_settlement_wire omarchy::privilege_closed_status_wire
        omarchy::privilege_admission_handoff_wire
        omarchy::privilege_lifecycle_records omarchy::privilege_authentication_settlement
        omarchy::privilege_interactive_command_wire omarchy::privilege_scope omarchy::privilege_status_runtime
        omarchy::privilege_status_wire omarchy::privilege_requester_origin_proof
        omarchy::privilege_requester_proof_wire omarchy::privilege_requester_status_proof
        omarchy::privilege_requester_status_proof_wire omarchy::privilege_status_helper_crypto
        omarchy::privilege_target_controller omarchy::privilege_target_authentication_turn_wire
        omarchy::privilege_target_exchange_wire omarchy::privilege_inbox_freshness_wire
        omarchy::privilege_target_seat_state omarchy::privilege_seat_observation_verifier
        omarchy::privilege_seat_runtime_sources
    )
    target_include_directories(omarchy_privilege_broker_server_test_harness PUBLIC
        "${CMAKE_CURRENT_SOURCE_DIR}"
    )
    target_compile_features(omarchy_privilege_broker_server_test_harness PUBLIC cxx_std_23)
    set_target_properties(omarchy_privilege_broker_server_test_harness PROPERTIES
        CXX_EXTENSIONS OFF
    )
endif()

add_library(omarchy_privilege_seat_service_configuration
    "${CMAKE_CURRENT_SOURCE_DIR}/seat_service_configuration.cpp"
)
add_library(omarchy::privilege_seat_service_configuration ALIAS
    omarchy_privilege_seat_service_configuration)
target_link_libraries(omarchy_privilege_seat_service_configuration PUBLIC omarchy::privilege_types)
target_include_directories(omarchy_privilege_seat_service_configuration PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_seat_service_configuration PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_seat_service_configuration PROPERTIES CXX_EXTENSIONS OFF)

add_library(omarchy_privilege_seat_key_binding
    "${CMAKE_CURRENT_SOURCE_DIR}/seat_key_binding.cpp"
)
add_library(omarchy::privilege_seat_key_binding ALIAS omarchy_privilege_seat_key_binding)
target_link_libraries(omarchy_privilege_seat_key_binding PUBLIC omarchy::privilege_types)
target_include_directories(omarchy_privilege_seat_key_binding PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_seat_key_binding PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_seat_key_binding PROPERTIES CXX_EXTENSIONS OFF)

#This binary is intentionally not installed or started by this CMake project.
add_executable(omarchy_privilege_broker_service "${CMAKE_CURRENT_SOURCE_DIR}/broker_main.cpp")
target_link_libraries(omarchy_privilege_broker_service PRIVATE omarchy::privilege_broker_server
    omarchy::privilege_policy)
set_target_properties(omarchy_privilege_broker_service PROPERTIES CXX_EXTENSIONS OFF)

#This offline checker shares the broker's exact root-policy parser. Packaging installs it only
#after the candidate inventory has pinned its bytes.
add_library(omarchy_privilege_policy_check_core
    "${CMAKE_CURRENT_SOURCE_DIR}/policy_check_main.cpp"
)
target_link_libraries(omarchy_privilege_policy_check_core PUBLIC omarchy::privilege_broker)
target_include_directories(omarchy_privilege_policy_check_core PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_policy_check_core PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_policy_check_core PROPERTIES CXX_EXTENSIONS OFF)

add_executable(omarchy_privilege_policy_check "${CMAKE_CURRENT_SOURCE_DIR}/policy_check_entry.cpp")
target_link_libraries(omarchy_privilege_policy_check PRIVATE omarchy_privilege_policy_check_core)
set_target_properties(omarchy_privilege_policy_check PROPERTIES
    CXX_EXTENSIONS OFF
    OUTPUT_NAME "privilege-policy-check"
)

#Packaging and activation are deliberate administrator steps outside this CMake project.
add_executable(omarchy_privilege_profile_preparer
    "${CMAKE_CURRENT_SOURCE_DIR}/profile_preparer_main.cpp"
)
target_link_libraries(omarchy_privilege_profile_preparer PRIVATE
    omarchy::privilege_profile_preparer omarchy::privilege_lifecycle_cold_runtime
    omarchy::privilege_upgrade_guard)
set_target_properties(omarchy_privilege_profile_preparer PROPERTIES
    CXX_EXTENSIONS OFF
    OUTPUT_NAME "policy-image-preparer"
)

#Reads sysfs only; it never opens a hidraw device node.
add_library(omarchy_privilege_seat_fido_census seat_fido_census.cpp)
add_library(omarchy::privilege_seat_fido_census ALIAS omarchy_privilege_seat_fido_census)
target_link_libraries(omarchy_privilege_seat_fido_census PUBLIC omarchy::privilege_types)
target_include_directories(omarchy_privilege_seat_fido_census PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_seat_fido_census PUBLIC cxx_std_23)
target_compile_options(omarchy_privilege_seat_fido_census PRIVATE
    -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion -Wshadow -Wold-style-cast
    -Wnon-virtual-dtor -Woverloaded-virtual -Wnull-dereference -Wdouble-promotion
    -Wformat=2 -Wcast-align -Wimplicit-fallthrough)
set_target_properties(omarchy_privilege_seat_fido_census PROPERTIES CXX_EXTENSIONS OFF)

#This binary is intentionally not installed or started by this CMake project.
add_library(omarchy_privilege_seat_hardware_signer seat_hardware_signer.cpp)
target_link_libraries(omarchy_privilege_seat_hardware_signer PUBLIC
    omarchy::privilege_root_seat_admission_controller omarchy::privilege_seat_key_binding
    omarchy::privilege_seat_fido_census)
target_compile_options(omarchy_privilege_seat_hardware_signer PRIVATE
    -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion -Wshadow -Wold-style-cast
    -Wnon-virtual-dtor -Woverloaded-virtual -Wnull-dereference -Wdouble-promotion
    -Wformat=2 -Wcast-align -Wimplicit-fallthrough)
set_target_properties(omarchy_privilege_seat_hardware_signer PROPERTIES CXX_EXTENSIONS OFF)

target_link_libraries(omarchy_privilege_seat_admission_socket PUBLIC
    omarchy_privilege_seat_hardware_signer)

add_executable(omarchy_privilege_seat_service "${CMAKE_CURRENT_SOURCE_DIR}/seat_service_main.cpp")
target_link_libraries(omarchy_privilege_seat_service PRIVATE
    omarchy::privilege_root_seat_admission_controller
    omarchy::privilege_root_seat_signing_controller
    omarchy::privilege_seat_admission_socket
    omarchy::privilege_seat_signing_socket
    omarchy::privilege_seat_inbox_signing_socket
    omarchy::privilege_seat_context_socket omarchy::privilege_seat_service_configuration
    omarchy::privilege_seat_key_binding omarchy_privilege_seat_hardware_signer)
set_target_properties(omarchy_privilege_seat_service PROPERTIES CXX_EXTENSIONS OFF)

add_library(omarchy_privilege_broker_executor "${CMAKE_CURRENT_SOURCE_DIR}/broker_executor.cpp")
add_library(omarchy::privilege_broker_executor ALIAS omarchy_privilege_broker_executor)
target_link_libraries(omarchy_privilege_broker_executor PUBLIC omarchy::privilege_types
    omarchy::privilege_outcomes)
target_include_directories(omarchy_privilege_broker_executor PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_broker_executor PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_broker_executor PROPERTIES CXX_EXTENSIONS OFF)

add_library(omarchy_privilege_interactive_launch_wire
    "${CMAKE_CURRENT_SOURCE_DIR}/interactive_launch_wire.cpp"
)
add_library(omarchy::privilege_interactive_launch_wire ALIAS
    omarchy_privilege_interactive_launch_wire)
target_link_libraries(omarchy_privilege_interactive_launch_wire PUBLIC omarchy::privilege_types)
target_include_directories(omarchy_privilege_interactive_launch_wire PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_interactive_launch_wire PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_interactive_launch_wire PROPERTIES CXX_EXTENSIONS OFF)

add_library(omarchy_privilege_interactive_exit "${CMAKE_CURRENT_SOURCE_DIR}/interactive_exit.cpp")
add_library(omarchy::privilege_interactive_exit ALIAS omarchy_privilege_interactive_exit)
target_link_libraries(omarchy_privilege_interactive_exit PUBLIC
    omarchy::privilege_interactive_launch_wire)
target_include_directories(omarchy_privilege_interactive_exit PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_interactive_exit PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_interactive_exit PROPERTIES CXX_EXTENSIONS OFF)
target_link_libraries(omarchy_privilege_broker PUBLIC omarchy::privilege_interactive_exit)

add_library(omarchy_privilege_seat_inbox_controller
    "${CMAKE_CURRENT_SOURCE_DIR}/seat_inbox_controller.cpp"
)
add_library(omarchy::privilege_seat_inbox_controller ALIAS omarchy_privilege_seat_inbox_controller)
target_link_libraries(omarchy_privilege_seat_inbox_controller PUBLIC omarchy::privilege_types)
target_include_directories(omarchy_privilege_seat_inbox_controller PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_seat_inbox_controller PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_seat_inbox_controller PROPERTIES CXX_EXTENSIONS OFF)

add_library(omarchy_privilege_seat_inbox_issuer
    "${CMAKE_CURRENT_SOURCE_DIR}/seat_inbox_issuer.cpp"
)
add_library(omarchy::privilege_seat_inbox_issuer ALIAS omarchy_privilege_seat_inbox_issuer)
target_link_libraries(omarchy_privilege_seat_inbox_issuer PUBLIC
    omarchy::privilege_seat_inbox_controller omarchy::privilege_interactive_command_wire
    omarchy::privilege_seat_inbox_supervisor)
target_include_directories(omarchy_privilege_seat_inbox_issuer PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_seat_inbox_issuer PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_seat_inbox_issuer PROPERTIES CXX_EXTENSIONS OFF)

add_library(omarchy_privilege_seat_inbox_signing_wire
    "${CMAKE_CURRENT_SOURCE_DIR}/seat_inbox_signing_wire.cpp"
)
add_library(omarchy::privilege_seat_inbox_signing_wire ALIAS
    omarchy_privilege_seat_inbox_signing_wire)
target_link_libraries(omarchy_privilege_seat_inbox_signing_wire PUBLIC
    omarchy::privilege_seat_inbox_issuer)
target_include_directories(omarchy_privilege_seat_inbox_signing_wire PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_seat_inbox_signing_wire PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_seat_inbox_signing_wire PROPERTIES CXX_EXTENSIONS OFF)

add_library(omarchy_privilege_seat_inbox_signing_socket
    "${CMAKE_CURRENT_SOURCE_DIR}/seat_inbox_signing_socket.cpp"
)
add_library(omarchy::privilege_seat_inbox_signing_socket ALIAS
    omarchy_privilege_seat_inbox_signing_socket)
target_link_libraries(omarchy_privilege_seat_inbox_signing_socket PUBLIC
    omarchy::privilege_seat_inbox_signing_wire)
target_include_directories(omarchy_privilege_seat_inbox_signing_socket PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_seat_inbox_signing_socket PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_seat_inbox_signing_socket PROPERTIES CXX_EXTENSIONS OFF)

add_library(omarchy_privilege_seat_inbox_management_wire
    "${CMAKE_CURRENT_SOURCE_DIR}/seat_inbox_management_wire.cpp"
)
add_library(omarchy::privilege_seat_inbox_management_wire ALIAS
    omarchy_privilege_seat_inbox_management_wire)
target_link_libraries(omarchy_privilege_seat_inbox_management_wire PUBLIC omarchy::privilege_types)
target_include_directories(omarchy_privilege_seat_inbox_management_wire PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_seat_inbox_management_wire PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_seat_inbox_management_wire PROPERTIES CXX_EXTENSIONS OFF)

add_library(omarchy_privilege_seat_inbox_master_verifier
    "${CMAKE_CURRENT_SOURCE_DIR}/seat_inbox_master_verifier.cpp"
)
add_library(omarchy::privilege_seat_inbox_master_verifier ALIAS
    omarchy_privilege_seat_inbox_master_verifier)
target_link_libraries(omarchy_privilege_seat_inbox_master_verifier PUBLIC
    omarchy::privilege_seat_inbox_supervisor)
target_include_directories(omarchy_privilege_seat_inbox_master_verifier PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_seat_inbox_master_verifier PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_seat_inbox_master_verifier PROPERTIES CXX_EXTENSIONS OFF)

add_library(omarchy_privilege_seat_inbox_master_backend
    "${CMAKE_CURRENT_SOURCE_DIR}/seat_inbox_master_backend.cpp"
)
add_library(omarchy::privilege_seat_inbox_master_backend ALIAS
    omarchy_privilege_seat_inbox_master_backend)
target_link_libraries(omarchy_privilege_seat_inbox_master_backend PUBLIC
    omarchy::privilege_seat_inbox_master_verifier)
target_include_directories(omarchy_privilege_seat_inbox_master_backend PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_seat_inbox_master_backend PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_seat_inbox_master_backend PROPERTIES CXX_EXTENSIONS OFF)

add_library(omarchy_privilege_seat_inbox_supervisor
    "${CMAKE_CURRENT_SOURCE_DIR}/seat_inbox_supervisor.cpp"
)
add_library(omarchy::privilege_seat_inbox_supervisor ALIAS omarchy_privilege_seat_inbox_supervisor)
target_link_libraries(omarchy_privilege_seat_inbox_supervisor PUBLIC
    omarchy::privilege_broker omarchy::privilege_seat_inbox_management_wire)
target_include_directories(omarchy_privilege_seat_inbox_supervisor PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_seat_inbox_supervisor PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_seat_inbox_supervisor PROPERTIES CXX_EXTENSIONS OFF)

add_library(omarchy_privilege_seat_inbox_management_socket
    "${CMAKE_CURRENT_SOURCE_DIR}/seat_inbox_management_socket.cpp"
)
add_library(omarchy::privilege_seat_inbox_management_socket ALIAS
    omarchy_privilege_seat_inbox_management_socket)
target_link_libraries(omarchy_privilege_seat_inbox_management_socket PUBLIC
    omarchy::privilege_seat_inbox_management_wire omarchy::privilege_seat_inbox_supervisor)
target_include_directories(omarchy_privilege_seat_inbox_management_socket PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_seat_inbox_management_socket PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_seat_inbox_management_socket PROPERTIES CXX_EXTENSIONS OFF)

add_library(omarchy_privilege_seat_controller_role
    "${CMAKE_CURRENT_SOURCE_DIR}/seat_controller_role.cpp"
)
add_library(omarchy::privilege_seat_controller_role ALIAS omarchy_privilege_seat_controller_role)
target_link_libraries(omarchy_privilege_seat_controller_role PUBLIC omarchy::privilege_types)
target_include_directories(omarchy_privilege_seat_controller_role PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_seat_controller_role PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_seat_controller_role PROPERTIES CXX_EXTENSIONS OFF)

set(seat_controller_role_source_dir "${CMAKE_CURRENT_SOURCE_DIR}")
configure_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/seat_controller_role_false_gate.cpp.in"
    "${CMAKE_CURRENT_BINARY_DIR}/seat_controller_role_false_gate.cpp"
    @ONLY
)
try_compile(OMARCHY_SEAT_CONTROLLER_ROLE_FALSE_GATE_REJECTED
    "${CMAKE_CURRENT_BINARY_DIR}/seat-controller-role-false-gate"
    SOURCES
        "${CMAKE_CURRENT_BINARY_DIR}/seat_controller_role_false_gate.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/seat_controller_role.cpp"
    CMAKE_FLAGS
        "-DCMAKE_CXX_STANDARD=23"
        "-DCMAKE_CXX_STANDARD_REQUIRED=ON"
        "-DCMAKE_CXX_EXTENSIONS=OFF"
)
if(OMARCHY_SEAT_CONTROLLER_ROLE_FALSE_GATE_REJECTED)
    message(FATAL_ERROR "seat controller role must not be constructible from a caller-defined gate")
endif()

file(READ "${CMAKE_CURRENT_SOURCE_DIR}/../protocol-v2.json" seat_controller_role_protocol_json)
foreach(vector_name requester_proof target_output_attach requester_output_attach)
    string(JSON src_${vector_name}_hex GET "${seat_controller_role_protocol_json}"
           seat_controller_role_record vectors ${vector_name})
endforeach()
string(JSON negative_vector_count LENGTH "${seat_controller_role_protocol_json}"
       seat_controller_role_record negative_vectors)
set(negative_vector_definitions "")
math(EXPR negative_vector_last "${negative_vector_count} - 1")
foreach(negative_vector_index RANGE ${negative_vector_last})
    foreach(negative_vector_field name source operation offset value_hex)
        string(JSON negative_vector_${negative_vector_field} GET
               "${seat_controller_role_protocol_json}" seat_controller_role_record negative_vectors
               ${negative_vector_index} ${negative_vector_field})
    endforeach()
    string(APPEND negative_vector_definitions
        "    NegativeVector{\"${negative_vector_name}\", \"${negative_vector_source}\", \"${negative_vector_operation}\", ${negative_vector_offset}U, \"${negative_vector_value_hex}\"},\n")
endforeach()
configure_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/seat_controller_role_vectors.hpp.in"
    "${CMAKE_CURRENT_BINARY_DIR}/seat_controller_role_vectors.hpp"
)

add_library(omarchy_privilege_interactive_command_wire
    "${CMAKE_CURRENT_SOURCE_DIR}/interactive_command_wire.cpp"
)
add_library(omarchy::privilege_interactive_command_wire ALIAS omarchy_privilege_interactive_command_wire)
target_link_libraries(omarchy_privilege_interactive_command_wire PUBLIC
    omarchy::privilege_protocol
    omarchy::privilege_requester_origin_proof
    omarchy::privilege_seat_inbox_controller
    omarchy::privilege_target_exchange_wire)
target_include_directories(omarchy_privilege_interactive_command_wire PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_interactive_command_wire PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_interactive_command_wire PROPERTIES CXX_EXTENSIONS OFF)

add_library(omarchy_privilege_inbox_freshness_wire
    "${CMAKE_CURRENT_SOURCE_DIR}/inbox_freshness_wire.cpp"
)
add_library(omarchy::privilege_inbox_freshness_wire ALIAS omarchy_privilege_inbox_freshness_wire)
target_link_libraries(omarchy_privilege_inbox_freshness_wire PUBLIC
    omarchy::privilege_target_exchange_wire)
target_include_directories(omarchy_privilege_inbox_freshness_wire PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_inbox_freshness_wire PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_inbox_freshness_wire PROPERTIES CXX_EXTENSIONS OFF)

add_library(omarchy_privilege_queued_command
    "${CMAKE_CURRENT_SOURCE_DIR}/queued_command.cpp"
)
add_library(omarchy::privilege_queued_command ALIAS omarchy_privilege_queued_command)
target_link_libraries(omarchy_privilege_queued_command PUBLIC omarchy::privilege_scope)
target_include_directories(omarchy_privilege_queued_command PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_queued_command PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_queued_command PROPERTIES CXX_EXTENSIONS OFF)
target_link_libraries(omarchy_privilege_broker PUBLIC omarchy::privilege_queued_command)

add_executable(privilege_types_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/types_test.cpp"
)
target_link_libraries(privilege_types_test PRIVATE omarchy::privilege_types)
set_target_properties(privilege_types_test PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_policy_image_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/policy_image_test.cpp"
)
if(BUILD_TESTING)
    target_link_libraries(privilege_policy_image_test PRIVATE
        omarchy_privilege_policy_image_test_harness
    )
else()
    target_link_libraries(privilege_policy_image_test PRIVATE omarchy::privilege_policy)
endif()
set_target_properties(privilege_policy_image_test PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_authority_instance_version_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/authority_instance_version_test.cpp"
)
if(BUILD_TESTING)
    target_link_libraries(privilege_authority_instance_version_test PRIVATE
        omarchy_privilege_policy_image_test_harness
    )
else()
    target_link_libraries(privilege_authority_instance_version_test PRIVATE omarchy::privilege_policy)
endif()
set_target_properties(privilege_authority_instance_version_test PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_profile_preparer_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/profile_preparer_test.cpp"
)
target_link_libraries(privilege_profile_preparer_test PRIVATE omarchy::privilege_profile_preparer)
set_target_properties(privilege_profile_preparer_test PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_policy_suite
    "${CMAKE_CURRENT_SOURCE_DIR}/../lab/policy_suite.cpp"
)
target_link_libraries(privilege_policy_suite PRIVATE omarchy::privilege_policy)
set_target_properties(privilege_policy_suite PROPERTIES CXX_EXTENSIONS OFF)

find_package(PkgConfig REQUIRED)
find_package(OpenSSL REQUIRED COMPONENTS Crypto)
target_link_libraries(omarchy_privilege_protocol PRIVATE OpenSSL::Crypto)
target_link_libraries(omarchy_privilege_status_protocol PRIVATE OpenSSL::Crypto)
target_link_libraries(omarchy_privilege_popup_admission PRIVATE OpenSSL::Crypto)
pkg_check_modules(SYSTEMD REQUIRED IMPORTED_TARGET libsystemd)

add_library(omarchy_privilege_offline_scope_admission
    "${CMAKE_CURRENT_SOURCE_DIR}/offline_scope_admission.cpp")
add_library(omarchy::privilege_offline_scope_admission ALIAS
    omarchy_privilege_offline_scope_admission)
target_link_libraries(omarchy_privilege_offline_scope_admission PUBLIC
    omarchy::privilege_scope omarchy::privilege_types)
target_include_directories(omarchy_privilege_offline_scope_admission PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_offline_scope_admission PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_offline_scope_admission PROPERTIES CXX_EXTENSIONS OFF)

add_library(omarchy_privilege_recovery_admission
    "${CMAKE_CURRENT_SOURCE_DIR}/recovery_admission.cpp")
add_library(omarchy::privilege_recovery_admission ALIAS omarchy_privilege_recovery_admission)
target_link_libraries(omarchy_privilege_recovery_admission PUBLIC
    omarchy::privilege_offline_scope_admission PRIVATE PkgConfig::SYSTEMD)
target_include_directories(omarchy_privilege_recovery_admission PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_recovery_admission PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_recovery_admission PROPERTIES CXX_EXTENSIONS OFF)

add_executable(omarchy_privilege_recovery_service
    "${CMAKE_CURRENT_SOURCE_DIR}/recovery_service_main.cpp")
target_link_libraries(omarchy_privilege_recovery_service PRIVATE
    omarchy::privilege_recovery_admission PkgConfig::SYSTEMD)
set_target_properties(omarchy_privilege_recovery_service PROPERTIES
    CXX_EXTENSIONS OFF OUTPUT_NAME "privilege-recovery-service")

add_executable(omarchy_privilege_recovery_client
    "${CMAKE_CURRENT_SOURCE_DIR}/recovery_client_main.cpp")
target_link_libraries(omarchy_privilege_recovery_client PRIVATE omarchy::privilege_recovery_admission)
set_target_properties(omarchy_privilege_recovery_client PROPERTIES
    CXX_EXTENSIONS OFF OUTPUT_NAME "privilege-recover")

#This uninstalled library exposes only recovery fixture paths and captured - peer probes.
add_library(omarchy_privilege_recovery_test_harness
    "${CMAKE_CURRENT_SOURCE_DIR}/scope.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/offline_scope_admission.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/recovery_admission.cpp")
target_compile_definitions(omarchy_privilege_recovery_test_harness PUBLIC
    OMARCHY_PRIVILEGE_RECOVERY_TEST_ACCESS=1)
target_link_libraries(omarchy_privilege_recovery_test_harness PUBLIC
    omarchy::privilege_types PRIVATE PkgConfig::SYSTEMD)
target_include_directories(omarchy_privilege_recovery_test_harness PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_recovery_test_harness PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_recovery_test_harness PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_recovery_admission_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/recovery_admission_test.cpp")
target_link_libraries(privilege_recovery_admission_test PRIVATE
    omarchy_privilege_recovery_test_harness)
set_target_properties(privilege_recovery_admission_test PROPERTIES CXX_EXTENSIONS OFF)

#This target exists only for the disposable - guest cgroup - v2 proof.It uses the recovery
#implementation through the existing test - access harness and is not installed by the service.
add_executable(privilege_recovery_scope_suite
    "${CMAKE_CURRENT_SOURCE_DIR}/../lab/recovery_scope_suite.cpp")
target_link_libraries(privilege_recovery_scope_suite PRIVATE omarchy_privilege_recovery_test_harness)
target_compile_definitions(privilege_recovery_scope_suite PRIVATE
    OMARCHY_PRIVILEGE_RECOVERY_TEST_ACCESS=1)
set_target_properties(privilege_recovery_scope_suite PROPERTIES CXX_EXTENSIONS OFF)
add_library(omarchy_privilege_seat_lock_source
    "${CMAKE_CURRENT_SOURCE_DIR}/seat_lock_source.cpp"
)
add_library(omarchy::privilege_seat_lock_source ALIAS omarchy_privilege_seat_lock_source)
target_link_libraries(omarchy_privilege_seat_lock_source PUBLIC
    omarchy::privilege_seat_observation_signer omarchy::privilege_seat_popup_service)
target_link_libraries(omarchy_privilege_seat_lock_source PRIVATE PkgConfig::SYSTEMD)
target_include_directories(omarchy_privilege_seat_lock_source PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_seat_lock_source PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_seat_lock_source PROPERTIES CXX_EXTENSIONS OFF)

add_library(omarchy_privilege_root_seat_signing_controller
    "${CMAKE_CURRENT_SOURCE_DIR}/root_seat_signing_controller.cpp"
)
add_library(omarchy::privilege_root_seat_signing_controller ALIAS
    omarchy_privilege_root_seat_signing_controller)
target_link_libraries(omarchy_privilege_root_seat_signing_controller PUBLIC
    omarchy::privilege_seat_signing_wire omarchy::privilege_seat_service_configuration
    omarchy::privilege_seat_observation_issuer omarchy::privilege_seat_challenge_verifier
    omarchy::privilege_seat_lock_source omarchy::privilege_seat_runtime_sources
    omarchy::privilege_protocol omarchy::privilege_policy omarchy::privilege_seat_activation_gate)
target_include_directories(omarchy_privilege_root_seat_signing_controller PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_root_seat_signing_controller PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_root_seat_signing_controller PROPERTIES CXX_EXTENSIONS OFF)

add_library(omarchy_privilege_approval_verification
    "${CMAKE_CURRENT_SOURCE_DIR}/approval_verification.cpp"
)
add_library(omarchy::privilege_approval_verification ALIAS omarchy_privilege_approval_verification)
target_include_directories(omarchy_privilege_approval_verification PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_approval_verification PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_approval_verification PROPERTIES CXX_EXTENSIONS OFF)
target_link_libraries(omarchy_privilege_broker PUBLIC omarchy::privilege_approval_verification)
target_link_libraries(omarchy_privilege_broker_server PUBLIC
    omarchy::privilege_approval_verification)
if(BUILD_TESTING)
    target_link_libraries(omarchy_privilege_broker_server_test_harness PUBLIC
        omarchy::privilege_approval_verification)
endif()

add_executable(privilege_approval_verification_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/approval_verification_test.cpp"
)
target_link_libraries(privilege_approval_verification_test PRIVATE
    omarchy::privilege_approval_verification)
set_target_properties(privilege_approval_verification_test PROPERTIES CXX_EXTENSIONS OFF)

add_library(omarchy_privilege_launcher
    "${CMAKE_CURRENT_SOURCE_DIR}/launcher.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/offline_verifier.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/polkit_agent.cpp"
)
add_library(omarchy::privilege_launcher ALIAS omarchy_privilege_launcher)
target_link_libraries(omarchy_privilege_launcher PUBLIC omarchy::privilege_types
    omarchy::privilege_policy omarchy::privilege_protocol omarchy::privilege_outcomes
    omarchy::privilege_scope omarchy::privilege_approval_verification)
target_link_libraries(omarchy_privilege_launcher PRIVATE PkgConfig::SYSTEMD OpenSSL::Crypto)
target_include_directories(omarchy_privilege_launcher PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_launcher PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_launcher PROPERTIES CXX_EXTENSIONS OFF)
target_link_libraries(omarchy_privilege_launcher PUBLIC omarchy::privilege_queued_command)

if(BUILD_TESTING)
#This separate, uninstalled target exercises only the launcher - owned ordering around a
#disposable authentication - settlement ledger.It cannot construct a production capability.
    add_library(omarchy_privilege_launcher_authentication_settlement_test_harness
        "${CMAKE_CURRENT_SOURCE_DIR}/launcher.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/offline_verifier.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/polkit_agent.cpp"
    )
    target_compile_definitions(omarchy_privilege_launcher_authentication_settlement_test_harness
        PRIVATE OMARCHY_PRIVILEGE_LAUNCHER_AUTHENTICATION_SETTLEMENT_TEST_HARNESS=1
        OMARCHY_PRIVILEGE_AUTHENTICATION_SETTLEMENT_TEST_HARNESS=1
    )
    target_link_libraries(omarchy_privilege_launcher_authentication_settlement_test_harness
        PUBLIC omarchy::privilege_types omarchy::privilege_policy omarchy::privilege_protocol
        omarchy::privilege_outcomes omarchy::privilege_scope omarchy::privilege_queued_command
        omarchy::privilege_approval_verification
        omarchy_privilege_authentication_settlement_test_harness
        PRIVATE PkgConfig::SYSTEMD OpenSSL::Crypto
    )
    target_include_directories(omarchy_privilege_launcher_authentication_settlement_test_harness
        PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}"
    )
    target_compile_features(omarchy_privilege_launcher_authentication_settlement_test_harness
        PUBLIC cxx_std_23
    )
    set_target_properties(omarchy_privilege_launcher_authentication_settlement_test_harness
        PROPERTIES CXX_EXTENSIONS OFF
    )
endif()

add_library(omarchy_privilege_invocation_inspect_core
    "${CMAKE_CURRENT_SOURCE_DIR}/invocation_inspect.cpp"
)
add_library(omarchy::privilege_invocation_inspect ALIAS omarchy_privilege_invocation_inspect_core)
target_link_libraries(omarchy_privilege_invocation_inspect_core PUBLIC omarchy::privilege_launcher)
target_include_directories(omarchy_privilege_invocation_inspect_core PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_invocation_inspect_core PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_invocation_inspect_core PROPERTIES CXX_EXTENSIONS OFF)

add_executable(omarchy_privilege_invocation_inspect
    "${CMAKE_CURRENT_SOURCE_DIR}/invocation_inspect_main.cpp"
)
target_link_libraries(omarchy_privilege_invocation_inspect PRIVATE
    omarchy::privilege_invocation_inspect)
set_target_properties(omarchy_privilege_invocation_inspect PROPERTIES
    CXX_EXTENSIONS OFF
    OUTPUT_NAME "privilege-invocation-inspect"
)

add_library(omarchy_privilege_target_controller
    "${CMAKE_CURRENT_SOURCE_DIR}/target_controller.cpp"
)
add_library(omarchy::privilege_target_controller ALIAS omarchy_privilege_target_controller)
target_link_libraries(omarchy_privilege_target_controller PUBLIC omarchy::privilege_launcher
    omarchy::privilege_broker)
target_include_directories(omarchy_privilege_target_controller PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_target_controller PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_target_controller PROPERTIES CXX_EXTENSIONS OFF)

add_library(omarchy_privilege_target_seat_state
    "${CMAKE_CURRENT_SOURCE_DIR}/target_seat_state.cpp"
)
add_library(omarchy::privilege_target_seat_state ALIAS omarchy_privilege_target_seat_state)
target_link_libraries(omarchy_privilege_target_seat_state PUBLIC
    omarchy::privilege_broker omarchy::privilege_launcher omarchy::privilege_target_controller
    omarchy::privilege_seat_boot_proof
    omarchy::privilege_seat_observation omarchy::privilege_seat_challenge_verifier
    omarchy::privilege_protocol)
target_include_directories(omarchy_privilege_target_seat_state PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_target_seat_state PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_target_seat_state PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_pending_auth_agent "${CMAKE_CURRENT_SOURCE_DIR}/../lab/pending_auth_agent.cpp")
target_link_libraries(privilege_pending_auth_agent PRIVATE omarchy::privilege_types PkgConfig::SYSTEMD)
set_target_properties(privilege_pending_auth_agent PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_protocol_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/protocol_test.cpp"
)
target_link_libraries(privilege_protocol_test PRIVATE omarchy::privilege_protocol)
set_target_properties(privilege_protocol_test PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_invocation_inspect_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/invocation_inspect_test.cpp"
)
target_link_libraries(privilege_invocation_inspect_test PRIVATE omarchy::privilege_invocation_inspect)
set_target_properties(privilege_invocation_inspect_test PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_status_protocol_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/status_protocol_test.cpp"
)
target_link_libraries(privilege_status_protocol_test PRIVATE omarchy::privilege_status_protocol)
set_target_properties(privilege_status_protocol_test PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_status_wire_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/status_wire_test.cpp"
)
target_link_libraries(privilege_status_wire_test PRIVATE omarchy::privilege_status_wire)
set_target_properties(privilege_status_wire_test PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_status_session_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/status_session_test.cpp"
)
target_link_libraries(privilege_status_session_test PRIVATE omarchy::privilege_status_session
    OpenSSL::Crypto)
set_target_properties(privilege_status_session_test PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_outcomes_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/outcomes_test.cpp"
)
target_link_libraries(privilege_outcomes_test PRIVATE omarchy::privilege_outcomes)
set_target_properties(privilege_outcomes_test PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_authentication_settlement_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/authentication_settlement_test.cpp"
)
target_link_libraries(privilege_authentication_settlement_test PRIVATE
    omarchy_privilege_authentication_settlement_test_harness)
set_target_properties(privilege_authentication_settlement_test PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_requester_submissions_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/requester_submissions_test.cpp"
)
target_link_libraries(privilege_requester_submissions_test PRIVATE omarchy::privilege_requester_submissions)
set_target_properties(privilege_requester_submissions_test PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_requester_status_proof_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/requester_status_proof_test.cpp"
)
target_link_libraries(privilege_requester_status_proof_test PRIVATE omarchy::privilege_requester_status_proof)
set_target_properties(privilege_requester_status_proof_test PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_requester_status_proof_wire_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/requester_status_proof_wire_test.cpp"
)
target_link_libraries(privilege_requester_status_proof_wire_test PRIVATE
    omarchy::privilege_requester_status_proof_wire)
set_target_properties(privilege_requester_status_proof_wire_test PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_requester_origin_proof_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/requester_origin_proof_test.cpp"
)
target_link_libraries(privilege_requester_origin_proof_test PRIVATE
    omarchy::privilege_requester_origin_proof
)
set_target_properties(privilege_requester_origin_proof_test PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_requester_proof_wire_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/requester_proof_wire_test.cpp"
)
target_link_libraries(privilege_requester_proof_wire_test PRIVATE
    omarchy::privilege_requester_proof_wire)
set_target_properties(privilege_requester_proof_wire_test PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_seat_observation_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/seat_observation_test.cpp"
)
target_link_libraries(privilege_seat_observation_test PRIVATE
    omarchy::privilege_seat_observation)
set_target_properties(privilege_seat_observation_test PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_seat_boot_proof_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/seat_boot_proof_test.cpp"
)
target_link_libraries(privilege_seat_boot_proof_test PRIVATE
    omarchy::privilege_seat_boot_proof)
set_target_properties(privilege_seat_boot_proof_test PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_seat_observation_wire_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/seat_observation_wire_test.cpp"
)
target_link_libraries(privilege_seat_observation_wire_test PRIVATE
    omarchy::privilege_seat_observation_wire)
set_target_properties(privilege_seat_observation_wire_test PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_seat_signing_wire_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/seat_signing_wire_test.cpp"
)
target_link_libraries(privilege_seat_signing_wire_test PRIVATE omarchy::privilege_seat_signing_wire)
set_target_properties(privilege_seat_signing_wire_test PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_root_seat_signing_controller_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/root_seat_signing_controller_test.cpp"
)
target_link_libraries(privilege_root_seat_signing_controller_test PRIVATE
    omarchy::privilege_root_seat_signing_controller)
set_target_properties(privilege_root_seat_signing_controller_test PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_seat_activation_gate_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/seat_activation_gate_test.cpp"
)
target_link_libraries(privilege_seat_activation_gate_test PRIVATE
    omarchy_privilege_seat_activation_gate_test_harness)
set_target_properties(privilege_seat_activation_gate_test PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_seat_observation_signer_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/seat_observation_signer_test.cpp"
)
target_link_libraries(privilege_seat_observation_signer_test PRIVATE
    omarchy::privilege_seat_observation_signer)
set_target_properties(privilege_seat_observation_signer_test PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_seat_observation_issuer_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/seat_observation_issuer_test.cpp"
)
target_link_libraries(privilege_seat_observation_issuer_test PRIVATE
    omarchy::privilege_seat_observation_issuer)
set_target_properties(privilege_seat_observation_issuer_test PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_seat_observation_verifier_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/seat_observation_verifier_test.cpp"
)
target_link_libraries(privilege_seat_observation_verifier_test PRIVATE
    omarchy_privilege_seat_observation_verifier_test_harness)
set_target_properties(privilege_seat_observation_verifier_test PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_seat_challenge_verifier_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/seat_challenge_verifier_test.cpp"
)
target_link_libraries(privilege_seat_challenge_verifier_test PRIVATE
    omarchy_privilege_seat_challenge_verifier_test_harness)
set_target_properties(privilege_seat_challenge_verifier_test PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_seat_lock_source_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/seat_lock_source_test.cpp"
)
target_link_libraries(privilege_seat_lock_source_test PRIVATE
    omarchy::privilege_seat_lock_source)
set_target_properties(privilege_seat_lock_source_test PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_seat_runtime_sources_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/seat_runtime_sources_test.cpp"
)
target_link_libraries(privilege_seat_runtime_sources_test PRIVATE omarchy::privilege_seat_runtime_sources)
set_target_properties(privilege_seat_runtime_sources_test PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_popup_admission_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/popup_admission_test.cpp"
)
target_link_libraries(privilege_popup_admission_test PRIVATE omarchy::privilege_popup_admission)
set_target_properties(privilege_popup_admission_test PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_seat_popup_service_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/seat_popup_service_test.cpp"
)
target_link_libraries(privilege_seat_popup_service_test PRIVATE omarchy::privilege_seat_popup_service)
set_target_properties(privilege_seat_popup_service_test PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_seat_admission_wire_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/seat_admission_wire_test.cpp"
)
target_link_libraries(privilege_seat_admission_wire_test PRIVATE
    omarchy::privilege_seat_admission_wire)
set_target_properties(privilege_seat_admission_wire_test PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_seat_popup_request_verifier_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/seat_popup_request_verifier_test.cpp"
)
target_link_libraries(privilege_seat_popup_request_verifier_test PRIVATE
    omarchy::privilege_seat_popup_request_verifier)
set_target_properties(privilege_seat_popup_request_verifier_test PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_seat_hardware_signer_test
    ../../tests/native/privilege/seat_hardware_signer_test.cpp)
target_link_libraries(privilege_seat_hardware_signer_test PRIVATE
    omarchy_privilege_seat_hardware_signer)
target_compile_options(privilege_seat_hardware_signer_test PRIVATE
    -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion -Wshadow -Wold-style-cast
    -Wnon-virtual-dtor -Woverloaded-virtual -Wnull-dereference -Wdouble-promotion
    -Wformat=2 -Wcast-align -Wimplicit-fallthrough)
set_target_properties(privilege_seat_hardware_signer_test PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_seat_fido_census_test
    ../../tests/native/privilege/seat_fido_census_test.cpp)
target_link_libraries(privilege_seat_fido_census_test PRIVATE omarchy::privilege_seat_fido_census)
target_compile_options(privilege_seat_fido_census_test PRIVATE
    -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion -Wshadow -Wold-style-cast
    -Wnon-virtual-dtor -Woverloaded-virtual -Wnull-dereference -Wdouble-promotion
    -Wformat=2 -Wcast-align -Wimplicit-fallthrough)
set_target_properties(privilege_seat_fido_census_test PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_root_seat_admission_controller_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/root_seat_admission_controller_test.cpp"
)
target_link_libraries(privilege_root_seat_admission_controller_test PRIVATE
    omarchy::privilege_root_seat_admission_controller omarchy_privilege_seat_hardware_signer)
set_target_properties(privilege_root_seat_admission_controller_test PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_seat_admission_socket_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/seat_admission_socket_test.cpp"
)
target_link_libraries(privilege_seat_admission_socket_test PRIVATE
    omarchy::privilege_seat_admission_socket)
set_target_properties(privilege_seat_admission_socket_test PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_seat_signing_socket_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/seat_signing_socket_test.cpp"
)
target_link_libraries(privilege_seat_signing_socket_test PRIVATE omarchy::privilege_seat_signing_socket)
set_target_properties(privilege_seat_signing_socket_test PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_popup_admission_issuer_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/popup_admission_issuer_test.cpp"
)
target_link_libraries(privilege_popup_admission_issuer_test PRIVATE
    omarchy_privilege_popup_admission_issuer_test_harness)
set_target_properties(privilege_popup_admission_issuer_test PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_root_popup_reply_endpoint_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/root_popup_reply_endpoint_test.cpp"
)
target_link_libraries(privilege_root_popup_reply_endpoint_test PRIVATE
    omarchy::privilege_root_popup_reply_endpoint)
set_target_properties(privilege_root_popup_reply_endpoint_test PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_seat_context_socket_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/seat_context_socket_test.cpp"
)
target_link_libraries(privilege_seat_context_socket_test PRIVATE omarchy::privilege_seat_context_socket)
set_target_properties(privilege_seat_context_socket_test PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_seat_service_configuration_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/seat_service_configuration_test.cpp"
)
target_link_libraries(privilege_seat_service_configuration_test PRIVATE
    omarchy::privilege_seat_service_configuration)
set_target_properties(privilege_seat_service_configuration_test PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_seat_key_binding_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/seat_key_binding_test.cpp"
)
target_link_libraries(privilege_seat_key_binding_test PRIVATE
    omarchy::privilege_seat_key_binding)
set_target_properties(privilege_seat_key_binding_test PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_target_exchange_wire_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/target_exchange_wire_test.cpp"
)
target_link_libraries(privilege_target_exchange_wire_test PRIVATE omarchy::privilege_target_exchange_wire
    omarchy::privilege_interactive_command_wire)
set_target_properties(privilege_target_exchange_wire_test PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_target_authentication_turn_wire_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/target_authentication_turn_wire_test.cpp"
)
target_link_libraries(privilege_target_authentication_turn_wire_test PRIVATE
    omarchy::privilege_target_authentication_turn_wire)
set_target_properties(privilege_target_authentication_turn_wire_test PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_status_owner_adapter_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/status_owner_adapter_test.cpp"
)
target_link_libraries(privilege_status_owner_adapter_test PRIVATE omarchy::privilege_status_owner_adapter)
set_target_properties(privilege_status_owner_adapter_test PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_status_helper_crypto_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/status_helper_crypto_test.cpp"
)
target_link_libraries(privilege_status_helper_crypto_test PRIVATE omarchy::privilege_status_helper_crypto)
set_target_properties(privilege_status_helper_crypto_test PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_status_runtime_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/status_runtime_test.cpp"
)
target_link_libraries(privilege_status_runtime_test PRIVATE omarchy::privilege_status_runtime)
set_target_properties(privilege_status_runtime_test PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_origin_preflight_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/origin_preflight_test.cpp"
)
target_link_libraries(privilege_origin_preflight_test PRIVATE omarchy::privilege_origin_preflight)
set_target_properties(privilege_origin_preflight_test PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_scope_suite "${CMAKE_CURRENT_SOURCE_DIR}/../lab/scope_suite.cpp")
target_link_libraries(privilege_scope_suite PRIVATE omarchy::privilege_scope)
set_target_properties(privilege_scope_suite PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_interactive_scope_suite
    "${CMAKE_CURRENT_SOURCE_DIR}/../lab/interactive_scope_suite.cpp"
)
target_link_libraries(privilege_interactive_scope_suite PRIVATE omarchy::privilege_broker_server)
set_target_properties(privilege_interactive_scope_suite PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_authority_suite "${CMAKE_CURRENT_SOURCE_DIR}/../lab/authority_suite.cpp")
target_link_libraries(privilege_authority_suite PRIVATE omarchy::privilege_broker_server
    omarchy::privilege_lifecycle_cold_runtime
    omarchy::privilege_requester_origin_proof omarchy::privilege_requester_status_proof
    omarchy::privilege_seat_challenge_verifier)
target_link_options(privilege_authority_suite PRIVATE "-Wl,--wrap=fsync")
set_target_properties(privilege_authority_suite PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_callback_suite "${CMAKE_CURRENT_SOURCE_DIR}/../lab/callback_suite.cpp")
target_link_libraries(privilege_callback_suite PRIVATE PkgConfig::SYSTEMD)
target_compile_features(privilege_callback_suite PRIVATE cxx_std_23)
set_target_properties(privilege_callback_suite PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_authority_marker_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/authority_marker_test.cpp"
)
add_dependencies(privilege_authority_marker_test privilege_authority_suite privilege_callback_suite)
target_compile_features(privilege_authority_marker_test PRIVATE cxx_std_23)
set_target_properties(privilege_authority_marker_test PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_scope_outcome_marker_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/scope_outcome_marker_test.cpp"
)
add_dependencies(privilege_scope_outcome_marker_test privilege_scope_suite privilege_outcomes_test)
target_compile_features(privilege_scope_outcome_marker_test PRIVATE cxx_std_23)
set_target_properties(privilege_scope_outcome_marker_test PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_scope_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/scope_test.cpp"
)
target_link_libraries(privilege_scope_test PRIVATE omarchy::privilege_scope)
set_target_properties(privilege_scope_test PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_launcher_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/launcher_test.cpp"
)
target_link_libraries(privilege_launcher_test PRIVATE omarchy::privilege_launcher)
set_target_properties(privilege_launcher_test PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_launcher_authentication_settlement_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/launcher_authentication_settlement_test.cpp"
)
target_compile_definitions(privilege_launcher_authentication_settlement_test PRIVATE
    OMARCHY_PRIVILEGE_LAUNCHER_AUTHENTICATION_SETTLEMENT_TEST_HARNESS=1
    OMARCHY_PRIVILEGE_AUTHENTICATION_SETTLEMENT_TEST_HARNESS=1
)
target_link_libraries(privilege_launcher_authentication_settlement_test PRIVATE
    omarchy_privilege_launcher_authentication_settlement_test_harness
    omarchy_privilege_authentication_settlement_test_harness
)
set_target_properties(privilege_launcher_authentication_settlement_test PROPERTIES
    CXX_EXTENSIONS OFF
)

add_executable(privilege_target_controller_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/target_controller_test.cpp"
)
target_link_libraries(privilege_target_controller_test PRIVATE omarchy::privilege_target_controller)
target_compile_definitions(privilege_target_controller_test PRIVATE
    OMARCHY_PRIVILEGE_TARGET_CONTROLLER_TEST_ACCESS=1)
set_target_properties(privilege_target_controller_test PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_target_seat_state_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/target_seat_state_test.cpp"
)
target_link_libraries(privilege_target_seat_state_test PRIVATE
    omarchy::privilege_target_seat_state)
set_target_properties(privilege_target_seat_state_test PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_polkit_agent_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/polkit_agent_test.cpp"
)
target_link_libraries(privilege_polkit_agent_test PRIVATE omarchy::privilege_launcher)
set_target_properties(privilege_polkit_agent_test PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_broker_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/broker_test.cpp"
)
target_link_libraries(privilege_broker_test PRIVATE omarchy::privilege_broker
                                                     omarchy::privilege_requester_origin_proof)
target_link_options(privilege_broker_test PRIVATE "-Wl,--wrap=syscall")
set_target_properties(privilege_broker_test PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_policy_check_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/policy_check_test.cpp"
)
target_link_libraries(privilege_policy_check_test PRIVATE omarchy_privilege_policy_check_core)
set_target_properties(privilege_policy_check_test PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_broker_wire_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/broker_wire_test.cpp"
)
target_link_libraries(privilege_broker_wire_test PRIVATE omarchy::privilege_broker_wire)
set_target_properties(privilege_broker_wire_test PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_maintenance_wire_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/maintenance_wire_test.cpp"
)
target_link_libraries(privilege_maintenance_wire_test PRIVATE omarchy::privilege_maintenance_wire)
set_target_properties(privilege_maintenance_wire_test PROPERTIES CXX_EXTENSIONS OFF)


add_executable(privilege_closed_status_wire_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/closed_status_wire_test.cpp"
)
target_link_libraries(privilege_closed_status_wire_test PRIVATE omarchy::privilege_closed_status_wire)
set_target_properties(privilege_closed_status_wire_test PROPERTIES CXX_EXTENSIONS OFF)

if(BUILD_TESTING)
    add_executable(privilege_closed_status_client_test
        "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/closed_status_client_test.cpp"
    )
    target_link_libraries(privilege_closed_status_client_test PRIVATE
        omarchy_privilege_lifecycle_records_test_harness)
    set_target_properties(privilege_closed_status_client_test PROPERTIES CXX_EXTENSIONS OFF)
endif()

add_executable(privilege_lifecycle_records_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/lifecycle_records_test.cpp"
)
target_link_libraries(privilege_lifecycle_records_test PRIVATE
    omarchy_privilege_lifecycle_records_test_harness)
set_target_properties(privilege_lifecycle_records_test PROPERTIES CXX_EXTENSIONS OFF)

if(BUILD_TESTING)
    add_executable(privilege_lifecycle_lock_test
        "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/lifecycle_lock_test.cpp"
    )
    target_link_libraries(privilege_lifecycle_lock_test PRIVATE
        omarchy_privilege_lifecycle_lock_test_harness)
    set_target_properties(privilege_lifecycle_lock_test PROPERTIES CXX_EXTENSIONS OFF)
endif()

add_executable(privilege_activation_transaction_begin_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/activation_transaction_begin_test.cpp"
)
target_link_libraries(privilege_activation_transaction_begin_test PRIVATE
    omarchy_privilege_lifecycle_records_test_harness)
set_target_properties(privilege_activation_transaction_begin_test PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_admission_handoff_wire_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/admission_handoff_wire_test.cpp"
)
target_link_libraries(privilege_admission_handoff_wire_test PRIVATE
    omarchy::privilege_admission_handoff_wire)
set_target_properties(privilege_admission_handoff_wire_test PROPERTIES CXX_EXTENSIONS OFF)

if(BUILD_TESTING)
    add_executable(privilege_admission_handoff_client_test
        "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/admission_handoff_client_test.cpp"
    )
    target_link_libraries(privilege_admission_handoff_client_test PRIVATE
        omarchy_privilege_admission_handoff_test_harness
    )
    set_target_properties(privilege_admission_handoff_client_test PROPERTIES CXX_EXTENSIONS OFF)
endif()

add_executable(privilege_interactive_launch_wire_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/interactive_launch_wire_test.cpp"
)
target_link_libraries(privilege_interactive_launch_wire_test PRIVATE
    omarchy::privilege_interactive_launch_wire)
set_target_properties(privilege_interactive_launch_wire_test PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_interactive_exit_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/interactive_exit_test.cpp"
)
target_link_libraries(privilege_interactive_exit_test PRIVATE omarchy::privilege_interactive_exit)
set_target_properties(privilege_interactive_exit_test PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_interactive_command_wire_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/interactive_command_wire_test.cpp"
)
target_link_libraries(privilege_interactive_command_wire_test PRIVATE
    omarchy::privilege_interactive_command_wire)
set_target_properties(privilege_interactive_command_wire_test PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_inbox_freshness_wire_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/inbox_freshness_wire_test.cpp"
)
target_link_libraries(privilege_inbox_freshness_wire_test PRIVATE
    omarchy::privilege_inbox_freshness_wire)
set_target_properties(privilege_inbox_freshness_wire_test PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_seat_inbox_issuer_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/seat_inbox_issuer_test.cpp"
)
target_link_libraries(privilege_seat_inbox_issuer_test PRIVATE omarchy::privilege_seat_inbox_issuer)
set_target_properties(privilege_seat_inbox_issuer_test PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_seat_inbox_signing_wire_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/seat_inbox_signing_wire_test.cpp"
)
target_link_libraries(privilege_seat_inbox_signing_wire_test PRIVATE
    omarchy::privilege_seat_inbox_signing_wire)
set_target_properties(privilege_seat_inbox_signing_wire_test PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_seat_inbox_management_wire_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/seat_inbox_management_wire_test.cpp"
)
target_link_libraries(privilege_seat_inbox_management_wire_test PRIVATE
    omarchy::privilege_seat_inbox_management_wire)
set_target_properties(privilege_seat_inbox_management_wire_test PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_seat_inbox_master_verifier_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/seat_inbox_master_verifier_test.cpp"
)
target_link_libraries(privilege_seat_inbox_master_verifier_test PRIVATE
    omarchy::privilege_seat_inbox_master_verifier)
set_target_properties(privilege_seat_inbox_master_verifier_test PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_seat_inbox_master_backend_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/seat_inbox_master_backend_test.cpp"
)
target_link_libraries(privilege_seat_inbox_master_backend_test PRIVATE
    omarchy::privilege_seat_inbox_master_backend)
set_target_properties(privilege_seat_inbox_master_backend_test PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_seat_inbox_supervisor_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/seat_inbox_supervisor_test.cpp"
)
target_link_libraries(privilege_seat_inbox_supervisor_test PRIVATE
    omarchy::privilege_seat_inbox_supervisor)
set_target_properties(privilege_seat_inbox_supervisor_test PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_seat_inbox_management_socket_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/seat_inbox_management_socket_test.cpp"
)
target_link_libraries(privilege_seat_inbox_management_socket_test PRIVATE
    omarchy::privilege_seat_inbox_management_socket)
set_target_properties(privilege_seat_inbox_management_socket_test PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_seat_controller_role_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/seat_controller_role_test.cpp"
)
target_link_libraries(privilege_seat_controller_role_test PRIVATE omarchy::privilege_seat_controller_role)
target_include_directories(privilege_seat_controller_role_test PRIVATE "${CMAKE_CURRENT_BINARY_DIR}")
set_target_properties(privilege_seat_controller_role_test PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_queued_command_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/queued_command_test.cpp"
)
target_link_libraries(privilege_queued_command_test PRIVATE omarchy::privilege_queued_command)
set_target_properties(privilege_queued_command_test PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_interactive_broker_factory_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/interactive_broker_factory_test.cpp"
)
target_link_libraries(privilege_interactive_broker_factory_test PRIVATE omarchy::privilege_scope)
set_target_properties(privilege_interactive_broker_factory_test PROPERTIES CXX_EXTENSIONS OFF)

if(BUILD_TESTING)
    add_executable(privilege_broker_server_test
        "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/broker_server_test.cpp"
    )
    target_link_libraries(privilege_broker_server_test PRIVATE
        omarchy_privilege_broker_server_test_harness omarchy::privilege_lifecycle_settlement_wire
        OpenSSL::Crypto
    )
    set_target_properties(privilege_broker_server_test PROPERTIES CXX_EXTENSIONS OFF)
endif()

add_executable(privilege_broker_executor_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/broker_executor_test.cpp"
)
target_link_libraries(privilege_broker_executor_test PRIVATE omarchy::privilege_broker_executor)
target_link_options(privilege_broker_executor_test PRIVATE "-Wl,--wrap=syscall" "-Wl,--wrap=fcntl"
    "-Wl,--wrap=waitpid")
set_target_properties(privilege_broker_executor_test PROPERTIES CXX_EXTENSIONS OFF)

if(CMAKE_CXX_COMPILER_ID MATCHES "Clang|GNU")
    foreach(target omarchy_privilege_recovery_test_harness omarchy_privilege_offline_scope_admission omarchy_privilege_recovery_admission omarchy_privilege_recovery_service omarchy_privilege_recovery_client privilege_recovery_admission_test omarchy_privilege_policy omarchy_privilege_profile_preparer_core omarchy_privilege_invocation_inspect_core omarchy_privilege_protocol omarchy_privilege_status_protocol omarchy_privilege_status_wire omarchy_privilege_status_session omarchy_privilege_outcomes omarchy_privilege_requester_submissions omarchy_privilege_requester_status_proof omarchy_privilege_requester_status_proof_wire omarchy_privilege_requester_origin_proof omarchy_privilege_requester_proof_wire omarchy_privilege_seat_observation omarchy_privilege_seat_observation_wire omarchy_privilege_seat_signing_wire omarchy_privilege_seat_observation_signer omarchy_privilege_seat_observation_issuer omarchy_privilege_seat_observation_verifier omarchy_privilege_seat_challenge_verifier omarchy_privilege_seat_lock_source omarchy_privilege_seat_runtime_sources omarchy_privilege_popup_admission omarchy_privilege_popup_admission_issuer omarchy_privilege_seat_popup_service omarchy_privilege_seat_admission_wire omarchy_privilege_seat_popup_request_verifier omarchy_privilege_root_seat_admission_controller omarchy_privilege_seat_admission_socket omarchy_privilege_seat_signing_socket omarchy_privilege_root_popup_reply_endpoint omarchy_privilege_seat_context_socket omarchy_privilege_seat_service_configuration omarchy_privilege_seat_key_binding omarchy_privilege_target_exchange_wire omarchy_privilege_status_owner_adapter omarchy_privilege_status_helper_crypto omarchy_privilege_status_runtime omarchy_privilege_origin_preflight
                   omarchy_privilege_scope omarchy_privilege_broker omarchy_privilege_broker_wire omarchy_privilege_maintenance_wire omarchy_privilege_lifecycle_settlement_wire omarchy_privilege_lifecycle_settlement_client omarchy_privilege_lifecycle_cold_runtime omarchy_privilege_lifecycle_cold_runtime_test_harness omarchy_privilege_stale_socket_retirement omarchy_privilege_stale_socket_retirement_test_harness omarchy_privilege_upgrade_records omarchy_privilege_upgrade_guard omarchy_privilege_upgrade_guard_test_harness omarchy_privilege_upgrade_publication omarchy_privilege_upgrade_publication_test_harness omarchy_privilege_upgrade_legacy_runtime omarchy_privilege_upgrade_legacy_runtime_test_harness omarchy_privilege_maintenance_settle omarchy_privilege_reactivation_quiesce omarchy_privilege_upgrade_guard_main omarchy_privilege_closed_status_wire omarchy_privilege_closed_status_client omarchy_privilege_target_authentication_turn_wire
                   omarchy_privilege_broker_server omarchy_privilege_broker_executor omarchy_privilege_interactive_launch_wire omarchy_privilege_interactive_exit omarchy_privilege_seat_inbox_controller omarchy_privilege_seat_controller_role omarchy_privilege_interactive_command_wire omarchy_privilege_queued_command
                   omarchy_privilege_broker_service omarchy_privilege_policy_check_core omarchy_privilege_policy_check omarchy_privilege_profile_preparer omarchy_privilege_invocation_inspect omarchy_privilege_seat_service
                   omarchy_privilege_launcher omarchy_privilege_target_controller omarchy_privilege_target_seat_state privilege_types_test
                   privilege_policy_image_test privilege_authority_instance_version_test privilege_profile_preparer_test privilege_policy_suite privilege_invocation_inspect_test privilege_protocol_test privilege_status_protocol_test privilege_status_wire_test privilege_status_session_test privilege_status_owner_adapter_test privilege_status_helper_crypto_test privilege_status_runtime_test privilege_origin_preflight_test
                   privilege_pending_auth_agent privilege_outcomes_test privilege_requester_submissions_test privilege_scope_suite privilege_recovery_scope_suite
                   privilege_interactive_scope_suite
                   privilege_requester_status_proof_test privilege_requester_status_proof_wire_test privilege_requester_origin_proof_test privilege_requester_proof_wire_test privilege_seat_observation_test privilege_seat_observation_wire_test privilege_seat_signing_wire_test privilege_seat_observation_signer_test privilege_seat_observation_issuer_test privilege_seat_observation_verifier_test privilege_seat_challenge_verifier_test privilege_seat_lock_source_test privilege_seat_runtime_sources_test privilege_popup_admission_test privilege_popup_admission_issuer_test privilege_seat_popup_service_test privilege_seat_admission_wire_test privilege_seat_popup_request_verifier_test privilege_root_seat_admission_controller_test privilege_seat_admission_socket_test privilege_seat_signing_socket_test privilege_root_popup_reply_endpoint_test privilege_seat_context_socket_test privilege_seat_service_configuration_test privilege_seat_key_binding_test privilege_target_exchange_wire_test privilege_target_authentication_turn_wire_test
                   privilege_scope_test privilege_authority_suite privilege_callback_suite
                   privilege_launcher_test privilege_target_controller_test privilege_target_seat_state_test privilege_polkit_agent_test privilege_authority_marker_test
                   privilege_scope_outcome_marker_test privilege_broker_test privilege_policy_check_test privilege_broker_wire_test privilege_maintenance_wire_test privilege_lifecycle_settlement_wire_test privilege_lifecycle_cold_runtime_test privilege_upgrade_records_test privilege_upgrade_guard_test privilege_upgrade_publication_test privilege_upgrade_legacy_runtime_test privilege_upgrade_legacy_socket_test privilege_closed_status_wire_test privilege_closed_status_client_test
                   privilege_broker_executor_test privilege_interactive_launch_wire_test privilege_interactive_exit_test privilege_interactive_command_wire_test privilege_seat_controller_role_test privilege_queued_command_test privilege_interactive_broker_factory_test)
        target_compile_options(${target} PRIVATE
            -Wall
            -Wextra
            -Wpedantic
            -Wconversion
            -Wsign-conversion
            -Wshadow
            -Wold-style-cast
            -Wnon-virtual-dtor
            -Woverloaded-virtual
            -Wnull-dereference
            -Wdouble-promotion
            -Wformat=2
            -Wcast-align
        )
    endforeach()
    foreach(target omarchy_privilege_lifecycle_lock omarchy_privilege_lifecycle_lock_test_harness omarchy_privilege_authentication_settlement
                   omarchy_privilege_authentication_settlement_test_harness
                   omarchy_privilege_seat_activation_gate
                   omarchy_privilege_seat_activation_gate_test_harness
                   privilege_authentication_settlement_test privilege_lifecycle_lock_test
                   privilege_seat_activation_gate_test omarchy_privilege_admission_handoff_wire
                   omarchy_privilege_admission_handoff privilege_admission_handoff_wire_test
                   omarchy_privilege_admission_handoff_test_harness
                   privilege_admission_handoff_client_test)
        target_compile_options(${target} PRIVATE
            -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion -Wshadow -Wold-style-cast
            -Wnon-virtual-dtor -Woverloaded-virtual -Wnull-dereference -Wdouble-promotion
            -Wformat=2 -Wcast-align
        )
    endforeach()
    if(BUILD_TESTING)
        target_compile_options(omarchy_privilege_seat_observation_verifier_test_harness PRIVATE
            -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion -Wshadow -Wold-style-cast
            -Wnon-virtual-dtor -Woverloaded-virtual -Wnull-dereference -Wdouble-promotion
            -Wformat=2 -Wcast-align
        )
        target_compile_options(omarchy_privilege_seat_challenge_verifier_test_harness PRIVATE
            -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion -Wshadow -Wold-style-cast
            -Wnon-virtual-dtor -Woverloaded-virtual -Wnull-dereference -Wdouble-promotion
            -Wformat=2 -Wcast-align
        )
        target_compile_options(omarchy_privilege_broker_server_test_harness PRIVATE
            -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion -Wshadow -Wold-style-cast
            -Wnon-virtual-dtor -Woverloaded-virtual -Wnull-dereference -Wdouble-promotion
            -Wformat=2 -Wcast-align
        )
        target_compile_options(omarchy_privilege_closed_status_client_test_harness PRIVATE
            -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion -Wshadow -Wold-style-cast
            -Wnon-virtual-dtor -Woverloaded-virtual -Wnull-dereference -Wdouble-promotion
            -Wformat=2 -Wcast-align
        )
        target_compile_options(privilege_broker_server_test PRIVATE
            -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion -Wshadow -Wold-style-cast
            -Wnon-virtual-dtor -Woverloaded-virtual -Wnull-dereference -Wdouble-promotion
            -Wformat=2 -Wcast-align
        )
    endif()
endif()

if(CMAKE_CXX_COMPILER_ID MATCHES "Clang|GNU")
    foreach(target omarchy_privilege_inbox_freshness_wire privilege_inbox_freshness_wire_test
                   omarchy_privilege_seat_inbox_issuer privilege_seat_inbox_issuer_test
                   omarchy_privilege_seat_inbox_signing_wire privilege_seat_inbox_signing_wire_test
                   omarchy_privilege_seat_inbox_signing_socket
                   omarchy_privilege_seat_inbox_management_wire
                   privilege_seat_inbox_management_wire_test omarchy_privilege_seat_inbox_supervisor
                   privilege_seat_inbox_supervisor_test
                   omarchy_privilege_seat_inbox_master_verifier
                   privilege_seat_inbox_master_verifier_test
                   omarchy_privilege_seat_inbox_master_backend
                   privilege_seat_inbox_master_backend_test
                   omarchy_privilege_seat_inbox_management_socket
                   privilege_seat_inbox_management_socket_test)
        target_compile_options(${target} PRIVATE
            -Wall
            -Wextra
            -Wpedantic
            -Wconversion
            -Wsign-conversion
            -Wshadow
            -Wold-style-cast
            -Wnon-virtual-dtor
            -Woverloaded-virtual
            -Wnull-dereference
            -Wdouble-promotion
            -Wformat=2
            -Wcast-align
        )
    endforeach()
endif()

if(CMAKE_CXX_COMPILER_ID STREQUAL "Clang")
    foreach(target omarchy_privilege_inbox_freshness_wire privilege_inbox_freshness_wire_test
                   omarchy_privilege_seat_inbox_issuer privilege_seat_inbox_issuer_test
                   omarchy_privilege_seat_inbox_signing_wire privilege_seat_inbox_signing_wire_test
                   omarchy_privilege_seat_inbox_signing_socket
                   omarchy_privilege_seat_inbox_management_wire
                   privilege_seat_inbox_management_wire_test omarchy_privilege_seat_inbox_supervisor
                   privilege_seat_inbox_supervisor_test
                   omarchy_privilege_seat_inbox_master_verifier
                   privilege_seat_inbox_master_verifier_test
                   omarchy_privilege_seat_inbox_master_backend
                   privilege_seat_inbox_master_backend_test
                   omarchy_privilege_seat_inbox_management_socket
                   privilege_seat_inbox_management_socket_test)
        target_compile_options(${target} PRIVATE -Wimplicit-fallthrough)
    endforeach()
endif()

if(CMAKE_CXX_COMPILER_ID STREQUAL "Clang")
    foreach(target omarchy_privilege_recovery_test_harness omarchy_privilege_offline_scope_admission omarchy_privilege_recovery_admission omarchy_privilege_recovery_service omarchy_privilege_recovery_client privilege_recovery_admission_test omarchy_privilege_policy omarchy_privilege_profile_preparer_core omarchy_privilege_invocation_inspect_core omarchy_privilege_protocol omarchy_privilege_status_protocol omarchy_privilege_status_wire omarchy_privilege_status_session omarchy_privilege_outcomes omarchy_privilege_requester_submissions omarchy_privilege_requester_status_proof omarchy_privilege_requester_status_proof_wire omarchy_privilege_requester_origin_proof omarchy_privilege_requester_proof_wire omarchy_privilege_seat_observation omarchy_privilege_seat_observation_wire omarchy_privilege_seat_signing_wire omarchy_privilege_seat_observation_signer omarchy_privilege_seat_observation_issuer omarchy_privilege_seat_observation_verifier omarchy_privilege_seat_challenge_verifier omarchy_privilege_seat_lock_source omarchy_privilege_seat_runtime_sources omarchy_privilege_popup_admission omarchy_privilege_popup_admission_issuer omarchy_privilege_seat_popup_service omarchy_privilege_seat_admission_wire omarchy_privilege_seat_popup_request_verifier omarchy_privilege_root_seat_admission_controller omarchy_privilege_seat_admission_socket omarchy_privilege_seat_signing_socket omarchy_privilege_root_popup_reply_endpoint omarchy_privilege_seat_context_socket omarchy_privilege_seat_service_configuration omarchy_privilege_seat_key_binding omarchy_privilege_target_exchange_wire omarchy_privilege_status_owner_adapter omarchy_privilege_status_helper_crypto omarchy_privilege_status_runtime omarchy_privilege_origin_preflight
                   omarchy_privilege_scope omarchy_privilege_broker omarchy_privilege_broker_wire omarchy_privilege_maintenance_wire omarchy_privilege_lifecycle_settlement_wire omarchy_privilege_lifecycle_settlement_client omarchy_privilege_lifecycle_cold_runtime omarchy_privilege_lifecycle_cold_runtime_test_harness omarchy_privilege_stale_socket_retirement omarchy_privilege_stale_socket_retirement_test_harness omarchy_privilege_upgrade_records omarchy_privilege_upgrade_guard omarchy_privilege_upgrade_guard_test_harness omarchy_privilege_upgrade_publication omarchy_privilege_upgrade_publication_test_harness omarchy_privilege_upgrade_legacy_runtime omarchy_privilege_upgrade_legacy_runtime_test_harness omarchy_privilege_maintenance_settle omarchy_privilege_reactivation_quiesce omarchy_privilege_upgrade_guard_main omarchy_privilege_closed_status_wire omarchy_privilege_closed_status_client omarchy_privilege_target_authentication_turn_wire
                   omarchy_privilege_broker_server omarchy_privilege_broker_executor omarchy_privilege_interactive_launch_wire omarchy_privilege_interactive_exit omarchy_privilege_seat_inbox_controller omarchy_privilege_seat_controller_role omarchy_privilege_interactive_command_wire omarchy_privilege_queued_command
                   omarchy_privilege_broker_service omarchy_privilege_policy_check_core omarchy_privilege_policy_check omarchy_privilege_profile_preparer omarchy_privilege_invocation_inspect omarchy_privilege_seat_service
                   omarchy_privilege_launcher omarchy_privilege_target_controller omarchy_privilege_target_seat_state privilege_types_test
                   privilege_policy_image_test privilege_authority_instance_version_test privilege_profile_preparer_test privilege_policy_suite privilege_invocation_inspect_test privilege_protocol_test privilege_status_protocol_test privilege_status_wire_test privilege_status_session_test privilege_status_owner_adapter_test privilege_status_helper_crypto_test privilege_status_runtime_test privilege_origin_preflight_test
                   privilege_pending_auth_agent privilege_outcomes_test privilege_requester_submissions_test privilege_scope_suite privilege_recovery_scope_suite
                   privilege_interactive_scope_suite
                   privilege_requester_status_proof_test privilege_requester_status_proof_wire_test privilege_requester_origin_proof_test privilege_requester_proof_wire_test privilege_seat_observation_test privilege_seat_observation_wire_test privilege_seat_signing_wire_test privilege_seat_observation_signer_test privilege_seat_observation_issuer_test privilege_seat_observation_verifier_test privilege_seat_challenge_verifier_test privilege_seat_lock_source_test privilege_seat_runtime_sources_test privilege_popup_admission_test privilege_popup_admission_issuer_test privilege_seat_popup_service_test privilege_seat_admission_wire_test privilege_seat_popup_request_verifier_test privilege_root_seat_admission_controller_test privilege_seat_admission_socket_test privilege_seat_signing_socket_test privilege_root_popup_reply_endpoint_test privilege_seat_context_socket_test privilege_seat_service_configuration_test privilege_seat_key_binding_test privilege_target_exchange_wire_test privilege_target_authentication_turn_wire_test
                   privilege_scope_test privilege_authority_suite privilege_callback_suite
                   privilege_launcher_test privilege_target_controller_test privilege_target_seat_state_test privilege_polkit_agent_test privilege_authority_marker_test
                   privilege_scope_outcome_marker_test privilege_broker_test privilege_policy_check_test privilege_broker_wire_test privilege_maintenance_wire_test privilege_lifecycle_settlement_wire_test privilege_lifecycle_cold_runtime_test privilege_upgrade_records_test privilege_upgrade_guard_test privilege_upgrade_publication_test privilege_upgrade_legacy_runtime_test privilege_upgrade_legacy_socket_test privilege_closed_status_wire_test privilege_closed_status_client_test
                   privilege_broker_executor_test privilege_interactive_launch_wire_test privilege_interactive_exit_test privilege_interactive_command_wire_test privilege_seat_controller_role_test privilege_queued_command_test privilege_interactive_broker_factory_test)
        target_compile_options(${target} PRIVATE -Wimplicit-fallthrough)
    endforeach()
    foreach(target omarchy_privilege_lifecycle_lock omarchy_privilege_lifecycle_lock_test_harness omarchy_privilege_authentication_settlement
                   omarchy_privilege_authentication_settlement_test_harness
                   omarchy_privilege_seat_activation_gate
                   omarchy_privilege_seat_activation_gate_test_harness
                   privilege_authentication_settlement_test privilege_lifecycle_lock_test
                   privilege_seat_activation_gate_test omarchy_privilege_admission_handoff_wire
                   omarchy_privilege_admission_handoff privilege_admission_handoff_wire_test
                   omarchy_privilege_admission_handoff_test_harness
                   privilege_admission_handoff_client_test)
        target_compile_options(${target} PRIVATE -Wimplicit-fallthrough)
    endforeach()
    if(BUILD_TESTING)
        target_compile_options(omarchy_privilege_seat_observation_verifier_test_harness PRIVATE
            -Wimplicit-fallthrough
        )
        target_compile_options(omarchy_privilege_seat_challenge_verifier_test_harness PRIVATE
            -Wimplicit-fallthrough
        )
        target_compile_options(omarchy_privilege_broker_server_test_harness PRIVATE
            -Wimplicit-fallthrough
        )
        target_compile_options(privilege_broker_server_test PRIVATE -Wimplicit-fallthrough)
    endif()
endif()

if(BUILD_TESTING)
    add_test(NAME privilege_types_test COMMAND privilege_types_test)
    add_test(NAME privilege_approval_verification_test COMMAND privilege_approval_verification_test)
    add_test(NAME privilege_seat_hardware_signer_test COMMAND privilege_seat_hardware_signer_test)
    add_test(NAME privilege_seat_fido_census_test COMMAND privilege_seat_fido_census_test)
    add_test(NAME privilege_policy_image_test COMMAND privilege_policy_image_test)
    add_test(NAME privilege_authority_instance_version_test COMMAND privilege_authority_instance_version_test)
    add_test(NAME privilege_profile_preparer_test COMMAND privilege_profile_preparer_test
        $<TARGET_FILE:omarchy_privilege_profile_preparer>)
    add_test(NAME privilege_invocation_inspect_test COMMAND privilege_invocation_inspect_test
        $<TARGET_FILE:omarchy_privilege_invocation_inspect>)
    add_test(NAME privilege_protocol_test COMMAND privilege_protocol_test)
    add_test(NAME privilege_status_protocol_test COMMAND privilege_status_protocol_test)
    add_test(NAME privilege_status_wire_test COMMAND privilege_status_wire_test)
    add_test(NAME privilege_status_session_test COMMAND privilege_status_session_test)
    add_test(NAME privilege_status_owner_adapter_test COMMAND privilege_status_owner_adapter_test)
    add_test(NAME privilege_status_helper_crypto_test COMMAND privilege_status_helper_crypto_test)
    add_test(NAME privilege_status_runtime_test COMMAND privilege_status_runtime_test)
    add_test(NAME privilege_origin_preflight_test COMMAND privilege_origin_preflight_test)
    add_test(NAME privilege_outcomes_test COMMAND privilege_outcomes_test)
    add_test(NAME privilege_authentication_settlement_test
             COMMAND privilege_authentication_settlement_test)
    add_test(NAME privilege_requester_submissions_test COMMAND privilege_requester_submissions_test)
    add_test(NAME privilege_requester_status_proof_test COMMAND privilege_requester_status_proof_test)
    add_test(NAME privilege_requester_status_proof_wire_test COMMAND privilege_requester_status_proof_wire_test)
    add_test(NAME privilege_requester_origin_proof_test COMMAND privilege_requester_origin_proof_test)
    add_test(NAME privilege_requester_proof_wire_test COMMAND privilege_requester_proof_wire_test)
    add_test(NAME privilege_seat_observation_test COMMAND privilege_seat_observation_test)
    add_test(NAME privilege_seat_boot_proof_test COMMAND privilege_seat_boot_proof_test)
    add_test(NAME privilege_seat_observation_wire_test COMMAND privilege_seat_observation_wire_test)
    add_test(NAME privilege_seat_signing_wire_test COMMAND privilege_seat_signing_wire_test)
    add_test(NAME privilege_root_seat_signing_controller_test
             COMMAND privilege_root_seat_signing_controller_test)
    add_test(NAME privilege_seat_activation_gate_test COMMAND privilege_seat_activation_gate_test)
    add_test(NAME privilege_seat_observation_signer_test COMMAND privilege_seat_observation_signer_test)
    add_test(NAME privilege_seat_observation_issuer_test COMMAND privilege_seat_observation_issuer_test)
    add_test(NAME privilege_seat_observation_verifier_test COMMAND privilege_seat_observation_verifier_test)
    add_test(NAME privilege_seat_challenge_verifier_test COMMAND privilege_seat_challenge_verifier_test)
    add_test(NAME privilege_seat_lock_source_test COMMAND privilege_seat_lock_source_test)
    add_test(NAME privilege_seat_runtime_sources_test COMMAND privilege_seat_runtime_sources_test)
    add_test(NAME privilege_popup_admission_test COMMAND privilege_popup_admission_test)
    add_test(NAME privilege_popup_admission_issuer_test COMMAND privilege_popup_admission_issuer_test)
    add_test(NAME privilege_seat_popup_service_test COMMAND privilege_seat_popup_service_test)
    add_test(NAME privilege_seat_admission_wire_test COMMAND privilege_seat_admission_wire_test)
    add_test(NAME privilege_seat_popup_request_verifier_test COMMAND privilege_seat_popup_request_verifier_test)
    add_test(NAME privilege_root_seat_admission_controller_test COMMAND privilege_root_seat_admission_controller_test)
    add_test(NAME privilege_seat_admission_socket_test COMMAND privilege_seat_admission_socket_test)
    add_test(NAME privilege_seat_signing_socket_test COMMAND privilege_seat_signing_socket_test)
    add_test(NAME privilege_root_popup_reply_endpoint_test COMMAND privilege_root_popup_reply_endpoint_test)
    add_test(NAME privilege_seat_context_socket_test COMMAND privilege_seat_context_socket_test)
#This fixture covers service startup configuration without reading host root - owned files.
    add_test(NAME privilege_seat_service_configuration_test COMMAND privilege_seat_service_configuration_test)
    add_test(NAME privilege_seat_key_binding_test COMMAND privilege_seat_key_binding_test)
    add_test(NAME privilege_target_exchange_wire_test COMMAND privilege_target_exchange_wire_test)
    add_test(NAME privilege_target_authentication_turn_wire_test
             COMMAND privilege_target_authentication_turn_wire_test)
    add_test(NAME privilege_scope_test COMMAND privilege_scope_test)
    add_test(NAME privilege_recovery_admission_test COMMAND privilege_recovery_admission_test)
    add_test(NAME privilege_launcher_test COMMAND privilege_launcher_test)
    add_test(NAME privilege_launcher_authentication_settlement_test
             COMMAND privilege_launcher_authentication_settlement_test)
    add_test(NAME privilege_target_controller_test COMMAND privilege_target_controller_test)
    add_test(NAME privilege_target_seat_state_test COMMAND privilege_target_seat_state_test)
    add_test(NAME privilege_polkit_agent_test COMMAND privilege_polkit_agent_test)
    add_test(NAME privilege_broker_test COMMAND privilege_broker_test)
    add_test(NAME privilege_policy_check_test COMMAND privilege_policy_check_test)
    add_test(NAME privilege_broker_wire_test COMMAND privilege_broker_wire_test)
    add_test(NAME privilege_maintenance_wire_test COMMAND privilege_maintenance_wire_test)
    add_test(NAME privilege_lifecycle_settlement_wire_test
             COMMAND privilege_lifecycle_settlement_wire_test)
    add_test(NAME privilege_lifecycle_cold_runtime_test COMMAND privilege_lifecycle_cold_runtime_test)
    add_test(NAME privilege_upgrade_records_test COMMAND privilege_upgrade_records_test)
    add_test(NAME privilege_upgrade_guard_test COMMAND privilege_upgrade_guard_test)
    add_test(NAME privilege_upgrade_publication_test COMMAND privilege_upgrade_publication_test)
    add_test(NAME privilege_upgrade_legacy_runtime_test COMMAND privilege_upgrade_legacy_runtime_test)
    add_test(NAME privilege_upgrade_legacy_socket_test COMMAND privilege_upgrade_legacy_socket_test)
    add_test(NAME privilege_closed_status_wire_test COMMAND privilege_closed_status_wire_test)
    add_test(NAME privilege_closed_status_client_test COMMAND privilege_closed_status_client_test)
    add_test(NAME privilege_lifecycle_records_test COMMAND privilege_lifecycle_records_test)
    add_test(NAME privilege_lifecycle_lock_test COMMAND privilege_lifecycle_lock_test)
    add_test(NAME privilege_activation_transaction_begin_test
             COMMAND privilege_activation_transaction_begin_test)
    add_test(NAME privilege_admission_handoff_wire_test COMMAND privilege_admission_handoff_wire_test)
    add_test(NAME privilege_admission_handoff_client_test COMMAND privilege_admission_handoff_client_test)
    add_test(NAME privilege_interactive_launch_wire_test COMMAND privilege_interactive_launch_wire_test)
    add_test(NAME privilege_interactive_exit_test COMMAND privilege_interactive_exit_test)
    add_test(NAME privilege_interactive_command_wire_test COMMAND privilege_interactive_command_wire_test)
    add_test(NAME privilege_inbox_freshness_wire_test COMMAND privilege_inbox_freshness_wire_test)
    add_test(NAME privilege_seat_inbox_issuer_test COMMAND privilege_seat_inbox_issuer_test)
    add_test(NAME privilege_seat_inbox_signing_wire_test COMMAND privilege_seat_inbox_signing_wire_test)
    add_test(NAME privilege_seat_inbox_management_wire_test
             COMMAND privilege_seat_inbox_management_wire_test)
    add_test(NAME privilege_seat_inbox_master_verifier_test
             COMMAND privilege_seat_inbox_master_verifier_test)
    add_test(NAME privilege_seat_inbox_master_backend_test
             COMMAND privilege_seat_inbox_master_backend_test)
    add_test(NAME privilege_seat_inbox_supervisor_test COMMAND privilege_seat_inbox_supervisor_test)
    add_test(NAME privilege_seat_inbox_management_socket_test
             COMMAND privilege_seat_inbox_management_socket_test)
    add_test(NAME privilege_seat_controller_role_test COMMAND privilege_seat_controller_role_test)
    add_test(NAME privilege_queued_command_test COMMAND privilege_queued_command_test)
    add_test(NAME privilege_interactive_broker_factory_test COMMAND privilege_interactive_broker_factory_test)
    add_test(NAME privilege_broker_server_test COMMAND privilege_broker_server_test)
    add_test(NAME privilege_broker_executor_test COMMAND privilege_broker_executor_test)
    add_test(NAME privilege_authority_marker_test COMMAND privilege_authority_marker_test
        $<TARGET_FILE:privilege_authority_suite> $<TARGET_FILE:privilege_callback_suite>)
    add_test(NAME privilege_scope_outcome_marker_test COMMAND privilege_scope_outcome_marker_test
        $<TARGET_FILE:privilege_scope_suite> $<TARGET_FILE:privilege_outcomes_test>)
endif()

add_library(omarchy_privilege_seat_inbox_runtime seat_inbox_runtime.cpp)
target_include_directories(omarchy_privilege_seat_inbox_runtime PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_seat_inbox_runtime PUBLIC cxx_std_23)
target_link_libraries(omarchy_privilege_seat_inbox_runtime PUBLIC omarchy::privilege_types OpenSSL::Crypto)
add_library(omarchy_privilege_seat_inbox_process_supervisor seat_inbox_process_supervisor.cpp)
target_link_libraries(omarchy_privilege_seat_inbox_process_supervisor PUBLIC omarchy_privilege_seat_inbox_runtime omarchy::privilege_seat_inbox_master_backend omarchy::privilege_seat_service_configuration)
add_executable(privilege_seat_inbox_process_supervisor_test "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/seat_inbox_process_supervisor_test.cpp")
target_link_libraries(privilege_seat_inbox_process_supervisor_test PRIVATE omarchy_privilege_seat_inbox_process_supervisor)
if(BUILD_TESTING)
    add_test(NAME privilege_seat_inbox_process_supervisor_test COMMAND privilege_seat_inbox_process_supervisor_test)
endif()
foreach(target omarchy_privilege_seat_inbox_runtime omarchy_privilege_seat_inbox_process_supervisor privilege_seat_inbox_process_supervisor_test)
    set_target_properties(${target} PROPERTIES CXX_EXTENSIONS OFF)
    target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion -Wshadow -Wold-style-cast -Wnon-virtual-dtor -Woverloaded-virtual -Wnull-dereference -Wdouble-promotion -Wformat=2 -Wcast-align -Wimplicit-fallthrough)
endforeach()

add_library(omarchy_privilege_seat_inbox_controller_runtime seat_inbox_controller_runtime.cpp)
target_link_libraries(omarchy_privilege_seat_inbox_controller_runtime PUBLIC omarchy_privilege_seat_inbox_runtime omarchy::privilege_inbox_freshness_wire omarchy::privilege_seat_inbox_management_wire omarchy::privilege_seat_inbox_signing_wire)
add_library(omarchy_privilege_seat_inbox_fixed_signer seat_inbox_fixed_signer.cpp)
target_link_libraries(omarchy_privilege_seat_inbox_fixed_signer PUBLIC omarchy_privilege_seat_inbox_runtime omarchy::privilege_seat_inbox_issuer)
add_executable(omarchy_privilege_seat_inbox_controller_process seat_inbox_controller_main.cpp)
target_link_libraries(omarchy_privilege_seat_inbox_controller_process PRIVATE omarchy_privilege_seat_inbox_controller_runtime)
add_executable(omarchy_privilege_seat_inbox_relay seat_inbox_relay_main.cpp)
target_link_libraries(omarchy_privilege_seat_inbox_relay PRIVATE omarchy_privilege_seat_inbox_controller_runtime)
foreach(target omarchy_privilege_seat_inbox_controller_runtime omarchy_privilege_seat_inbox_fixed_signer omarchy_privilege_seat_inbox_controller_process omarchy_privilege_seat_inbox_relay)
    set_target_properties(${target} PROPERTIES CXX_EXTENSIONS OFF)
    target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion -Wshadow -Wold-style-cast -Wnon-virtual-dtor -Woverloaded-virtual -Wnull-dereference -Wdouble-promotion -Wformat=2 -Wcast-align -Wimplicit-fallthrough)
endforeach()
target_link_libraries(omarchy_privilege_seat_service PRIVATE omarchy_privilege_seat_inbox_process_supervisor omarchy_privilege_seat_inbox_fixed_signer omarchy::privilege_seat_inbox_management_socket)
target_link_libraries(omarchy_privilege_seat_inbox_master_backend PUBLIC omarchy_privilege_seat_inbox_runtime)
target_link_libraries(omarchy_privilege_seat_inbox_signing_socket PUBLIC omarchy_privilege_seat_inbox_runtime)
add_executable(privilege_seat_inbox_controller_runtime_test "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/seat_inbox_controller_runtime_test.cpp")
target_link_libraries(privilege_seat_inbox_controller_runtime_test PRIVATE omarchy_privilege_seat_inbox_controller_runtime)
target_compile_options(privilege_seat_inbox_controller_runtime_test PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion -Wshadow -Wold-style-cast -Wnon-virtual-dtor -Woverloaded-virtual -Wnull-dereference -Wdouble-promotion -Wformat=2 -Wcast-align -Wimplicit-fallthrough)
set_target_properties(privilege_seat_inbox_controller_runtime_test PROPERTIES CXX_EXTENSIONS OFF)
if(BUILD_TESTING)
    add_test(NAME privilege_seat_inbox_controller_runtime_test COMMAND privilege_seat_inbox_controller_runtime_test)
endif()
target_link_libraries(omarchy_privilege_seat_inbox_management_socket PUBLIC omarchy_privilege_seat_inbox_runtime)
