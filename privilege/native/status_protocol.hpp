#pragma once

#include "types.hpp"

#include <chrono>

namespace omarchy::privilege {

// These signed-record payloads are inert until a broker signs and verifies the distinct status
// namespace. The original process identity is deliberately absent from recovery proof.
struct StatusChallenge final {
    RequestId request_id;
    RouteId route_id;
    Nonce target_nonce;
    BootIdentity target_boot_identity;
    PolicyGeneration policy_generation{};
    MachineIdentity target_broker;
    MachineIdentity requester_broker;
    UserId requester_uid{};
    std::chrono::nanoseconds response_deadline{};
};

struct StatusProof final {
    RequestId request_id;
    RouteId route_id;
    Nonce target_nonce;
    ChallengeDigest challenge_digest;
    MachineIdentity requester_broker;
    UserId requester_uid{};
};

struct StatusOutcome final {
    RequestId request_id;
    RouteId route_id;
    Nonce target_nonce;
    ChallengeDigest challenge_digest;
    ExecutionOutcome outcome{Unknown{}};
};

[[nodiscard]] auto encode_status_challenge(const StatusChallenge &record) -> Result<Bytes>;
[[nodiscard]] auto decode_status_challenge(ByteView bytes) -> Result<StatusChallenge>;
// SHA-256 of exactly the canonical encoded challenge bytes, including magic and record tag.
[[nodiscard]] auto status_challenge_digest(const StatusChallenge &record)
    -> Result<ChallengeDigest>;
[[nodiscard]] auto encode_status_proof(const StatusProof &record) -> Result<Bytes>;
[[nodiscard]] auto decode_status_proof(ByteView bytes) -> Result<StatusProof>;
[[nodiscard]] auto encode_status_outcome(const StatusOutcome &record) -> Result<Bytes>;
[[nodiscard]] auto decode_status_outcome(ByteView bytes) -> Result<StatusOutcome>;

} // namespace omarchy::privilege
