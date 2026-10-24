#pragma once

#include "types.hpp"

namespace omarchy::privilege {

[[nodiscard]] auto encode_challenge(const Challenge &challenge) -> Result<Bytes>;
[[nodiscard]] auto decode_challenge(ByteView frame) -> Result<Challenge>;
[[nodiscard]] auto encode_approval_record(const ApprovalRecord &record) -> Result<Bytes>;
[[nodiscard]] auto decode_approval_record(ByteView record) -> Result<ApprovalRecord>;
[[nodiscard]] auto approval_record_for_challenge(const Challenge &challenge)
    -> Result<ApprovalRecord>;
// Returns SHA-256 over the canonical PIV\x01 invocation record. The record has its own domain
// and includes every immutable invocation field that an onward origin can attest. It never
// accepts a challenge frame, whose nonce and broker fields are chosen later by the target.
[[nodiscard]] auto invocation_digest(const Invocation &invocation) -> Result<ChallengeDigest>;

} // namespace omarchy::privilege
