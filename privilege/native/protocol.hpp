#pragma once

#include "types.hpp"

namespace omarchy::privilege {

[[nodiscard]] auto encode_challenge(const Challenge &challenge) -> Result<Bytes>;
[[nodiscard]] auto decode_challenge(ByteView frame) -> Result<Challenge>;
[[nodiscard]] auto encode_approval_record(const ApprovalRecord &record) -> Result<Bytes>;
[[nodiscard]] auto decode_approval_record(ByteView record) -> Result<ApprovalRecord>;
[[nodiscard]] auto approval_record_for_challenge(const Challenge &challenge)
    -> Result<ApprovalRecord>;
// SHA-256 of POB\x02 followed by exact length-prefixed POR record and signature bytes. This
// preserves binary signatures, including embedded NUL bytes, without interpreting either field.
[[nodiscard]] auto origin_proof_binding_digest(ByteView origin_record, ByteView origin_signature)
    -> Result<OriginProofBindingDigest>;
[[nodiscard]] auto encode_challenge_v2(const ChallengeV2 &challenge) -> Result<Bytes>;
[[nodiscard]] auto decode_challenge_v2(ByteView frame) -> Result<ChallengeV2>;
[[nodiscard]] auto encode_approval_record_v2(const ApprovalRecordV2 &record) -> Result<Bytes>;
[[nodiscard]] auto decode_approval_record_v2(ByteView record) -> Result<ApprovalRecordV2>;
[[nodiscard]] auto approval_record_v2_for_challenge(const ChallengeV2 &challenge)
    -> Result<ApprovalRecordV2>;
// PIV\x01 binds the immutable invocation before the target chooses its preflight nonce.  The
// encoder and decoder are pure and canonical, so a relay can reject a changed invocation before
// it asks a requester broker to attest it.
[[nodiscard]] auto encode_invocation_record(const Invocation &invocation) -> Result<Bytes>;
[[nodiscard]] auto decode_invocation_record(ByteView record) -> Result<Invocation>;
// Returns SHA-256 over the canonical PIV\x01 invocation record. The record has its own domain
// and includes every immutable invocation field that an onward origin can attest. It never
// accepts a challenge frame, whose nonce and broker fields are chosen later by the target.
[[nodiscard]] auto invocation_digest(const Invocation &invocation) -> Result<ChallengeDigest>;

} // namespace omarchy::privilege
