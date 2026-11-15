#pragma once

#include "types.hpp"

#include <cstddef>
#include <span>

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
[[nodiscard]] auto is_challenge_v4(const ChallengeV2 &challenge) noexcept -> bool;
// True for 1 to 8 keys, each 1 to 512 non-NUL bytes, strictly ascending bytewise.
[[nodiscard]] auto valid_allowed_keys(std::span<const HardwareKeyFingerprint> keys) noexcept
    -> bool;
// True for 1 to 16 bytes of [0-9A-Za-z_-].
[[nodiscard]] auto valid_key_label(ByteView label) noexcept -> bool;
// SHA-256 over the key-set domain, the count and the length-prefixed keys, as "SHA256:" plus
// unpadded base64. The keys must already be valid and sorted.
[[nodiscard]] auto key_set_fingerprint(std::span<const HardwareKeyFingerprint> keys)
    -> Result<HardwareKeyFingerprint>;
// SHA-256 of the exact framed v2 or v4 challenge.
[[nodiscard]] auto onward_challenge_digest(const ChallengeV2 &challenge) -> Result<ChallengeDigest>;
// Binds a record to the framed challenge and the key that signs it: a v2 challenge fixes the key
// and a v4 challenge allows any listed key. Any other key is invalid_input.
[[nodiscard]] auto approval_record_for_onward_challenge(const ChallengeV2 &challenge,
                                                        const HardwareKeyFingerprint &key)
    -> Result<ApprovalRecordV2>;
// The privilege-sign, privilege-verify and privilege-broker-sign purpose names for one record, and
// the signed purpose a target uses to sign and re-verify its own challenge. The version of the
// record picks them; a v2 record keeps its v2 names.
[[nodiscard]] auto onward_challenge_helper_purpose(const ChallengeV2 &challenge) noexcept -> const
    char *;
[[nodiscard]] auto onward_approval_helper_purpose(const ApprovalRecordV2 &record) noexcept -> const
    char *;
[[nodiscard]] auto onward_challenge_signed_purpose(const ChallengeV2 &challenge) noexcept
    -> SignedPurpose;
// The purpose byte the reviewed verify helper's PVRQ request and PVFY reply carry for one onward
// challenge: 6 for v2 and 8 for v4. Every seat-side caller of the helper uses this one mapping.
[[nodiscard]] auto onward_challenge_wire_purpose(const ChallengeV2 &challenge) noexcept
    -> std::byte;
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
