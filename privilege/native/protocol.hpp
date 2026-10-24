#pragma once

#include "types.hpp"

namespace omarchy::privilege {

[[nodiscard]] auto encode_challenge(const Challenge &challenge) -> Result<Bytes>;
[[nodiscard]] auto decode_challenge(ByteView frame) -> Result<Challenge>;
[[nodiscard]] auto encode_approval_record(const ApprovalRecord &record) -> Result<Bytes>;
[[nodiscard]] auto decode_approval_record(ByteView record) -> Result<ApprovalRecord>;
[[nodiscard]] auto approval_record_for_challenge(const Challenge &challenge)
    -> Result<ApprovalRecord>;

} // namespace omarchy::privilege
