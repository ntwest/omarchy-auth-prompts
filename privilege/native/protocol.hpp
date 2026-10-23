#pragma once

#include "types.hpp"

namespace omarchy::privilege {

[[nodiscard]] auto encode_challenge(const Challenge &challenge) -> Result<Bytes>;
[[nodiscard]] auto decode_challenge(ByteView frame) -> Result<Challenge>;

} // namespace omarchy::privilege
