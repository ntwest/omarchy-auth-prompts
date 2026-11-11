#pragma once

namespace omarchy::privilege {

// Reads exactly one root-policy JSON document from stdin and validates it with the broker parser.
[[nodiscard]] auto policy_check_main(int argc, char *const *argv) -> int;

} // namespace omarchy::privilege
