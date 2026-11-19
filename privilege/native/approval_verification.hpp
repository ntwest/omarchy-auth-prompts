#pragma once

#include <filesystem>

namespace omarchy::privilege {

enum class ApprovalVerification {
    pin,
    touch,
};

// The target's own shell file. The broker runs as root, so this is not the process home.
inline constexpr char approval_verification_shell_path[] = "/home/ntw/.config/omarchy/shell.toml";

// Only the exact string touch selects touch, as approval inside [privilege] or as the root key
// privilege.approval. Anything else, including a missing or malformed file, stays PIN plus touch.
[[nodiscard]] auto approval_verification_from_shell_toml(const std::filesystem::path &path)
    -> ApprovalVerification;

} // namespace omarchy::privilege
