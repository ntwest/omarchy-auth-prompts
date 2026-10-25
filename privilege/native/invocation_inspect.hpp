#pragma once

#include "types.hpp"

#include <span>
#include <string>
#include <string_view>

namespace omarchy::privilege {

struct InvocationInspectionRequest final {
    std::string executable_path;
};

// This parses only the unprivileged inspection command shape and never accesses the filesystem.
[[nodiscard]] auto
parse_invocation_inspection_arguments(std::span<const std::string_view> arguments)
    -> Result<InvocationInspectionRequest>;

// This encodes untrusted inspection data; it is not an authorization record.
[[nodiscard]] auto encode_invocation_inspection_record(const InvocationInspectionRequest &request,
                                                       const ExecutableIdentity &identity)
    -> Result<Bytes>;

} // namespace omarchy::privilege
