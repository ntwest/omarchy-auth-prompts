#include "invocation_inspect.hpp"

#include "types.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <limits>
#include <span>
#include <string>
#include <string_view>

namespace omarchy::privilege {
namespace {

constexpr std::size_t maximum_path_bytes{4096U};
constexpr std::size_t executable_identity_bytes{128U};
constexpr std::array<std::byte, 5U> record_magic{
    std::byte{'P'}, std::byte{'E'}, std::byte{'X'}, std::byte{'I'}, std::byte{1U},
};

[[nodiscard]] auto valid_unicode_scalar(const std::uint32_t codepoint,
                                        const unsigned int continuation) -> bool {
    if ((continuation == 1U && codepoint < 0x80U) || (continuation == 2U && codepoint < 0x800U) ||
        (continuation == 3U && codepoint < 0x10000U)) {
        return false;
    }
    return (codepoint < 0xd800U || codepoint > 0xdfffU) && codepoint <= 0x10ffffU;
}

[[nodiscard]] auto valid_utf8_without_nul(const std::string_view text) -> bool {
    std::size_t index{};
    while (index < text.size()) {
        const auto first = static_cast<unsigned char>(text[index]);
        if (first == 0U) {
            return false;
        }
        if (first < 0x80U) {
            ++index;
            continue;
        }
        unsigned int continuation{};
        std::uint32_t codepoint{};
        if (first >= 0xc2U && first <= 0xdfU) {
            continuation = 1U;
            codepoint = first & 0x1fU;
        } else if (first >= 0xe0U && first <= 0xefU) {
            continuation = 2U;
            codepoint = first & 0x0fU;
        } else if (first >= 0xf0U && first <= 0xf4U) {
            continuation = 3U;
            codepoint = first & 0x07U;
        } else {
            return false;
        }
        if (index + continuation >= text.size()) {
            return false;
        }
        for (unsigned int offset{1U}; offset <= continuation; ++offset) {
            const auto next = static_cast<unsigned char>(text[index + offset]);
            if ((next & 0xc0U) != 0x80U) {
                return false;
            }
            codepoint = (codepoint << 6U) | (next & 0x3fU);
        }
        if (!valid_unicode_scalar(codepoint, continuation)) {
            return false;
        }
        index += continuation + 1U;
    }
    return true;
}

[[nodiscard]] auto canonical_absolute_path(const std::string_view text) -> bool {
    if (text.empty() || text.size() > maximum_path_bytes || !valid_utf8_without_nul(text) ||
        text.back() == '/' || text.contains("//")) {
        return false;
    }
    const std::filesystem::path path{std::string{text}};
    return path.is_absolute() && path.lexically_normal() == path;
}

[[nodiscard]] auto valid_identity(const ByteView identity) -> bool {
    return identity.size() == executable_identity_bytes &&
           std::ranges::all_of(identity, [](const std::byte byte) {
               const auto character =
                   static_cast<unsigned char>(std::to_integer<unsigned char>(byte));
               return (character >= static_cast<unsigned char>('0') &&
                       character <= static_cast<unsigned char>('9')) ||
                      (character >= static_cast<unsigned char>('a') &&
                       character <= static_cast<unsigned char>('f'));
           });
}

auto append_u32(Bytes &record, const std::uint32_t value) -> void {
    for (int shift{24}; shift >= 0; shift -= 8) {
        record.push_back(static_cast<std::byte>(value >> static_cast<unsigned int>(shift)));
    }
}

[[nodiscard]] auto path_bytes(const std::string_view path) -> Bytes {
    Bytes result;
    result.reserve(path.size());
    for (const char character : path) {
        result.push_back(static_cast<std::byte>(static_cast<unsigned char>(character)));
    }
    return result;
}

} // namespace

auto parse_invocation_inspection_arguments(const std::span<const std::string_view> arguments)
    -> Result<InvocationInspectionRequest> {
    if (arguments.size() != 1U || !canonical_absolute_path(arguments[0])) {
        return std::unexpected{Error::invalid_input};
    }
    return InvocationInspectionRequest{.executable_path = std::string{arguments[0]}};
}

auto encode_invocation_inspection_record(const InvocationInspectionRequest &request,
                                         const ExecutableIdentity &identity) -> Result<Bytes> {
    const Bytes request_path = path_bytes(request.executable_path);
    if (!canonical_absolute_path(request.executable_path) || request_path != identity.path ||
        !valid_identity(identity.file_identity) ||
        request_path.size() > std::numeric_limits<std::uint32_t>::max()) {
        return std::unexpected{Error::invalid_input};
    }
    Bytes record;
    record.reserve(record_magic.size() + sizeof(std::uint32_t) + request_path.size() +
                   sizeof(std::uint32_t) + identity.file_identity.size());
    record.insert(record.end(), record_magic.begin(), record_magic.end());
    append_u32(record, static_cast<std::uint32_t>(request_path.size()));
    record.insert(record.end(), request_path.begin(), request_path.end());
    append_u32(record, static_cast<std::uint32_t>(identity.file_identity.size()));
    record.insert(record.end(), identity.file_identity.begin(), identity.file_identity.end());
    return record;
}

} // namespace omarchy::privilege
