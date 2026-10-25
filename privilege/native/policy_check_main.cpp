// Offline admission check for root enrollment. It deliberately has no filesystem input.
#include "broker.hpp"
#include "policy_check.hpp"
#include "types.hpp"

#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdlib>
#include <expected>
#include <optional>
#include <unistd.h>
#include <utility>

namespace {

namespace privilege = omarchy::privilege;

[[nodiscard]] auto read_document() -> std::optional<privilege::Bytes> {
    privilege::Bytes document;
    document.reserve(4096U);
    std::array<std::byte, 4096U> chunk{};
    while (document.size() <= privilege::Limits::maximum_frame_bytes) {
        const auto count = ::read(STDIN_FILENO, chunk.data(), chunk.size());
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count < 0) {
            return std::nullopt;
        }
        if (count == 0) {
            return document.size() <= privilege::Limits::maximum_frame_bytes
                       ? std::optional<privilege::Bytes>{std::move(document)}
                       : std::nullopt;
        }
        const auto received = static_cast<std::size_t>(count);
        const auto remaining = privilege::Limits::maximum_frame_bytes - document.size();
        if (received > remaining) {
            return std::nullopt;
        }
        document.insert(document.end(), chunk.begin(),
                        chunk.begin() + static_cast<std::ptrdiff_t>(received));
    }
    return std::nullopt;
}

[[nodiscard]] auto write_verified() -> bool {
    constexpr std::array<std::byte, 16U> response{
        std::byte{'p'}, std::byte{'o'}, std::byte{'l'}, std::byte{'i'},
        std::byte{'c'}, std::byte{'y'}, std::byte{'='}, std::byte{'v'},
        std::byte{'e'}, std::byte{'r'}, std::byte{'i'}, std::byte{'f'},
        std::byte{'i'}, std::byte{'e'}, std::byte{'d'}, std::byte{'\n'},
    };
    std::size_t offset{};
    while (offset < response.size()) {
        const auto count =
            ::write(STDOUT_FILENO, response.data() + offset, response.size() - offset);
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count <= 0) {
            return false;
        }
        offset += static_cast<std::size_t>(count);
    }
    return true;
}

} // namespace

auto omarchy::privilege::policy_check_main(const int argc, char *const *const argv) -> int {
    if (argc != 1 || argv == nullptr || argv[0] == nullptr) {
        return EXIT_FAILURE;
    }
    const auto document = read_document();
    const auto policy = document.has_value()
                            ? privilege::parse_root_policy_document(*document)
                            : privilege::Result<privilege::RootPolicy>{
                                  std::unexpected{privilege::Error::invalid_input}};
    return policy.has_value() && write_verified() ? EXIT_SUCCESS : EXIT_FAILURE;
}
