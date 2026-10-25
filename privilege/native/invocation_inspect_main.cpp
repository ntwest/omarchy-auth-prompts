#include "invocation_inspect.hpp"
#include "launcher.hpp"
#include "types.hpp"

#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdlib>
#include <iostream>
#include <string_view>
#include <unistd.h>

namespace privilege = omarchy::privilege;

namespace {

constexpr privilege::UserId managed_uid{1000U};

[[nodiscard]] auto path_bytes(const std::string_view path) -> privilege::Bytes {
    privilege::Bytes result;
    result.reserve(path.size());
    for (const char character : path) {
        result.push_back(static_cast<std::byte>(static_cast<unsigned char>(character)));
    }
    return result;
}

[[nodiscard]] auto write_record(const privilege::ByteView record) -> bool {
    std::size_t offset{};
    while (offset < record.size()) {
        const auto count = ::write(STDOUT_FILENO, record.data() + offset, record.size() - offset);
        if (count < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        if (count == 0) {
            return false;
        }
        offset += static_cast<std::size_t>(count);
    }
    return true;
}

auto refused() -> int {
    std::cerr << "refused\n";
    return EXIT_FAILURE;
}

} // namespace

auto main(const int argc, char *const *const argv) -> int {
    if (argc != 2 || argv == nullptr || argv[0] == nullptr || argv[1] == nullptr ||
        ::getuid() != managed_uid || ::geteuid() != managed_uid) {
        return refused();
    }
    const std::array<std::string_view, 1U> arguments{argv[1]};
    const auto request = privilege::parse_invocation_inspection_arguments(arguments);
    if (!request.has_value()) {
        return refused();
    }
    const auto identity =
        privilege::measure_executable_identity(path_bytes(request->executable_path), managed_uid);
    if (!identity.has_value()) {
        return refused();
    }
    const auto record = privilege::encode_invocation_inspection_record(*request, *identity);
    return record.has_value() && write_record(*record) ? EXIT_SUCCESS : refused();
}
