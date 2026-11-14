#include "seat_inbox_master_backend.hpp"
#include "seat_inbox_master_verifier.hpp"
#include "seat_service_configuration.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <iostream>
#include <memory>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <system_error>
#include <unistd.h>
#include <utility>

namespace privilege = omarchy::privilege;

namespace {

[[nodiscard]] auto check(const bool condition, const std::string_view name) -> bool {
    if (!condition) {
        std::cerr << "failed: " << name << '\n';
    }
    return condition;
}

template <std::size_t Size>
[[nodiscard]] auto filled(const std::uint8_t start) -> std::array<std::byte, Size> {
    std::array<std::byte, Size> result{};
    for (std::size_t index{}; index < result.size(); ++index) {
        result[index] = static_cast<std::byte>(start + index);
    }
    return result;
}

class Runner final : public privilege::SeatInboxControlCommandRunner {
  public:
    [[nodiscard]] auto check(const privilege::SeatInboxMappedRoute &,
                             const privilege::SeatInboxRuntimeRecord &record)
        -> privilege::Result<privilege::ProcessId> override {
        ++calls;
        return record.master.pid;
    }
    unsigned int calls{};
};

[[nodiscard]] auto mapping() -> privilege::SeatInboxMappedRoute {
    return {
        .route_id = {.value = filled<16U>(1U)},
        .selected_key = {.value = {std::byte{'k'}}},
        .generation = 1U,
        .requester_broker = {.pinned_key = {std::byte{'r'}}},
        .target_broker = {.pinned_key = {std::byte{'t'}}},
        .seat_broker = {.pinned_key = {std::byte{'s'}}},
        .host =
            {
                .id = "target-host",
                .address = "10.0.0.8",
                .port = 22U,
                .public_key = "host",
                .identity_file = "/tmp/id",
                .security_key_public = "key",
            },
        .record_key = filled<32U>(2U),
    };
}

[[nodiscard]] auto sealed_test_backend_requires_a_root_mapping() -> bool {
    auto runner = std::make_unique<Runner>();
    const auto missing = privilege::create_seat_inbox_master_backend_for_testing(
        {.runtime_base = "/tmp", .mappings = {}}, std::move(runner));
    const auto sealed = privilege::create_seat_inbox_master_backend_for_testing(
        {.runtime_base = "/tmp", .mappings = {mapping()}}, std::make_unique<Runner>());
    return check(!missing.has_value() && missing.error() == privilege::Error::invalid_input,
                 "backend refuses an empty root mapping") &&
           check(sealed.has_value(), "sealed backend accepts a root mapping without live SSH");
}

[[nodiscard]] auto selected_handle_pin_is_independent() -> bool {
    const std::string_view raw{"-----BEGIN OPENSSH PRIVATE "
                               "KEY-----"
                               "\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAA"
                               "AAAABAAAASgAAABpzay1zc2gtZWQyNTUxOUBvcGVu"
                               "c3NoLmNvbQAAACAEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB"
                               "AQEBAQEBAAAAARzc2g6AAAAfBI0VngSNFZ4AAAAGn"
                               "NrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIAQEBAQEBAQ"
                               "EBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEAAAABHNz"
                               "aDoFAAAADmZpeHR1cmUtaGFuZGxlAAAAAAAAAAx1bml0IGZpe"
                               "HR1cmUBAgM=\n-----END OPENSSH PRIVATE "
                               "KEY-----\n"};
    const std::string_view key{"sk-ssh-ed25519@openssh.com "
                               "AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIAQEBAQEBAQEBAQEBAQEBAQ"
                               "EBAQEBAQEBAQEBAQEBAQEAAAABHNzaDo="};
    return check(privilege::detail::seat_inbox_private_handle_matches_for_testing(raw, key),
                 "valid SK handle matches enrolled public pin") &&
           check(!privilege::detail::seat_inbox_private_handle_matches_for_testing(
                     raw, "sk-ssh-ed25519@openssh.com AQID"),
                 "different root public pin refuses") &&
           check(!privilege::detail::seat_inbox_private_handle_matches_for_testing(
                     raw.substr(0U, raw.size() - 1U), key),
                 "truncated handle refuses");
}

[[nodiscard]] auto borrowed_records_require_an_explicit_safe_control_path() -> bool {
    const std::filesystem::path root{"/run/user/1000/private"};
    const auto dedicated =
        privilege::detail::seat_inbox_record_control_for_testing(R"({"version":1})", root);
    const auto borrowed = privilege::detail::seat_inbox_record_control_for_testing(
        R"({"version":2,"transport":"borrowed","borrowed_control":"/home/ntw/.ssh/cm"})", root);
    bool valid = check(dedicated && *dedicated == root / "control",
                       "version one retains dedicated control") &&
                 check(borrowed && *borrowed == "/home/ntw/.ssh/cm",
                       "version two selects explicit borrowed control");
    constexpr std::array<std::string_view, 8U> malformed{
        R"({"version":3,"transport":"borrowed","borrowed_control":"/home/ntw/.ssh/cm"})",
        R"({"version":2,"borrowed_control":"/home/ntw/.ssh/cm"})",
        R"({"version":2,"transport":"private","borrowed_control":"/home/ntw/.ssh/cm"})",
        R"({"version":2,"transport":"borrowed"})",
        R"({"version":2,"transport":"borrowed","borrowed_control":"relative/cm"})",
        R"({"version":2,"transport":"borrowed","borrowed_control":"/home/ntw/../cm"})",
        R"({"version":2,"transport":"borrowed","borrowed_control":""})",
        R"({"version":2,"transport":"borrowed","borrowed_control":"/a","borrowed_control":"/b"})",
    };
    for (const auto record : malformed) {
        valid = check(!privilege::detail::seat_inbox_record_control_for_testing(record, root),
                      "ambiguous or unsafe borrowed control refuses") &&
                valid;
    }
    return valid;
}

[[nodiscard]] auto borrowed_socket_requires_the_kernel_peer_identity() -> bool {
    const std::filesystem::path root{
        "/tmp/borrowed-ssh-test-" + std::to_string(::getpid()) + "-" +
        std::to_string(std::chrono::steady_clock::now().time_since_epoch().count())};
    std::error_code error;
    if (!std::filesystem::create_directory(root, error) || error) {
        return check(false, "create peer fixture");
    }
    const auto temporary = root / "control.temporary";
    const auto published = root / "control";
    const auto path = temporary.string();
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    std::ranges::copy(path, address.sun_path);
    int socket = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    bool valid =
        socket >= 0 &&
        ::bind(socket, reinterpret_cast<const sockaddr *>(&address), sizeof(address)) == 0 &&
        ::listen(socket, 16) == 0 && ::link(temporary.c_str(), published.c_str()) == 0 &&
        ::unlink(temporary.c_str()) == 0;
    if (valid) {
        privilege::SeatInboxRuntimeRecord record{
            .master = {.uid = ::getuid(), .pid = ::getpid(), .start_identity = 1U},
            .root = root,
            .control = published,
            .borrowed = true,
        };
        valid = check(privilege::detail::seat_inbox_borrowed_peer_matches_for_testing(record),
                      "published OpenSSH control path maps to the inherited kernel listener");
        ++record.master.pid;
        valid = check(!privilege::detail::seat_inbox_borrowed_peer_matches_for_testing(record),
                      "a socket cannot claim another process") &&
                valid;
        --record.master.pid;
        ++record.master.uid;
        valid = check(!privilege::detail::seat_inbox_borrowed_peer_matches_for_testing(record),
                      "a socket cannot claim another user") &&
                valid;
        --record.master.uid;
        std::array<int, 2U> barrier{-1, -1};
        const bool piped = ::pipe(barrier.data()) == 0;
        const auto child = piped ? ::fork() : -1;
        if (child == 0) {
            static_cast<void>(::close(barrier[1]));
            char byte{};
            static_cast<void>(::read(barrier[0], &byte, 1U));
            ::_exit(0);
        }
        if (child > 0) {
            static_cast<void>(::close(socket));
            socket = -1;
            static_cast<void>(::close(barrier[0]));
            record.master.pid = child;
            valid = check(privilege::detail::seat_inbox_borrowed_peer_matches_for_testing(record),
                          "persistent master may inherit its listening socket") &&
                    valid;
            record.master.pid = ::getpid();
            valid = check(!privilege::detail::seat_inbox_borrowed_peer_matches_for_testing(record),
                          "the creator no longer owns the inherited listener") &&
                    valid;
            static_cast<void>(::close(barrier[1]));
            int status{};
            valid = (::waitpid(child, &status, 0) == child && status == 0) && valid;
        } else {
            valid = false;
            if (piped) {
                static_cast<void>(::close(barrier[0]));
                static_cast<void>(::close(barrier[1]));
            }
        }
    }
    if (socket >= 0) {
        static_cast<void>(::close(socket));
    }
    std::filesystem::remove_all(root, error);
    return valid && !error;
}

[[nodiscard]] auto borrowed_paths_allow_readable_but_not_writable_ancestors() -> bool {
    using privilege::detail::seat_inbox_borrowed_directory_mode_for_testing;
    return check(seat_inbox_borrowed_directory_mode_for_testing(S_IFDIR | 0755U, 1000U, 1000U) &&
                     seat_inbox_borrowed_directory_mode_for_testing(S_IFDIR | 0700U, 1000U, 1000U),
                 "a 0755 home with 0700 SSH directory is allowed") &&
           check(
               !seat_inbox_borrowed_directory_mode_for_testing(S_IFDIR | 0775U, 1000U, 1000U) &&
                   !seat_inbox_borrowed_directory_mode_for_testing(S_IFLNK | 0700U, 1000U, 1000U) &&
                   !seat_inbox_borrowed_directory_mode_for_testing(S_IFDIR | 0755U, 1001U, 1000U),
               "writable, symbolic or untrusted ancestors refuse");
}

} // namespace

auto main() -> int {
    return sealed_test_backend_requires_a_root_mapping() && selected_handle_pin_is_independent() &&
                   borrowed_records_require_an_explicit_safe_control_path() &&
                   borrowed_socket_requires_the_kernel_peer_identity() &&
                   borrowed_paths_allow_readable_but_not_writable_ancestors()
               ? 0
               : 1;
}
