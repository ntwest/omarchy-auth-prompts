#include "seat_inbox_master_backend.hpp"
#include "seat_inbox_master_verifier.hpp"
#include "seat_service_configuration.hpp"
#include "types.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <iostream>
#include <memory>
#include <string_view>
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
    const std::string_view raw{
        "-----BEGIN OPENSSH PRIVATE "
        "KEY-----"
        "\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAASgAAABpzay1zc2gtZWQyNTUxOUBvcGVu"
        "c3NoLmNvbQAAACAEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAAAAARzc2g6AAAAfBI0VngSNFZ4AAAAGn"
        "NrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEAAAABHNz"
        "aDoFAAAADmZpeHR1cmUtaGFuZGxlAAAAAAAAAAx1bml0IGZpeHR1cmUBAgM=\n-----END OPENSSH PRIVATE "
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

} // namespace

auto main() -> int {
    return sealed_test_backend_requires_a_root_mapping() && selected_handle_pin_is_independent()
               ? 0
               : 1;
}
