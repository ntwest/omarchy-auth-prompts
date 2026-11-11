#include "seat_inbox_process_supervisor.hpp"
#include "seat_inbox_runtime.hpp"
#include "seat_inbox_supervisor.hpp"
#include "types.hpp"

#include <array>
#include <cstddef>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <poll.h>
#include <string_view>
#include <sys/poll.h>
#include <unistd.h>

namespace privilege = omarchy::privilege;
namespace runtime = privilege::inbox_runtime;

namespace {
[[nodiscard]] auto fixture(const std::string_view mode) -> int {
    const char *const omarchy_path = std::getenv("OMARCHY_PATH");
    if (omarchy_path == nullptr || std::string_view{omarchy_path} != "/usr/share/omarchy") {
        return 5;
    }
    const auto init = runtime::receive_packet(3);
    if (!init) {
        return 2;
    }
    if (mode == "--fixture-wrong") {
        const std::array<std::byte, 1U> bad{std::byte{2}};
        return runtime::send_packet(3, bad) ? 0 : 3;
    }
    if (mode == "--fixture-exit") {
        return 0;
    }
    if (!runtime::send_packet(3, *init)) {
        return 4;
    }
    pollfd channel{.fd = 3, .events = POLLIN, .revents = 0};
    static_cast<void>(::poll(&channel, 1U, -1));
    return 0;
}
[[nodiscard]] auto check(const bool condition, const std::string_view label) -> bool {
    if (!condition) {
        std::cerr << "failed: " << label << '\n';
    }
    return condition;
}
[[nodiscard]] auto exercise(const std::filesystem::path &executable) -> bool {
    const privilege::RouteId route{.value = {std::byte{1}}};
    const privilege::SeatInboxMasterLease lease{
        .route_id = route,
        .selected_key = {.value = {std::byte{'k'}}},
        .common_generation = 7U,
        .requester_broker = {.pinned_key = {std::byte{'r'}}},
        .seat_broker = {.pinned_key = {std::byte{'s'}}},
        .master = {.uid = 1000U, .pid = 1, .start_identity = 1U},
    };
    const auto ready = privilege::seat_inbox_child_readiness(lease);
    if (!ready) {
        return false;
    }
    auto supervisor = privilege::detail::create_seat_inbox_process_supervisor_for_testing({
        .executable = executable,
        .arguments = {executable.string(), "--fixture-hold"},
        .uid = ::getuid(),
        .route_id = route,
        .readiness = *ready,
    });
    if (!check(supervisor.has_value(), "fixture supervisor exists")) {
        return false;
    }
    auto child = (*supervisor)->launch(lease);
    if (!check(child.has_value(), "real child completes readiness")) {
        return false;
    }
    if (!check((*supervisor)->current(*child).has_value(), "held child is current")) {
        return false;
    }
    auto substituted = *child;
    ++substituted.controller.start_identity;
    if (!check(!(*supervisor)->current(substituted),
               "copied identity cannot replace held process")) {
        return false;
    }
    (*supervisor)->close(substituted);
    if (!check((*supervisor)->current(*child).has_value(),
               "foreign close preserves actual child")) {
        return false;
    }
    (*supervisor)->close(*child);
    if (!check(!(*supervisor)->current(*child), "closed controller cannot sign")) {
        return false;
    }
    for (const std::string_view mode : {"--fixture-wrong", "--fixture-exit"}) {
        auto refused = privilege::detail::create_seat_inbox_process_supervisor_for_testing({
            .executable = executable,
            .arguments = {executable.string(), std::string{mode}},
            .uid = ::getuid(),
            .route_id = route,
            .readiness = *ready,
        });
        if (!refused ||
            !check(!(*refused)->launch(lease), "bad readiness or exited child refuses")) {
            return false;
        }
    }
    return true;
}
} // namespace

auto main(const int argc, char *const *argv) -> int {
    if (argc == 2) {
        return fixture(argv[1]);
    }
    return exercise(std::filesystem::canonical(argv[0])) ? 0 : 1;
}
