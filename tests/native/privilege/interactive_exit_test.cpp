#include "interactive_exit.hpp"
#include "interactive_launch_wire.hpp"
#include "types.hpp"

#include <array>
#include <cstddef>
#include <expected>
#include <iostream>
#include <sys/syscall.h>
#include <unistd.h>
#include <variant>

namespace privilege = omarchy::privilege;

namespace {

[[nodiscard]] auto check(const bool condition, const char *const name) -> bool {
    if (!condition) {
        std::cerr << "failed: " << name << '\n';
    }
    return condition;
}

[[nodiscard]] auto route_id() -> privilege::RouteId {
    privilege::RouteId value;
    value.value.front() = std::byte{1};
    return value;
}

[[nodiscard]] auto scope_id() -> privilege::RequestId {
    privilege::RequestId value;
    value.value.front() = std::byte{2};
    return value;
}

[[nodiscard]] auto wait_for_exit(privilege::InteractiveExitStore &store,
                                 const privilege::ProcessIdentity &launcher)
    -> privilege::Result<privilege::InteractiveExitRecord> {
    for (std::size_t attempt{}; attempt < 10'000U; ++attempt) {
        const auto result = store.query(route_id(), scope_id(), launcher);
        if (!result.has_value() ||
            !std::holds_alternative<privilege::InteractiveExitRunning>(result->state)) {
            return result;
        }
    }
    return std::unexpected{privilege::Error::unavailable};
}

[[nodiscard]] auto stores_one_waitid_derived_terminal_result() -> bool {
    std::array<int, 2> ready{};
    if (::pipe(ready.data()) != 0) {
        return false;
    }
    const auto child = ::fork();
    if (child < 0) {
        (void)::close(ready[0]);
        (void)::close(ready[1]);
        return false;
    }
    if (child == 0) {
        (void)::close(ready[1]);
        std::byte release{};
        (void)::read(ready[0], &release, 1U);
        (void)::close(ready[0]);
        ::_exit(42);
    }
    (void)::close(ready[0]);
    const int pidfd = static_cast<int>(::syscall(SYS_pidfd_open, child, 0U));
    if (pidfd < 0) {
        (void)::close(ready[1]);
        return false;
    }
    const privilege::ProcessIdentity launcher{
        .uid = 1'000U,
        .pid = static_cast<privilege::ProcessId>(child),
        .start_identity = 17U,
    };
    privilege::InteractiveExitStore store;
    const auto retained = store.retain(route_id(), scope_id(), launcher, pidfd);
    (void)::close(pidfd);
    const auto running = retained.has_value() ? store.query(route_id(), scope_id(), launcher)
                                              : privilege::Result<privilege::InteractiveExitRecord>{
                                                    std::unexpected{retained.error()}};
    const std::byte release{1};
    const bool released = ::write(ready[1], &release, 1U) == 1;
    (void)::close(ready[1]);
    const auto terminal = wait_for_exit(store, launcher);
    const auto *const exited = terminal.has_value()
                                   ? std::get_if<privilege::InteractiveExitExited>(&terminal->state)
                                   : nullptr;
    return check(retained.has_value(), "retains a private pidfd duplicate") &&
           check(running.has_value() &&
                     std::holds_alternative<privilege::InteractiveExitRunning>(running->state),
                 "readiness has no inferred exit status") &&
           check(released, "child release writes") &&
           check(exited != nullptr && exited->exit_code == 42U, "waitid supplies the exit code") &&
           check(!store.retain(route_id(), scope_id(), launcher, -1).has_value(),
                 "duplicate or invalid records refuse") &&
           check(!store
                      .query(route_id(), scope_id(),
                             {.uid = 1'000U, .pid = launcher.pid, .start_identity = 18U})
                      .has_value(),
                 "mismatched start identity refuses");
}

} // namespace

auto main() -> int { return stores_one_waitid_derived_terminal_result() ? 0 : 1; }
