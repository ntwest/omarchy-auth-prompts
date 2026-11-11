#include "interactive_exit.hpp"

#include "interactive_launch_wire.hpp"
#include "types.hpp"

#include <algorithm>
#include <bits/types/idtype_t.h>
#include <bits/types/siginfo_t.h>
#include <bits/waitflags.h>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <fcntl.h>
#include <poll.h>
#include <sys/poll.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

namespace omarchy::privilege {
namespace {

[[nodiscard]] auto valid_id(const RouteId &id) -> bool {
    return std::ranges::any_of(id.value,
                               [](const std::byte value) { return value != std::byte{}; });
}

[[nodiscard]] auto valid_id(const RequestId &id) -> bool {
    return std::ranges::any_of(id.value,
                               [](const std::byte value) { return value != std::byte{}; });
}

[[nodiscard]] auto valid_launcher(const ProcessIdentity &launcher) -> bool {
    return launcher.pid > 0 && launcher.start_identity != 0U;
}

[[nodiscard]] auto terminal_state(const siginfo_t &information) -> InteractiveExitState {
    if (information.si_code == CLD_EXITED && information.si_status >= 0 &&
        information.si_status <= 255) {
        return InteractiveExitExited{
            .exit_code = static_cast<std::uint8_t>(information.si_status),
        };
    }
    if ((information.si_code == CLD_KILLED || information.si_code == CLD_DUMPED) &&
        information.si_status > 0 && information.si_status <= 255) {
        return InteractiveExitSignaled{
            .signal = static_cast<std::uint8_t>(information.si_status),
        };
    }
    return InteractiveExitUnknown{};
}

} // namespace

auto InteractiveExitStore::key_for(const RouteId &route_id, const RequestId &scope_id,
                                   const ProcessIdentity &launcher) -> Key {
    return {
        .route_id = route_id.value,
        .scope_id = scope_id.value,
        .pid = launcher.pid,
        .start_identity = launcher.start_identity,
    };
}

InteractiveExitStore::~InteractiveExitStore() {
    for (auto &[key, entry] : entries_) {
        (void)key;
        if (entry.pidfd >= 0) {
            (void)::close(entry.pidfd);
        }
    }
}

auto InteractiveExitStore::retain(const RouteId &route_id, const RequestId &scope_id,
                                  const ProcessIdentity &launcher, const int launcher_pidfd)
    -> Result<void> {
    if (!valid_id(route_id) || !valid_id(scope_id) || !valid_launcher(launcher) ||
        launcher_pidfd < 0) {
        return std::unexpected{Error::invalid_input};
    }
    const Key key = key_for(route_id, scope_id, launcher);
    if (entries_.contains(key)) {
        return std::unexpected{Error::denied};
    }
    const int duplicate = ::fcntl(launcher_pidfd, F_DUPFD_CLOEXEC, STDERR_FILENO + 1);
    if (duplicate < 0) {
        return std::unexpected{Error::unavailable};
    }
    entries_.emplace(key, Entry{.pidfd = duplicate});
    return {};
}

auto InteractiveExitStore::query(const RouteId &route_id, const RequestId &scope_id,
                                 const ProcessIdentity &launcher) -> Result<InteractiveExitRecord> {
    if (!valid_id(route_id) || !valid_id(scope_id) || !valid_launcher(launcher)) {
        return std::unexpected{Error::invalid_input};
    }
    const auto found = entries_.find(key_for(route_id, scope_id, launcher));
    if (found == entries_.end()) {
        return std::unexpected{Error::denied};
    }
    Entry &entry = found->second;
    if (!entry.waitid_called) {
        pollfd ready{
            .fd = entry.pidfd,
            .events = POLLIN,
            .revents = 0,
        };
        const int poll_result = ::poll(&ready, 1U, 0);
        if (poll_result < 0 && errno != EINTR) {
            entry.waitid_called = true;
            entry.state = InteractiveExitUnknown{};
        } else if (poll_result > 0 && (static_cast<unsigned short>(ready.revents) &
                                       static_cast<unsigned short>(POLLIN)) != 0U) {
            siginfo_t information{};
            entry.waitid_called = true;
            if (::waitid(P_PIDFD, static_cast<id_t>(entry.pidfd), &information,
                         WEXITED | WNOHANG) != 0) {
                entry.state = InteractiveExitUnknown{};
            } else {
                entry.state = terminal_state(information);
            }
        }
    }
    return InteractiveExitRecord{
        .route_id = route_id,
        .scope_id = scope_id,
        .launcher = launcher,
        .state = entry.state,
    };
}

} // namespace omarchy::privilege
