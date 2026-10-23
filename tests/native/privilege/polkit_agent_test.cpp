#include "polkit_agent.hpp"
#include "types.hpp"

#include <iostream>
#include <string_view>

namespace privilege = omarchy::privilege;

namespace {
auto check(const bool condition, const std::string_view name) -> bool {
    if (!condition) {
        std::cerr << "failed: " << name << '\n';
    }
    return condition;
}
} // namespace

auto main() -> int {
    bool valid = true;
    const privilege::RequestId empty_id{};
    const privilege::AgentBinding binding{
        .authority_bus_owner = ":1.42",
        .action = "org.freedesktop.policykit.exec",
        .program = "/usr/bin/id",
        .request_id = empty_id,
        .subject_uid = 1000U,
        .permitted_administrator_uids = {1000U},
        .parent_pid = 123,
        .parent_start = 1U,
        .child_pid = 124,
        .child_start = 2U,
        .parent_pidfd = -1,
        .child_pidfd = -1,
        .deadline = {},
        .coordinator_mutex = nullptr,
        .stop_authentication = nullptr,
    };
    privilege::AgentChallenge challenge{
        .sender = ":1.42",
        .action = "org.freedesktop.policykit.exec",
        .program = "/usr/bin/id",
        .cookie = "one-cookie",
        .offered_administrator_uids = {0U, 1000U},
    };
    const auto selected = privilege::validate_agent_challenge(binding, challenge);
    valid = check(selected.has_value() && *selected == 1000U, "enrolled offered uid") && valid;

    challenge.sender = ":1.41";
    valid = check(!privilege::validate_agent_challenge(binding, challenge).has_value(),
                  "wrong sender") &&
            valid;
    challenge.sender = ":1.42";

    challenge.offered_administrator_uids = {0U};
    valid = check(!privilege::validate_agent_challenge(binding, challenge).has_value(),
                  "disallowed uid") &&
            valid;
    challenge.offered_administrator_uids = {1000U};

    challenge.program = "/usr/bin/false";
    valid = check(!privilege::validate_agent_challenge(binding, challenge).has_value(),
                  "wrong program") &&
            valid;
    challenge.program = "/usr/bin/id";

    challenge.cookie.clear();
    valid = check(!privilege::validate_agent_challenge(binding, challenge).has_value(),
                  "empty cookie") &&
            valid;
    return valid ? 0 : 1;
}
