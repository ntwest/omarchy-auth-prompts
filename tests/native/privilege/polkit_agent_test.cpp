#include "polkit_agent.hpp"
#include "types.hpp"

#include <cstdint>
#include <iostream>
#include <memory>
#include <string_view>
#include <sys/socket.h>
#include <systemd/sd-bus-protocol.h>
#include <systemd/sd-bus.h>
#include <unistd.h>
#include <vector>

namespace privilege = omarchy::privilege;

namespace {
struct BusDeleter final {
    auto operator()(sd_bus *const bus) const noexcept -> void { (void)sd_bus_unref(bus); }
};
struct MessageDeleter final {
    auto operator()(sd_bus_message *const message) const noexcept -> void {
        (void)sd_bus_message_unref(message);
    }
};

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
        .object_path = "/org/omarchy/PrivilegeAgent/00000000000000000000000000000000",
        .action = "org.freedesktop.policykit.exec",
        .program = "/usr/bin/id",
        .cookie = "one-cookie",
        .caller_pid = 124,
        .subject_pid = 123,
        .offered_administrator_uids = {0U, 1000U},
    };
    const auto selected = privilege::validate_agent_challenge(binding, challenge);
    valid = check(selected.has_value() && *selected == 1000U, "enrolled offered uid") && valid;

    auto root_subject = binding;
    root_subject.subject_uid = 0U;
    valid = check(!privilege::validate_agent_challenge(root_subject, challenge).has_value(),
                  "uid-zero subject argument refused before Response2") &&
            valid;

    challenge.sender = ":1.41";
    valid = check(!privilege::validate_agent_challenge(binding, challenge).has_value(),
                  "wrong sender") &&
            valid;
    challenge.sender = ":1.42";

    challenge.cookie = "other-job-cookie";
    challenge.object_path = "/org/omarchy/PrivilegeAgent/00000000000000000000000000000001";
    valid = check(!privilege::validate_agent_challenge(binding, challenge).has_value(),
                  "cross-job callback path and cookie") &&
            valid;
    challenge.cookie = "one-cookie";
    challenge.object_path = "/org/omarchy/PrivilegeAgent/00000000000000000000000000000000";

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

    challenge.caller_pid = 125;
    valid = check(!privilege::validate_agent_challenge(binding, challenge).has_value(),
                  "wrong caller pid") &&
            valid;
    challenge.caller_pid = 124;

    challenge.subject_pid = 125;
    valid = check(!privilege::validate_agent_challenge(binding, challenge).has_value(),
                  "wrong subject pid") &&
            valid;
    challenge.subject_pid = 123;

    challenge.program.clear();
    valid = check(privilege::validate_agent_challenge(binding, challenge).has_value(),
                  "localized details omit program") &&
            valid;
    challenge.program = "/usr/bin/id";

    challenge.cookie.clear();
    valid = check(!privilege::validate_agent_challenge(binding, challenge).has_value(),
                  "empty cookie") &&
            valid;

    sd_bus *raw_bus = nullptr;
    sd_bus_message *raw_message = nullptr;
    if (sd_bus_new(&raw_bus) < 0) {
        return 1;
    }
    const std::unique_ptr<sd_bus, BusDeleter> bus{raw_bus};
    int sockets[2]{-1, -1};
    if (::socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) < 0) {
        return 1;
    }
    if (sd_bus_set_fd(bus.get(), sockets[0], sockets[0]) < 0) {
        (void)::close(sockets[0]);
        (void)::close(sockets[1]);
        return 1;
    }
    const int started = sd_bus_start(bus.get());
    (void)::close(sockets[1]);
    if (started < 0) {
        return 1;
    }
    if (sd_bus_message_new_method_call(
            bus.get(), &raw_message, "org.freedesktop.PolicyKit1",
            "/org/omarchy/PrivilegeAgent/00000000000000000000000000000000",
            "org.freedesktop.PolicyKit1.AuthenticationAgent", "BeginAuthentication") < 0) {
        return 1;
    }
    const std::unique_ptr<sd_bus_message, MessageDeleter> message{raw_message};
    const std::uint32_t uid = 0U;
    if (sd_bus_message_set_sender(message.get(), ":1.42") < 0 ||
        sd_bus_message_append(message.get(), "sss", "org.freedesktop.policykit.exec", "prompt",
                              "dialog-password") < 0 ||
        sd_bus_message_open_container(message.get(), SD_BUS_TYPE_ARRAY, "{ss}") < 0 ||
        sd_bus_message_append(message.get(), "{ss}", "polkit.caller-pid", "124") < 0 ||
        sd_bus_message_append(message.get(), "{ss}", "polkit.subject-pid", "123") < 0 ||
        sd_bus_message_close_container(message.get()) < 0 ||
        sd_bus_message_append(message.get(), "s", "one-cookie") < 0 ||
        sd_bus_message_open_container(message.get(), SD_BUS_TYPE_ARRAY, "(sa{sv})") < 0 ||
        sd_bus_message_open_container(message.get(), SD_BUS_TYPE_STRUCT, "sa{sv}") < 0 ||
        sd_bus_message_append(message.get(), "s", "unix-user") < 0 ||
        sd_bus_message_open_container(message.get(), SD_BUS_TYPE_ARRAY, "{sv}") < 0 ||
        sd_bus_message_open_container(message.get(), SD_BUS_TYPE_DICT_ENTRY, "sv") < 0 ||
        sd_bus_message_append(message.get(), "s", "uid") < 0 ||
        sd_bus_message_open_container(message.get(), SD_BUS_TYPE_VARIANT, "u") < 0 ||
        sd_bus_message_append(message.get(), "u", uid) < 0 ||
        sd_bus_message_close_container(message.get()) < 0 ||
        sd_bus_message_close_container(message.get()) < 0 ||
        sd_bus_message_close_container(message.get()) < 0 ||
        sd_bus_message_close_container(message.get()) < 0 ||
        sd_bus_message_close_container(message.get()) < 0 ||
        sd_bus_message_seal(message.get(), 1U, 0U) < 0) {
        return 1;
    }
    const auto parsed = privilege::detail::parse_agent_challenge(message.get());
    valid = check(parsed.has_value() && parsed->sender == ":1.42" &&
                      parsed->object_path ==
                          "/org/omarchy/PrivilegeAgent/00000000000000000000000000000000" &&
                      parsed->action == "org.freedesktop.policykit.exec" &&
                      parsed->program.empty() && parsed->cookie == "one-cookie" &&
                      parsed->caller_pid == 124 && parsed->subject_pid == 123 &&
                      parsed->offered_administrator_uids == std::vector<privilege::UserId>{0U},
                  "stock localized BeginAuthentication payload") &&
            valid;
    return valid ? 0 : 1;
}
