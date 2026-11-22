#include "polkit_agent.hpp"

#include "authority_instance.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <expected>
#include <fcntl.h>
#include <fstream>
#include <memory>
#include <mutex>
#include <optional>
#include <poll.h>
#include <string>
#include <string_view>
#include <sys/poll.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <system_error>
#include <systemd/sd-bus-protocol.h>
#include <systemd/sd-bus.h>
#include <unistd.h>
#include <utility>

namespace omarchy::privilege {
namespace {
constexpr char authority_name[] = "org.freedesktop.PolicyKit1";
constexpr char authority_path[] = "/org/freedesktop/PolicyKit1/Authority";
constexpr char authority_interface[] = "org.freedesktop.PolicyKit1.Authority";
constexpr char agent_interface[] = "org.freedesktop.PolicyKit1.AuthenticationAgent";
constexpr char lab_death_path[] = "/run/omarchy-privilege-lab/agent-death-on-begin";
constexpr std::string_view lab_death_token{"kill-after-bound-begin-v1\n"};

auto lab_agent_death_interlock() -> bool {
    if (::geteuid() != 0) {
        return false;
    }
    std::ifstream dmi{"/sys/class/dmi/id/product_name"};
    std::ifstream guest{"/etc/omarchy-privilege-lab-guest"};
    std::string product;
    std::string sentinel;
    std::getline(dmi, product);
    std::getline(guest, sentinel);
    if (product != "PrivilegeLab" || sentinel != "omarchy-privilege-lab-v1") {
        return false;
    }
    const int descriptor = ::open(lab_death_path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (descriptor < 0) {
        return false;
    }
    struct stat metadata{};
    std::array<char, lab_death_token.size()> value{};
    const bool valid =
        ::fstat(descriptor, &metadata) == 0 && S_ISREG(metadata.st_mode) && metadata.st_uid == 0 &&
        metadata.st_nlink == 1U &&
        (metadata.st_mode & static_cast<mode_t>(07777)) == static_cast<mode_t>(0600) &&
        std::cmp_equal(metadata.st_size, value.size()) &&
        std::cmp_equal(::read(descriptor, value.data(), value.size()), value.size()) &&
        std::string_view{value.data(), value.size()} == lab_death_token;
    (void)::close(descriptor);
    return valid;
}

auto report_lab_agent_stage(const char *const stage) -> void {
    if (::access("/etc/omarchy-privilege-lab-guest", F_OK) != 0) {
        return;
    }
    (void)::fputs("privilege_agent stage=", stderr);
    (void)::fputs(stage, stderr);
    (void)::fputc('\n', stderr);
}

struct BusDeleter final {
    auto operator()(sd_bus *bus) const noexcept -> void { (void)sd_bus_unref(bus); }
};
struct MessageDeleter final {
    auto operator()(sd_bus_message *message) const noexcept -> void {
        (void)sd_bus_message_unref(message);
    }
};
struct SlotDeleter final {
    auto operator()(sd_bus_slot *slot) const noexcept -> void { (void)sd_bus_slot_unref(slot); }
};
using Bus = std::unique_ptr<sd_bus, BusDeleter>;
using Message = std::unique_ptr<sd_bus_message, MessageDeleter>;
using Slot = std::unique_ptr<sd_bus_slot, SlotDeleter>;

auto text_of(const Bytes &bytes) -> std::string {
    std::string result;
    result.reserve(bytes.size());
    for (const std::byte value : bytes) {
        result.push_back(static_cast<char>(std::to_integer<unsigned char>(value)));
    }
    return result;
}

auto hex_id(const RequestId &id) -> std::string {
    constexpr std::string_view digits{"0123456789abcdef"};
    std::string result;
    result.reserve(id.value.size() * 2U);
    for (const std::byte value : id.value) {
        const auto number = std::to_integer<unsigned char>(value);
        result.push_back(digits[number >> 4U]);
        result.push_back(digits[number & 0x0fU]);
    }
    return result;
}

auto process_start(const ProcessId pid) -> ProcessStartIdentity {
    if (pid <= 0) {
        return 0U;
    }
    std::ifstream input{"/proc/" + std::to_string(pid) + "/stat"};
    std::string line;
    std::getline(input, line);
    const auto end = line.rfind(')');
    if (end == std::string::npos) {
        return 0U;
    }
    std::size_t cursor = end + 2U;
    for (int field = 3; field < 22; ++field) {
        cursor = line.find(' ', cursor);
        if (cursor == std::string::npos) {
            return 0U;
        }
        ++cursor;
    }
    ProcessStartIdentity result{};
    while (cursor < line.size() && line[cursor] >= '0' && line[cursor] <= '9') {
        const auto digit = static_cast<ProcessStartIdentity>(line[cursor] - '0');
        if (result > (UINT64_MAX - digit) / 10U) {
            return 0U;
        }
        result = result * 10U + digit;
        ++cursor;
    }
    return result;
}

auto live_pidfd(const int descriptor) -> bool {
    if (descriptor < 0) {
        return false;
    }
    struct pollfd item{.fd = descriptor, .events = POLLIN, .revents = 0};
    return ::poll(&item, 1U, 0) == 0;
}

auto parse_positive_pid(const std::string_view text) -> std::optional<ProcessId> {
    ProcessId pid{};
    const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), pid);
    if (error != std::errc{} || end != text.data() + text.size() || pid <= 0) {
        return std::nullopt;
    }
    return pid;
}

auto assign_detail(AgentChallenge &challenge, const std::string_view key,
                   const std::string_view value) -> bool {
    if (key == "program") {
        if (!challenge.program.empty() || value.empty()) {
            report_lab_agent_stage("program_duplicate_or_empty");
            return false;
        }
        challenge.program = value;
    } else if (key == "polkit.caller-pid") {
        const auto pid = parse_positive_pid(value);
        if (!pid.has_value() || challenge.caller_pid != 0) {
            report_lab_agent_stage("caller_pid_invalid");
            return false;
        }
        challenge.caller_pid = *pid;
    } else if (key == "polkit.subject-pid") {
        const auto pid = parse_positive_pid(value);
        if (!pid.has_value() || challenge.subject_pid != 0) {
            report_lab_agent_stage("subject_pid_invalid");
            return false;
        }
        challenge.subject_pid = *pid;
    }
    return true;
}

auto parse_challenge_details(sd_bus_message *const message, AgentChallenge &challenge) -> bool {
    if (sd_bus_message_enter_container(message, SD_BUS_TYPE_ARRAY, "{ss}") < 0) {
        report_lab_agent_stage("details_enter");
        return false;
    }
    for (;;) {
        const int entered = sd_bus_message_enter_container(message, SD_BUS_TYPE_DICT_ENTRY, "ss");
        if (entered == 0) {
            break;
        }
        if (entered < 0) {
            report_lab_agent_stage("detail_entry");
            return false;
        }
        const char *key = nullptr;
        const char *value = nullptr;
        if (sd_bus_message_read(message, "ss", &key, &value) < 0 || key == nullptr ||
            value == nullptr || sd_bus_message_exit_container(message) < 0) {
            report_lab_agent_stage("detail_read");
            return false;
        }
        if (!assign_detail(challenge, key, value)) {
            return false;
        }
    }
    if (sd_bus_message_exit_container(message) < 0) {
        report_lab_agent_stage("details_exit");
        return false;
    }
    if (challenge.caller_pid <= 0 || challenge.subject_pid <= 0) {
        report_lab_agent_stage("pid_details_missing");
        return false;
    }
    return true;
}

auto parse_identity(sd_bus_message *const message) -> Result<std::pair<std::string, UserId>> {
    const char *kind = nullptr;
    if (sd_bus_message_read(message, "s", &kind) < 0 || kind == nullptr ||
        sd_bus_message_enter_container(message, SD_BUS_TYPE_ARRAY, "{sv}") < 0) {
        report_lab_agent_stage("identity_header");
        return std::unexpected{Error::invalid_input};
    }
    UserId uid{};
    bool saw_uid = false;
    for (;;) {
        const int entered = sd_bus_message_enter_container(message, SD_BUS_TYPE_DICT_ENTRY, "sv");
        if (entered == 0) {
            break;
        }
        if (entered < 0) {
            report_lab_agent_stage("identity_entry");
            return std::unexpected{Error::invalid_input};
        }
        const char *key = nullptr;
        if (sd_bus_message_read(message, "s", &key) < 0 || key == nullptr) {
            report_lab_agent_stage("identity_key");
            return std::unexpected{Error::invalid_input};
        }
        if (std::string_view{key} == "uid") {
            if (saw_uid || sd_bus_message_enter_container(message, SD_BUS_TYPE_VARIANT, "u") < 0 ||
                sd_bus_message_read(message, "u", &uid) < 0 ||
                sd_bus_message_exit_container(message) < 0) {
                report_lab_agent_stage("identity_uid");
                return std::unexpected{Error::invalid_input};
            }
            saw_uid = true;
        } else if (sd_bus_message_skip(message, "v") < 0) {
            report_lab_agent_stage("identity_other_value");
            return std::unexpected{Error::invalid_input};
        }
        if (sd_bus_message_exit_container(message) < 0) {
            report_lab_agent_stage("identity_entry_exit");
            return std::unexpected{Error::invalid_input};
        }
    }
    if (sd_bus_message_exit_container(message) < 0 || !saw_uid) {
        report_lab_agent_stage("identity_missing_uid");
        return std::unexpected{Error::invalid_input};
    }
    return std::pair{std::string{kind}, uid};
}

auto parse_challenge(sd_bus_message *const message) -> Result<AgentChallenge> {
    const char *action = nullptr;
    if (sd_bus_message_read(message, "s", &action) < 0 || action == nullptr ||
        sd_bus_message_skip(message, "ss") < 0) {
        report_lab_agent_stage("challenge_header");
        return std::unexpected{Error::invalid_input};
    }
    AgentChallenge result;
    const char *sender = sd_bus_message_get_sender(message);
    const char *path = sd_bus_message_get_path(message);
    if (sender == nullptr || path == nullptr) {
        report_lab_agent_stage("challenge_sender");
        return std::unexpected{Error::invalid_input};
    }
    result.sender = sender;
    result.object_path = path;
    result.action = action;
    if (!parse_challenge_details(message, result)) {
        return std::unexpected{Error::invalid_input};
    }
    const char *cookie = nullptr;
    if (sd_bus_message_read(message, "s", &cookie) < 0 || cookie == nullptr ||
        sd_bus_message_enter_container(message, SD_BUS_TYPE_ARRAY, "(sa{sv})") < 0) {
        report_lab_agent_stage("challenge_cookie_identities");
        return std::unexpected{Error::invalid_input};
    }
    result.cookie = cookie;
    for (;;) {
        const int entered = sd_bus_message_enter_container(message, SD_BUS_TYPE_STRUCT, "sa{sv}");
        if (entered == 0) {
            break;
        }
        if (entered < 0) {
            report_lab_agent_stage("challenge_identity_entry");
            return std::unexpected{Error::invalid_input};
        }
        auto identity = parse_identity(message);
        if (!identity.has_value() || sd_bus_message_exit_container(message) < 0) {
            report_lab_agent_stage("challenge_identity_exit");
            return std::unexpected{Error::invalid_input};
        }
        if (identity->first == "unix-user") {
            result.offered_administrator_uids.push_back(identity->second);
        }
    }
    if (sd_bus_message_exit_container(message) < 0 ||
        result.offered_administrator_uids.size() > 32U) {
        report_lab_agent_stage("challenge_identities_exit");
        return std::unexpected{Error::invalid_input};
    }
    return result;
}

} // namespace

auto detail::parse_agent_challenge(sd_bus_message *const message) -> Result<AgentChallenge> {
    return parse_challenge(message);
}

struct PolkitAgent::Impl final {
    AuthorityInstance instance;
    AgentBinding binding;
    Bus bus;
    Slot slot;
    Slot pending_response;
    Slot pending_retirement;
    std::optional<bool> retirement_confirmed;
    Message pending_begin;
    std::string object_path;
    bool did_authenticate{};
    bool saw_callback{};
    bool rejected{};
    bool refused_identity{};
    std::chrono::steady_clock::time_point response_time;

    auto reject(const char *const stage) -> int {
        report_lab_agent_stage(stage);
        rejected = true;
        return -EPERM;
    }

    static auto finish_response(sd_bus_message *reply, void *data, sd_bus_error *) -> int {
        auto &self = *static_cast<Impl *>(data);
        std::scoped_lock const guard{*self.binding.coordinator_mutex};
        const Message begin = std::move(self.pending_begin);
        const bool expired = self.binding.stop_authentication->load() ||
                             std::chrono::steady_clock::now() >= self.binding.deadline;
        if (!begin || self.rejected || expired ||
            sd_bus_message_is_method_error(reply, nullptr) != 0) {
            if (begin) {
                (void)sd_bus_reply_method_errno(begin.get(), EPERM, nullptr);
            }
            (void)self.reject(expired ? "response2_expired_or_stopped" : "response2_refused");
            return 1;
        }
        if (sd_bus_reply_method_return(begin.get(), "") < 0) {
            (void)self.reject("begin_reply");
            return 1;
        }
        self.did_authenticate = true;
        self.response_time = std::chrono::steady_clock::now();
        report_lab_agent_stage("response2_accepted");
        return 1;
    }

    static auto finish_retirement(sd_bus_message *reply, void *data, sd_bus_error *) -> int {
        auto &self = *static_cast<Impl *>(data);
        const char *const sender = sd_bus_message_get_sender(reply);
        self.retirement_confirmed = sender != nullptr &&
                                    self.binding.authority_bus_owner == sender &&
                                    sd_bus_message_is_method_error(reply, nullptr) == 0;
        if (self.retirement_confirmed == true) {
            report_lab_agent_stage("retirement_confirmed");
        }
        return 1;
    }

    static auto receive(sd_bus_message *message, void *data, sd_bus_error *) -> int {
        auto &self = *static_cast<Impl *>(data);
        if (sd_bus_message_is_method_call(message, agent_interface, "BeginAuthentication") == 0) {
            return 0;
        }
        report_lab_agent_stage("begin_received");
        self.saw_callback = true;
        if (self.binding.coordinator_mutex == nullptr ||
            self.binding.stop_authentication == nullptr) {
            return self.reject("binding_pointers");
        }
        std::scoped_lock const guard{*self.binding.coordinator_mutex};
        if (self.pending_begin) {
            return -EPERM;
        }
        if (self.did_authenticate || self.rejected) {
            return self.reject("reused");
        }
        if (self.binding.stop_authentication->load()) {
            return self.reject("stopped");
        }
        if (std::chrono::steady_clock::now() >= self.binding.deadline) {
            return self.reject("expired");
        }
        if (sd_bus_message_get_path(message) == nullptr ||
            self.object_path != sd_bus_message_get_path(message)) {
            return self.reject("object_path");
        }
        if (!live_pidfd(self.binding.parent_pidfd) || !live_pidfd(self.binding.child_pidfd) ||
            process_start(self.binding.parent_pid) != self.binding.parent_start ||
            process_start(self.binding.child_pid) != self.binding.child_start) {
            return self.reject("process_identity");
        }
        if (!verify_instance(self.instance).has_value()) {
            return self.reject("authority_instance");
        }
        auto challenge = parse_challenge(message);
        if (!challenge.has_value()) {
            return self.reject("challenge_parse");
        }
        auto administrator = validate_agent_challenge(self.binding, *challenge);
        if (!administrator.has_value()) {
            self.refused_identity =
                challenge->sender == self.binding.authority_bus_owner &&
                challenge->action == self.binding.action &&
                challenge->caller_pid == self.binding.child_pid &&
                challenge->subject_pid == self.binding.parent_pid &&
                (challenge->program.empty() || challenge->program == self.binding.program) &&
                !challenge->cookie.empty() && !challenge->offered_administrator_uids.empty();
            return self.reject("challenge_binding");
        }
        // This root-only disposable-guest interlock kills the test worker after a real,
        // fully bound stock callback and before any Response2. It cannot approve a request.
        if (lab_agent_death_interlock()) {
            report_lab_agent_stage("bound_begin_agent_death");
            _exit(73);
        }
        const auto remaining = std::chrono::duration_cast<std::chrono::microseconds>(
            self.binding.deadline - std::chrono::steady_clock::now());
        if (remaining.count() <= 0) {
            return self.reject("expired_before_response2");
        }
        sd_bus_message *raw_request = nullptr;
        const int created = sd_bus_message_new_method_call(
            self.bus.get(), &raw_request, self.binding.authority_bus_owner.c_str(), authority_path,
            authority_interface, "AuthenticationAgentResponse2");
        const Message request{raw_request};
        if (created < 0 ||
            sd_bus_message_append(request.get(), "us(sa{sv})", self.binding.subject_uid,
                                  challenge->cookie.c_str(), "unix-user", 1, "uid", "u",
                                  *administrator) < 0) {
            return self.reject("response2_request");
        }
        sd_bus_slot *raw_pending = nullptr;
        if (sd_bus_call_async(self.bus.get(), &raw_pending, request.get(), finish_response, &self,
                              static_cast<std::uint64_t>(remaining.count())) < 0) {
            return self.reject("response2_send");
        }
        self.pending_response.reset(raw_pending);
        self.pending_begin.reset(sd_bus_message_ref(message));
        return 1;
    }
};

auto validate_agent_challenge(const AgentBinding &binding, const AgentChallenge &challenge)
    -> Result<UserId> {
    if (binding.authority_bus_owner.empty() || binding.action.empty() || binding.program.empty() ||
        binding.subject_uid == 0U || binding.parent_pid <= 0 || binding.child_pid <= 0 ||
        binding.permitted_administrator_uids.empty()) {
        report_lab_agent_stage("binding_form");
        return std::unexpected{Error::denied};
    }
    if (challenge.sender != binding.authority_bus_owner) {
        report_lab_agent_stage("sender_mismatch");
        return std::unexpected{Error::denied};
    }
    if (challenge.object_path != "/org/omarchy/PrivilegeAgent/" + hex_id(binding.request_id)) {
        report_lab_agent_stage("object_path_mismatch");
        return std::unexpected{Error::denied};
    }
    if (challenge.action != binding.action) {
        report_lab_agent_stage("action_mismatch");
        return std::unexpected{Error::denied};
    }
    if (challenge.caller_pid != binding.child_pid || challenge.subject_pid != binding.parent_pid) {
        report_lab_agent_stage("process_pid_mismatch");
        return std::unexpected{Error::denied};
    }
    if (!challenge.program.empty() && challenge.program != binding.program) {
        report_lab_agent_stage("program_mismatch");
        return std::unexpected{Error::denied};
    }
    if (challenge.cookie.empty()) {
        report_lab_agent_stage("empty_cookie");
        return std::unexpected{Error::denied};
    }
    for (const UserId offered : challenge.offered_administrator_uids) {
        if (std::ranges::find(binding.permitted_administrator_uids, offered) !=
            binding.permitted_administrator_uids.end()) {
            return offered;
        }
    }
    report_lab_agent_stage("offered_identity_mismatch");
    return std::unexpected{Error::denied};
}

PolkitAgent::PolkitAgent(std::unique_ptr<Impl> impl) : impl_{std::move(impl)} {}
PolkitAgent::~PolkitAgent() = default;

auto PolkitAgent::register_parent(const AuthorityInstance &instance, AgentBinding binding)
    -> Result<std::unique_ptr<PolkitAgent>> {
    if (::geteuid() != 0 || binding.subject_uid == 0U || binding.parent_pid <= 0 ||
        binding.parent_start == 0U || binding.child_pid <= 0 || binding.child_start == 0U ||
        !live_pidfd(binding.parent_pidfd) || !live_pidfd(binding.child_pidfd) ||
        binding.coordinator_mutex == nullptr || binding.stop_authentication == nullptr ||
        std::chrono::steady_clock::now() >= binding.deadline ||
        text_of(instance.system_bus_owner) != binding.authority_bus_owner ||
        !verify_instance(instance).has_value()) {
        return std::unexpected{Error::denied};
    }
    sd_bus *raw_bus = nullptr;
    if (sd_bus_open_system(&raw_bus) < 0) {
        return std::unexpected{Error::unavailable};
    }
    auto impl = std::make_unique<Impl>();
    impl->instance = instance;
    impl->binding = std::move(binding);
    impl->bus.reset(raw_bus);
    constexpr std::uint64_t registration_call_timeout_us = 500'000;
    if (sd_bus_set_method_call_timeout(impl->bus.get(), registration_call_timeout_us) < 0) {
        return std::unexpected{Error::unavailable};
    }
    impl->object_path = "/org/omarchy/PrivilegeAgent/" + hex_id(impl->binding.request_id);
    sd_bus_message *raw_reply = nullptr;
    const int owner_result = sd_bus_call_method(
        impl->bus.get(), "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus",
        "GetNameOwner", nullptr, &raw_reply, "s", authority_name);
    const Message reply{raw_reply};
    const char *current_owner = nullptr;
    if (owner_result < 0 || sd_bus_message_read(reply.get(), "s", &current_owner) < 0 ||
        current_owner == nullptr || impl->binding.authority_bus_owner != current_owner) {
        return std::unexpected{Error::denied};
    }
    sd_bus_slot *raw_slot = nullptr;
    if (sd_bus_add_filter(impl->bus.get(), &raw_slot, Impl::receive, impl.get()) < 0) {
        return std::unexpected{Error::unavailable};
    }
    impl->slot.reset(raw_slot);
    const int registered = sd_bus_call_method(
        impl->bus.get(), authority_name, authority_path, authority_interface,
        "RegisterAuthenticationAgent", nullptr, nullptr, "(sa{sv})ss", "unix-process", 3, "pid",
        "u", static_cast<std::uint32_t>(impl->binding.parent_pid), "start-time", "t",
        impl->binding.parent_start, "uid", "i",
        static_cast<std::int32_t>(impl->binding.subject_uid), "C", impl->object_path.c_str());
    if (registered < 0) {
        return std::unexpected{Error::denied};
    }
    report_lab_agent_stage("registered");
    return std::make_unique<PolkitAgent>(std::move(impl));
}

auto PolkitAgent::poll(const std::chrono::milliseconds timeout) -> Result<bool> {
    if (impl_->rejected) {
        return std::unexpected{Error::denied};
    }
    if (sd_bus_process(impl_->bus.get(), nullptr) < 0) {
        return std::unexpected{Error::unavailable};
    }
    if (impl_->rejected) {
        return std::unexpected{Error::denied};
    }
    const auto micros = std::chrono::duration_cast<std::chrono::microseconds>(timeout).count();
    if (micros < 0 || sd_bus_wait(impl_->bus.get(), static_cast<std::uint64_t>(micros)) < 0) {
        return std::unexpected{Error::unavailable};
    }
    return impl_->did_authenticate;
}

auto PolkitAgent::poll_retirement() -> Result<bool> {
    if (!impl_->pending_retirement) {
        impl_->binding.stop_authentication->store(true);
        impl_->pending_response.reset();
        const Message begin = std::move(impl_->pending_begin);
        if (begin && sd_bus_reply_method_errno(begin.get(), EPERM, nullptr) < 0) {
            return std::unexpected{Error::unavailable};
        }
        sd_bus_message *raw_request = nullptr;
        const int created = sd_bus_message_new_method_call(
            impl_->bus.get(), &raw_request, impl_->binding.authority_bus_owner.c_str(),
            authority_path, authority_interface, "UnregisterAuthenticationAgent");
        const Message request{raw_request};
        if (created < 0 ||
            sd_bus_message_append(request.get(), "(sa{sv})s", "unix-process", 3, "pid", "u",
                                  static_cast<std::uint32_t>(impl_->binding.parent_pid),
                                  "start-time", "t", impl_->binding.parent_start, "uid", "i",
                                  static_cast<std::int32_t>(impl_->binding.subject_uid),
                                  impl_->object_path.c_str()) < 0) {
            return std::unexpected{Error::unavailable};
        }
        constexpr std::uint64_t retirement_timeout_us{250'000};
        sd_bus_slot *raw_pending = nullptr;
        if (sd_bus_call_async(impl_->bus.get(), &raw_pending, request.get(),
                              Impl::finish_retirement, impl_.get(), retirement_timeout_us) < 0) {
            return std::unexpected{Error::unavailable};
        }
        impl_->pending_retirement.reset(raw_pending);
    }
    if (!impl_->retirement_confirmed.has_value() && sd_bus_process(impl_->bus.get(), nullptr) < 0) {
        return std::unexpected{Error::unavailable};
    }
    if (impl_->retirement_confirmed == false) {
        return std::unexpected{Error::denied};
    }
    return impl_->retirement_confirmed.value_or(false);
}

auto PolkitAgent::authenticated() const noexcept -> bool { return impl_->did_authenticate; }
auto PolkitAgent::callback_observed() const noexcept -> bool { return impl_->saw_callback; }
auto PolkitAgent::authenticated_at() const noexcept -> std::chrono::steady_clock::time_point {
    return impl_->response_time;
}
auto PolkitAgent::identity_refused() const noexcept -> bool { return impl_->refused_identity; }

} // namespace omarchy::privilege
