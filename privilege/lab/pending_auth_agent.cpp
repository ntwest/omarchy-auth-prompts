// Disposable-guest software authenticator. Never staged in production artifacts.
#include <array>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <fcntl.h>
#include <fstream>
#include <grp.h>
#include <iostream>
#include <memory>
#include <string>
#include <string_view>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <systemd/sd-bus-protocol.h>
#include <systemd/sd-bus.h>
#include <thread>
#include <unistd.h>

namespace {
constexpr char state_root[] = "/run/omarchy-privilege-lab-auth/";
constexpr char authority[] = "org.freedesktop.PolicyKit1";
constexpr char authority_path[] = "/org/freedesktop/PolicyKit1/Authority";
constexpr char authority_interface[] = "org.freedesktop.PolicyKit1.Authority";
constexpr char agent_path[] = "/org/omarchy/PrivilegeLabAgent";
constexpr char agent_interface[] = "org.freedesktop.PolicyKit1.AuthenticationAgent";
struct BusDeleter final {
    void operator()(sd_bus *bus) const { (void)sd_bus_unref(bus); }
};
struct MessageDeleter final {
    void operator()(sd_bus_message *message) const { (void)sd_bus_message_unref(message); }
};
using Bus = std::unique_ptr<sd_bus, BusDeleter>;
using Message = std::unique_ptr<sd_bus_message, MessageDeleter>;

struct Agent final {
    std::string owner;
    std::string cookie;
    Message pending;
};

auto exists(const std::string_view leaf) -> bool {
    return ::access((std::string{state_root} + std::string{leaf}).c_str(), F_OK) == 0;
}

auto mark(const std::string_view leaf) -> bool {
    std::ofstream output{std::string{state_root} + std::string{leaf}};
    output << leaf << '\n';
    output.close();
    return !output.fail();
}

auto receive(sd_bus_message *message, void *data, sd_bus_error *) -> int {
    auto &agent = *static_cast<Agent *>(data);
    if (sd_bus_message_is_method_call(message, agent_interface, "BeginAuthentication") == 0) {
        return 0;
    }
    const char *const sender = sd_bus_message_get_sender(message);
    const char *action = nullptr;
    const char *cookie = nullptr;
    if (sender == nullptr || agent.owner != sender || agent.pending ||
        sd_bus_message_read(message, "s", &action) < 0 || action == nullptr ||
        std::string_view{action} != "org.omarchy.privilege-lab.sleep" ||
        sd_bus_message_skip(message, "ssa{ss}") < 0 ||
        sd_bus_message_read(message, "s", &cookie) < 0 || cookie == nullptr) {
        return -EINVAL;
    }
    agent.cookie = cookie;
    agent.pending.reset(sd_bus_message_ref(message));
    std::cout << "BeginAuthentication action=" << action << " sender=" << sender << '\n'
              << std::flush;
    return mark("pending") ? 1 : -EIO;
}

auto process_start(const auto process) -> std::uint64_t {
    std::ifstream input{"/proc/" + std::to_string(process) + "/stat"};
    std::string line;
    std::getline(input, line);
    const auto end = line.rfind(')');
    if (end == std::string::npos) {
        return 0;
    }
    std::size_t cursor = end + 2U;
    for (int field = 3; field < 22; ++field) {
        cursor = line.find(' ', cursor);
        if (cursor == std::string::npos) {
            return 0;
        }
        ++cursor;
    }
    std::uint64_t result{};
    while (cursor < line.size() && line[cursor] >= '0' && line[cursor] <= '9') {
        result = result * 10U + static_cast<std::uint64_t>(line[cursor] - '0');
        ++cursor;
    }
    return result;
}

auto requester(const int channel, const int lease) -> int {
    (void)::close(lease);
    if (::setgroups(0, nullptr) != 0 || ::setgid(1000) != 0 || ::setuid(1000) != 0 ||
        ::write(channel, "r", 1) != 1) {
        return 1;
    }
    char ready{};
    if (::read(channel, &ready, 1) != 1 || ready != 'g') {
        return 1;
    }
    (void)::close(channel);
    const auto child = ::fork();
    if (child == 0) {
        ::execl("/usr/bin/pkexec", "pkexec", "--disable-internal-agent",
                "/usr/local/libexec/omarchy-privilege-lab-sleep", nullptr);
        _exit(127);
    }
    int status{};
    return child > 0 && ::waitpid(child, &status, 0) == child && status == 0 ? 0 : 1;
}

auto register_agent(sd_bus *bus, const auto requester_pid, Agent &agent) -> bool {
    sd_bus_message *raw_reply = nullptr;
    const int owner_result = sd_bus_call_method(
        bus, "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus",
        "GetNameOwner", nullptr, &raw_reply, "s", authority);
    const Message reply{raw_reply};
    const char *owner = nullptr;
    if (owner_result < 0 || sd_bus_message_read(reply.get(), "s", &owner) < 0 || owner == nullptr) {
        return false;
    }
    agent.owner = owner;
    if (sd_bus_add_filter(bus, nullptr, receive, &agent) < 0) {
        return false;
    }
    const auto start = process_start(requester_pid);
    const int result =
        sd_bus_call_method(bus, authority, authority_path, authority_interface,
                           "RegisterAuthenticationAgent", nullptr, nullptr, "(sa{sv})ss",
                           "unix-process", 3, "pid", "u", static_cast<std::uint32_t>(requester_pid),
                           "start-time", "t", start, "uid", "i", 1000, "C", agent_path);
    if (result < 0) {
        std::cerr << "register_agent error=" << result << '\n';
    }
    return start != 0U && result >= 0;
}

auto authenticate(sd_bus *bus, Agent &agent) -> bool {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{40};
    while (std::chrono::steady_clock::now() < deadline) {
        if (sd_bus_process(bus, nullptr) < 0) {
            return false;
        }
        if (agent.pending && exists("approve")) {
            // This root software agent replaces only credential proof inside the isolated guest.
            // Polkit binds the cookie to the registered subject UID (1000), not this root caller.
            const int response =
                sd_bus_call_method(bus, authority, authority_path, authority_interface,
                                   "AuthenticationAgentResponse2", nullptr, nullptr, "us(sa{sv})",
                                   1000U, agent.cookie.c_str(), "unix-user", 1, "uid", "u", 0U);
            if (response < 0 || sd_bus_reply_method_return(agent.pending.get(), "") < 0 ||
                sd_bus_flush(bus) < 0) {
                std::cerr << "authentication_response error=" << response << '\n';
                return false;
            }
            agent.pending.reset();
            std::cout << "AuthenticationAgentResponse2 accepted" << '\n' << std::flush;
            return true;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds{10});
    }
    return false;
}

auto guest_only() -> bool {
    std::ifstream dmi{"/sys/class/dmi/id/product_name"};
    std::ifstream marker{"/etc/omarchy-privilege-lab-guest"};
    std::string product;
    std::string sentinel;
    std::getline(dmi, product);
    std::getline(marker, sentinel);
    return ::geteuid() == 0 && product == "PrivilegeLab" && sentinel == "omarchy-privilege-lab-v1";
}

auto run_agent(const int channel, const auto child, const int lease) -> bool {
    char ready{};
    if (::read(channel, &ready, 1) != 1 || ready != 'r') {
        return false;
    }
    sd_bus *raw_bus = nullptr;
    const int opened = sd_bus_open_system(&raw_bus);
    const Bus bus{raw_bus};
    Agent agent;
    if (opened < 0 || !register_agent(bus.get(), child, agent) || ::write(channel, "g", 1) != 1 ||
        !authenticate(bus.get(), agent)) {
        return false;
    }
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{10};
    while (!exists("command-started") && std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(std::chrono::milliseconds{10});
    }
    if (!exists("command-started") || ::flock(lease, LOCK_UN) != 0 || !mark("resolved")) {
        return false;
    }
    std::cout << "authentication_resolved command_still_running" << '\n' << std::flush;
    int status{};
    return ::waitpid(child, &status, 0) == child && status == 0;
}
} // namespace

auto main() -> int {
    if (!guest_only()) {
        return 69;
    }
    (void)::umask(0077);
    const int lease =
        ::open("/run/omarchy-privilege/authentication.lock", O_RDWR | O_CLOEXEC | O_NOFOLLOW);
    struct stat metadata{};
    if (lease < 0 || ::fstat(lease, &metadata) != 0 || !S_ISREG(metadata.st_mode) ||
        metadata.st_uid != 0 || (metadata.st_mode & 0077U) != 0U || ::flock(lease, LOCK_SH) != 0) {
        return 1;
    }
    std::array<int, 2> channels{};
    if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, channels.data()) != 0) {
        (void)::close(lease);
        return 1;
    }
    const auto child = ::fork();
    if (child == 0) {
        (void)::close(channels[0]);
        _exit(requester(channels[1], lease));
    }
    (void)::close(channels[1]);
    const bool success = child > 0 && run_agent(channels[0], child, lease);
    (void)::close(channels[0]);
    (void)::close(lease);
    return success ? 0 : 1;
}
