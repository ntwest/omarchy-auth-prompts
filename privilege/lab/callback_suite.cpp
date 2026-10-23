// Disposable-guest stock polkit callback proof. Never stage in production.
#include <array>
#include <cerrno>
#include <chrono>
#include <climits>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <grp.h>
#include <iostream>
#include <memory>
#include <signal.h> // NOLINT(modernize-deprecated-headers): POSIX kill is declared here.
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <systemd/sd-bus-protocol.h>
#include <systemd/sd-bus.h>
#include <unistd.h>

namespace {
constexpr char authority[] = "org.freedesktop.PolicyKit1";
constexpr char authority_path[] = "/org/freedesktop/PolicyKit1/Authority";
constexpr char authority_interface[] = "org.freedesktop.PolicyKit1.Authority";
constexpr char agent_interface[] = "org.freedesktop.PolicyKit1.AuthenticationAgent";
constexpr char agent_path[] = "/org/omarchy/PrivilegeCallbackLab";
constexpr char command[] = "/usr/local/libexec/privilege_authority_suite";
constexpr char observation_root[] = "/var/lib/omarchy-privilege-lab-authority/observations/";
constexpr int marker_descriptor = 3;

struct BusDeleter final {
    auto operator()(sd_bus *bus) const noexcept -> void { (void)sd_bus_unref(bus); }
};
struct MessageDeleter final {
    auto operator()(sd_bus_message *message) const noexcept -> void {
        (void)sd_bus_message_unref(message);
    }
};
using Bus = std::unique_ptr<sd_bus, BusDeleter>;
using Message = std::unique_ptr<sd_bus_message, MessageDeleter>;

class Descriptor final {
  public:
    explicit Descriptor(const int value = -1) noexcept : value_{value} {}
    Descriptor(const Descriptor &) = delete;
    auto operator=(const Descriptor &) -> Descriptor & = delete;
    Descriptor(Descriptor &&) = delete;
    auto operator=(Descriptor &&) -> Descriptor & = delete;
    ~Descriptor() { reset(); }
    [[nodiscard]] auto get() const noexcept -> int { return value_; }
    auto reset() noexcept -> void {
        if (value_ >= 0) {
            (void)::close(value_);
            value_ = -1;
        }
    }

  private:
    int value_;
};

auto guest_only() -> bool {
    std::ifstream dmi{"/sys/class/dmi/id/product_name"};
    std::ifstream marker{"/etc/omarchy-privilege-lab-guest"};
    std::string product;
    std::string sentinel;
    std::getline(dmi, product);
    std::getline(marker, sentinel);
    return ::geteuid() == 0 && product == "PrivilegeLab" && sentinel == "omarchy-privilege-lab-v1";
}

auto marker_ready(const uid_t owner) -> bool {
    struct stat metadata{};
    const int flags = ::fcntl(marker_descriptor, F_GETFL);
    const int fd_flags = ::fcntl(marker_descriptor, F_GETFD);
    const auto access_bits = static_cast<unsigned int>(flags);
    const auto fd_bits = static_cast<unsigned int>(fd_flags);
    return ::fstat(marker_descriptor, &metadata) == 0 && S_ISREG(metadata.st_mode) &&
           metadata.st_uid == owner && metadata.st_nlink == 0U && metadata.st_size == 0 &&
           (metadata.st_mode & 07777U) == 0600U && flags >= 0 &&
           (access_bits & static_cast<unsigned int>(O_ACCMODE)) !=
               static_cast<unsigned int>(O_RDONLY) &&
           fd_flags >= 0 &&
           ::fcntl(marker_descriptor, F_SETFD,
                   static_cast<int>(fd_bits | static_cast<unsigned int>(FD_CLOEXEC))) == 0;
}

auto write_exact(const int descriptor, const std::string_view text) -> bool {
    std::size_t offset{};
    while (offset < text.size()) {
        const auto count = ::write(descriptor, text.data() + offset, text.size() - offset);
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count <= 0) {
            return false;
        }
        offset += static_cast<std::size_t>(count);
    }
    return true;
}

auto mark(const bool condition, const std::string_view name) -> bool {
    if (!condition) {
        std::cerr << "callback stage=" << name << " failed\n";
        return false;
    }
    return write_exact(marker_descriptor,
                       "OMARCHY_PRIVILEGE_LAB " + std::string{name} + " passed\n");
}

auto process_start(const int pid) -> std::uint64_t {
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
    std::uint64_t result{};
    while (cursor < line.size() && line[cursor] >= '0' && line[cursor] <= '9') {
        result = result * 10U + static_cast<std::uint64_t>(line[cursor] - '0');
        ++cursor;
    }
    return result;
}

struct PendingSession final {
    std::string authority_owner;
    std::string cookie;
    Message pending;
};

auto receive(sd_bus_message *message, void *data, sd_bus_error *) -> int {
    auto &session = *static_cast<PendingSession *>(data);
    if (sd_bus_message_is_method_call(message, agent_interface, "BeginAuthentication") == 0) {
        return 0;
    }
    const char *sender = sd_bus_message_get_sender(message);
    const char *path = sd_bus_message_get_path(message);
    const char *action = nullptr;
    const char *cookie = nullptr;
    if (sender == nullptr || path == nullptr || session.authority_owner != sender ||
        std::string_view{path} != agent_path || session.pending ||
        sd_bus_message_read(message, "s", &action) < 0 || action == nullptr ||
        std::string_view{action} != "org.freedesktop.policykit.exec" ||
        sd_bus_message_skip(message, "ssa{ss}") < 0 ||
        sd_bus_message_read(message, "s", &cookie) < 0 || cookie == nullptr || *cookie == '\0') {
        return -EPERM;
    }
    session.cookie = cookie;
    session.pending.reset(sd_bus_message_ref(message));
    return 1;
}

auto requester(const int channel, const char *const observation_id) -> int {
    if (channel < 3 || ::close_range(3U, static_cast<unsigned int>(channel - 1), 0) != 0 ||
        ::close_range(static_cast<unsigned int>(channel + 1), UINT_MAX, 0) != 0 ||
        ::setgroups(0U, nullptr) != 0 || ::setgid(1000) != 0 || ::setuid(1000) != 0 ||
        ::write(channel, "R", 1U) != 1) {
        return 1;
    }
    char ready{};
    if (::read(channel, &ready, 1U) != 1 || ready != 'G') {
        return 1;
    }
    const int child = ::fork();
    if (child == 0) {
        (void)::close(channel);
        (void)::execl("/usr/bin/pkexec", "pkexec", "--disable-internal-agent", "--keep-cwd",
                      command, "observe-command", observation_id, nullptr);
        _exit(127);
    }
    int status{};
    return child > 0 && ::waitpid(child, &status, 0) == child && status == 0 ? 0 : 1;
}

struct Request final {
    Bus bus;
    PendingSession session;
    int requester_pid{-1};
    Request() = default;
    Request(const Request &) = delete;
    auto operator=(const Request &) -> Request & = delete;
    Request(Request &&) = delete;
    auto operator=(Request &&) -> Request & = delete;
    ~Request() {
        if (requester_pid > 0) {
            (void)::kill(-requester_pid, SIGKILL);
            (void)::waitpid(requester_pid, nullptr, 0);
        }
    }
};

auto begin_request(Request &request, const char *const observation_id) -> bool {
    std::array<int, 2> sockets{};
    if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sockets.data()) != 0) {
        return false;
    }
    Descriptor const parent{sockets[0]};
    Descriptor child{sockets[1]};
    request.requester_pid = ::fork();
    if (request.requester_pid == 0) {
        if (::setpgid(0, 0) != 0) {
            _exit(1);
        }
        (void)::close(parent.get());
        _exit(requester(child.get(), observation_id));
    }
    if (request.requester_pid < 0) {
        return false;
    }
    child.reset();
    char signal{};
    if (::read(parent.get(), &signal, 1U) != 1 || signal != 'R') {
        return false;
    }
    sd_bus *raw_bus = nullptr;
    if (sd_bus_open_system(&raw_bus) < 0) {
        return false;
    }
    request.bus.reset(raw_bus);
    if (sd_bus_set_method_call_timeout(request.bus.get(), 5'000'000U) < 0) {
        return false;
    }
    sd_bus_message *raw_reply = nullptr;
    const int owner_result = sd_bus_call_method(
        request.bus.get(), "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus",
        "GetNameOwner", nullptr, &raw_reply, "s", authority);
    const Message reply{raw_reply};
    const char *owner = nullptr;
    if (owner_result < 0 || sd_bus_message_read(reply.get(), "s", &owner) < 0 || owner == nullptr ||
        process_start(request.requester_pid) == 0U) {
        return false;
    }
    request.session.authority_owner = owner;
    if (sd_bus_add_filter(request.bus.get(), nullptr, receive, &request.session) < 0 ||
        sd_bus_call_method(
            request.bus.get(), authority, authority_path, authority_interface,
            "RegisterAuthenticationAgent", nullptr, nullptr, "(sa{sv})ss", "unix-process", 3, "pid",
            "u", static_cast<std::uint32_t>(request.requester_pid), "start-time", "t",
            process_start(request.requester_pid), "uid", "i", 1000, "C", agent_path) < 0 ||
        ::write(parent.get(), "G", 1U) != 1) {
        return false;
    }
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{20};
    while (!request.session.pending && std::chrono::steady_clock::now() < deadline) {
        if (sd_bus_process(request.bus.get(), nullptr) < 0 ||
            sd_bus_wait(request.bus.get(), 100'000U) < 0) {
            return false;
        }
    }
    return static_cast<bool>(request.session.pending);
}

auto response(sd_bus *bus, const std::uint32_t subject_uid, const std::string_view cookie,
              const std::uint32_t administrator_uid, const std::string_view error_text) -> bool {
    sd_bus_error error{};
    const std::string copied_cookie{cookie};
    const int result = sd_bus_call_method(bus, authority, authority_path, authority_interface,
                                          "AuthenticationAgentResponse2", &error, nullptr,
                                          "us(sa{sv})", subject_uid, copied_cookie.c_str(),
                                          "unix-user", 1, "uid", "u", administrator_uid);
    const bool expected = error_text.empty()
                              ? result >= 0
                              : result < 0 && error.message != nullptr &&
                                    std::string_view{error.message}.contains(error_text);
    sd_bus_error_free(&error);
    return expected;
}

auto nonroot_response(const std::string &cookie) -> bool {
    std::array<int, 2> ends{};
    if (::pipe2(ends.data(), O_CLOEXEC) != 0) {
        return false;
    }
    Descriptor const reader{ends[0]};
    Descriptor writer{ends[1]};
    const int child = ::fork();
    if (child == 0) {
        (void)::close(reader.get());
        bool denied = false;
        if (writer.get() >= 3 &&
            ::close_range(3U, static_cast<unsigned int>(writer.get() - 1), 0) == 0 &&
            ::close_range(static_cast<unsigned int>(writer.get() + 1), UINT_MAX, 0) == 0 &&
            ::setgroups(0U, nullptr) == 0 && ::setgid(1000) == 0 && ::setuid(1000) == 0) {
            sd_bus *raw_bus = nullptr;
            if (sd_bus_open_system(&raw_bus) >= 0) {
                const Bus bus{raw_bus};
                denied = sd_bus_set_method_call_timeout(bus.get(), 5'000'000U) >= 0 &&
                         response(bus.get(), 1000U, cookie, 0U, "Only uid 0");
            }
        }
        (void)::write(writer.get(), denied ? "Y" : "N", 1U);
        _exit(denied ? 0 : 1);
    }
    writer.reset();
    char outcome{};
    const bool reported = ::read(reader.get(), &outcome, 1U) == 1 && outcome == 'Y';
    int status{};
    return child > 0 && reported && ::waitpid(child, &status, 0) == child && status == 0;
}

auto finish_request(Request &request, const char *const observation_id) -> bool {
    if (!response(request.bus.get(), 1000U, request.session.cookie, 0U, {}) ||
        sd_bus_reply_method_return(request.session.pending.get(), "") < 0 ||
        sd_bus_flush(request.bus.get()) < 0) {
        return false;
    }
    request.session.pending.reset();
    int status{};
    const bool reaped = ::waitpid(request.requester_pid, &status, 0) == request.requester_pid;
    if (reaped) {
        request.requester_pid = -1;
    }
    return reaped && status == 0 &&
           ::access((std::string{observation_root} + observation_id).c_str(), F_OK) == 0;
}

auto run() -> int {
    constexpr char first_id[] = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    constexpr char second_id[] = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    Request first;
    if (!begin_request(first, first_id)) {
        std::cerr << "callback stage=first_begin\n";
        return 1;
    }
    if (!mark(nonroot_response(first.session.cookie) &&
                  ::access((std::string{observation_root} + first_id).c_str(), F_OK) != 0,
              "non_root_response_sender_rejected") ||
        !mark(response(first.bus.get(), 0U, first.session.cookie, 0U, "No session for cookie") &&
                  ::access((std::string{observation_root} + first_id).c_str(), F_OK) != 0,
              "uid_zero_response_subject_rejected") ||
        !mark(response(first.bus.get(), 1000U, first.session.cookie, 1000U,
                       "authenticated identity is wrong") &&
                  ::access((std::string{observation_root} + first_id).c_str(), F_OK) != 0,
              "disallowed_identity_rejected") ||
        !finish_request(first, first_id)) {
        return 1;
    }
    first.bus.reset();
    Request second;
    if (!begin_request(second, second_id)) {
        std::cerr << "callback stage=second_begin\n";
        return 1;
    }
    if (!mark(first.session.cookie != second.session.cookie &&
                  response(second.bus.get(), 1000U, first.session.cookie, 0U,
                           "No session for cookie") &&
                  ::access((std::string{observation_root} + second_id).c_str(), F_OK) != 0 &&
                  finish_request(second, second_id),
              "cross_job_cookie_rejected")) {
        return 1;
    }
    return 0;
}
} // namespace

auto main(const int argc, char *const *const argv) -> int {
    const char *const probe = ::getenv("OMARCHY_PRIVILEGE_MARKER_PROBE");
    if (argc == 2 && std::string_view{argv[1]} == "marker-probe" && ::geteuid() != 0 &&
        probe != nullptr && std::string_view{probe} == "1") {
        return marker_ready(::geteuid()) && mark(true, "native_marker") ? 0 : 1;
    }
    if (argc != 2 || std::string_view{argv[1]} != "run") {
        std::cerr << "usage: privilege_callback_suite run\n";
        return 64;
    }
    if (!guest_only()) {
        std::cerr << "callback stage=guest_guard\n";
        return 69;
    }
    if (!marker_ready(0U)) {
        std::cerr << "callback stage=marker_channel\n";
        return 1;
    }
    return run();
}
