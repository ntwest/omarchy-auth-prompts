#include "scope.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <asm-generic/socket.h>
#include <atomic>
#include <bits/types/struct_iovec.h>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <cstddef>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <expected>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <grp.h>
#include <iostream>
#include <iterator>
#include <linux/capability.h>
#include <optional>
#include <poll.h>
#include <pwd.h>
#include <set>
#include <stop_token>
#include <string>
#include <string_view>
#include <sys/poll.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <system_error>
#include <thread>
#include <unistd.h>
#include <utility>
#include <vector>

namespace privilege = omarchy::privilege;

namespace {

constexpr std::string_view socket_path{"/run/omarchy-privilege-broker/broker.sock"};
constexpr std::string_view self_path{"/usr/local/libexec/privilege_scope_suite"};
constexpr int private_broker_descriptor{198};
constexpr int marker_descriptor{3};

[[nodiscard]] auto marker_write_failed() -> bool & {
    static bool failed{};
    return failed;
}

[[nodiscard]] auto guest_root() -> bool {
    std::ifstream marker{"/etc/omarchy-privilege-lab-guest"};
    std::ifstream product{"/sys/class/dmi/id/product_name"};
    std::string marker_value;
    std::string product_value;
    return ::geteuid() == 0 && std::getline(marker, marker_value) &&
           std::getline(product, product_value) && marker_value == "omarchy-privilege-lab-v1" &&
           product_value == "PrivilegeLab";
}

[[nodiscard]] auto activate_marker_channel(const uid_t owner) -> bool {
    struct stat metadata{};
    const int access = ::fcntl(marker_descriptor, F_GETFL);
    const int flags = ::fcntl(marker_descriptor, F_GETFD);
    // INVARIANT: unsigned conversion preserves flag bits; negative errors are rejected
    // before use. F_GETFD returns only FD_CLOEXEC, which fits int.
    const auto access_bits = static_cast<unsigned int>(access);
    const auto fd_bits = static_cast<unsigned int>(flags);
    if (access < 0 || flags < 0 || ::fstat(marker_descriptor, &metadata) != 0 ||
        !S_ISREG(metadata.st_mode) || metadata.st_uid != owner || metadata.st_nlink != 0 ||
        (metadata.st_mode & 07777U) != 0600U || metadata.st_size != 0 ||
        ((access_bits & static_cast<unsigned int>(O_ACCMODE)) !=
             static_cast<unsigned int>(O_WRONLY) &&
         (access_bits & static_cast<unsigned int>(O_ACCMODE)) !=
             static_cast<unsigned int>(O_RDWR))) {
        return false;
    }
    return ::fcntl(marker_descriptor, F_SETFD,
                   static_cast<int>(fd_bits | static_cast<unsigned int>(FD_CLOEXEC))) == 0;
}

auto emit(const std::string_view name) -> void {
    const std::string record = "OMARCHY_PRIVILEGE_LAB " + std::string{name} + " passed\n";
    std::size_t written{};
    while (written < record.size()) {
        const auto count =
            ::write(marker_descriptor, record.data() + written, record.size() - written);
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count <= 0) {
            marker_write_failed() = true;
            std::cerr << "scope_stage marker_write failed\n";
            return;
        }
        // INVARIANT: a positive write count fits the remaining record length.
        written += static_cast<std::size_t>(count);
    }
}

[[nodiscard]] auto marker_probe_enabled() -> bool {
    const char *const enabled = ::getenv("OMARCHY_PRIVILEGE_MARKER_PROBE");
    return ::geteuid() != 0 && enabled != nullptr && std::string_view{enabled} == "1";
}

[[nodiscard]] auto marker_probe() -> int {
    if (!activate_marker_channel(::geteuid())) {
        return EXIT_FAILURE;
    }
    const int flags = ::fcntl(marker_descriptor, F_GETFD);
    // INVARIANT: nonnegative descriptor flags preserve their bits as unsigned int.
    if (flags < 0 ||
        (static_cast<unsigned int>(flags) & static_cast<unsigned int>(FD_CLOEXEC)) == 0U) {
        return EXIT_FAILURE;
    }
    emit("native_marker");
    if (marker_write_failed()) {
        return EXIT_FAILURE;
    }
    const auto child = ::fork();
    if (child < 0) {
        return EXIT_FAILURE;
    }
    if (child == 0) {
        (void)::close(marker_descriptor);
        constexpr std::string_view forged{"OMARCHY_PRIVILEGE_LAB forged passed\n"};
        const bool blocked =
            ::write(marker_descriptor, forged.data(), forged.size()) < 0 && errno == EBADF;
        const bool printed =
            std::cmp_equal(::write(STDOUT_FILENO, forged.data(), forged.size()), forged.size());
        _exit(blocked && printed ? 0 : 1);
    }
    int status{};
    return ::waitpid(child, &status, 0) == child && status == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}

[[nodiscard]] auto fail(const std::string_view stage) -> bool {
    std::cerr << "scope_stage " << stage << " failed\n";
    return false;
}

[[nodiscard]] auto fixture_fail(const std::string_view stage) -> int {
    std::cerr << "scope_stage install." << stage << " failed errno=" << errno << '\n';
    return -1;
}

auto terminate_process(const privilege::ProcessId pid) -> void {
    constexpr int terminate_signal{9};
    (void)::syscall(SYS_kill, pid, terminate_signal);
}

[[nodiscard]] auto bytes(const std::string_view value) -> privilege::Bytes {
    privilege::Bytes result;
    result.reserve(value.size());
    for (const char character : value) {
        result.push_back(static_cast<std::byte>(static_cast<unsigned char>(character)));
    }
    return result;
}

[[nodiscard]] auto request_hex(const privilege::RequestId &request) -> std::string {
    constexpr std::string_view digits{"0123456789abcdef"};
    std::string value;
    value.reserve(32U);
    for (const auto byte : request.value) {
        const auto raw = std::to_integer<unsigned char>(byte);
        value.push_back(digits[raw >> 4U]);
        value.push_back(digits[raw & 0x0fU]);
    }
    return value;
}

[[nodiscard]] auto send_packet(const char message, const int transferred = -1) -> int {
    const int socket = ::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (socket < 0) {
        std::cerr << "scope_stage sender.socket failed errno=" << errno << '\n';
        return EXIT_FAILURE;
    }
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    std::ranges::copy(socket_path, address.sun_path);
    // INVARIANT: sockaddr_un begins with sa_family_t and the path fits sun_path.
    const auto *const socket_address = reinterpret_cast<const sockaddr *>(&address);
    if (::connect(socket, socket_address, sizeof(address)) != 0) {
        std::cerr << "scope_stage sender.connect failed errno=" << errno << '\n';
        (void)::close(socket);
        return EXIT_FAILURE;
    }
    char ready{};
    if (::recv(socket, &ready, 1U, 0) != 1 || ready != 'R') {
        std::cerr << "scope_stage sender.ready failed errno=" << errno << '\n';
        (void)::close(socket);
        return EXIT_FAILURE;
    }
    if (transferred >= 0) {
        char wire_message{message};
        iovec vector{.iov_base = &wire_message, .iov_len = 1U};
        alignas(cmsghdr) std::array<char, CMSG_SPACE(sizeof(int))> control{};
        msghdr packet{};
        packet.msg_iov = &vector;
        packet.msg_iovlen = 1U;
        packet.msg_control = control.data();
        packet.msg_controllen = control.size();
        auto *const ancillary = CMSG_FIRSTHDR(&packet);
        ancillary->cmsg_level = SOL_SOCKET;
        ancillary->cmsg_type = SCM_RIGHTS;
        ancillary->cmsg_len = CMSG_LEN(sizeof(int));
        // INVARIANT: cmsg_len and destination both hold exactly one int descriptor.
        std::memcpy(CMSG_DATA(ancillary), &transferred, sizeof(int));
        if (::sendmsg(socket, &packet, 0) != 1) {
            std::cerr << "scope_stage sender.sendmsg failed errno=" << errno << '\n';
            (void)::close(socket);
            return EXIT_FAILURE;
        }
    } else if (::send(socket, &message, 1U, 0) != 1) {
        std::cerr << "scope_stage sender.send failed errno=" << errno << '\n';
        (void)::close(socket);
        return EXIT_FAILURE;
    }
    (void)::close(socket);
    for (int descriptor{}; descriptor < 1024; ++descriptor) {
        (void)::close(descriptor);
    }
    for (;;) {
        (void)::pause();
    }
}

[[nodiscard]] auto sender() -> int {
    (void)::close(marker_descriptor);
    if (::fcntl(private_broker_descriptor, F_GETFD) >= 0 || errno != EBADF) {
        std::cerr << "scope_stage sender.inherited_private_fd failed\n";
        return EXIT_FAILURE;
    }
    const auto grandchild = ::fork();
    if (grandchild < 0) {
        std::cerr << "scope_stage sender.fork failed errno=" << errno << '\n';
        return EXIT_FAILURE;
    }
    if (grandchild == 0) {
        (void)::close(marker_descriptor);
    }
    return send_packet(grandchild == 0 ? 'G' : 'C');
}

[[nodiscard]] auto forged_credentials_rejected() -> bool {
    const int socket = ::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (socket < 0) {
        return false;
    }
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    std::ranges::copy(socket_path, address.sun_path);
    // INVARIANT: sockaddr_un begins with sa_family_t and the path fits sun_path.
    const auto *const socket_address = reinterpret_cast<const sockaddr *>(&address);
    if (::connect(socket, socket_address, sizeof(address)) != 0) {
        (void)::close(socket);
        return false;
    }
    char ready{};
    if (::recv(socket, &ready, 1U, 0) != 1 || ready != 'R') {
        (void)::close(socket);
        return false;
    }
    char message{'F'};
    iovec vector{.iov_base = &message, .iov_len = 1U};
    alignas(cmsghdr) std::array<char, CMSG_SPACE(sizeof(ucred))> control{};
    msghdr packet{};
    packet.msg_iov = &vector;
    packet.msg_iovlen = 1U;
    packet.msg_control = control.data();
    packet.msg_controllen = control.size();
    auto *const ancillary = CMSG_FIRSTHDR(&packet);
    ancillary->cmsg_level = SOL_SOCKET;
    ancillary->cmsg_type = SCM_CREDENTIALS;
    ancillary->cmsg_len = CMSG_LEN(sizeof(ucred));
    const ucred forged{.pid = ::getpid(), .uid = 0, .gid = 0};
    // INVARIANT: cmsg_len and destination both hold exactly one ucred value.
    std::memcpy(CMSG_DATA(ancillary), &forged, sizeof(forged));
    const bool rejected = ::sendmsg(socket, &packet, 0) < 0 && errno == EPERM;
    (void)::close(socket);
    return rejected;
}

[[nodiscard]] auto sibling(const int copied_cgroup_descriptor) -> int {
    (void)::close(marker_descriptor);
    const auto *const requester = ::getpwnam("ntw");
    if (requester == nullptr || ::initgroups(requester->pw_name, requester->pw_gid) != 0 ||
        ::setgid(requester->pw_gid) != 0 || ::setuid(requester->pw_uid) != 0) {
        return EXIT_FAILURE;
    }
    const int descriptor_flags = ::fcntl(copied_cgroup_descriptor, F_GETFD);
    if (descriptor_flags < 0 || ::fcntl(copied_cgroup_descriptor, F_SETFD, 0) != 0) {
        return EXIT_FAILURE;
    }
    char program_name[] = "privilege_scope_suite";
    char operation[] = "sibling";
    std::string descriptor_text = std::to_string(copied_cgroup_descriptor);
    char *const arguments[] = {
        program_name,
        operation,
        descriptor_text.data(),
        nullptr,
    };
    char forged_uid[] = "SUDO_UID=0";
    char forged_route[] = "OMARCHY_PRIVILEGE_ROUTE=forged";
    char *const environment[] = {forged_uid, forged_route, nullptr};
    (void)::execve(std::string{self_path}.c_str(), arguments, environment);
    return EXIT_FAILURE;
}

[[nodiscard]] auto sibling_sender(const std::string_view descriptor_text) -> int {
    int descriptor{-1};
    const auto parsed = std::from_chars(
        descriptor_text.data(), descriptor_text.data() + descriptor_text.size(), descriptor);
    if (parsed.ec != std::errc{} || parsed.ptr != descriptor_text.data() + descriptor_text.size() ||
        descriptor < 0 || !forged_credentials_rejected()) {
        return EXIT_FAILURE;
    }
    return send_packet('B', descriptor);
}

[[nodiscard]] auto migration_refused(const privilege::RequestId &request) -> bool {
    const std::string path =
        "/sys/fs/cgroup/omarchy-privilege/s-" + request_hex(request) + "/cgroup.procs";
    const auto child = ::fork();
    if (child < 0) {
        return false;
    }
    if (child == 0) {
        (void)::close(marker_descriptor);
        const auto *const requester = ::getpwnam("ntw");
        if (requester == nullptr || ::setgroups(0, nullptr) != 0 ||
            ::setgid(requester->pw_gid) != 0 || ::setuid(requester->pw_uid) != 0) {
            _exit(2);
        }
        const int descriptor = ::open(path.c_str(), O_WRONLY | O_CLOEXEC | O_NOFOLLOW);
        if (descriptor < 0) {
            _exit(0);
        }
        const std::string pid = std::to_string(::getpid());
        const auto written = ::write(descriptor, pid.data(), pid.size());
        (void)::close(descriptor);
        _exit(written < 0 ? 0 : 1);
    }
    int status{};
    return ::waitpid(child, &status, 0) == child && status == 0;
}

struct MemoryAttackResult final {
    bool ptrace_refused{};
    bool write_refused{};
};

[[nodiscard]] auto memory_attacks_refused(const int listener) -> std::optional<MemoryAttackResult> {
    std::array<int, 2> channel{};
    if (::pipe2(channel.data(), O_CLOEXEC) != 0) {
        return std::nullopt;
    }
    char protected_byte{'Z'};
    const auto broker = ::getpid();
    const auto attacker = ::fork();
    if (attacker < 0) {
        (void)::close(channel[0]);
        (void)::close(channel[1]);
        return std::nullopt;
    }
    if (attacker == 0) {
        (void)::close(marker_descriptor);
        (void)::close(private_broker_descriptor);
        (void)::close(listener);
        (void)::close(channel[0]);
        const auto *const requester = ::getpwnam("ntw");
        if (requester == nullptr || ::setgroups(0, nullptr) != 0 ||
            ::setgid(requester->pw_gid) != 0 || ::setuid(requester->pw_uid) != 0 ||
            ::geteuid() != requester->pw_uid) {
            _exit(2);
        }
        const bool ptrace_refused =
            ::ptrace(PTRACE_SEIZE, broker, nullptr, nullptr) < 0 && errno == EPERM;
        char replacement{'X'};
        const iovec local{.iov_base = &replacement, .iov_len = 1U};
        const iovec remote{.iov_base = &protected_byte, .iov_len = 1U};
        const bool write_refused =
            ::process_vm_writev(broker, &local, 1U, &remote, 1U, 0U) < 0 && errno == EPERM;
        const std::array<char, 2> answer{ptrace_refused ? 'Y' : 'N', write_refused ? 'Y' : 'N'};
        _exit(::write(channel[1], answer.data(), answer.size()) ==
                      static_cast<ssize_t>(answer.size())
                  ? 0
                  : 3);
    }
    (void)::close(channel[1]);
    std::array<char, 2> answer{};
    const auto count = ::read(channel[0], answer.data(), answer.size());
    (void)::close(channel[0]);
    int status{};
    const bool reaped = ::waitpid(attacker, &status, 0) == attacker;
    if (std::cmp_not_equal(count, answer.size()) || !reaped || status != 0 ||
        protected_byte != 'Z') {
        return std::nullopt;
    }
    return MemoryAttackResult{
        .ptrace_refused = answer[0] == 'Y',
        .write_refused = answer[1] == 'Y',
    };
}

[[nodiscard]] auto memory_attack_proof(const int listener) -> bool {
    const auto attacks = memory_attacks_refused(listener);
    if (!attacks.has_value() || !attacks->ptrace_refused || !attacks->write_refused) {
        return false;
    }
    emit("ptrace_attempt_refused");
    emit("memory_write_attempt_refused");
    return true;
}

[[nodiscard]] auto position_next_pid(const privilege::ProcessId former_pid) -> bool {
    const int pid_clock = ::open("/proc/sys/kernel/ns_last_pid", O_WRONLY | O_CLOEXEC);
    if (pid_clock < 0) {
        std::cerr << "scope_stage pid_reuse.clock_open errno=" << errno << '\n';
        return false;
    }
    const std::string next = std::to_string(former_pid - 1);
    const bool positioned =
        ::write(pid_clock, next.data(), next.size()) == static_cast<ssize_t>(next.size());
    if (!positioned) {
        std::cerr << "scope_stage pid_reuse.clock_write errno=" << errno << '\n';
    }
    (void)::close(pid_clock);
    return positioned;
}

[[noreturn]] auto reused_pid_child(const int listener) -> void {
    (void)::close(marker_descriptor);
    (void)::close(private_broker_descriptor);
    (void)::close(listener);
    const auto *const requester = ::getpwnam("ntw");
    if (requester == nullptr || ::setgroups(0, nullptr) != 0 || ::setgid(requester->pw_gid) != 0 ||
        ::setuid(requester->pw_uid) != 0) {
        _exit(2);
    }
    constexpr int linux_sigstop{19};
    if (::syscall(SYS_kill, ::getpid(), linux_sigstop) != 0) {
        _exit(3);
    }
    _exit(4);
}

enum class ReuseAttempt {
    failed,
    retry,
    refused,
};

[[nodiscard]] auto trace_stopped(int status) -> bool;

[[nodiscard]] auto try_recycled_sender_pid(const privilege::KernelPeer &stale,
                                           const privilege::KernelPeer &live, const int listener)
    -> ReuseAttempt {
    if (!position_next_pid(stale.process().pid)) {
        return ReuseAttempt::failed;
    }
    const auto candidate = ::fork();
    if (candidate == 0) {
        reused_pid_child(listener);
    }
    if (candidate < 0) {
        std::cerr << "scope_stage pid_reuse.fork errno=" << errno << '\n';
        return ReuseAttempt::failed;
    }
    int status{};
    // Linux waitpid uses bit 1 to report a stopped child without consuming it.
    constexpr int linux_wait_untraced{2};
    const bool stopped =
        ::waitpid(candidate, &status, linux_wait_untraced) == candidate && trace_stopped(status);
    bool refused{};
    if (stopped && candidate == stale.process().pid) {
        const auto stale_result = privilege::classify_caller(stale);
        const auto live_result = privilege::classify_caller(live);
        refused = stale_result.has_value() && live_result.has_value() &&
                  stale_result->disposition == privilege::ScopeDisposition::refuse &&
                  live_result->disposition == privilege::ScopeDisposition::remote;
    }
    if (stopped) {
        terminate_process(candidate);
        if (::waitpid(candidate, &status, 0) != candidate) {
            return ReuseAttempt::failed;
        }
    }
    if (!stopped) {
        std::cerr << "scope_stage pid_reuse.candidate_stop status=" << status << '\n';
        return ReuseAttempt::failed;
    }
    if (candidate != stale.process().pid) {
        std::cerr << "scope_stage pid_reuse.candidate_mismatch expected=" << stale.process().pid
                  << " observed=" << candidate << '\n';
        return ReuseAttempt::retry;
    }
    return refused ? ReuseAttempt::refused : ReuseAttempt::failed;
}

[[nodiscard]] auto recycled_sender_pid_refused(const privilege::KernelPeer &stale,
                                               const privilege::KernelPeer &live,
                                               const int listener) -> bool {
    pollfd event{.fd = stale.pidfd(), .events = POLLIN, .revents = 0};
    if (::poll(&event, 1, 0) != 1 || stale.process().pid <= 1) {
        return false;
    }
    // INVARIANT: poll revents contains nonnegative Linux event bits.
    const auto event_bits = static_cast<unsigned int>(event.revents);
    if ((event_bits & static_cast<unsigned int>(POLLIN)) == 0U) {
        return false;
    }
    for (int attempt{}; attempt < 8; ++attempt) {
        const auto result = try_recycled_sender_pid(stale, live, listener);
        if (result != ReuseAttempt::retry) {
            return result == ReuseAttempt::refused;
        }
    }
    return false;
}

[[nodiscard]] auto install_fixture() -> int {
    const std::filesystem::path state{"/var/lib/omarchy-privilege"};
    const std::filesystem::path config{"/etc/omarchy-privilege"};
    const std::filesystem::path runtime{"/run/omarchy-privilege-broker"};
    const std::filesystem::path cgroup{"/sys/fs/cgroup/omarchy-privilege"};
    std::filesystem::create_directories(state / "scopes");
    std::filesystem::create_directories(config);
    std::filesystem::create_directories(runtime);
    if (!std::filesystem::exists(cgroup)) {
        std::filesystem::create_directory(cgroup);
    }
    if (::chmod(state.c_str(), 0700) != 0 || ::chmod((state / "scopes").c_str(), 0700) != 0 ||
        ::chmod(config.c_str(), 0700) != 0 || ::chmod(runtime.c_str(), 0750) != 0 ||
        ::chmod(cgroup.c_str(), 0700) != 0) {
        return fixture_fail("permissions");
    }
    std::ofstream const nobackup{state / ".nobackup"};
    std::ofstream const scope_nobackup{state / "scopes/.nobackup"};
    std::ofstream installed{config / "installed"};
    std::ofstream mode{state / "mode"};
    installed << "installed\n";
    mode << "enabled\n";
    installed.close();
    mode.close();
    if (!nobackup || !scope_nobackup || !installed || !mode) {
        return fixture_fail("state_files");
    }
    const auto *const wheel = ::getgrnam("wheel");
    if (wheel == nullptr) {
        return fixture_fail("wheel_lookup");
    }
    if (::chown(runtime.c_str(), 0, wheel->gr_gid) != 0) {
        return fixture_fail("runtime_owner");
    }
    const int listener = ::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (listener < 0 || !privilege::KernelPeer::enable_capture(listener).has_value()) {
        return fixture_fail("listener_capture");
    }
    (void)::unlink(std::string{socket_path}.c_str());
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    std::ranges::copy(socket_path, address.sun_path);
    // INVARIANT: sockaddr_un begins with sa_family_t and the path fits sun_path.
    const auto *const socket_address = reinterpret_cast<const sockaddr *>(&address);
    if (::bind(listener, socket_address, sizeof(address)) != 0 ||
        ::chown(std::string{socket_path}.c_str(), 0, wheel->gr_gid) != 0 ||
        ::chmod(std::string{socket_path}.c_str(), 0660) != 0 || ::listen(listener, 64) != 0) {
        (void)::close(listener);
        return fixture_fail("listener_bind");
    }
    return listener;
}

[[nodiscard]] auto accept_sender(const int listener)
    -> privilege::Result<std::pair<privilege::KernelPeer, char>> {
    for (int attempts{}; attempts < 8; ++attempts) {
        pollfd event{.fd = listener, .events = POLLIN, .revents = 0};
        if (::poll(&event, 1, 3000) != 1) {
            (void)fail("accept.poll");
            return std::unexpected{privilege::Error::unavailable};
        }
        const int connection = ::accept4(listener, nullptr, nullptr, SOCK_CLOEXEC);
        if (connection < 0) {
            (void)fail("accept.connection");
            return std::unexpected{privilege::Error::unavailable};
        }
        if (!privilege::KernelPeer::enable_capture(connection).has_value()) {
            (void)fail("accept.capture");
            (void)::close(connection);
            return std::unexpected{privilege::Error::unavailable};
        }
        const char ready{'R'};
        (void)::send(connection, &ready, 1U, MSG_NOSIGNAL);
        std::array<std::byte, 32> buffer{};
        auto received = privilege::KernelPeer::receive(connection, buffer);
        (void)::close(connection);
        if (received.has_value() && received->second == 1U &&
            (buffer.front() == std::byte{'C'} || buffer.front() == std::byte{'G'} ||
             buffer.front() == std::byte{'B'})) {
            return std::pair<privilege::KernelPeer, char>{
                std::move(received->first),
                static_cast<char>(std::to_integer<unsigned char>(buffer.front()))};
        }
        (void)fail("accept.message");
    }
    (void)fail("accept.attempts");
    return std::unexpected{privilege::Error::unavailable};
}

[[nodiscard]] auto restart_refusal(const int listener) -> bool {
    std::array<int, 2> channel{};
    if (::pipe2(channel.data(), O_CLOEXEC) != 0) {
        return fail("restart.pipe");
    }
    const auto holder = ::fork();
    if (holder < 0) {
        (void)::close(channel[0]);
        (void)::close(channel[1]);
        return fail("restart.fork");
    }
    if (holder == 0) {
        (void)::close(marker_descriptor);
        (void)::close(channel[0]);
        privilege::Route route{};
        route.id.value.front() = std::byte{2U};
        route.remaining_lifetime = std::chrono::seconds{90};
        const privilege::Argv command{bytes(self_path), bytes("sender")};
        const auto scope = privilege::launch_scope(route, command);
        if (!scope.has_value()) {
            std::cerr << "scope_stage restart.launch failed error="
                      << static_cast<int>(scope.error()) << '\n';
        }
        if (!scope.has_value() ||
            ::write(channel[1], scope->request_id.value.data(), scope->request_id.value.size()) !=
                static_cast<ssize_t>(scope->request_id.value.size())) {
            _exit(1);
        }
        _exit(0);
    }
    (void)::close(channel[1]);
    privilege::RequestId request{};
    const auto count = ::read(channel[0], request.value.data(), request.value.size());
    (void)::close(channel[0]);
    int holder_status{};
    if (!std::cmp_equal(count, request.value.size()) ||
        ::waitpid(holder, &holder_status, 0) != holder || holder_status != 0) {
        return fail("restart.child_report");
    }
    auto first = accept_sender(listener);
    auto second = accept_sender(listener);
    if (!first.has_value() || !second.has_value() || first->second == second->second) {
        return fail("restart.accept_sender");
    }
    const auto refused_first = privilege::classify_caller(first->first);
    const auto refused_second = privilege::classify_caller(second->first);
    if (!refused_first.has_value() || !refused_second.has_value() ||
        refused_first->disposition != privilege::ScopeDisposition::refuse ||
        refused_second->disposition != privilege::ScopeDisposition::refuse) {
        return fail("restart.classify_refusal");
    }
    const auto closed = privilege::close_scope(request);
    const auto local = privilege::classify_caller(first->first);
    if (!closed.has_value() || !local.has_value() ||
        local->disposition != privilege::ScopeDisposition::local) {
        return fail("restart.close_or_local");
    }
    terminate_process(first->first.process().pid);
    terminate_process(second->first.process().pid);
    emit("restart_record_refuses_until_closure");
    return true;
}

[[nodiscard]] auto sibling_proof(const int listener, const privilege::Scope &scope)
    -> privilege::Result<std::pair<privilege::ProcessId, privilege::KernelPeer>> {
    const std::string cgroup_directory =
        "/sys/fs/cgroup/omarchy-privilege/s-" + request_hex(scope.request_id);
    const int copied_cgroup = ::open(cgroup_directory.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (copied_cgroup < 0) {
        return std::unexpected{privilege::Error::unavailable};
    }
    const auto sibling_pid = ::fork();
    if (sibling_pid < 0) {
        (void)::close(copied_cgroup);
        return std::unexpected{privilege::Error::unavailable};
    }
    if (sibling_pid == 0) {
        (void)::close(marker_descriptor);
        _exit(sibling(copied_cgroup));
    }
    (void)::close(copied_cgroup);
    auto message = accept_sender(listener);
    if (!message.has_value() || message->second != 'B' ||
        message->first.process().pid != sibling_pid ||
        message->first.transferred_descriptor_count() != 1U) {
        return std::unexpected{privilege::Error::denied};
    }
    auto copied = message->first.take_transferred_descriptors();
    struct stat copied_metadata{};
    if (copied.size() != 1U || ::fstat(copied.front().get(), &copied_metadata) != 0 ||
        copied_metadata.st_ino != scope.cgroup_identity) {
        return std::unexpected{privilege::Error::denied};
    }
    const auto local = privilege::classify_caller(message->first);
    if (!local.has_value() || local->disposition != privilege::ScopeDisposition::local) {
        return std::unexpected{privilege::Error::denied};
    }
    emit("copied_descriptor_does_not_enroll_sibling");
    emit("uid_and_environment_forgery_refused");
    if (!migration_refused(scope.request_id)) {
        return std::unexpected{privilege::Error::denied};
    }
    emit("unauthorized_cgroup_migration_refused");
    return std::pair<privilege::ProcessId, privilege::KernelPeer>{sibling_pid,
                                                                  std::move(message->first)};
}

[[nodiscard]] auto mode_refusal(const privilege::KernelPeer &peer) -> bool {
    const std::filesystem::path mode_file{"/var/lib/omarchy-privilege/mode"};
    {
        std::ofstream invalid{mode_file, std::ios::trunc};
        invalid << "wrong\n";
    }
    const auto wrong_mode = privilege::classify_caller(peer);
    std::filesystem::remove(mode_file);
    const auto missing_mode = privilege::classify_caller(peer);
    {
        std::ofstream restored{mode_file, std::ios::trunc};
        restored << "enabled\n";
    }
    if (!wrong_mode.has_value() || !missing_mode.has_value() ||
        wrong_mode->disposition != privilege::ScopeDisposition::refuse ||
        missing_mode->disposition != privilege::ScopeDisposition::refuse) {
        return false;
    }
    emit("missing_or_wrong_mode_refuses");
    return true;
}

[[nodiscard]] auto multithreaded_launch_refused() -> bool {
    privilege::Route route{};
    route.id.value.front() = std::byte{3U};
    route.remaining_lifetime = std::chrono::seconds{90};
    const privilege::Argv command{bytes(self_path), bytes("sender")};
    std::atomic_bool thread_running{true};
    std::jthread extra_thread{[&thread_running](const std::stop_token &stop) {
        while (thread_running.load() && !stop.stop_requested()) {
            std::this_thread::sleep_for(std::chrono::milliseconds{1});
        }
    }};
    const auto result = privilege::launch_scope(route, command);
    thread_running.store(false);
    extra_thread.join();
    return !result.has_value() && result.error() == privilege::Error::denied;
}

[[nodiscard]] auto scope_files() -> std::set<std::string> {
    std::set<std::string> result;
    for (const auto &entry :
         std::filesystem::directory_iterator{"/var/lib/omarchy-privilege/scopes"}) {
        const auto name = entry.path().filename().string();
        if (name.starts_with("s-")) {
            result.insert(name);
        }
    }
    return result;
}

[[nodiscard]] auto child_of(const privilege::ProcessId parent) -> privilege::ProcessId {
    const std::string path =
        "/proc/" + std::to_string(parent) + "/task/" + std::to_string(parent) + "/children";
    std::ifstream input{path};
    privilege::ProcessId child{};
    privilege::ProcessId extra{};
    if (!(input >> child) || child <= 0 || (input >> extra)) {
        return -1;
    }
    return child;
}

[[nodiscard]] auto zombie(const privilege::ProcessId pid) -> bool {
    for (int attempt{}; attempt < 100; ++attempt) {
        std::ifstream input{"/proc/" + std::to_string(pid) + "/stat"};
        std::string line;
        if (std::getline(input, line)) {
            const auto end = line.rfind(')');
            if (end != std::string::npos && end + 2U < line.size() && line[end + 2U] == 'Z') {
                return true;
            }
        }
        std::this_thread::sleep_for(std::chrono::milliseconds{2});
    }
    return false;
}

// INVARIANT: waitpid returns a Linux bitfield, so unsigned conversion preserves every bit.
[[nodiscard]] auto wait_bits(const int status) -> unsigned int {
    return static_cast<unsigned int>(status);
}

// Linux waitpid encodes the stop signal in bits 8..15 and a stopped event as low byte 0x7f.
[[nodiscard]] auto trace_stopped(const int status) -> bool {
    return (wait_bits(status) & 0xffU) == 0x7fU;
}

[[nodiscard]] auto trace_signal(const int status) -> unsigned int {
    return (wait_bits(status) >> 8U) & 0xffU;
}

[[nodiscard]] auto trace_exited_cleanly(const int status) -> bool {
    return (wait_bits(status) & 0x7fU) == 0U && trace_signal(status) == 0U;
}

[[nodiscard]] auto release_write_entry(const privilege::ProcessId traced) -> bool {
    user_regs_struct registers{};
    if (::ptrace(PTRACE_GETREGS, traced, nullptr, &registers) != 0 ||
        registers.orig_rax != SYS_write || registers.rdx != 1U) {
        return false;
    }
    errno = 0;
    const auto word = ::ptrace(PTRACE_PEEKDATA, traced, registers.rsi, nullptr);
    return errno == 0 && (static_cast<unsigned long>(word) & 0xffU) == 'R';
}

[[nodiscard]] auto trace_release_failure(const privilege::ProcessId traced) -> bool {
    constexpr unsigned long options{PTRACE_O_TRACESYSGOOD | PTRACE_O_EXITKILL};
    if (::ptrace(PTRACE_SETOPTIONS, traced, nullptr, options) != 0) {
        return false;
    }
    bool entering{true};
    bool killed_child{};
    for (int step{}; step < 20000; ++step) {
        if (::ptrace(PTRACE_SYSCALL, traced, nullptr, nullptr) != 0) {
            return false;
        }
        int status{};
        if (::waitpid(traced, &status, 0) != traced) {
            return false;
        }
        if ((wait_bits(status) & 0x7fU) == 0U) {
            return killed_child && trace_exited_cleanly(status);
        }
        if (!trace_stopped(status)) {
            return false;
        }
        constexpr unsigned int linux_sigtrap{5U};
        constexpr int linux_sigkill{9};
        if (trace_signal(status) == (linux_sigtrap | 0x80U)) {
            if (entering && !killed_child && release_write_entry(traced)) {
                const auto scoped_child = child_of(traced);
                if (scoped_child <= 0 || ::syscall(SYS_kill, scoped_child, linux_sigkill) != 0 ||
                    !zombie(scoped_child)) {
                    return false;
                }
                killed_child = true;
            }
            entering = !entering;
        }
    }
    return false;
}

[[nodiscard]] auto startup_release_failure_refuses() -> bool {
    const auto before = scope_files();
    const auto traced = ::fork();
    if (traced < 0) {
        return fail("release_failure.fork");
    }
    if (traced == 0) {
        (void)::close(marker_descriptor);
        constexpr int linux_sigstop{19};
        if (::ptrace(PTRACE_TRACEME, 0, nullptr, nullptr) != 0 ||
            ::syscall(SYS_kill, ::getpid(), linux_sigstop) != 0) {
            _exit(2);
        }
        privilege::Route route{};
        route.id.value.front() = std::byte{4U};
        route.remaining_lifetime = std::chrono::seconds{90};
        const privilege::Argv command{bytes(self_path), bytes("sender")};
        const auto result = privilege::launch_scope(route, command);
        _exit(!result.has_value() && result.error() == privilege::Error::unknown_execution_outcome
                  ? 0
                  : 1);
    }
    int status{};
    if (::waitpid(traced, &status, 0) != traced || !trace_stopped(status) ||
        !trace_release_failure(traced)) {
        return fail("release_failure.trace");
    }
    const auto after = scope_files();
    std::vector<std::string> added;
    std::ranges::set_difference(after, before, std::back_inserter(added));
    if (added.size() != 1U) {
        return fail("release_failure.record_count");
    }
    std::ifstream record{"/var/lib/omarchy-privilege/scopes/" + added.front()};
    std::string line;
    std::string last;
    while (std::getline(record, line)) {
        last = line;
    }
    if (last != "2" ||
        std::filesystem::exists("/sys/fs/cgroup/omarchy-privilege/" + added.front())) {
        return fail("release_failure.refusing_or_cgroup_cleanup");
    }
    return true;
}

[[nodiscard]] auto prepared_listener() -> int {
    const int listener = install_fixture();
    if (listener < 0) {
        (void)fail("install_fixture");
        return -1;
    }
    // The root listener is deliberately inheritable so the scoped child must
    // close it itself.
    if (::dup3(listener, private_broker_descriptor, 0) != private_broker_descriptor) {
        (void)fail("private_descriptor_fixture");
        (void)::close(listener);
        return -1;
    }
    if (!multithreaded_launch_refused()) {
        (void)fail("multithreaded_launch_refused");
        (void)::close(listener);
        return -1;
    }
    if (!startup_release_failure_refuses()) {
        (void)::close(listener);
        return -1;
    }
    return listener;
}

[[nodiscard]] auto complete_primary_scope(
    const int listener, const privilege::Scope &scope, const privilege::KernelPeer &child,
    const privilege::KernelPeer &grandchild,
    const std::pair<privilege::ProcessId, privilege::KernelPeer> &sibling_message) -> bool {
    terminate_process(scope.launcher.pid);
    (void)::waitpid(scope.launcher.pid, nullptr, 0);
    const auto reparented_remote = privilege::classify_caller(grandchild);
    if (!reparented_remote.has_value() ||
        reparented_remote->disposition != privilege::ScopeDisposition::remote) {
        return fail("primary.reparented");
    }
    emit("reparented_descendant_remains_remote");
    if (!recycled_sender_pid_refused(child, grandchild, listener)) {
        return fail("primary.pid_reuse");
    }
    emit("stale_pidfd_cannot_impersonate_scope");
    const auto closed = privilege::close_scope(scope.request_id);
    const auto local = privilege::classify_caller(grandchild);
    if (!closed.has_value() || !local.has_value() ||
        local->disposition != privilege::ScopeDisposition::local) {
        return fail("primary.closure");
    }
    emit("explicit_closure_restores_local");
    const auto sibling_after_closure = privilege::classify_caller(sibling_message.second);
    if (!sibling_after_closure.has_value() ||
        sibling_after_closure->disposition != privilege::ScopeDisposition::local) {
        return fail("primary.sibling_after_closure");
    }
    (void)::unlink(std::string{socket_path}.c_str());
    const auto unavailable_scope = privilege::classify_caller(grandchild);
    const auto unavailable_sibling = privilege::classify_caller(sibling_message.second);
    if (!unavailable_scope.has_value() || !unavailable_sibling.has_value() ||
        unavailable_scope->disposition != privilege::ScopeDisposition::refuse ||
        unavailable_sibling->disposition != privilege::ScopeDisposition::refuse) {
        return fail("primary.broker_unavailable");
    }
    emit("broker_unavailable_never_falls_back");
    terminate_process(grandchild.process().pid);
    terminate_process(sibling_message.first);
    (void)::waitpid(sibling_message.first, nullptr, 0);
    (void)::close(private_broker_descriptor);
    (void)::close(listener);
    return true;
}

[[nodiscard]] auto relay_stdio_descriptor_proof() -> bool {
    std::array<int, 2> input{-1, -1};
    std::array<int, 2> output{-1, -1};
    std::array<int, 2> wrong{-1, -1};
    if (::pipe2(input.data(), O_CLOEXEC) != 0 || ::pipe2(output.data(), O_CLOEXEC) != 0 ||
        ::pipe2(wrong.data(), O_CLOEXEC) != 0) {
        for (const int descriptor : input) {
            (void)::close(descriptor);
        }
        for (const int descriptor : output) {
            (void)::close(descriptor);
        }
        for (const int descriptor : wrong) {
            (void)::close(descriptor);
        }
        return false;
    }
    std::vector<privilege::ReceivedFd> accepted;
    accepted.emplace_back(input[0]);
    accepted.emplace_back(output[1]);
    input[0] = -1;
    output[1] = -1;
    std::vector<privilege::ReceivedFd> wrong_direction;
    wrong_direction.emplace_back(wrong[1]);
    wrong_direction.emplace_back(wrong[0]);
    wrong[0] = -1;
    wrong[1] = -1;
    const bool valid = privilege::validate_relay_stdio(accepted).has_value() &&
                       !privilege::validate_relay_stdio(wrong_direction).has_value();
    for (const int descriptor : input) {
        (void)::close(descriptor);
    }
    for (const int descriptor : output) {
        (void)::close(descriptor);
    }
    for (const int descriptor : wrong) {
        (void)::close(descriptor);
    }
    return valid;
}

[[nodiscard]] auto scoped_relay_child() -> int {
    char request{};
    if (::read(STDIN_FILENO, &request, 1U) != 1 || request != 'R' || ::getuid() != 1000U ||
        ::getgid() != 1000U) {
        return EXIT_FAILURE;
    }
    if (::prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1) {
        return EXIT_FAILURE;
    }
    DIR *const descriptors{::opendir("/proc/self/fd")};
    if (descriptors == nullptr) {
        return EXIT_FAILURE;
    }
    const int enumeration_descriptor = ::dirfd(descriptors);
    bool only_stdio{true};
    while (const dirent *const entry = ::readdir(descriptors)) {
        int descriptor{};
        const std::string_view name{entry->d_name};
        const auto parsed = std::from_chars(name.data(), name.data() + name.size(), descriptor);
        if (parsed.ec == std::errc{} && parsed.ptr == name.data() + name.size() && descriptor > 2 &&
            descriptor != enumeration_descriptor) {
            only_stdio = false;
            break;
        }
    }
    (void)::closedir(descriptors);
    if (!only_stdio) {
        return EXIT_FAILURE;
    }
    std::ifstream cgroups{"/proc/self/cgroup"};
    std::string line;
    if (!std::getline(cgroups, line) || !line.starts_with("0::/omarchy-privilege/s-")) {
        return EXIT_FAILURE;
    }
    const std::string response = "relay " + line.substr(3U) + "\n";
    std::size_t written{};
    while (written < response.size()) {
        const auto count =
            ::write(STDOUT_FILENO, response.data() + written, response.size() - written);
        if (count <= 0) {
            return EXIT_FAILURE;
        }
        written += static_cast<std::size_t>(count);
    }
    return EXIT_SUCCESS;
}

[[nodiscard]] auto scoped_relay_launch_proof() -> bool {
    constexpr char relay_path[]{"/usr/libexec/omarchy-privilege/privilege-scoped-relay"};
    const auto failed = [](const std::string_view stage) {
        emit("scoped_relay_" + std::string{stage} + "_failed");
        return false;
    };
    privilege::Route route{};
    route.id.value.front() = std::byte{0x7a};
    route.remaining_lifetime = std::chrono::seconds{30};
    std::array<int, 2> missing{-1, -1};
    if (::pipe2(missing.data(), O_CLOEXEC) != 0) {
        return failed("missing_pipe");
    }
    std::vector<privilege::ReceivedFd> only_input;
    only_input.emplace_back(missing[0]);
    missing[0] = -1;
    const bool missing_refused =
        !privilege::launch_scoped_relay(route, std::move(only_input)).has_value();
    (void)::close(missing[1]);
    if (::chmod(relay_path, 0775U) != 0) {
        return failed("unsafe_chmod");
    }
    std::array<int, 2> unsafe_input{-1, -1};
    std::array<int, 2> unsafe_output{-1, -1};
    if (::pipe2(unsafe_input.data(), O_CLOEXEC) != 0 ||
        ::pipe2(unsafe_output.data(), O_CLOEXEC) != 0) {
        (void)::chmod(relay_path, 0755U);
        for (const int descriptor : unsafe_input) {
            (void)::close(descriptor);
        }
        for (const int descriptor : unsafe_output) {
            (void)::close(descriptor);
        }
        return failed("unsafe_pipes");
    }
    std::vector<privilege::ReceivedFd> unsafe_descriptors;
    unsafe_descriptors.emplace_back(unsafe_input[0]);
    unsafe_descriptors.emplace_back(unsafe_output[1]);
    unsafe_input[0] = -1;
    unsafe_output[1] = -1;
    const bool unsafe_refused =
        !privilege::launch_scoped_relay(route, std::move(unsafe_descriptors)).has_value();
    (void)::close(unsafe_input[1]);
    (void)::close(unsafe_output[0]);
    if (::chmod(relay_path, 0755U) != 0) {
        return failed("unsafe_restore");
    }
    std::array<int, 2> privileged_input{-1, -1};
    std::array<int, 2> privileged_output{-1, -1};
    if (::pipe2(privileged_input.data(), O_CLOEXEC) != 0 ||
        ::pipe2(privileged_output.data(), O_CLOEXEC) != 0 || ::chmod(relay_path, 04755U) != 0) {
        (void)::chmod(relay_path, 0755U);
        for (const int descriptor : privileged_input) {
            (void)::close(descriptor);
        }
        for (const int descriptor : privileged_output) {
            (void)::close(descriptor);
        }
        return failed("privileged_pipes");
    }
    std::vector<privilege::ReceivedFd> privileged_descriptors;
    privileged_descriptors.emplace_back(privileged_input[0]);
    privileged_descriptors.emplace_back(privileged_output[1]);
    privileged_input[0] = -1;
    privileged_output[1] = -1;
    const bool privileged_refused =
        !privilege::launch_scoped_relay(route, std::move(privileged_descriptors)).has_value();
    (void)::close(privileged_input[1]);
    (void)::close(privileged_output[0]);
    if (::chmod(relay_path, 0755U) != 0) {
        return failed("privileged_restore");
    }
    struct vfs_cap_data capabilities {};
    capabilities.magic_etc = VFS_CAP_REVISION_2 | VFS_CAP_FLAGS_EFFECTIVE;
    capabilities.data[0].permitted = 1U << CAP_NET_RAW;
    std::array<int, 2> capability_input{-1, -1};
    std::array<int, 2> capability_output{-1, -1};
    if (::pipe2(capability_input.data(), O_CLOEXEC) != 0 ||
        ::pipe2(capability_output.data(), O_CLOEXEC) != 0 ||
        ::setxattr(relay_path, "security.capability", &capabilities, sizeof(capabilities), 0) !=
            0) {
        for (const int descriptor : capability_input) {
            (void)::close(descriptor);
        }
        for (const int descriptor : capability_output) {
            (void)::close(descriptor);
        }
        return failed("capability_setup");
    }
    std::vector<privilege::ReceivedFd> capability_descriptors;
    capability_descriptors.emplace_back(capability_input[0]);
    capability_descriptors.emplace_back(capability_output[1]);
    capability_input[0] = -1;
    capability_output[1] = -1;
    const bool capability_refused =
        !privilege::launch_scoped_relay(route, std::move(capability_descriptors)).has_value();
    (void)::close(capability_input[1]);
    (void)::close(capability_output[0]);
    if (::removexattr(relay_path, "security.capability") != 0) {
        return failed("capability_restore");
    }
    std::array<int, 2> input{-1, -1};
    std::array<int, 2> output{-1, -1};
    if (::pipe2(input.data(), O_CLOEXEC) != 0 || ::pipe2(output.data(), O_CLOEXEC) != 0) {
        for (const int descriptor : input) {
            (void)::close(descriptor);
        }
        for (const int descriptor : output) {
            (void)::close(descriptor);
        }
        return failed("stream_pipes");
    }
    const int saved_stdin = ::fcntl(STDIN_FILENO, F_DUPFD_CLOEXEC, marker_descriptor + 1);
    const int saved_stdout = ::fcntl(STDOUT_FILENO, F_DUPFD_CLOEXEC, marker_descriptor + 1);
    if (saved_stdin < 0 || saved_stdout < 0 ||
        ::dup2(input[0], STDOUT_FILENO) != STDOUT_FILENO ||
        ::dup2(output[1], STDIN_FILENO) != STDIN_FILENO) {
        (void)::close(saved_stdin);
        (void)::close(saved_stdout);
        for (const int descriptor : input) {
            (void)::close(descriptor);
        }
        for (const int descriptor : output) {
            (void)::close(descriptor);
        }
        return failed("stream_remap");
    }
    (void)::close(input[0]);
    (void)::close(output[1]);
    input[0] = -1;
    output[1] = -1;
    std::vector<privilege::ReceivedFd> descriptors;
    descriptors.emplace_back(STDOUT_FILENO);
    descriptors.emplace_back(STDIN_FILENO);
    if (!privilege::validate_relay_stdio(descriptors).has_value()) {
        (void)::close(input[1]);
        (void)::close(output[0]);
        return failed("stream_revalidation");
    }
    const char request{'R'};
    if (::write(input[1], &request, 1U) != 1) {
        (void)::close(input[1]);
        (void)::close(output[0]);
        return failed("stream_write");
    }
    auto launch = privilege::launch_scoped_relay(route, std::move(descriptors));
    const bool restored = ::dup2(saved_stdin, STDIN_FILENO) == STDIN_FILENO &&
                          ::dup2(saved_stdout, STDOUT_FILENO) == STDOUT_FILENO;
    (void)::close(saved_stdin);
    (void)::close(saved_stdout);
    (void)::close(input[1]);
    if (!restored || !launch.has_value()) {
        (void)::close(output[0]);
        return failed("stream_launch");
    }
    pollfd before_release{.fd = output[0], .events = POLLIN, .revents = 0};
    const bool held_before_release = ::poll(&before_release, 1, 0) == 0;
    const auto released = launch->release();
    if (!held_before_release || !released.has_value()) {
        (void)::close(output[0]);
        return failed("stream_release");
    }
    std::array<char, 160> response{};
    const auto count = ::read(output[0], response.data(), response.size());
    (void)::close(output[0]);
    pollfd event{.fd = launch->launcher_pidfd(), .events = POLLIN, .revents = 0};
    const int poll_result = ::poll(&event, 1, 3000);
    const auto events = static_cast<unsigned short>(event.revents);
    const bool exited = poll_result == 1 && (events & static_cast<unsigned short>(POLLIN)) != 0U;
    int status{};
    const bool reaped =
        ::waitpid(launch->scope().launcher.pid, &status, 0) == launch->scope().launcher.pid &&
        status == 0;
    const std::string_view reply{response.data(), count > 0 ? static_cast<std::size_t>(count) : 0U};
    constexpr std::string_view prefix{"relay /omarchy-privilege/s-"};
    const bool reply_valid = reply.starts_with(prefix);
    const std::string path =
        reply_valid ? "/sys/fs/cgroup" + std::string{reply.substr(6U, reply.size() - 7U)} : "";
    struct stat metadata{};
    const bool same_cgroup = reply_valid && ::stat(path.c_str(), &metadata) == 0 &&
                             metadata.st_ino == launch->scope().cgroup_identity;
    const auto closed = privilege::close_scope(launch->scope().request_id);
    std::array<int, 2> cancelled_input{-1, -1};
    std::array<int, 2> cancelled_output{-1, -1};
    if (::pipe2(cancelled_input.data(), O_CLOEXEC) != 0 ||
        ::pipe2(cancelled_output.data(), O_CLOEXEC) != 0) {
        for (const int descriptor : cancelled_input) {
            (void)::close(descriptor);
        }
        for (const int descriptor : cancelled_output) {
            (void)::close(descriptor);
        }
        return failed("cancel_pipes");
    }
    std::vector<privilege::ReceivedFd> cancelled_descriptors;
    cancelled_descriptors.emplace_back(cancelled_input[0]);
    cancelled_descriptors.emplace_back(cancelled_output[1]);
    cancelled_input[0] = -1;
    cancelled_output[1] = -1;
    auto cancelled = privilege::launch_scoped_relay(route, std::move(cancelled_descriptors));
    (void)::close(cancelled_input[1]);
    (void)::close(cancelled_output[1]);
    if (!cancelled.has_value()) {
        (void)::close(cancelled_output[0]);
        return failed("cancel_launch");
    }
    pollfd cancelled_output_event{
        .fd = cancelled_output[0], .events = POLLIN, .revents = 0};
    const bool cancelled_held = ::poll(&cancelled_output_event, 1, 0) == 0;
    const auto cancelled_scope = cancelled->cancel();
    pollfd cancelled_pid_event{
        .fd = cancelled->launcher_pidfd(), .events = POLLIN, .revents = 0};
    const bool cancelled_exited = ::poll(&cancelled_pid_event, 1, 3000) == 1;
    (void)::close(cancelled_output[0]);
    const bool relay_proof = missing_refused && unsafe_refused && privileged_refused &&
                             capability_refused && exited && reaped && same_cgroup &&
                             closed.has_value() && cancelled_held && cancelled_scope.has_value() &&
                             cancelled_exited;
    if (!relay_proof) {
        emit("scoped_relay_launch_failed");
    }
    return relay_proof;
}

[[nodiscard]] auto run() -> bool {
    const int listener = prepared_listener();
    if (listener < 0) {
        return false;
    }
    if (!scoped_relay_launch_proof()) {
        (void)::close(listener);
        return fail("scoped_relay_launch");
    }
    if (!restart_refusal(listener)) {
        (void)::close(listener);
        return fail("restart_refusal");
    }
    privilege::Route route{};
    route.id.value.front() = std::byte{1U};
    route.remaining_lifetime = std::chrono::seconds{90};
    const privilege::Argv command{bytes(self_path), bytes("sender")};
    auto scope = privilege::launch_scope(route, command);
    if (!scope.has_value()) {
        (void)::close(listener);
        std::cerr << "scope_stage primary.launch error=" << static_cast<int>(scope.error()) << '\n';
        return fail("primary.launch");
    }
    if (!privilege::verify_scope(*scope).has_value()) {
        return fail("primary.verify");
    }
    auto forged = *scope;
    forged.cgroup_identity += 1U;
    if (privilege::verify_scope(forged).has_value()) {
        return fail("primary.forgery");
    }
    auto first = accept_sender(listener);
    auto second = accept_sender(listener);
    if (!first.has_value() || !second.has_value() || first->second == second->second) {
        terminate_process(scope->launcher.pid);
        (void)::waitpid(scope->launcher.pid, nullptr, 0);
        (void)::close(listener);
        return fail("primary.accept_sender");
    }
    const privilege::KernelPeer &child = first->second == 'C' ? first->first : second->first;
    const privilege::KernelPeer &grandchild = first->second == 'G' ? first->first : second->first;
    const auto child_remote = privilege::classify_caller(child);
    const auto grandchild_remote = privilege::classify_caller(grandchild);
    if (!child_remote.has_value() || !grandchild_remote.has_value() ||
        child_remote->disposition != privilege::ScopeDisposition::remote ||
        grandchild_remote->disposition != privilege::ScopeDisposition::remote ||
        !child_remote->route_id.has_value() || child_remote->route_id->value != route.id.value ||
        !grandchild_remote->route_id.has_value() ||
        grandchild_remote->route_id->value != route.id.value ||
        child.process().pid != scope->launcher.pid ||
        grandchild.process().pid == scope->launcher.pid) {
        return fail("primary.classify_descendants");
    }
    emit("child_and_grandchild_remain_remote");
    const auto closed_fds_remote = privilege::classify_caller(grandchild);
    if (!closed_fds_remote.has_value() ||
        closed_fds_remote->disposition != privilege::ScopeDisposition::remote) {
        return fail("primary.closed_fds");
    }
    emit("closed_descriptors_remain_remote");
    if (!memory_attack_proof(listener)) {
        return fail("primary.memory_attacks");
    }
    auto sibling_message = sibling_proof(listener, *scope);
    if (!sibling_message.has_value() || !mode_refusal(grandchild)) {
        return fail(!sibling_message.has_value() ? "primary.sibling" : "primary.mode");
    }
    return complete_primary_scope(listener, *scope, child, grandchild, *sibling_message);
}

} // namespace

auto main(const int argc, char *const *const argv) -> int {
    if (argc == 1) {
        return scoped_relay_child();
    }
    if (argc == 2 && std::string_view{argv[1]} == "marker-probe" && marker_probe_enabled()) {
        return marker_probe();
    }
    if (argc == 3 && std::string_view{argv[1]} == "sibling") {
        (void)::close(marker_descriptor);
        return sibling_sender(argv[2]);
    }
    if (argc == 2 && std::string_view{argv[1]} == "sender") {
        (void)::close(marker_descriptor);
        return sender();
    }
    if (argc != 2 || std::string_view{argv[1]} != "run" || !guest_root() ||
        !activate_marker_channel(0) || !relay_stdio_descriptor_proof() || !run() ||
        marker_write_failed()) {
        std::cerr << "scope guest proof failed\n";
        return EXIT_FAILURE;
    }
    return EXIT_SUCCESS;
}
