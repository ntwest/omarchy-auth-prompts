#include "activation_transaction.hpp"
#include "closed_status_client.hpp"
#include "closed_status_wire.hpp"
#include "current_policy_witness.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <asm-generic/socket.h>
#include <bits/types/struct_iovec.h>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstring>
#include <expected>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sched.h>
#include <string>
#include <string_view>
#include <sys/poll.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <system_error>
#include <unistd.h>
#include <utility>
#include <vector>

namespace privilege = omarchy::privilege;

namespace {

constexpr int linux_sigkill{9};
constexpr auto fixture_timeout{std::chrono::milliseconds{900}};

class Descriptor final {
  public:
    explicit Descriptor(const int descriptor = -1) noexcept : descriptor_{descriptor} {}
    Descriptor(const Descriptor &) = delete;
    auto operator=(const Descriptor &) -> Descriptor & = delete;
    Descriptor(Descriptor &&other) noexcept : descriptor_{std::exchange(other.descriptor_, -1)} {}
    auto operator=(Descriptor &&other) noexcept -> Descriptor & {
        if (this != &other) {
            reset(std::exchange(other.descriptor_, -1));
        }
        return *this;
    }
    ~Descriptor() { reset(); }

    [[nodiscard]] auto get() const noexcept -> int { return descriptor_; }
    [[nodiscard]] auto release() noexcept -> int { return std::exchange(descriptor_, -1); }

  private:
    auto reset(const int replacement = -1) noexcept -> void {
        if (descriptor_ >= 0) {
            (void)::close(descriptor_);
        }
        descriptor_ = replacement;
    }

    int descriptor_;
};

class TemporaryDirectory final {
  public:
    TemporaryDirectory() {
        const auto base = std::filesystem::temp_directory_path();
        const std::string prefix{
            "omarchy-closed-status." + std::to_string(::getpid()) + ".",
        };
        for (unsigned int attempt{}; attempt != 64U; ++attempt) {
            std::error_code error;
            const auto candidate = base / (prefix + std::to_string(attempt));
            if (std::filesystem::create_directory(candidate, error)) {
                std::filesystem::permissions(
                    candidate,
                    std::filesystem::perms::owner_all | std::filesystem::perms::group_read |
                        std::filesystem::perms::group_exec | std::filesystem::perms::others_read |
                        std::filesystem::perms::others_exec,
                    std::filesystem::perm_options::replace, error);
                if (!error) {
                    path_ = candidate;
                }
                return;
            }
        }
    }
    TemporaryDirectory(const TemporaryDirectory &) = delete;
    auto operator=(const TemporaryDirectory &) -> TemporaryDirectory & = delete;
    ~TemporaryDirectory() {
        if (!path_.empty()) {
            std::error_code error;
            std::filesystem::remove_all(path_, error);
        }
    }

    [[nodiscard]] auto path() const -> const std::filesystem::path & { return path_; }
    [[nodiscard]] auto valid() const -> bool { return !path_.empty(); }

  private:
    std::filesystem::path path_;
};

enum class ReplyKind {
    closed,
    closed_then_disconnect,
    open,
    with_descriptor,
    unresponsive,
    dead,
};

[[nodiscard]] auto write_text(const std::filesystem::path &path, const std::string_view value)
    -> bool {
    std::ofstream output{path};
    output << value;
    return output.good();
}

[[nodiscard]] auto enter_root_user_namespace() -> bool {
    const unsigned long uid = ::getuid();
    const unsigned long gid = ::getgid();
    return ::unshare(CLONE_NEWUSER) == 0 && write_text("/proc/self/setgroups", "deny\n") &&
           write_text("/proc/self/uid_map", "0 " + std::to_string(uid) + " 1\n") &&
           write_text("/proc/self/gid_map", "0 " + std::to_string(gid) + " 1\n") &&
           ::setresgid(0U, 0U, 0U) == 0 && ::setresuid(0U, 0U, 0U) == 0 && ::getuid() == 0U &&
           ::geteuid() == 0U;
}

[[nodiscard]] auto address_for(const std::filesystem::path &path) -> sockaddr_un {
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    const std::string text = path.string();
    // INVARIANT: fixture paths fit sun_path and address is zero initialized.
    std::memcpy(address.sun_path, text.data(), text.size());
    return address;
}

[[nodiscard]] auto notify_ready(const int descriptor) -> bool {
    constexpr std::array<char, 1U> ready{'R'};
    return ::write(descriptor, ready.data(), ready.size()) == static_cast<ssize_t>(ready.size());
}

[[nodiscard]] auto fills_listener_backlog(const std::filesystem::path &path,
                                          std::vector<Descriptor> &connections) -> bool {
    const sockaddr_un address = address_for(path);
    constexpr unsigned int maximum_connections{8U};
    for (unsigned int attempt{}; attempt < maximum_connections; ++attempt) {
        Descriptor connection{::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0)};
        if (connection.get() < 0) {
            return false;
        }
        if (::connect(connection.get(),
                      // INVARIANT: address is initialized and sockaddr_un begins
                      // with sa_family_t.
                      reinterpret_cast<const sockaddr *>(&address), sizeof(address)) == 0) {
            connections.emplace_back(std::move(connection));
            continue;
        }
        return errno == EAGAIN && !connections.empty();
    }
    return false;
}

[[nodiscard]] auto activation_witness() -> privilege::CurrentPolicyWitness {
    const auto bytes = [](const std::byte value, const std::size_t size) -> privilege::Bytes {
        return {size, value};
    };
    return {
        .profile = {.value = bytes(std::byte{0x11}, 64U)},
        .profile_epoch = 7U,
        .authority_instance_generation = 7U,
        .root_policy_generation = 7U,
        .boot = {.value = bytes(std::byte{0x22}, 32U)},
        .root_policy_digest = bytes(std::byte{0x33}, 32U),
        .public_enrollment_digest = bytes(std::byte{0x44}, 32U),
        .authority_record_digest = bytes(std::byte{0x55}, 32U),
    };
}

[[nodiscard]] auto waits_for_parent_stop(const int descriptor) -> bool {
    pollfd pending{.fd = descriptor, .events = POLLIN, .revents = 0};
    const int ready = ::poll(&pending, 1U, static_cast<int>(fixture_timeout.count()));
    const auto stop_events = static_cast<unsigned int>(POLLIN | POLLHUP);
    return ready == 1 && (static_cast<unsigned int>(pending.revents) & stop_events) != 0U;
}

[[nodiscard]] auto reads_fixture_signal(const int descriptor, const char expected) -> bool {
    pollfd pending{.fd = descriptor, .events = POLLIN, .revents = 0};
    const int ready = ::poll(&pending, 1U, static_cast<int>(fixture_timeout.count()));
    char observed{};
    return ready == 1 &&
           (static_cast<unsigned int>(pending.revents) & static_cast<unsigned int>(POLLIN)) != 0U &&
           ::read(descriptor, &observed, 1U) == 1 && observed == expected;
}

[[nodiscard]] auto writes_fixture_signal(const int descriptor, const char signal) -> bool {
    return ::write(descriptor, &signal, 1U) == 1;
}

[[nodiscard]] auto waits_for_peer_close_signal(const ReplyKind kind, const int descriptor) -> bool {
    return kind != ReplyKind::closed_then_disconnect || reads_fixture_signal(descriptor, 'P');
}

[[nodiscard]] auto sends_fixture_response(const Descriptor &client, const ReplyKind kind,
                                          privilege::Bytes &response) -> bool {
    if (kind != ReplyKind::with_descriptor) {
        return ::send(client.get(), response.data(), response.size(), MSG_NOSIGNAL) ==
               static_cast<ssize_t>(response.size());
    }
    const Descriptor transferred{::open("/dev/null", O_RDONLY | O_CLOEXEC | O_NOFOLLOW)};
    alignas(cmsghdr) std::array<std::byte, CMSG_SPACE(sizeof(int))> control{};
    iovec payload{.iov_base = response.data(), .iov_len = response.size()};
    msghdr message{};
    message.msg_iov = &payload;
    message.msg_iovlen = 1U;
    message.msg_control = control.data();
    message.msg_controllen = control.size();
    cmsghdr *const header = CMSG_FIRSTHDR(&message);
    if (transferred.get() < 0 || header == nullptr) {
        return false;
    }
    header->cmsg_level = SOL_SOCKET;
    header->cmsg_type = SCM_RIGHTS;
    header->cmsg_len = CMSG_LEN(sizeof(int));
    const int transferred_descriptor = transferred.get();
    // INVARIANT: control reserves one checked int descriptor payload.
    std::memcpy(CMSG_DATA(header), &transferred_descriptor, sizeof(transferred_descriptor));
    return ::sendmsg(client.get(), &message, MSG_NOSIGNAL) == static_cast<ssize_t>(response.size());
}

[[nodiscard]] auto completes_peer_close(Descriptor &client, const ReplyKind kind,
                                        const int descriptor) -> bool {
    if (kind != ReplyKind::closed_then_disconnect) {
        return true;
    }
    return ::close(client.release()) == 0 && writes_fixture_signal(descriptor, 'C');
}

auto serve_fixture(const std::filesystem::path &path, const ReplyKind kind,
                   const int readiness_descriptor, const int stop_descriptor,
                   const int ready_to_poll_descriptor, const int peer_closed_descriptor) -> void {
    const Descriptor listener{::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0)};
    const sockaddr_un address = address_for(path);
    const bool bound = listener.get() >= 0 &&
                       ::bind(listener.get(),
                              // INVARIANT: sockaddr_un begins with sa_family_t.
                              reinterpret_cast<const sockaddr *>(&address), sizeof(address)) == 0 &&
                       ::listen(listener.get(), 1) == 0 && notify_ready(readiness_descriptor);
    (void)::close(readiness_descriptor);
    if (!bound || kind == ReplyKind::dead) {
        (void)::close(stop_descriptor);
        _exit(bound && kind == ReplyKind::dead ? 0 : 1);
    }
    Descriptor client{::accept4(listener.get(), nullptr, nullptr, SOCK_CLOEXEC)};
    std::array<std::byte, 16U> request{};
    const ssize_t received = ::recv(client.get(), request.data(), request.size(), 0);
    const auto expected = privilege::encode_closed_status_wire_request();
    constexpr std::size_t expected_request_size{5U};
    if (!std::cmp_equal(received, expected_request_size) || !expected.has_value() ||
        !std::equal(request.begin(), request.begin() + expected_request_size, expected->begin(),
                    expected->end())) {
        (void)::close(stop_descriptor);
        _exit(1);
    }
    auto response =
        kind == ReplyKind::closed || kind == ReplyKind::closed_then_disconnect
            ? privilege::encode_closed_status_wire_response(privilege::ClosedStatusWireProof{})
            : privilege::encode_closed_status_wire_response(privilege::ClosedStatusWireRefusal{
                  .error = privilege::Error::denied,
              });
    if (!response.has_value()) {
        (void)::close(stop_descriptor);
        _exit(1);
    }
    if (kind == ReplyKind::unresponsive) {
        const bool stopped = waits_for_parent_stop(stop_descriptor);
        (void)::close(stop_descriptor);
        _exit(stopped ? 0 : 1);
    }
    if (!waits_for_peer_close_signal(kind, ready_to_poll_descriptor)) {
        (void)::close(stop_descriptor);
        _exit(1);
    }
    if (!sends_fixture_response(client, kind, *response) ||
        !completes_peer_close(client, kind, peer_closed_descriptor)) {
        (void)::close(stop_descriptor);
        _exit(1);
    }
    const bool stopped = waits_for_parent_stop(stop_descriptor);
    (void)::close(stop_descriptor);
    _exit(stopped ? 0 : 1);
}

auto serve_saturated_listener(const std::filesystem::path &path, const int readiness_descriptor,
                              const int stop_descriptor) -> void {
    const Descriptor listener{::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0)};
    const sockaddr_un address = address_for(path);
    const bool bound = listener.get() >= 0 &&
                       ::bind(listener.get(),
                              // INVARIANT: sockaddr_un begins with sa_family_t.
                              reinterpret_cast<const sockaddr *>(&address), sizeof(address)) == 0 &&
                       ::listen(listener.get(), 1) == 0;
    std::vector<Descriptor> queued_connections;
    const bool saturated = bound && fills_listener_backlog(path, queued_connections) &&
                           notify_ready(readiness_descriptor);
    (void)::close(readiness_descriptor);
    if (!saturated) {
        _exit(1);
    }
    const bool stopped = waits_for_parent_stop(stop_descriptor);
    (void)::close(stop_descriptor);
    _exit(stopped ? 0 : 1);
}

[[nodiscard]] auto wait_for_child(const int child) -> bool {
    const Descriptor pidfd{static_cast<int>(::syscall(SYS_pidfd_open, child, 0U))};
    if (pidfd.get() < 0) {
        return false;
    }
    pollfd pending{.fd = pidfd.get(), .events = POLLIN, .revents = 0};
    const int ready = ::poll(&pending, 1U, static_cast<int>(fixture_timeout.count()));
    if (ready != 1 ||
        (static_cast<unsigned int>(pending.revents) & static_cast<unsigned int>(POLLIN)) == 0U) {
        (void)::syscall(SYS_pidfd_send_signal, pidfd.get(), linux_sigkill, nullptr, 0U);
    }
    int status{};
    int waited{};
    do {
        waited = static_cast<int>(::waitpid(child, &status, 0));
    } while (waited < 0 && errno == EINTR);
    return ready == 1 && waited == child && status == 0;
}

[[nodiscard]] auto current_executable() -> std::filesystem::path {
    std::array<char, 4'096U> path{};
    const ssize_t size = ::readlink("/proc/self/exe", path.data(), path.size());
    return size > 0 && std::cmp_less(size, path.size())
               ? std::filesystem::path{std::string{path.data(), static_cast<std::size_t>(size)}}
               : std::filesystem::path{};
}

auto closes_pipe(const int (&pipe)[2]) -> void {
    for (const int descriptor : pipe) {
        if (descriptor >= 0) {
            (void)::close(descriptor);
        }
    }
}

[[nodiscard]] auto run_fixture(const std::filesystem::path &path, const ReplyKind kind,
                               const std::filesystem::path &expected_executable) -> bool {
    int ready_pipe[2]{-1, -1};
    int stop_pipe[2]{-1, -1};
    int ready_to_poll_pipe[2]{-1, -1};
    int peer_closed_pipe[2]{-1, -1};
    const bool synchronizes_peer_close = kind == ReplyKind::closed_then_disconnect;
    if (::pipe2(ready_pipe, O_CLOEXEC) != 0 || ::pipe2(stop_pipe, O_CLOEXEC) != 0 ||
        (synchronizes_peer_close && (::pipe2(ready_to_poll_pipe, O_CLOEXEC) != 0 ||
                                     ::pipe2(peer_closed_pipe, O_CLOEXEC) != 0))) {
        closes_pipe(ready_pipe);
        closes_pipe(stop_pipe);
        closes_pipe(ready_to_poll_pipe);
        closes_pipe(peer_closed_pipe);
        return false;
    }
    const Descriptor reader{ready_pipe[0]};
    const int ready_writer = ready_pipe[1];
    const int stop_reader = stop_pipe[0];
    Descriptor stop_writer{stop_pipe[1]};
    const int ready_to_poll_reader = ready_to_poll_pipe[0];
    Descriptor ready_to_poll_writer{ready_to_poll_pipe[1]};
    Descriptor peer_closed_reader{peer_closed_pipe[0]};
    const int peer_closed_writer = peer_closed_pipe[1];
    const int child = ::fork();
    if (child < 0) {
        (void)::close(ready_writer);
        (void)::close(stop_reader);
        return false;
    }
    if (child == 0) {
        (void)::close(stop_writer.release());
        (void)::close(ready_to_poll_writer.release());
        (void)::close(peer_closed_reader.release());
        serve_fixture(path, kind, ready_writer, stop_reader, ready_to_poll_reader,
                      peer_closed_writer);
    }
    (void)::close(ready_writer);
    (void)::close(stop_reader);
    (void)::close(ready_to_poll_reader);
    (void)::close(peer_closed_writer);
    std::array<char, 1U> ready{};
    const bool listening =
        ::read(reader.get(), ready.data(), ready.size()) == static_cast<ssize_t>(ready.size());
    const auto result =
        !listening ? privilege::Result<void>{std::unexpected{privilege::Error::unavailable}}
        : synchronizes_peer_close
            ? privilege::ClosedStatusClientTestAccess::prove_closed_broker_after_peer_closes(
                  path, expected_executable, ready_to_poll_writer.get(), peer_closed_reader.get())
            : privilege::ClosedStatusClientTestAccess::prove_closed_broker(path,
                                                                           expected_executable);
    (void)::close(stop_writer.release());
    const bool child_succeeded = wait_for_child(child);
    return listening && result.has_value() && child_succeeded;
}

[[nodiscard]] auto reads_probe_outcome(const int descriptor, char &outcome) -> bool {
    pollfd pending{.fd = descriptor, .events = POLLIN, .revents = 0};
    const int ready = ::poll(&pending, 1U, static_cast<int>(fixture_timeout.count()));
    return ready == 1 &&
           (static_cast<unsigned int>(pending.revents) & static_cast<unsigned int>(POLLIN)) != 0U &&
           ::read(descriptor, &outcome, 1U) == 1;
}

[[nodiscard]] auto check_fixture_condition(const bool condition, const std::string_view name)
    -> bool {
    if (!condition) {
        std::cerr << "closed status fixture failed: " << name << '\n';
    }
    return condition;
}

[[nodiscard]] auto
saturated_backlog_refuses_before_pending_write(const std::filesystem::path &path,
                                               const std::filesystem::path &executable) -> bool {
    const privilege::LifecycleRecordTestPaths records{
        .witness = path.parent_path() / "current-policy-witness-v1",
        .transaction = path.parent_path() / "activation-transaction-v1",
    };
    const privilege::ActivationTransaction prior{
        .state = privilege::ActivationTransactionState::acknowledged,
        .witness = activation_witness(),
    };
    const auto published =
        privilege::LifecycleRecordTestAccess::write_witness(records, activation_witness());
    const auto written = privilege::LifecycleRecordTestAccess::write_transaction(records, prior);
    int ready_pipe[2]{};
    int stop_pipe[2]{};
    if (!published.has_value() || !written.has_value() || ::pipe2(ready_pipe, O_CLOEXEC) != 0) {
        return false;
    }
    const Descriptor ready_reader{ready_pipe[0]};
    const int ready_writer = ready_pipe[1];
    if (::pipe2(stop_pipe, O_CLOEXEC) != 0) {
        (void)::close(ready_writer);
        return false;
    }
    const int stop_reader = stop_pipe[0];
    Descriptor stop_writer{stop_pipe[1]};
    const int listener = ::fork();
    if (listener < 0) {
        (void)::close(ready_writer);
        (void)::close(stop_reader);
        return false;
    }
    if (listener == 0) {
        (void)::close(stop_writer.get());
        serve_saturated_listener(path, ready_writer, stop_reader);
    }
    (void)::close(ready_writer);
    (void)::close(stop_reader);
    std::array<char, 1U> ready{};
    const bool saturated = ::read(ready_reader.get(), ready.data(), ready.size()) ==
                           static_cast<ssize_t>(ready.size());
    int outcome_pipe[2]{};
    const bool made_outcome_pipe = saturated && ::pipe2(outcome_pipe, O_CLOEXEC) == 0;
    const Descriptor outcome_reader{made_outcome_pipe ? outcome_pipe[0] : -1};
    const int outcome_writer = made_outcome_pipe ? outcome_pipe[1] : -1;
    const int probe = made_outcome_pipe ? ::fork() : -1;
    if (probe == 0) {
        (void)::close(outcome_reader.get());
        (void)::close(stop_writer.get());
        const auto closed =
            privilege::ClosedStatusClientTestAccess::prove_closed_broker(path, executable);
        const auto begun = privilege::LifecycleRecordTestAccess::begin_pending_transaction(
            records, activation_witness(), activation_witness(), closed);
        const char outcome = !closed.has_value() && !begun.has_value() ? 'F' : 'S';
        (void)::write(outcome_writer, &outcome, 1U);
        _exit(0);
    }
    if (outcome_writer >= 0) {
        (void)::close(outcome_writer);
    }
    char outcome{};
    const bool refused = probe > 0 && reads_probe_outcome(outcome_reader.get(), outcome) &&
                         wait_for_child(probe) && outcome == 'F';
    (void)::close(stop_writer.release());
    const bool listener_stopped = wait_for_child(listener);
    const auto reread = privilege::LifecycleRecordTestAccess::read_transaction(records);
    const bool acknowledged =
        reread.has_value() && reread->state == privilege::ActivationTransactionState::acknowledged;
    const bool unchanged = reread.has_value() && reread->witness.authority_record_digest ==
                                                     prior.witness.authority_record_digest;
    return check_fixture_condition(saturated, "listener backlog saturated") &&
           check_fixture_condition(made_outcome_pipe, "probe outcome pipe created") &&
           check_fixture_condition(refused, "probe refused before pending write") &&
           check_fixture_condition(listener_stopped, "listener stopped after parent signal") &&
           check_fixture_condition(acknowledged, "prior acknowledgement retained") &&
           check_fixture_condition(unchanged, "prior acknowledgement witness unchanged");
}

[[nodiscard]] auto fixture_cases_are_bounded_and_fail_closed() -> bool {
    const TemporaryDirectory directory;
    const auto executable = current_executable();
    if (!directory.valid() || executable.empty() || !enter_root_user_namespace()) {
        return false;
    }
    const auto positive =
        run_fixture(directory.path() / "closed.sock", ReplyKind::closed, executable);
    const auto closed_then_disconnect = run_fixture(directory.path() / "closed-disconnect.sock",
                                                    ReplyKind::closed_then_disconnect, executable);
    const auto wrong_peer = run_fixture(directory.path() / "wrong.sock", ReplyKind::closed,
                                        directory.path() / "not-the-broker");
    const auto open = run_fixture(directory.path() / "open.sock", ReplyKind::open, executable);
    const auto descriptor =
        run_fixture(directory.path() / "fd.sock", ReplyKind::with_descriptor, executable);
    const auto unresponsive =
        run_fixture(directory.path() / "slow.sock", ReplyKind::unresponsive, executable);
    const auto dead = run_fixture(directory.path() / "dead.sock", ReplyKind::dead, executable);
    const auto missing = privilege::ClosedStatusClientTestAccess::prove_closed_broker(
        directory.path() / "missing.sock", executable);
    const auto saturated = saturated_backlog_refuses_before_pending_write(
        directory.path() / "saturated.sock", executable);
    return check_fixture_condition(positive, "closed proof accepted") &&
           check_fixture_condition(closed_then_disconnect,
                                   "queued closed proof accepted after peer disconnect") &&
           check_fixture_condition(!wrong_peer, "wrong executable refused") &&
           check_fixture_condition(!open, "open proof refused") &&
           check_fixture_condition(!descriptor, "descriptor reply refused") &&
           check_fixture_condition(!unresponsive, "unresponsive reply refused") &&
           check_fixture_condition(!dead, "dead endpoint refused") &&
           check_fixture_condition(!missing.has_value(), "missing endpoint refused") && saturated;
}

} // namespace

auto main() -> int { return fixture_cases_are_bounded_and_fail_closed() ? 0 : 1; }
