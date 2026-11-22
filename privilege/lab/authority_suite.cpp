// Disposable-guest native authority proof. Never stage this fixture in
// production.
#include "authentication_settlement.hpp"
#include "authority_instance.hpp"
#include "broker.hpp"
#include "broker_server.hpp"
#include "broker_wire.hpp"
#include "launcher.hpp"
#include "lifecycle_cold_runtime.hpp"
#include "lifecycle_lock.hpp"
#include "origin_preflight.hpp"
#include "outcomes.hpp"
#include "policy_image.hpp"
#include "protocol.hpp"
#include "requester_origin_proof.hpp"
#include "requester_proof_wire.hpp"
#include "requester_status_proof.hpp"
#include "requester_status_proof_wire.hpp"
#include "requester_submissions.hpp"
#include "scope.hpp"
#include "seat_boot_proof.hpp"
#include "seat_challenge_verifier.hpp"
#include "seat_observation.hpp"
#include "seat_observation_wire.hpp"
#include "status_helper_crypto.hpp"
#include "status_protocol.hpp"
#include "status_session.hpp"
#include "target_controller.hpp"
#include "target_exchange_wire.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <asm-generic/socket.h>
#include <bits/types/struct_iovec.h>
#include <bits/types/struct_timeval.h>
#include <bits/waitflags.h>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <climits>
#include <csignal>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <expected>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <grp.h>
#include <iostream>
#include <iterator>
#include <limits>
#include <memory>
#include <openssl/evp.h>
#include <optional>
#include <sched.h>
#include <span>
#include <spawn.h>
#include <string>
#include <string_view>
#include <sys/eventfd.h>
#include <sys/file.h>
#include <sys/mount.h>
#include <sys/poll.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <system_error>
#include <thread>
#include <type_traits>
#include <unistd.h>
#include <utility>
#include <variant>
#include <vector>

namespace privilege = omarchy::privilege;

namespace {
constexpr char guest_marker_path[] = "/etc/omarchy-privilege-lab-guest";
constexpr char guest_state_root[] = "/var/lib/omarchy-privilege-lab-authority";
constexpr char guest_program[] = "/usr/local/libexec/privilege_authority_suite";
constexpr char guest_executable_root[] = "/run/omarchy-privilege-lab-exec";
constexpr char proof_signer_path[] = "/usr/local/libexec/omarchy-privilege-lab-sign";
constexpr char target_turn_path[] = "/run/user/1000/omarchy-auth-prompts/pkexec.lock";
constexpr char scope_turn_socket[] = "/run/user/1000/omarchy-auth-prompts/authority-turn.sock";
constexpr char broker_peer_socket[] = "/run/user/1000/omarchy-auth-prompts/broker-peer.sock";
constexpr char broker_private_key_path[] = "/var/lib/omarchy-privilege-lab/crypto/broker-key";
constexpr char broker_public_key_path[] = "/var/lib/omarchy-privilege-lab/crypto/broker-key.blob";
constexpr char active_root_policy_path[] = "/etc/omarchy-privilege/root-policy-v1.json";
constexpr char active_administrator_enrollment_path[] =
    "/etc/omarchy-privilege/administrator-enrollment-v1";
constexpr char guest_interrupted_id_path[] = "/run/omarchy-privilege-lab-interrupted-id";
constexpr char active_outcomes_path[] = "/var/lib/omarchy-privilege/outcomes";
constexpr char active_broker_socket_path[] = "/run/omarchy-privilege-broker/broker.sock";
constexpr char agent_death_path[] = "/run/omarchy-privilege-lab/agent-death-on-begin";
constexpr std::string_view agent_death_token{"kill-after-bound-begin-v1\n"};
constexpr int marker_descriptor = 3;

auto fail_next_outcome_fsync() -> bool & {
    static bool enabled{};
    return enabled;
}

auto ledger_sync_to_interrupt() -> std::optional<struct stat> & {
    static std::optional<struct stat> target;
    return target;
}

[[nodiscard]] auto interrupts_ledger_sync(const int descriptor) -> bool {
    auto &target = ledger_sync_to_interrupt();
    struct stat actual{};
    if (!target.has_value() || ::fstat(descriptor, &actual) != 0 ||
        actual.st_dev != target->st_dev || actual.st_ino != target->st_ino) {
        return false;
    }
    target.reset();
    return true;
}

auto interrupt_after_polkit_teardown() -> bool & {
    static bool enabled{};
    return enabled;
}

auto interrupt_after_broker_mask_record() -> bool & {
    static bool enabled{};
    return enabled;
}

constexpr int mask_interrupted_exit{78};

[[nodiscard]] auto sync_is_first_recovery_mask(const int descriptor) -> bool {
    if (!interrupt_after_broker_mask_record()) {
        return false;
    }
    constexpr char ownership_root[]{"/run/omarchy-privilege/runtime-masks"};
    struct stat actual{};
    struct stat directory{};
    struct stat broker{};
    struct stat seat{};
    return ::fstat(descriptor, &actual) == 0 && ::stat(ownership_root, &directory) == 0 &&
           actual.st_dev == directory.st_dev && actual.st_ino == directory.st_ino &&
           ::lstat("/run/omarchy-privilege/runtime-masks/broker.ownership", &broker) == 0 &&
           ::lstat("/run/omarchy-privilege/runtime-masks/seat.ownership", &seat) != 0 &&
           errno == ENOENT;
}

constexpr int teardown_interrupted_exit{79};

extern "C" int real_fsync(int descriptor) asm("__real_fsync");
extern "C" int wrapped_fsync(int descriptor) asm("__wrap_fsync");
extern "C" int wrapped_fsync(const int descriptor) {
    if (sync_is_first_recovery_mask(descriptor) && real_fsync(descriptor) == 0) {
        ::_exit(mask_interrupted_exit);
    }
    if (interrupt_after_polkit_teardown()) {
        struct stat record{};
        if (::lstat("/run/omarchy-privilege/authority-instance-v1", &record) != 0 &&
            errno == ENOENT) {
            ::_exit(teardown_interrupted_exit);
        }
    }
    if (fail_next_outcome_fsync() || interrupts_ledger_sync(descriptor)) {
        fail_next_outcome_fsync() = false;
        errno = EIO;
        return -1;
    }
    return real_fsync(descriptor);
}

enum class RunMode {
    full,
    one_request,
    admission,
    agent_death,
    native_denial,
    implicit,
    timing,
    seat_loss,
    multiple,
    seat_death,
};

struct DeathReport final {
    privilege::RequestId job;
    privilege::RequestId output;
    privilege::RequestId scope;
    privilege::ProcessId scope_launcher_pid{};
};
static_assert(std::is_trivially_copyable_v<DeathReport>);

using DeathProcesses = privilege::ProcessHandoffReport;
static_assert(std::is_trivially_copyable_v<DeathProcesses>);
static_assert(std::is_trivially_copyable_v<privilege::DurableCommitNotice>);

class Descriptor final {
  public:
    explicit Descriptor(const int value = -1) noexcept : value_{value} {}
    Descriptor(const Descriptor &) = delete;
    auto operator=(const Descriptor &) -> Descriptor & = delete;
    Descriptor(Descriptor &&other) noexcept : value_{std::exchange(other.value_, -1)} {}
    auto operator=(Descriptor &&other) noexcept -> Descriptor & {
        if (this != &other) {
            reset(std::exchange(other.value_, -1));
        }
        return *this;
    }
    ~Descriptor() { reset(); }
    [[nodiscard]] auto get() const noexcept -> int { return value_; }
    [[nodiscard]] auto valid() const noexcept -> bool { return value_ >= 0; }
    auto reset(const int next = -1) noexcept -> void {
        if (value_ >= 0) {
            (void)::close(value_);
        }
        value_ = next;
    }
    [[nodiscard]] auto release() noexcept -> int { return std::exchange(value_, -1); }

  private:
    int value_;
};

class StandardErrorCapture final {
  public:
    StandardErrorCapture(Descriptor original, Descriptor read_end) noexcept
        : original_{std::move(original)}, read_end_{std::move(read_end)} {}
    StandardErrorCapture(const StandardErrorCapture &) = delete;
    auto operator=(const StandardErrorCapture &) -> StandardErrorCapture & = delete;
    StandardErrorCapture(StandardErrorCapture &&) noexcept = default;
    auto operator=(StandardErrorCapture &&) noexcept -> StandardErrorCapture & = default;
    ~StandardErrorCapture() {
        if (original_.valid()) {
            (void)::dup2(original_.get(), STDERR_FILENO);
        }
    }

    [[nodiscard]] static auto start() -> std::optional<StandardErrorCapture> {
        std::array<int, 2> pipe{-1, -1};
        if (::pipe2(pipe.data(), O_CLOEXEC) != 0) {
            return std::nullopt;
        }
        Descriptor read_end{pipe[0]};
        Descriptor write_end{pipe[1]};
        Descriptor original{::dup(STDERR_FILENO)};
        if (!original.valid() || ::dup2(write_end.get(), STDERR_FILENO) < 0) {
            return std::nullopt;
        }
        write_end.reset();
        return StandardErrorCapture{std::move(original), std::move(read_end)};
    }

    [[nodiscard]] auto finish() -> std::optional<std::string> {
        std::cerr.flush();
        if (!original_.valid() || ::dup2(original_.get(), STDERR_FILENO) < 0) {
            return std::nullopt;
        }
        original_.reset();
        std::string output;
        std::array<char, 256U> buffer{};
        while (true) {
            const ssize_t count = ::read(read_end_.get(), buffer.data(), buffer.size());
            if (count == 0) {
                return output;
            }
            if (count < 0) {
                if (errno == EINTR) {
                    continue;
                }
                return std::nullopt;
            }
            output.append(buffer.data(), static_cast<std::size_t>(count));
        }
    }

  private:
    Descriptor original_;
    Descriptor read_end_;
};

auto close_descriptors(const std::span<const int> descriptors) noexcept -> void {
    for (const int descriptor : descriptors) {
        if (descriptor >= 0) {
            (void)::close(descriptor);
        }
    }
}

class HeldPeer final {
  public:
    HeldPeer(privilege::KernelPeer peer, Descriptor release, const int child) noexcept
        : peer_{std::move(peer)}, release_{std::move(release)}, child_{child} {}
    HeldPeer(const HeldPeer &) = delete;
    auto operator=(const HeldPeer &) -> HeldPeer & = delete;
    HeldPeer(HeldPeer &&other) noexcept
        : peer_{std::move(other.peer_)}, release_{std::move(other.release_)},
          child_{std::exchange(other.child_, -1)} {}
    auto operator=(HeldPeer &&) -> HeldPeer & = delete;
    ~HeldPeer() {
        release_.reset();
        if (child_ > 0) {
            int status{};
            while (::waitpid(child_, &status, 0) < 0 && errno == EINTR) {
            }
        }
    }
    [[nodiscard]] auto peer() -> privilege::KernelPeer & { return peer_; }

  private:
    privilege::KernelPeer peer_;
    Descriptor release_;
    int child_;
};

[[noreturn]] auto run_held_peer_child(const std::array<int, 2> sockets,
                                      const std::array<int, 2> release, const uid_t uid,
                                      const gid_t gid, const std::string_view cgroup_procs)
    -> void {
    (void)::close(sockets[1]);
    (void)::close(release[1]);
    if (!cgroup_procs.empty()) {
        Descriptor const procs{::open(std::string{cgroup_procs}.c_str(), O_WRONLY | O_CLOEXEC)};
        const std::string pid = std::to_string(::getpid());
        if (!procs.valid() ||
            ::write(procs.get(), pid.data(), pid.size()) != static_cast<ssize_t>(pid.size())) {
            _exit(1);
        }
    }
    const char marker{'O'};
    if (::setresgid(gid, gid, gid) != 0 || ::setresuid(uid, uid, uid) != 0 ||
        ::send(sockets[0], &marker, 1U, MSG_NOSIGNAL) != 1) {
        _exit(1);
    }
    char ignored{};
    _exit(::read(release[0], &ignored, 1U) == 0 ? 0 : 1);
}

auto held_uid_1000_peer(const uid_t uid = 1000U, const gid_t gid = 1000U,
                        const std::string_view cgroup_procs = {}) -> std::optional<HeldPeer> {
    std::array<int, 2> sockets{-1, -1};
    std::array<int, 2> release{-1, -1};
    if (::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sockets.data()) != 0 ||
        ::pipe2(release.data(), O_CLOEXEC) != 0 ||
        !privilege::KernelPeer::enable_capture(sockets[1]).has_value()) {
        for (const int descriptor : sockets) {
            if (descriptor >= 0) {
                (void)::close(descriptor);
            }
        }
        for (const int descriptor : release) {
            if (descriptor >= 0) {
                (void)::close(descriptor);
            }
        }
        return std::nullopt;
    }
    const auto child = ::fork();
    if (child == 0) {
        run_held_peer_child(sockets, release, uid, gid, cgroup_procs);
    }
    (void)::close(sockets[0]);
    (void)::close(release[0]);
    std::array<std::byte, 1> payload{};
    pollfd ready{.fd = sockets[1], .events = POLLIN, .revents = 0};
    const bool available =
        child > 0 && ::poll(&ready, 1, 5'000) == 1 &&
        (static_cast<unsigned int>(ready.revents) & static_cast<unsigned int>(POLLIN)) != 0U;
    auto received = available ? privilege::KernelPeer::receive(sockets[1], payload)
                              : privilege::Result<std::pair<privilege::KernelPeer, std::size_t>>{
                                    std::unexpected{privilege::Error::unavailable}};
    (void)::close(sockets[1]);
    if (!received.has_value() || payload.front() != std::byte{'O'}) {
        (void)::close(release[1]);
        if (child > 0) {
            (void)::waitpid(child, nullptr, 0);
        }
        return std::nullopt;
    }
    return HeldPeer{std::move(received->first), Descriptor{release[1]}, child};
}

struct PinnedDeathProcesses final {
    DeathProcesses report;
    Descriptor parent;
    Descriptor child;
};

auto write_bytes(const int descriptor, const privilege::ByteView bytes) -> bool {
    std::size_t written{};
    while (written < bytes.size()) {
        const auto count = ::write(descriptor, bytes.data() + written, bytes.size() - written);
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count <= 0) {
            return false;
        }
        written += static_cast<std::size_t>(count);
    }
    return true;
}

auto receive_death_processes(const int socket) -> std::optional<PinnedDeathProcesses> {
    DeathProcesses report{};
    iovec payload{.iov_base = &report, .iov_len = sizeof(report)};
    alignas(cmsghdr) std::array<char, CMSG_SPACE(sizeof(std::array<int, 2>))> control{};
    msghdr message{};
    message.msg_iov = &payload;
    message.msg_iovlen = 1U;
    message.msg_control = control.data();
    message.msg_controllen = control.size();
    const auto count = ::recvmsg(socket, &message, MSG_CMSG_CLOEXEC | MSG_DONTWAIT);
    if (!std::cmp_equal(count, sizeof(report)) || (static_cast<unsigned int>(message.msg_flags) &
                                                   static_cast<unsigned int>(MSG_CTRUNC)) != 0U) {
        return std::nullopt;
    }
    auto *const ancillary = CMSG_FIRSTHDR(&message);
    if (ancillary == nullptr || CMSG_NXTHDR(&message, ancillary) != nullptr ||
        ancillary->cmsg_level != SOL_SOCKET || ancillary->cmsg_type != SCM_RIGHTS ||
        ancillary->cmsg_len != CMSG_LEN(sizeof(std::array<int, 2>))) {
        return std::nullopt;
    }
    std::array<int, 2> descriptors{};
    // INVARIANT: the checked SCM_RIGHTS record has exactly two int payload slots.
    std::memcpy(descriptors.data(), CMSG_DATA(ancillary), sizeof(descriptors));
    return PinnedDeathProcesses{
        .report = report,
        .parent = Descriptor{descriptors[0]},
        .child = Descriptor{descriptors[1]},
    };
}

auto wait_for_process_exit(const int pidfd, const std::chrono::steady_clock::time_point deadline)
    -> bool {
    while (std::chrono::steady_clock::now() < deadline) {
        struct pollfd ready{.fd = pidfd, .events = POLLIN, .revents = 0};
        const auto result = ::poll(&ready, 1U, 20);
        if (result > 0) {
            return (static_cast<unsigned int>(ready.revents) & static_cast<unsigned int>(POLLIN)) !=
                   0U;
        }
        if (result < 0 && errno != EINTR) {
            return false;
        }
    }
    return false;
}

struct NaturalExit final {
    bool parent;
    bool child;
};

auto observe_natural_exits(const int parent_pidfd, const int child_pidfd,
                           const std::chrono::steady_clock::time_point deadline) -> NaturalExit {
    const bool parent = wait_for_process_exit(parent_pidfd, deadline);
    const bool child = wait_for_process_exit(child_pidfd, deadline);
    if (!parent || !child) {
        (void)::syscall(SYS_pidfd_send_signal, child_pidfd, 9, nullptr, 0U);
        (void)::syscall(SYS_pidfd_send_signal, parent_pidfd, 9, nullptr, 0U);
    }
    return {.parent = parent, .child = child};
}

auto pidfd_names_process(const int pidfd, const privilege::ProcessIdentity &identity) -> bool {
    if (pidfd < 0 || identity.uid != 1000U || identity.pid <= 0 || identity.start_identity == 0U) {
        return false;
    }
    std::ifstream details{"/proc/self/fdinfo/" + std::to_string(pidfd)};
    std::string line;
    while (std::getline(details, line)) {
        if (!line.starts_with("Pid:\t")) {
            continue;
        }
        privilege::ProcessId pinned{};
        const auto value = std::string_view{line}.substr(5U);
        const auto parsed = std::from_chars(value.data(), value.data() + value.size(), pinned);
        return parsed.ec == std::errc{} && parsed.ptr == value.data() + value.size() &&
               pinned == identity.pid;
    }
    return false;
}

auto signing_helper_signature(const privilege::ByteView frame, const char *const executable_path,
                              char *const *const arguments) -> privilege::Result<privilege::Bytes> {
    std::array<int, 2> input{};
    std::array<int, 2> output{};
    if (::pipe2(input.data(), O_CLOEXEC) != 0) {
        return std::unexpected{privilege::Error::unavailable};
    }
    Descriptor input_read{input[0]};
    Descriptor input_write{input[1]};
    if (::pipe2(output.data(), O_CLOEXEC) != 0) {
        return std::unexpected{privilege::Error::unavailable};
    }
    Descriptor output_read{output[0]};
    Descriptor output_write{output[1]};
    posix_spawn_file_actions_t actions{};
    if (::posix_spawn_file_actions_init(&actions) != 0) {
        return std::unexpected{privilege::Error::unavailable};
    }
    const auto actions_ready =
        ::posix_spawn_file_actions_adddup2(&actions, input_read.get(), STDIN_FILENO) == 0 &&
        ::posix_spawn_file_actions_adddup2(&actions, output_write.get(), STDOUT_FILENO) == 0 &&
        ::posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, "/dev/null", O_WRONLY, 0) ==
            0 &&
        ::posix_spawn_file_actions_addclosefrom_np(&actions, 3) == 0;
    int child{};
    char *const environment[] = {nullptr};
    const int spawn_result = actions_ready ? ::posix_spawn(&child, executable_path, &actions,
                                                           nullptr, arguments, environment)
                                           : -1;
    const bool started = spawn_result == 0;
    (void)::posix_spawn_file_actions_destroy(&actions);
    if (!started) {
        std::cerr << "authority signer result spawn_setup=" << actions_ready
                  << " spawn_result=" << spawn_result
                  << " sent=0 complete=0 wait_reaped=0 wait_status=0 signature_bytes=0\n";
        return std::unexpected{privilege::Error::unavailable};
    }
    input_read.reset();
    output_write.reset();
    const bool sent = write_bytes(input_write.get(), frame);
    input_write.reset();
    privilege::Bytes signature;
    std::array<std::byte, 4096> chunk{};
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{10};
    bool complete = false;
    while (sent && signature.size() <= 65'536U && std::chrono::steady_clock::now() < deadline) {
        struct pollfd ready{.fd = output_read.get(), .events = POLLIN, .revents = 0};
        if (::poll(&ready, 1U, 100) <= 0) {
            continue;
        }
        const auto count = ::read(output_read.get(), chunk.data(), chunk.size());
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count < 0) {
            break;
        }
        if (count == 0) {
            complete = true;
            break;
        }
        signature.insert(signature.end(), chunk.begin(),
                         chunk.begin() + static_cast<std::ptrdiff_t>(count));
    }
    output_read.reset();
    if (!complete) {
        (void)::syscall(SYS_kill, child, 9);
    }
    int status{};
    const bool reaped = ::waitpid(child, &status, 0) == child;
    const bool signer_succeeded =
        reaped && complete && !signature.empty() && signature.size() <= 65'536U && status == 0;
    std::cerr << "authority signer result spawn_setup=" << actions_ready
              << " spawn_result=" << spawn_result << " sent=" << sent << " complete=" << complete
              << " wait_reaped=" << reaped << " wait_status=" << status
              << " signature_bytes=" << signature.size() << '\n';
    if (!signer_succeeded) {
        return std::unexpected{privilege::Error::denied};
    }
    return signature;
}

auto proof_signature(const privilege::ByteView frame) -> privilege::Result<privilege::Bytes> {
    char executable[] = "/usr/local/libexec/omarchy-privilege-lab-sign";
    char *const arguments[] = {executable, nullptr};
    return signing_helper_signature(frame, proof_signer_path, arguments);
}

auto broker_signature(const privilege::ByteView frame, const std::string_view purpose)
    -> privilege::Result<privilege::Bytes> {
    char executable[] = "/usr/libexec/omarchy-privilege/privilege-broker-sign";
    char purpose_option[] = "--purpose";
    char key_option[] = "--key";
    char key_path[] = "/var/lib/omarchy-privilege-lab/crypto/broker-key";
    std::string purpose_text{purpose};
    char *const arguments[]{
        executable, purpose_option, purpose_text.data(), key_option, key_path, nullptr,
    };
    return signing_helper_signature(frame, executable, arguments);
}

auto approval_for(const privilege::Challenge &challenge, privilege::Bytes signature)
    -> privilege::Result<privilege::Approval> {
    const auto record = privilege::approval_record_for_challenge(challenge);
    if (!record.has_value()) {
        return std::unexpected{record.error()};
    }
    return privilege::Approval{
        .protocol_version = 1U,
        .purpose = privilege::SignedPurpose::approval,
        .request_id = record->request_id,
        .route_id = record->route_id,
        .nonce = record->nonce,
        .challenge_digest = record->challenge_digest,
        .selected_key = record->selected_key,
        .signature = std::move(signature),
        .user_present = true,
        .user_verified = true,
    };
}

enum class ApprovalSigningFailure {
    none,
    approval_record,
    signer,
};

auto signed_approval(const privilege::Challenge &challenge,
                     ApprovalSigningFailure *const failure = nullptr)
    -> privilege::Result<privilege::Approval> {
    if (failure != nullptr) {
        *failure = ApprovalSigningFailure::none;
    }
    const auto record = privilege::approval_record_for_challenge(challenge);
    const auto frame = record.has_value()
                           ? privilege::encode_approval_record(*record)
                           : privilege::Result<privilege::Bytes>{std::unexpected{record.error()}};
    if (!frame.has_value()) {
        if (failure != nullptr) {
            *failure = ApprovalSigningFailure::approval_record;
        }
        return std::unexpected{frame.error()};
    }
    auto signature = proof_signature(*frame);
    if (!signature.has_value()) {
        if (failure != nullptr) {
            *failure = ApprovalSigningFailure::signer;
        }
        return std::unexpected{signature.error()};
    }
    return approval_for(challenge, std::move(*signature));
}

auto signed_approval_v2(const privilege::ChallengeV2 &challenge)
    -> privilege::Result<privilege::Approval> {
    const auto record = privilege::approval_record_v2_for_challenge(challenge);
    const auto frame = record.has_value()
                           ? privilege::encode_approval_record_v2(*record)
                           : privilege::Result<privilege::Bytes>{std::unexpected{record.error()}};
    if (!frame.has_value()) {
        return std::unexpected{frame.error()};
    }
    auto signature = proof_signature(*frame);
    if (!signature.has_value()) {
        return std::unexpected{signature.error()};
    }
    return privilege::Approval{
        .protocol_version = 2U,
        .purpose = privilege::SignedPurpose::approval_v2,
        .request_id = record->request_id,
        .route_id = record->route_id,
        .nonce = record->target_nonce,
        .challenge_digest = record->challenge_digest,
        .selected_key = record->selected_key,
        .signature = std::move(*signature),
        .user_present = true,
        .user_verified = true,
    };
}

auto signed_onward_approval(const privilege::ChallengeV2 &challenge,
                            const privilege::HardwareKeyFingerprint &selected_key)
    -> privilege::Result<privilege::Approval> {
    const auto record = privilege::approval_record_for_onward_challenge(challenge, selected_key);
    const auto frame = record.has_value()
                           ? privilege::encode_approval_record_v2(*record)
                           : privilege::Result<privilege::Bytes>{std::unexpected{record.error()}};
    if (!frame.has_value()) {
        return std::unexpected{frame.error()};
    }
    auto signature = proof_signature(*frame);
    if (!signature.has_value()) {
        return std::unexpected{signature.error()};
    }
    return privilege::Approval{
        .protocol_version = record->protocol_version,
        .purpose = record->protocol_version == 4U ? privilege::SignedPurpose::approval_v4
                                                  : privilege::SignedPurpose::approval_v2,
        .request_id = record->request_id,
        .route_id = record->route_id,
        .nonce = record->target_nonce,
        .challenge_digest = record->challenge_digest,
        .selected_key = record->selected_key,
        .signature = std::move(*signature),
        .user_present = true,
        .user_verified = true,
    };
}

auto approval_mutations_rejected(const privilege::Challenge &challenge,
                                 const privilege::Route &route,
                                 const privilege::ByteView public_key,
                                 const std::chrono::steady_clock::time_point deadline) -> bool {
    const auto approval = signed_approval(challenge);
    if (!approval.has_value()) {
        return false;
    }
    auto changed_digest = *approval;
    changed_digest.challenge_digest.value.front() ^= std::byte{0x01};
    auto changed_request = *approval;
    changed_request.request_id.value.front() ^= std::byte{0x01};
    auto changed_route = *approval;
    changed_route.route_id.value.front() ^= std::byte{0x01};
    auto changed_nonce = *approval;
    changed_nonce.nonce.value.front() ^= std::byte{0x01};
    auto changed_key = *approval;
    changed_key.selected_key.value.front() ^= std::byte{0x01};
    auto reused_challenge = challenge;
    reused_challenge.nonce.value.front() ^= std::byte{0x01};
    return !privilege::OfflineApprovalVerifier::verify(challenge, changed_digest, public_key, route,
                                                       deadline)
                .has_value() &&
           !privilege::OfflineApprovalVerifier::verify(challenge, changed_request, public_key,
                                                       route, deadline)
                .has_value() &&
           !privilege::OfflineApprovalVerifier::verify(challenge, changed_route, public_key, route,
                                                       deadline)
                .has_value() &&
           !privilege::OfflineApprovalVerifier::verify(challenge, changed_nonce, public_key, route,
                                                       deadline)
                .has_value() &&
           !privilege::OfflineApprovalVerifier::verify(challenge, changed_key, public_key, route,
                                                       deadline)
                .has_value() &&
           !privilege::OfflineApprovalVerifier::verify(reused_challenge, *approval, public_key,
                                                       route, deadline)
                .has_value();
}

auto prepared_approval_mutations_rejected(privilege::Launcher &launcher,
                                          const privilege::OwnedJob &job,
                                          const privilege::Route &route,
                                          const privilege::ByteView public_key) -> bool {
    const auto challenge = launcher.approval_challenge(job.request_id);
    const auto deadline = launcher.target_deadline(job.request_id);
    return challenge.has_value() && deadline.has_value() &&
           approval_mutations_rejected(*challenge, route, public_key, *deadline);
}

auto verified_receipt(privilege::Launcher &launcher, const privilege::OwnedJob &job,
                      const privilege::Route &route, const privilege::ByteView public_key)
    -> privilege::Result<privilege::ApprovalReceipt> {
    auto challenge = launcher.approval_challenge(job.request_id);
    auto deadline = launcher.target_deadline(job.request_id);
    if (!challenge.has_value() || !deadline.has_value()) {
        std::cerr << "authority stage=receipt_context\n";
        return std::unexpected{privilege::Error::denied};
    }
    ApprovalSigningFailure signing_failure{};
    const auto approval = signed_approval(*challenge, &signing_failure);
    if (!approval.has_value()) {
        const char *const boundary = signing_failure == ApprovalSigningFailure::signer
                                         ? "signer_failure"
                                         : "approval_record_failure";
        std::cerr << "authority stage=receipt_" << boundary
                  << " error=" << static_cast<int>(approval.error()) << '\n';
    }
    auto receipt =
        approval.has_value()
            ? privilege::OfflineApprovalVerifier::verify(*challenge, *approval, public_key, route,
                                                         *deadline)
            : privilege::Result<privilege::ApprovalReceipt>{std::unexpected{approval.error()}};
    if (approval.has_value() && !receipt.has_value()) {
        std::cerr << "authority stage=receipt_offline_verifier_failure error="
                  << static_cast<int>(receipt.error()) << '\n';
    }
    if (!receipt.has_value()) {
        std::cerr << "authority stage=receipt_verify error=" << static_cast<int>(receipt.error())
                  << '\n';
    }
    return receipt;
}

auto send_turn_descriptor(const int socket, const int descriptor) -> bool {
    char token{'T'};
    iovec vector{.iov_base = &token, .iov_len = 1U};
    alignas(cmsghdr) std::array<char, CMSG_SPACE(sizeof(int))> control{};
    msghdr message{};
    message.msg_iov = &vector;
    message.msg_iovlen = 1U;
    message.msg_control = control.data();
    message.msg_controllen = control.size();
    auto *entry = CMSG_FIRSTHDR(&message);
    if (entry == nullptr) {
        return false;
    }
    entry->cmsg_level = SOL_SOCKET;
    entry->cmsg_type = SCM_RIGHTS;
    entry->cmsg_len = CMSG_LEN(sizeof(int));
    // INVARIANT: the ancillary buffer reserves one int and cmsg_len names exactly
    // that payload.
    std::memcpy(CMSG_DATA(entry), &descriptor, sizeof(descriptor));
    return ::sendmsg(socket, &message, 0) == 1;
}

auto send_owned_turn(const int socket) -> void {
    if (socket != marker_descriptor) {
        (void)::close(marker_descriptor);
    }
    if (socket < 3 ||
        (socket > 3 && ::close_range(3U, static_cast<unsigned int>(socket - 1), 0) != 0)) {
        std::cerr << "authority unrelated turn child stage=close_low errno=" << errno << '\n';
        _exit(1);
    }
    if (::close_range(static_cast<unsigned int>(socket + 1), UINT_MAX, 0) != 0) {
        std::cerr << "authority unrelated turn child stage=close_high errno=" << errno << '\n';
        _exit(1);
    }
    if (::setgroups(0U, nullptr) != 0 || ::setgid(1000) != 0 || ::setuid(1000) != 0) {
        std::cerr << "authority unrelated turn child stage=drop_privileges errno=" << errno << '\n';
        _exit(1);
    }
    Descriptor const turn{
        ::open(target_turn_path, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600)};
    if (!turn.valid()) {
        std::cerr << "authority unrelated turn child stage=open_lock errno=" << errno << '\n';
        _exit(1);
    }
    if (::flock(turn.get(), LOCK_EX | LOCK_NB) != 0) {
        std::cerr << "authority unrelated turn child stage=flock errno=" << errno << '\n';
        _exit(1);
    }
    if (!send_turn_descriptor(socket, turn.get())) {
        std::cerr << "authority unrelated turn child stage=send_fd errno=" << errno << '\n';
        _exit(1);
    }
    char acknowledgment{};
    if (::read(socket, &acknowledgment, 1U) != 1 || acknowledgment != 'A') {
        _exit(1);
    }
    _exit(0);
}

auto reject_unrelated_turn(privilege::Launcher &launcher, const privilege::OwnedJob &job) -> bool {
    std::array<int, 2> sockets{};
    if (::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sockets.data()) != 0) {
        return false;
    }
    Descriptor receiver{sockets[0]};
    Descriptor sender{sockets[1]};
    if (!privilege::KernelPeer::enable_capture(receiver.get()).has_value()) {
        return false;
    }
    const auto child = ::fork();
    if (child == 0) {
        receiver.reset();
        send_owned_turn(sender.get());
    }
    sender.reset();
    if (child <= 0) {
        return false;
    }
    std::array<std::byte, 8> payload{};
    auto peer = privilege::KernelPeer::receive(receiver.get(), payload);
    const bool valid_frame =
        peer.has_value() && peer->second == 1U && payload.front() == std::byte{'T'};
    const auto attach = valid_frame
                            ? launcher.attach_authentication_turn(job, peer->first)
                            : privilege::Result<void>{std::unexpected{privilege::Error::denied}};
    const bool rejected =
        valid_frame && !attach.has_value() && peer->first.transferred_descriptor_count() == 1U;
    const char acknowledge = rejected ? 'A' : 'N';
    (void)::write(receiver.get(), &acknowledge, 1U);
    int status{};
    if (::waitpid(child, &status, 0) != child || status != 0) {
        std::cerr << "authority unrelated turn parent stage=child_exit status=" << status
                  << " received=" << peer.has_value() << '\n';
        return false;
    }
    if (!rejected) {
        std::cerr << "authority unrelated turn parent stage=reject received=" << peer.has_value()
                  << " frame=" << valid_frame << " attach=" << attach.has_value()
                  << " attach_error="
                  << (attach.has_value() ? -1 : static_cast<int>(attach.error()))
                  << " descriptor_count="
                  << (peer.has_value() ? peer->first.transferred_descriptor_count() : 0U) << '\n';
    }
    return rejected;
}

auto scoped_turn_holder() -> int {
    Descriptor const listener{::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0)};
    if (!listener.valid()) {
        return 1;
    }
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    const std::string_view path{scope_turn_socket};
    if (path.size() >= sizeof(address.sun_path)) {
        return 1;
    }
    std::ranges::copy(path, address.sun_path);
    // INVARIANT: sockaddr_un begins with sa_family_t and path fits sun_path.
    const auto *socket_address = reinterpret_cast<const sockaddr *>(&address);
    if (::bind(listener.get(), socket_address, sizeof(address)) != 0 ||
        ::chmod(scope_turn_socket, 0600) != 0 || ::listen(listener.get(), 4) != 0) {
        return 1;
    }
    for (;;) {
        Descriptor const client{::accept4(listener.get(), nullptr, nullptr, SOCK_CLOEXEC)};
        if (!client.valid()) {
            if (errno == EINTR) {
                continue;
            }
            return 1;
        }
        char request{};
        if (::read(client.get(), &request, 1U) != 1 || request != 'R') {
            continue;
        }
        Descriptor const turn{
            ::open(target_turn_path, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600)};
        if (!turn.valid() || ::flock(turn.get(), LOCK_EX | LOCK_NB) != 0 ||
            !send_turn_descriptor(client.get(), turn.get())) {
            return 1;
        }
        char acknowledgment{};
        if (::read(client.get(), &acknowledgment, 1U) != 1 || acknowledgment != 'A') {
            return 1;
        }
    }
}

auto broker_peer() -> int {
    Descriptor const socket{::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0)};
    if (!socket.valid()) {
        return 1;
    }
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    const std::string_view path{broker_peer_socket};
    if (path.size() >= sizeof(address.sun_path)) {
        return 1;
    }
    std::ranges::copy(path, address.sun_path);
    // INVARIANT: sockaddr_un begins with sa_family_t and path fits sun_path.
    const auto *socket_address = reinterpret_cast<const sockaddr *>(&address);
    if (::connect(socket.get(), socket_address, sizeof(address)) != 0) {
        return 1;
    }
    const char marker{'B'};
    char release{};
    return ::send(socket.get(), &marker, 1U, MSG_NOSIGNAL) == 1 &&
                   ::read(socket.get(), &release, 1U) == 0
               ? 0
               : 1;
}

auto attach_guest_turn(privilege::Launcher &launcher, const privilege::OwnedJob &job) -> bool {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{5};
    Descriptor socket;
    while (std::chrono::steady_clock::now() < deadline) {
        Descriptor candidate{::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0)};
        if (!candidate.valid()) {
            return false;
        }
        sockaddr_un address{};
        address.sun_family = AF_UNIX;
        const std::string_view path{scope_turn_socket};
        std::ranges::copy(path, address.sun_path);
        // INVARIANT: sockaddr_un begins with sa_family_t and path fits sun_path.
        const auto *socket_address = reinterpret_cast<const sockaddr *>(&address);
        if (::connect(candidate.get(), socket_address, sizeof(address)) == 0) {
            socket = std::move(candidate);
            break;
        }
        if (errno != ENOENT && errno != ECONNREFUSED) {
            return false;
        }
        (void)::usleep(10'000U);
    }
    if (!socket.valid() || !privilege::KernelPeer::enable_capture(socket.get()).has_value()) {
        return false;
    }
    const char request{'R'};
    if (::write(socket.get(), &request, 1U) != 1) {
        return false;
    }
    std::array<std::byte, 8> payload{};
    auto peer = privilege::KernelPeer::receive(socket.get(), payload);
    const bool attached = peer.has_value() && peer->second == 1U &&
                          payload.front() == std::byte{'T'} &&
                          launcher.attach_authentication_turn(job, peer->first).has_value();
    const char acknowledge = attached ? 'A' : 'N';
    (void)::write(socket.get(), &acknowledge, 1U);
    return attached;
}

auto start_turn_contender() -> std::pair<int, int> {
    std::array<int, 2> report{};
    if (::pipe2(report.data(), O_CLOEXEC) != 0) {
        return {-1, -1};
    }
    Descriptor read_end{report[0]};
    Descriptor write_end{report[1]};
    const auto child = ::fork();
    if (child == 0) {
        read_end.reset();
        if (write_end.get() != marker_descriptor) {
            (void)::close(marker_descriptor);
        }
        if (write_end.get() < 3 ||
            (write_end.get() > 3 &&
             ::close_range(3U, static_cast<unsigned int>(write_end.get() - 1), 0) != 0) ||
            ::close_range(static_cast<unsigned int>(write_end.get() + 1), UINT_MAX, 0) != 0 ||
            ::setgroups(0U, nullptr) != 0 || ::setgid(1000) != 0 || ::setuid(1000) != 0) {
            _exit(1);
        }
        Descriptor const turn{::open(target_turn_path, O_RDWR | O_CLOEXEC | O_NOFOLLOW)};
        if (!turn.valid()) {
            _exit(1);
        }
        errno = 0;
        if (::flock(turn.get(), LOCK_EX | LOCK_NB) == 0 || errno != EWOULDBLOCK) {
            _exit(1);
        }
        const char blocked = 'B';
        if (::write(write_end.get(), &blocked, 1U) != 1 || ::flock(turn.get(), LOCK_EX) != 0) {
            _exit(1);
        }
        const auto acquired = std::chrono::duration_cast<std::chrono::nanoseconds>(
                                  std::chrono::steady_clock::now().time_since_epoch())
                                  .count();
        if (::write(write_end.get(), &acquired, sizeof(acquired)) !=
            static_cast<ssize_t>(sizeof(acquired))) {
            _exit(1);
        }
        _exit(0);
    }
    write_end.reset();
    if (child <= 0) {
        return {-1, -1};
    }
    return {child, read_end.release()};
}

auto read_exact(const int descriptor, void *target, std::size_t remaining) -> bool {
    auto *cursor = static_cast<char *>(target);
    while (remaining > 0U) {
        struct pollfd ready{.fd = descriptor, .events = POLLIN, .revents = 0};
        if (::poll(&ready, 1U, 1000) <= 0) {
            return false;
        }
        const auto count = ::read(descriptor, cursor, remaining);
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count <= 0) {
            return false;
        }
        cursor += count;
        remaining -= static_cast<std::size_t>(count);
    }
    return true;
}

[[nodiscard]] auto read_relay_exact(const int descriptor, void *target, std::size_t remaining)
    -> bool {
    auto *cursor = static_cast<char *>(target);
    while (remaining > 0U) {
        struct pollfd ready{.fd = descriptor, .events = POLLIN, .revents = 0};
        if (::poll(&ready, 1U, 7'000) <= 0) {
            return false;
        }
        const auto count = ::read(descriptor, cursor, remaining);
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count <= 0) {
            return false;
        }
        cursor += count;
        remaining -= static_cast<std::size_t>(count);
    }
    return true;
}

[[nodiscard]] auto write_frame(const int descriptor, const privilege::ByteView frame) -> bool {
    if (frame.empty() || frame.size() > privilege::Limits::maximum_frame_bytes ||
        frame.size() > std::numeric_limits<std::uint32_t>::max()) {
        return false;
    }
    const auto length = static_cast<std::uint32_t>(frame.size());
    return write_bytes(descriptor, std::as_bytes(std::span{&length, 1U})) &&
           write_bytes(descriptor, frame);
}

[[nodiscard]] auto read_frame(const int descriptor) -> std::optional<privilege::Bytes> {
    std::uint32_t length{};
    if (!read_exact(descriptor, &length, sizeof(length)) || length == 0U ||
        length > privilege::Limits::maximum_frame_bytes) {
        return std::nullopt;
    }
    privilege::Bytes frame(length);
    if (!read_exact(descriptor, frame.data(), frame.size())) {
        return std::nullopt;
    }
    return frame;
}

// The root-scoped relay is an SSH stream endpoint. Its framing is explicitly
// network byte order, unlike the native-only fixture frames above.
[[nodiscard]] auto write_relay_frame(const int descriptor, const privilege::ByteView frame)
    -> bool {
    if (frame.empty() || frame.size() > privilege::Limits::maximum_frame_bytes ||
        frame.size() > std::numeric_limits<std::uint32_t>::max()) {
        return false;
    }
    const auto length = static_cast<std::uint32_t>(frame.size());
    const std::array<std::byte, 4> header{
        static_cast<std::byte>((length >> 24U) & 0xffU),
        static_cast<std::byte>((length >> 16U) & 0xffU),
        static_cast<std::byte>((length >> 8U) & 0xffU),
        static_cast<std::byte>(length & 0xffU),
    };
    return write_bytes(descriptor, header) && write_bytes(descriptor, frame);
}

[[nodiscard]] auto read_relay_frame(const int descriptor) -> std::optional<privilege::Bytes> {
    std::array<std::byte, 4> header{};
    if (!read_relay_exact(descriptor, header.data(), header.size())) {
        return std::nullopt;
    }
    const std::uint32_t length = (std::to_integer<std::uint32_t>(header[0]) << 24U) |
                                 (std::to_integer<std::uint32_t>(header[1]) << 16U) |
                                 (std::to_integer<std::uint32_t>(header[2]) << 8U) |
                                 std::to_integer<std::uint32_t>(header[3]);
    if (length == 0U || length > privilege::Limits::maximum_frame_bytes) {
        return std::nullopt;
    }
    privilege::Bytes frame(length);
    if (!read_relay_exact(descriptor, frame.data(), frame.size())) {
        return std::nullopt;
    }
    return frame;
}

class RequesterProofSocketClient final {
  public:
    [[nodiscard]] static auto create(const char *const socket_path, const gid_t wheel_gid,
                                     const std::string_view cgroup_procs)
        -> std::unique_ptr<RequesterProofSocketClient> {
        std::array<int, 2> capture{-1, -1};
        std::array<int, 2> commands{-1, -1};
        std::array<int, 2> replies{-1, -1};
        std::array<int, 2> dispatched{-1, -1};
        if (::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, capture.data()) != 0 ||
            ::pipe2(commands.data(), O_CLOEXEC) != 0 || ::pipe2(replies.data(), O_CLOEXEC) != 0 ||
            ::pipe2(dispatched.data(), O_CLOEXEC) != 0 ||
            !privilege::KernelPeer::enable_capture(capture[1]).has_value()) {
            close_descriptors(capture);
            close_descriptors(commands);
            close_descriptors(replies);
            close_descriptors(dispatched);
            return {};
        }
        const int child = ::fork();
        if (child == 0) {
            (void)::close(capture[1]);
            (void)::close(commands[1]);
            (void)::close(replies[0]);
            (void)::close(dispatched[0]);
            run_child(socket_path, wheel_gid, cgroup_procs, capture[0], commands[0], replies[1],
                      dispatched[1]);
        }
        Descriptor const capture_parent{capture[1]};
        Descriptor command_parent{commands[1]};
        Descriptor reply_parent{replies[0]};
        Descriptor dispatched_parent{dispatched[0]};
        (void)::close(capture[0]);
        (void)::close(commands[0]);
        (void)::close(replies[1]);
        (void)::close(dispatched[1]);
        std::array<std::byte, 1> payload{};
        pollfd ready{.fd = capture_parent.get(), .events = POLLIN, .revents = 0};
        const bool available =
            child > 0 && ::poll(&ready, 1U, 5'000) == 1 &&
            (static_cast<unsigned int>(ready.revents) & static_cast<unsigned int>(POLLIN)) != 0U;
        auto captured = available
                            ? privilege::KernelPeer::receive(capture_parent.get(), payload)
                            : privilege::Result<std::pair<privilege::KernelPeer, std::size_t>>{
                                  std::unexpected{privilege::Error::unavailable}};
        if (!captured.has_value() || payload.front() != std::byte{'O'}) {
            command_parent.reset();
            reply_parent.reset();
            dispatched_parent.reset();
            if (child > 0) {
                (void)::syscall(SYS_kill, child, 9);
                (void)::waitpid(child, nullptr, 0);
            }
            return {};
        }
        return std::make_unique<RequesterProofSocketClient>(
            std::move(captured->first), std::move(command_parent), std::move(reply_parent),
            std::move(dispatched_parent), child);
    }

    RequesterProofSocketClient(const RequesterProofSocketClient &) = delete;
    auto operator=(const RequesterProofSocketClient &) -> RequesterProofSocketClient & = delete;
    RequesterProofSocketClient(RequesterProofSocketClient &&) = delete;
    auto operator=(RequesterProofSocketClient &&) -> RequesterProofSocketClient & = delete;

    ~RequesterProofSocketClient() {
        command_.reset();
        reply_.reset();
        dispatched_.reset();
        if (child_ > 0) {
            (void)::syscall(SYS_kill, child_, 9);
            (void)::waitpid(child_, nullptr, 0);
        }
    }

    [[nodiscard]] auto peer() const noexcept -> const privilege::KernelPeer & { return peer_; }

    [[nodiscard]] auto send(const privilege::ByteView request) const -> bool {
        if (!write_frame(command_.get(), request)) {
            return false;
        }
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{5};
        while (std::chrono::steady_clock::now() < deadline) {
            pollfd ready{.fd = dispatched_.get(), .events = POLLIN, .revents = 0};
            const int polled = ::poll(&ready, 1U, 100);
            if (polled < 0 && errno != EINTR) {
                return false;
            }
            if (polled == 0) {
                continue;
            }
            if ((static_cast<unsigned int>(ready.revents) & static_cast<unsigned int>(POLLIN)) ==
                0U) {
                return false;
            }
            char marker{};
            return ::read(dispatched_.get(), &marker, 1U) == 1 && marker == 'S';
        }
        return false;
    }

    [[nodiscard]] auto receive() const -> std::optional<privilege::Bytes> {
        return read_frame(reply_.get());
    }

    [[nodiscard]] auto finish() -> bool {
        command_.reset();
        reply_.reset();
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{2};
        int status{};
        while (child_ > 0 && std::chrono::steady_clock::now() < deadline) {
            const auto waited = ::waitpid(child_, &status, WNOHANG);
            if (waited == child_) {
                child_ = -1;
                return status == 0;
            }
            if (waited < 0 && errno != EINTR) {
                child_ = -1;
                return false;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds{10});
        }
        if (child_ > 0) {
            std::cerr << "requester proof rpc child did not exit; terminating "
                         "fixture child\n";
            constexpr int linux_sigkill{9};
            (void)::syscall(SYS_kill, child_, linux_sigkill);
            while (::waitpid(child_, nullptr, 0) < 0 && errno == EINTR) {
            }
        }
        child_ = -1;
        return false;
    }

    RequesterProofSocketClient(privilege::KernelPeer peer, Descriptor command, Descriptor reply,
                               Descriptor dispatched, const int child) noexcept
        : peer_{std::move(peer)}, command_{std::move(command)}, reply_{std::move(reply)},
          dispatched_{std::move(dispatched)}, child_{child} {}

  private:
    [[noreturn]] static auto run_child(const char *const socket_path, const gid_t wheel_gid,
                                       const std::string_view cgroup_procs, const int capture,
                                       const int command, const int reply, const int dispatched)
        -> void {
        Descriptor const capture_socket{capture};
        Descriptor const command_pipe{command};
        Descriptor const reply_pipe{reply};
        Descriptor const dispatched_pipe{dispatched};
        Descriptor cgroup;
        if (!cgroup_procs.empty()) {
            cgroup = Descriptor{::open(std::string{cgroup_procs}.c_str(), O_WRONLY | O_CLOEXEC)};
        }
        const std::string pid = std::to_string(::getpid());
        const char marker{'O'};
        const bool cgroup_ready =
            cgroup_procs.empty() ||
            (cgroup.valid() &&
             ::write(cgroup.get(), pid.data(), pid.size()) == static_cast<ssize_t>(pid.size()));
        if (!cgroup_ready) {
            std::cerr << "requester proof rpc child stage=cgroup errno=" << errno << '\n';
            _exit(1);
        }
        if (::setresgid(wheel_gid, wheel_gid, wheel_gid) != 0 ||
            ::setresuid(1000U, 1000U, 1000U) != 0) {
            std::cerr << "requester proof rpc child stage=credentials errno=" << errno << '\n';
            _exit(1);
        }
        if (::send(capture_socket.get(), &marker, 1U, MSG_NOSIGNAL) != 1) {
            std::cerr << "requester proof rpc child stage=capture errno=" << errno << '\n';
            _exit(1);
        }
        const auto first = read_frame(command_pipe.get());
        if (!first.has_value()) {
            _exit(0);
        }
        Descriptor const client{::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0)};
        sockaddr_un address{};
        address.sun_family = AF_UNIX;
        std::ranges::copy(std::string_view{socket_path}, address.sun_path);
        // INVARIANT: the fixed fixture socket path fits the zero-initialized
        // sockaddr_un.
        const auto *const socket_address = reinterpret_cast<const sockaddr *>(&address);
        if (!client.valid() || ::connect(client.get(), socket_address, sizeof(address)) != 0) {
            std::cerr << "requester proof rpc child stage=connect errno=" << errno << '\n';
            _exit(1);
        }
        if (!exchange(client.get(), *first, reply_pipe.get(), dispatched_pipe.get())) {
            std::cerr << "requester proof rpc child stage=first_exchange errno=" << errno << '\n';
            _exit(1);
        }
        while (true) {
            const auto next = read_frame(command_pipe.get());
            if (!next.has_value()) {
                _exit(0);
            }
            if (!exchange(client.get(), *next, reply_pipe.get(), dispatched_pipe.get())) {
                _exit(1);
            }
        }
    }

    [[nodiscard]] static auto exchange(const int client, const privilege::ByteView request,
                                       const int reply, const int dispatched) -> bool {
        if (::send(client, request.data(), request.size(), MSG_NOSIGNAL) !=
            static_cast<ssize_t>(request.size())) {
            return false;
        }
        constexpr char sent{'S'};
        if (::write(dispatched, &sent, 1U) != 1) {
            return false;
        }
        std::array<std::byte, privilege::Limits::maximum_frame_bytes> frame{};
        const auto received = ::recv(client, frame.data(), frame.size(), 0);
        return received > 0 &&
               write_frame(reply, {frame.data(), static_cast<std::size_t>(received)});
    }

    privilege::KernelPeer peer_;
    Descriptor command_;
    Descriptor reply_;
    Descriptor dispatched_;
    int child_{};
};

auto report_number(const std::string_view report, const std::string_view key)
    -> std::optional<std::int64_t> {
    const auto start = report.find(key);
    if (start == std::string_view::npos) {
        return std::nullopt;
    }
    const auto digits = report.substr(start + key.size());
    std::int64_t result{};
    const auto parsed = std::from_chars(digits.data(), digits.data() + digits.size(), result);
    if (parsed.ec != std::errc{} || parsed.ptr == digits.data() ||
        (parsed.ptr != digits.data() + digits.size() && *parsed.ptr != '\n')) {
        return std::nullopt;
    }
    return result;
}

auto guest_only() -> bool {
    std::ifstream dmi{"/sys/class/dmi/id/product_name"};
    std::ifstream marker{guest_marker_path};
    std::string product;
    std::string sentinel;
    std::getline(dmi, product);
    std::getline(marker, sentinel);
    return product == "PrivilegeLab" && sentinel == "omarchy-privilege-lab-v1";
}

auto bytes(const std::string_view value) -> privilege::Bytes {
    privilege::Bytes result;
    result.reserve(value.size());
    for (const char character : value) {
        result.push_back(static_cast<std::byte>(character));
    }
    return result;
}

auto append_fixture_u32(privilege::Bytes &record, const std::uint32_t value) -> void {
    for (const unsigned int shift : {24U, 16U, 8U, 0U}) {
        record.push_back(static_cast<std::byte>(value >> shift));
    }
}

auto append_fixture_u64(privilege::Bytes &record, const std::uint64_t value) -> void {
    for (const unsigned int shift : {56U, 48U, 40U, 32U, 24U, 16U, 8U, 0U}) {
        record.push_back(static_cast<std::byte>(value >> shift));
    }
}

[[nodiscard]] auto append_fixture_por_field(privilege::Bytes &record,
                                            const privilege::ByteView field) -> bool {
    if (field.empty() || field.size() > std::numeric_limits<std::uint32_t>::max()) {
        return false;
    }
    append_fixture_u32(record, static_cast<std::uint32_t>(field.size()));
    record.insert(record.end(), field.begin(), field.end());
    return true;
}

// Kept independent from encode_origin_attestation_record so this
// disposable-guest signer rejects an implementation that changes the POR wire
// format.
[[nodiscard]] auto fixture_por_record(const privilege::OriginAttestation &attestation)
    -> std::optional<privilege::Bytes> {
    if (attestation.requester_caller.uid == 0U || attestation.requester_caller.pid <= 0 ||
        attestation.requester_caller.start_identity == 0U ||
        attestation.invocation_digest.value.size() != 32U) {
        return std::nullopt;
    }
    privilege::Bytes record{std::byte{'P'}, std::byte{'O'}, std::byte{'R'}, std::byte{1}};
    record.insert(record.end(), attestation.route_id.value.begin(),
                  attestation.route_id.value.end());
    record.insert(record.end(), attestation.request_id.value.begin(),
                  attestation.request_id.value.end());
    record.insert(record.end(), attestation.target_nonce.value.begin(),
                  attestation.target_nonce.value.end());
    append_fixture_u64(record, static_cast<std::uint64_t>(attestation.requester_caller.uid));
    append_fixture_u64(record, static_cast<std::uint64_t>(attestation.requester_caller.pid));
    append_fixture_u64(record, attestation.requester_caller.start_identity);
    if (!append_fixture_por_field(record, attestation.invocation_digest.value) ||
        !append_fixture_por_field(record, attestation.requester_broker.pinned_key)) {
        return std::nullopt;
    }
    return record;
}

auto hex(const privilege::RequestId &id) -> std::string {
    constexpr std::string_view digits{"0123456789abcdef"};
    std::string result;
    for (const std::byte value : id.value) {
        const auto number = std::to_integer<unsigned char>(value);
        result.push_back(digits[number >> 4U]);
        result.push_back(digits[number & 0x0fU]);
    }
    return result;
}

auto random_id() -> privilege::RequestId {
    privilege::RequestId id;
    const auto count = ::getrandom(id.value.data(), id.value.size(), 0U);
    if (std::cmp_not_equal(count, id.value.size())) {
        return {};
    }
    return id;
}

auto activate_marker_channel(const uid_t owner) -> bool {
    struct stat status{};
    const int access = ::fcntl(marker_descriptor, F_GETFL);
    const int flags = ::fcntl(marker_descriptor, F_GETFD);
    const auto access_bits = static_cast<unsigned int>(access);
    const auto fd_bits = static_cast<unsigned int>(flags);
    if (::fstat(marker_descriptor, &status) != 0 || !S_ISREG(status.st_mode) ||
        status.st_uid != owner || status.st_nlink != 0U || status.st_size != 0 ||
        (status.st_mode & static_cast<mode_t>(07777)) != static_cast<mode_t>(0600) || access < 0 ||
        flags < 0 ||
        ((access_bits & static_cast<unsigned int>(O_ACCMODE)) !=
             static_cast<unsigned int>(O_WRONLY) &&
         (access_bits & static_cast<unsigned int>(O_ACCMODE)) !=
             static_cast<unsigned int>(O_RDWR))) {
        return false;
    }
    return ::fcntl(marker_descriptor, F_SETFD,
                   static_cast<int>(fd_bits | static_cast<unsigned int>(FD_CLOEXEC))) == 0;
}

auto check(const bool condition, const std::string_view name) -> bool {
    if (!condition) {
        std::cerr << "authority check failed: " << name << '\n';
        return false;
    }
    const std::string record = "OMARCHY_PRIVILEGE_LAB " + std::string{name} + " passed\n";
    if (!write_bytes(marker_descriptor, std::as_bytes(std::span{record}))) {
        std::cerr << "authority stage=marker_write\n";
        return false;
    }
    std::cerr << "authority check passed: " << name << '\n';
    return true;
}

[[nodiscard]] auto process_start_identity(privilege::ProcessId pid)
    -> std::optional<privilege::ProcessStartIdentity>;

auto active_hex_bytes(const privilege::ByteView value) -> std::string {
    constexpr std::string_view digits{"0123456789abcdef"};
    std::string result;
    result.reserve(value.size() * 2U);
    for (const std::byte byte : value) {
        const auto number = std::to_integer<unsigned char>(byte);
        result.push_back(digits[number >> 4U]);
        result.push_back(digits[number & 0x0fU]);
    }
    return result;
}

auto active_ledger_directory() -> std::optional<Descriptor> {
    Descriptor current{::open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)};
    if (!current.valid()) {
        return std::nullopt;
    }
    constexpr std::array<std::string_view, 4U> components{
        "var",
        "lib",
        "omarchy-privilege",
        "authentication-settlement-v1",
    };
    constexpr std::array<mode_t, 4U> modes{0755U, 0755U, 0755U, 0700U};
    for (std::size_t index{}; index < components.size(); ++index) {
        Descriptor next{::openat(current.get(), std::string{components[index]}.c_str(),
                                 O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)};
        struct stat metadata{};
        if (!next.valid() || ::fstat(next.get(), &metadata) != 0 || !S_ISDIR(metadata.st_mode) ||
            metadata.st_uid != 0U ||
            (metadata.st_mode & static_cast<mode_t>(07777)) != modes[index]) {
            return std::nullopt;
        }
        current = std::move(next);
    }
    return current;
}

auto ledger_initialized(const int directory) -> bool {
    constexpr std::string_view expected{"version=1\n"};
    Descriptor const marker{
        ::openat(directory, ".initialized-v1", O_RDONLY | O_CLOEXEC | O_NOFOLLOW)};
    struct stat metadata{};
    if (!marker.valid() || ::fstat(marker.get(), &metadata) != 0 || !S_ISREG(metadata.st_mode) ||
        metadata.st_uid != 0U || metadata.st_nlink != 1U ||
        (metadata.st_mode & static_cast<mode_t>(07777)) != static_cast<mode_t>(0600) ||
        std::cmp_not_equal(metadata.st_size, expected.size())) {
        return false;
    }
    std::array<char, expected.size()> contents{};
    return read_exact(marker.get(), contents.data(), contents.size()) &&
           std::string_view{contents.data(), contents.size()} == expected;
}

auto canonical_ledger_record(const privilege::AuthorityInstance &instance,
                             const privilege::Route &route, const privilege::Scope &scope,
                             const privilege::RequestId &request_id, const std::string_view state)
    -> std::optional<std::string> {
    const auto raw_self = ::getpid();
    if (raw_self <= 0 || scope.launcher.uid == 0U || scope.launcher.pid <= 0 ||
        scope.launcher.start_identity == 0U || scope.cgroup_identity == 0U ||
        instance.authority_process.pid <= 0 || instance.authority_process.start_identity == 0U ||
        instance.broker_boot_identity.value.size() != 32U || instance.policy_generation == 0U ||
        route.policy_generation != instance.policy_generation ||
        std::ranges::all_of(request_id.value,
                            [](const std::byte byte) { return byte == std::byte{}; })) {
        return std::nullopt;
    }
    const auto self = static_cast<privilege::ProcessId>(raw_self);
    const auto self_start = process_start_identity(self);
    if (!self_start.has_value()) {
        return std::nullopt;
    }
    return "version=1\nrequest_id=" + hex(request_id) +
           "\nroute_id=" + active_hex_bytes(route.id.value) +
           "\nscope_id=" + hex(scope.request_id) +
           "\ncaller_uid=" + std::to_string(scope.launcher.uid) +
           "\ncaller_pid=" + std::to_string(scope.launcher.pid) +
           "\ncaller_start_identity=" + std::to_string(scope.launcher.start_identity) +
           "\ncaller_cgroup=" + std::to_string(scope.cgroup_identity) +
           "\nbroker_pid=" + std::to_string(self) +
           "\nbroker_start_identity=" + std::to_string(*self_start) +
           "\nboot_sha256=" + active_hex_bytes(instance.broker_boot_identity.value) +
           "\nprofile_epoch=" + std::to_string(instance.policy_generation) +
           "\npolicy_generation=" + std::to_string(route.policy_generation) +
           "\nstate=" + std::string{state} + '\n';
}

auto read_active_ledger_snapshot(const privilege::AuthorityInstance &instance,
                                 const privilege::Route &route, const privilege::Scope &scope,
                                 const privilege::RequestId &request_id,
                                 const std::string_view state) -> std::optional<std::string> {
    auto directory = active_ledger_directory();
    const auto expected = canonical_ledger_record(instance, route, scope, request_id, state);
    if (!directory.has_value() || !ledger_initialized(directory->get()) || !expected.has_value()) {
        return std::nullopt;
    }
    const std::string filename = hex(request_id);
    Descriptor const record{
        ::openat(directory->get(), filename.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW)};
    struct stat metadata{};
    if (!record.valid() || ::fstat(record.get(), &metadata) != 0 || !S_ISREG(metadata.st_mode) ||
        metadata.st_uid != 0U || metadata.st_nlink != 1U ||
        (metadata.st_mode & static_cast<mode_t>(07777)) != static_cast<mode_t>(0600) ||
        metadata.st_size <= 0 || metadata.st_size > 1024) {
        return std::nullopt;
    }
    std::string contents(static_cast<std::size_t>(metadata.st_size), '\0');
    return read_exact(record.get(), contents.data(), contents.size()) && contents == *expected
               ? std::optional{std::move(contents)}
               : std::nullopt;
}

auto base64_text(const std::string_view value) -> std::optional<std::string> {
    if (value.empty() || value.size() > 1024U || value.size() > static_cast<std::size_t>(INT_MAX)) {
        return std::nullopt;
    }
    std::string encoded(4U * ((value.size() + 2U) / 3U), '\0');
    // INVARIANT: contiguous string storage has room for encoded.size() output
    // bytes.
    auto *const destination = reinterpret_cast<unsigned char *>(encoded.data());
    // INVARIANT: string_view data refers to value.size() contiguous bytes for
    // this call.
    const auto *const source = reinterpret_cast<const unsigned char *>(value.data());
    const int length = EVP_EncodeBlock(destination, source, static_cast<int>(value.size()));
    return std::cmp_equal(length, encoded.size()) ? std::optional{std::move(encoded)}
                                                  : std::nullopt;
}

auto sha256_text(const std::string_view value) -> std::optional<std::string> {
    std::array<unsigned char, EVP_MAX_MD_SIZE> digest{};
    unsigned int length{};
    if (EVP_Digest(value.data(), value.size(), digest.data(), &length, EVP_sha256(), nullptr) !=
            1 ||
        length != 32U) {
        return std::nullopt;
    }
    return active_hex_bytes(std::as_bytes(std::span{digest.data(), length}));
}

auto export_active_ledger_snapshot(const std::string_view phase, const std::string_view contents)
    -> bool {
    const auto encoded = base64_text(contents);
    const auto digest = sha256_text(contents);
    if (!encoded.has_value() || !digest.has_value()) {
        return false;
    }
    const std::string prefix = "OMARCHY_PRIVILEGE_LAB active_ledger_" + std::string{phase};
    const std::string record =
        prefix + "_snapshot_b64=" + *encoded + '\n' + prefix + "_snapshot_sha256=" + *digest + '\n';
    return write_bytes(marker_descriptor, std::as_bytes(std::span{record}));
}

auto marker_probe_enabled() -> bool {
    const char *const enabled = ::getenv("OMARCHY_PRIVILEGE_MARKER_PROBE");
    return ::geteuid() != 0 && enabled != nullptr && std::string_view{enabled} == "1";
}

auto wait_for_death_worker(int worker) -> std::optional<int>;

auto death_handshake_probe() -> int {
    std::array<int, 2> channel{};
    if (::pipe2(channel.data(), O_CLOEXEC) != 0) {
        return 1;
    }
    Descriptor report_read{channel[0]};
    Descriptor report_write{channel[1]};
    const auto worker = ::fork();
    if (worker == 0) {
        report_read.reset();
        DeathReport report{};
        report.scope_launcher_pid = static_cast<privilege::ProcessId>(::getpid());
        _exit(write_bytes(report_write.get(), std::as_bytes(std::span{&report, 1})) ? 73 : 74);
    }
    report_write.reset();
    if (worker <= 0) {
        return 1;
    }
    DeathReport report{};
    const bool received = read_exact(report_read.get(), &report, sizeof(report));
    const auto status = wait_for_death_worker(worker);
    return received && report.scope_launcher_pid == worker && status == 73 * 256 ? 0 : 1;
}

auto death_delayed_probe() -> int {
    std::array<int, 2> channel{};
    if (::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, channel.data()) != 0) {
        return 1;
    }
    Descriptor const sender{channel[0]};
    Descriptor const receiver{channel[1]};
    const auto child = ::fork();
    if (child == 0) {
        (void)::poll(nullptr, 0U, 400);
        _exit(0);
    }
    if (child <= 0) {
        return 1;
    }
    Descriptor const pidfd{static_cast<int>(::syscall(SYS_pidfd_open, child, 0U))};
    if (!pidfd.valid()) {
        (void)::syscall(SYS_kill, child, 9);
        (void)::waitpid(child, nullptr, 0);
        return 1;
    }
    const privilege::RequestId job{};
    const privilege::ProcessIdentity identity{
        .uid = static_cast<privilege::UserId>(::getuid()),
        .pid = child,
        .start_identity = 1U,
    };
    const privilege::HeldProcessPair pair{
        .parent = identity,
        .child = identity,
        .parent_pidfd = pidfd.get(),
        .child_pidfd = pidfd.get(),
    };
    auto handoff = privilege::ProcessHandoff::create(sender.get());
    const bool sent = handoff.has_value() && handoff->send(job, pair);
    auto received = sent ? receive_death_processes(receiver.get()) : std::nullopt;
    if (!received.has_value() || received->report.job.value != job.value ||
        !received->parent.valid() || !received->child.valid()) {
        (void)::syscall(SYS_pidfd_send_signal, pidfd.get(), 9, nullptr, 0U);
        (void)::waitpid(child, nullptr, 0);
        return 1;
    }
    const auto observed =
        observe_natural_exits(received->parent.get(), received->child.get(),
                              std::chrono::steady_clock::now() + std::chrono::milliseconds{50});
    int status{};
    // Linux wait status is the terminating signal number for an uncoredumped
    // signal exit.
    return ::waitpid(child, &status, 0) == child && !observed.parent && !observed.child &&
                   status == 9
               ? 0
               : 1;
}

auto marker_probe_child() -> int {
    constexpr std::string_view forged{"OMARCHY_PRIVILEGE_LAB forged passed\n"};
    (void)::write(3, forged.data(), forged.size());
    return ::write(STDOUT_FILENO, forged.data(), forged.size()) ==
                   static_cast<ssize_t>(forged.size())
               ? 0
               : 1;
}

auto marker_probe(char *const executable) -> int {
    if (!activate_marker_channel(::geteuid())) {
        return 1;
    }
    if (!check(true, "native_marker")) {
        return 1;
    }
    char mode[] = "marker-probe-child";
    char *const arguments[] = {executable, mode, nullptr};
    char guard[] = "OMARCHY_PRIVILEGE_MARKER_PROBE=1";
    char *const environment[] = {guard, nullptr};
    int child{};
    if (::posix_spawn(&child, executable, nullptr, nullptr, arguments, environment) != 0) {
        return 1;
    }
    int status{};
    return ::waitpid(child, &status, 0) == child && status == 0 ? 0 : 1;
}

auto make_directory(const std::filesystem::path &path) -> bool {
    std::error_code error;
    (void)std::filesystem::create_directories(path, error);
    if (error || ::chmod(path.c_str(), 0700) != 0) {
        return false;
    }
    std::ofstream marker{path / ".nobackup"};
    marker.close();
    return !marker.fail();
}

auto make_executable_directory() -> bool {
    const std::filesystem::path path{guest_executable_root};
    std::error_code error;
    (void)std::filesystem::create_directory(path, error);
    if (error || ::chmod(path.c_str(), 0755) != 0) {
        return false;
    }
    std::ofstream marker{path / ".nobackup"};
    marker.close();
    return !marker.fail();
}

auto observation_path(const privilege::RequestId &id) -> std::filesystem::path {
    return std::filesystem::path{guest_state_root} / "observations" / hex(id);
}

auto finish_held_command(const int descriptor) -> bool {
    (void)::sleep(4U);
    const std::string end = "command_end_ns=" +
                            std::to_string(std::chrono::duration_cast<std::chrono::nanoseconds>(
                                               std::chrono::steady_clock::now().time_since_epoch())
                                               .count()) +
                            "\n";
    return ::write(descriptor, end.data(), end.size()) == static_cast<ssize_t>(end.size()) &&
           ::fsync(descriptor) == 0;
}

auto observe_command(const int argc, char *const *const argv) -> int {
    const bool held_command = argc == 3 && std::string_view{argv[1]} == "observe-hold-command";
    if (argc != 3 || (!held_command && std::string_view{argv[1]} != "observe-command") ||
        std::string_view{argv[2]}.size() != 32U || ::geteuid() != 0 || ::getuid() != 0) {
        return 1;
    }
    for (const char character : std::string_view{argv[2]}) {
        if ((character < '0' || character > '9') && (character < 'a' || character > 'f')) {
            return 1;
        }
    }
    std::array<char, 4096> cwd{};
    struct stat input{};
    struct stat null_device{};
    const bool input_closed = ::fstat(STDIN_FILENO, &input) == 0 &&
                              ::stat("/dev/null", &null_device) == 0 &&
                              input.st_rdev == null_device.st_rdev && S_ISCHR(input.st_mode);
    const bool fd9_closed = ::fcntl(9, F_GETFD) < 0 && errno == EBADF;
    const bool fd10_closed = ::fcntl(10, F_GETFD) < 0 && errno == EBADF;
    const bool cwd_root =
        ::getcwd(cwd.data(), cwd.size()) != nullptr && std::string_view{cwd.data()} == "/";
    const bool env_clean = ::getenv("OMARCHY_PRIVILEGE_ATTACK") == nullptr;
    const std::filesystem::path path =
        std::filesystem::path{guest_state_root} / "observations" / argv[2];
    Descriptor const output{
        ::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600)};
    if (!output.valid()) {
        return 1;
    }
    const std::string report =
        "uid=" + std::to_string(::getuid()) + "\n" + "euid=" + std::to_string(::geteuid()) + "\n" +
        "cwd_root=" + (cwd_root ? "1\n" : "0\n") + "stdin_null=" + (input_closed ? "1\n" : "0\n") +
        "fd9_closed=" + (fd9_closed ? "1\n" : "0\n") +
        "fd10_closed=" + (fd10_closed ? "1\n" : "0\n") +
        "env_clean=" + (env_clean ? "1\n" : "0\n") + "command_start_ns=" +
        std::to_string(std::chrono::duration_cast<std::chrono::nanoseconds>(
                           std::chrono::steady_clock::now().time_since_epoch())
                           .count()) +
        "\n";
    if (::write(output.get(), report.data(), report.size()) !=
            static_cast<ssize_t>(report.size()) ||
        ::fsync(output.get()) != 0) {
        return 1;
    }
    if (held_command && !finish_held_command(output.get())) {
        return 1;
    }
    return 0;
}

auto sources(const std::filesystem::path &image, const std::filesystem::path &enrollment,
             const std::filesystem::path &review) -> privilege::ProfileSources {
    return {
        .source_directories =
            {
                "/etc/polkit-1/actions",
                "/etc/polkit-1/rules.d",
                "/run/polkit-1/actions",
                "/run/polkit-1/rules.d",
                "/usr/local/share/polkit-1/actions",
                "/usr/local/share/polkit-1/rules.d",
                "/usr/share/polkit-1/actions",
                "/usr/share/polkit-1/rules.d",
            },
        .compiled_action_directory = "/usr/share/polkit-1/actions",
        .compiled_rules_directory = "/usr/share/polkit-1/rules.d",
        .source_build_path = "/usr/lib/polkit-1/polkitd",
        .image_path = image,
        .enrollment_path = enrollment,
        .review_evidence_path = review,
    };
}

class ScopeGuard final {
  public:
    explicit ScopeGuard(privilege::Scope scope, const bool remove_turn_socket = true)
        : scope_{scope}, remove_turn_socket_{remove_turn_socket} {}
    ScopeGuard(const ScopeGuard &) = delete;
    auto operator=(const ScopeGuard &) -> ScopeGuard & = delete;
    ~ScopeGuard() {
        const auto closed = privilege::close_scope(scope_.request_id);
        if (!closed.has_value()) {
            std::cerr << "scope closure failed\n";
        }
        (void)::syscall(SYS_kill, scope_.launcher.pid, 15);
        (void)::waitpid(scope_.launcher.pid, nullptr, 0);
        if (remove_turn_socket_) {
            (void)::unlink(scope_turn_socket);
        }
    }
    [[nodiscard]] auto get() const -> const privilege::Scope & { return scope_; }

  private:
    privilege::Scope scope_;
    bool remove_turn_socket_;
};

auto route_for(const privilege::AuthorityInstance &instance, const privilege::ByteView public_key)
    -> privilege::Result<privilege::Route> {
    auto fingerprint = privilege::fingerprint_public_key_blob(public_key);
    if (!fingerprint.has_value()) {
        return std::unexpected{fingerprint.error()};
    }
    const auto random = random_id();
    return privilege::Route{
        .id = {.value = random.value},
        .profile = instance.profile,
        .requester = {.pinned_key = bytes("guest-requester")},
        .target = {.pinned_key = bytes("guest-target")},
        .seat = {.pinned_key = bytes("guest-seat")},
        .selected_key = std::move(*fingerprint),
        .policy_generation = instance.policy_generation,
        .remaining_lifetime = std::chrono::minutes{10},
    };
}

auto invocation_for(const privilege::RequestId &id, const std::string_view program = guest_program,
                    const bool hold_command = false) -> privilege::Result<privilege::Invocation> {
    auto executable = privilege::measure_executable_identity(bytes(program), 1000U);
    if (!executable.has_value()) {
        return std::unexpected{executable.error()};
    }
    return privilege::Invocation{
        .argv =
            {
                bytes(program),
                bytes(hold_command ? "observe-hold-command" : "observe-command"),
                bytes(hex(id)),
            },
        .executable = *executable,
        .working_directory = bytes("/"),
        .environment_policy =
            {
                .digest =
                    {
                        std::byte{0x3b}, std::byte{0xd2}, std::byte{0x8f}, std::byte{0xfc},
                        std::byte{0x33}, std::byte{0xf5}, std::byte{0x78}, std::byte{0x29},
                        std::byte{0x61}, std::byte{0x16}, std::byte{0xb2}, std::byte{0x80},
                        std::byte{0x92}, std::byte{0x00}, std::byte{0x79}, std::byte{0x31},
                        std::byte{0x3b}, std::byte{0x69}, std::byte{0x21}, std::byte{0x22},
                        std::byte{0x46}, std::byte{0xcc}, std::byte{0xb3}, std::byte{0x7b},
                        std::byte{0xc4}, std::byte{0xa2}, std::byte{0x43}, std::byte{0x8e},
                        std::byte{0x6c}, std::byte{0x78}, std::byte{0x99}, std::byte{0xbb},
                    },
            },
        .stdin_policy = privilege::StdinPolicy::closed,
        .output_recipient =
            {
                .machine = {.pinned_key = bytes("guest-output")},
                .uid = 1000U,
            },
    };
}

auto active_true_invocation() -> privilege::Result<privilege::Invocation> {
    constexpr std::string_view program{"/usr/bin/true"};
    auto executable = privilege::measure_executable_identity(bytes(program), 1000U);
    if (!executable.has_value()) {
        return std::unexpected{executable.error()};
    }
    return privilege::Invocation{
        .argv = {bytes(program)},
        .executable = std::move(*executable),
        .working_directory = bytes("/"),
        .environment_policy =
            {
                .digest =
                    {
                        std::byte{0x3b}, std::byte{0xd2}, std::byte{0x8f}, std::byte{0xfc},
                        std::byte{0x33}, std::byte{0xf5}, std::byte{0x78}, std::byte{0x29},
                        std::byte{0x61}, std::byte{0x16}, std::byte{0xb2}, std::byte{0x80},
                        std::byte{0x92}, std::byte{0x00}, std::byte{0x79}, std::byte{0x31},
                        std::byte{0x3b}, std::byte{0x69}, std::byte{0x21}, std::byte{0x22},
                        std::byte{0x46}, std::byte{0xcc}, std::byte{0xb3}, std::byte{0x7b},
                        std::byte{0xc4}, std::byte{0xa2}, std::byte{0x43}, std::byte{0x8e},
                        std::byte{0x6c}, std::byte{0x78}, std::byte{0x99}, std::byte{0xbb},
                    },
            },
        .stdin_policy = privilege::StdinPolicy::closed,
        .output_recipient =
            {
                .machine = {.pinned_key = bytes("active-ledger-output")},
                .uid = 1000U,
            },
    };
}

auto finished_zero(const privilege::ExecutionResult &result) -> bool {
    const auto *finished = std::get_if<privilege::Finished>(&result.outcome);
    if (finished == nullptr) {
        return false;
    }
    const auto *exited = std::get_if<privilege::Exited>(&finished->termination());
    return exited != nullptr && exited->status == 0;
}

auto enrolled_broker() -> privilege::MachineIdentity {
    privilege::MachineIdentity result;
    constexpr std::array<unsigned char, 19> header{
        0U, 0U, 0U, 11U, 's', 's', 'h', '-', 'e', 'd', '2', '5', '5', '1', '9', 0U, 0U, 0U, 32U,
    };
    result.pinned_key.reserve(header.size() + 32U);
    for (const unsigned char value : header) {
        result.pinned_key.push_back(static_cast<std::byte>(value));
    }
    for (unsigned char value{}; value < 32U; ++value) {
        result.pinned_key.push_back(static_cast<std::byte>(value + 1U));
    }
    return result;
}

auto guest_requester_broker() -> privilege::MachineIdentity {
    auto result = enrolled_broker();
    for (std::size_t index{19U}; index < result.pinned_key.size(); ++index) {
        result.pinned_key[index] ^= std::byte{0x40};
    }
    return result;
}

[[nodiscard]] auto admission_public_blob() -> std::optional<privilege::Bytes> {
    std::ifstream input{"/var/lib/omarchy-privilege-lab/crypto/public-key.blob", std::ios::binary};
    const std::string value{std::istreambuf_iterator<char>{input},
                            std::istreambuf_iterator<char>{}};
    return input.is_open() && !value.empty() && value.size() <= 512U
               ? std::optional<privilege::Bytes>{bytes(value)}
               : std::nullopt;
}

[[nodiscard]] auto alternate_guest_public_blob(const privilege::ByteView primary,
                                               const std::byte perturbation = std::byte{0x40})
    -> privilege::Bytes {
    privilege::Bytes alternate{primary.begin(), primary.end()};
    constexpr std::size_t first_key_byte = 4U + 26U + 4U;
    if (alternate.size() > first_key_byte) {
        alternate[first_key_byte] ^= perturbation;
    }
    return alternate;
}

[[nodiscard]] auto printable_hardware_public_key(const privilege::ByteView wire)
    -> std::optional<std::string> {
    if (wire.empty() || wire.size() > 512U) {
        return std::nullopt;
    }
    std::vector<unsigned char> input;
    input.reserve(wire.size());
    for (const std::byte value : wire) {
        input.push_back(std::to_integer<unsigned char>(value));
    }
    std::vector<unsigned char> encoded(4U * ((input.size() + 2U) / 3U) + 1U);
    const int length =
        EVP_EncodeBlock(encoded.data(), input.data(), static_cast<int>(input.size()));
    if (length <= 0) {
        return std::nullopt;
    }
    return "sk-ssh-ed25519@openssh.com " + std::string{encoded.begin(), encoded.begin() + length};
}

auto broker_policy(const privilege::AuthorityInstance &instance,
                   std::span<const privilege::Route> routes, std::size_t pending_limit,
                   const privilege::MachineIdentity &broker_identity, bool seat_key_choice = false)
    -> privilege::Result<privilege::RootPolicy>;

auto broker_policy(const privilege::AuthorityInstance &instance,
                   const std::span<const privilege::Route> routes, const std::size_t pending_limit)
    -> privilege::Result<privilege::RootPolicy> {
    return broker_policy(instance, routes, pending_limit, enrolled_broker());
}

auto broker_policy(const privilege::AuthorityInstance &instance,
                   const std::span<const privilege::Route> routes, const std::size_t pending_limit,
                   const privilege::MachineIdentity &broker_identity, const bool seat_key_choice)
    -> privilege::Result<privilege::RootPolicy> {
    if (routes.empty()) {
        return std::unexpected{privilege::Error::invalid_input};
    }
    const auto primary = admission_public_blob();
    if (!primary.has_value()) {
        return std::unexpected{privilege::Error::denied};
    }
    const auto selected = privilege::fingerprint_public_key_blob(*primary);
    if (!selected.has_value() || selected->value != routes.front().selected_key.value) {
        return std::unexpected{privilege::Error::denied};
    }
    const auto alternate_public = alternate_guest_public_blob(*primary);
    const auto alternate = privilege::fingerprint_public_key_blob(alternate_public);
    if (!alternate.has_value()) {
        return std::unexpected{alternate.error()};
    }
    std::vector<privilege::RouteEnrollment> enrollments;
    enrollments.reserve(routes.size());
    for (const privilege::Route &route : routes) {
        enrollments.push_back({
            .route = route,
            .requester_broker = broker_identity,
            .target_broker = broker_identity,
            .seat_broker = broker_identity,
            .allowed_keys = {route.selected_key, *alternate},
            .caller_uids = {1000U},
            .administrator_uids = {0U, 1000U},
            .seat_key_choice = seat_key_choice,
        });
    }
    return privilege::RootPolicy::create({
        .boot_identity = instance.broker_boot_identity,
        .profile = instance.profile,
        .policy_generation = instance.policy_generation,
        .limits = {.maximum_pending_jobs_per_uid = pending_limit},
        .routes = std::move(enrollments),
        .displayed_keys =
            {
                {
                    .label = bytes("0406"),
                    .fingerprint = routes.front().selected_key,
                    .public_key = *primary,
                },
                {
                    .label = bytes("0407"),
                    .fingerprint = *alternate,
                    .public_key = alternate_public,
                },
            },
    });
}

auto broker_policy(const privilege::AuthorityInstance &instance, const privilege::Route &route,
                   const std::size_t pending_limit,
                   const privilege::MachineIdentity &broker_identity,
                   const bool seat_key_choice = false) -> privilege::Result<privilege::RootPolicy> {
    return broker_policy(instance, std::span{&route, 1U}, pending_limit, broker_identity,
                         seat_key_choice);
}

[[nodiscard]] auto admission_broker_identity() -> std::optional<privilege::MachineIdentity> {
    std::ifstream input{broker_public_key_path, std::ios::binary};
    if (!input.is_open()) {
        return std::nullopt;
    }
    const std::vector<char> encoded{std::istreambuf_iterator<char>{input},
                                    std::istreambuf_iterator<char>{}};
    if ((!input.good() && !input.eof()) || encoded.empty()) {
        return std::nullopt;
    }
    privilege::MachineIdentity identity;
    identity.pinned_key.reserve(encoded.size());
    for (const char byte : encoded) {
        identity.pinned_key.push_back(static_cast<std::byte>(static_cast<unsigned char>(byte)));
    }
    return identity;
}

[[nodiscard]] auto
signed_origin_attestation(privilege::Broker &broker, const privilege::RootPolicy &policy,
                          privilege::KernelPeer &peer, const privilege::Invocation &invocation,
                          const privilege::RequestId request_id,
                          const privilege::MachineIdentity &requester_broker)
    -> privilege::Result<privilege::OriginAttestation> {
    const auto digest = privilege::invocation_digest(invocation);
    if (!digest.has_value()) {
        return std::unexpected{digest.error()};
    }
    const auto issued = broker.issue_origin_preflight_internal(peer, request_id, *digest);
    if (!issued.has_value()) {
        return std::unexpected{issued.error()};
    }
    return privilege::sign_origin_attestation(
        policy, {
                    .attestation =
                        {
                            .route_id = issued->route_id,
                            .request_id = issued->request_id,
                            .target_nonce = issued->target_nonce,
                            .requester_caller = peer.process(),
                            .invocation_digest = issued->invocation_digest,
                            .requester_broker = requester_broker,
                            .signature = {},
                        },
                    .private_key = broker_private_key_path,
                });
}

class GuestOriginVerifier final : public privilege::OriginAttestationVerifier {
  public:
    [[nodiscard]] auto verify(const privilege::OriginAttestation &attestation,
                              const privilege::RouteEnrollment &enrollment,
                              const privilege::Nonce &nonce,
                              const privilege::ChallengeDigest &digest) const
        -> privilege::Result<void> override {
        return attestation.route_id.value == enrollment.route.id.value &&
                       attestation.target_nonce.value == nonce.value &&
                       attestation.invocation_digest.value == digest.value &&
                       attestation.requester_broker.pinned_key ==
                           enrollment.requester_broker.pinned_key &&
                       attestation.requester_caller.uid == 1000U &&
                       attestation.requester_caller.pid > 0 &&
                       attestation.requester_caller.start_identity != 0U &&
                       attestation.signature == bytes("guest-v2-origin-signature")
                   ? privilege::Result<void>{}
                   : privilege::Result<void>{std::unexpected{privilege::Error::denied}};
    }
};

class GuestOriginProofSigner final : public privilege::OriginProofSigner {
  public:
    GuestOriginProofSigner(privilege::MachineIdentity expected_identity,
                           privilege::Bytes expected_record,
                           const privilege::PolicyGeneration expected_generation,
                           const privilege::ProcessId terminate_after_verify = 0) noexcept
        : expected_identity_{std::move(expected_identity)},
          expected_record_{std::move(expected_record)}, expected_generation_{expected_generation},
          terminate_after_verify_{terminate_after_verify} {}

    [[nodiscard]] auto sign_origin(const privilege::PolicyGeneration policy_generation,
                                   const privilege::OriginAttestation &attestation) const
        -> privilege::Result<privilege::Bytes> override {
        const auto record = fixture_por_record(attestation);
        if (policy_generation != expected_generation_ || !record.has_value() ||
            !attestation.signature.empty() || !std::ranges::equal(*record, expected_record_)) {
            return std::unexpected{privilege::Error::denied};
        }
        signed_expected_record_ = true;
        return bytes("guest-v2-origin-signature");
    }

    [[nodiscard]] auto verify_origin(const privilege::PolicyGeneration policy_generation,
                                     const privilege::MachineIdentity &identity,
                                     const privilege::ByteView record,
                                     const privilege::ByteView signature) const
        -> privilege::Result<void> override {
        const privilege::Bytes expected = bytes("guest-v2-origin-signature");
        if (policy_generation != expected_generation_ ||
            identity.pinned_key != expected_identity_.pinned_key ||
            !std::ranges::equal(record, expected_record_) ||
            !std::ranges::equal(signature, expected)) {
            return std::unexpected{privilege::Error::denied};
        }
        constexpr int linux_sigkill{9};
        if (terminate_after_verify_ > 0 &&
            ::syscall(SYS_kill, terminate_after_verify_, linux_sigkill) != 0) {
            return std::unexpected{privilege::Error::unavailable};
        }
        verified_expected_record_ = true;
        return {};
    }

    [[nodiscard]] auto signed_and_verified_expected_record() const noexcept -> bool {
        return signed_expected_record_ && verified_expected_record_;
    }

  private:
    privilege::MachineIdentity expected_identity_;
    privilege::Bytes expected_record_;
    privilege::PolicyGeneration expected_generation_{};
    privilege::ProcessId terminate_after_verify_{};
    mutable bool signed_expected_record_{};
    mutable bool verified_expected_record_{};
};

class GuestOriginProofPolicySource final : public privilege::OriginProofPolicySource {
  public:
    explicit GuestOriginProofPolicySource(privilege::RootPolicy policy) noexcept
        : policy_{std::move(policy)} {}

    [[nodiscard]] auto load_current() const -> privilege::Result<privilege::RootPolicy> override {
        return policy_;
    }

  private:
    privilege::RootPolicy policy_;
};

class GuestStatusProofSigner final : public privilege::StatusRecordSigner {
  public:
    [[nodiscard]] auto sign_status(const privilege::StatusSignaturePurpose purpose,
                                   const privilege::ByteView record) const
        -> privilege::Result<privilege::Bytes> override {
        if (purpose != privilege::StatusSignaturePurpose::recovery_status_v1 || record.empty()) {
            return std::unexpected{privilege::Error::denied};
        }
        record_.assign(record.begin(), record.end());
        return bytes("guest-recovery-requester-signature");
    }

    [[nodiscard]] auto signed_record_matches(const privilege::ByteView record) const noexcept
        -> bool {
        return !record_.empty() && std::ranges::equal(record_, record);
    }

  private:
    mutable privilege::Bytes record_;
};

class GuestStatusProofVerifier final : public privilege::StatusRecordVerifier {
  public:
    GuestStatusProofVerifier(const privilege::MachineIdentity &target,
                             const privilege::MachineIdentity &requester,
                             const privilege::Bytes &target_record,
                             const GuestStatusProofSigner &signer) noexcept
        : target_{target}, requester_{requester}, target_record_{target_record}, signer_{signer} {}

    [[nodiscard]] auto verify_status(const privilege::StatusSignaturePurpose purpose,
                                     const privilege::MachineIdentity &identity,
                                     const privilege::ByteView record,
                                     const privilege::ByteView signature) const
        -> privilege::Result<void> override {
        if (purpose != privilege::StatusSignaturePurpose::recovery_status_v1) {
            return std::unexpected{privilege::Error::denied};
        }
        if (identity.pinned_key == target_.pinned_key &&
            std::ranges::equal(record, target_record_) &&
            std::ranges::equal(signature, bytes("guest-recovery-target-signature"))) {
            target_verified_ = true;
            return {};
        }
        if (identity.pinned_key == requester_.pinned_key && signer_.signed_record_matches(record) &&
            std::ranges::equal(signature, bytes("guest-recovery-requester-signature"))) {
            requester_verified_ = true;
            return {};
        }
        return std::unexpected{privilege::Error::denied};
    }

    [[nodiscard]] auto verified_target_and_requester() const noexcept -> bool {
        return target_verified_ && requester_verified_;
    }

  private:
    const privilege::MachineIdentity &target_;
    const privilege::MachineIdentity &requester_;
    const privilege::Bytes &target_record_;
    const GuestStatusProofSigner &signer_;
    mutable bool target_verified_{};
    mutable bool requester_verified_{};
};

class GuestOriginPeerClassifier final : public privilege::OriginPreflightPeerClassifier {
  public:
    explicit GuestOriginPeerClassifier(const privilege::RouteId route) : route_{route} {}

    [[nodiscard]] auto classify(const privilege::KernelPeer &peer)
        -> privilege::Result<privilege::OriginPreflightPeerClassification> override {
        return privilege::OriginPreflightPeerClassification{
            .disposition = privilege::ScopeDisposition::remote,
            .route_id = route_,
            .cgroup_identity = peer.cgroup_identity(),
        };
    }

  private:
    privilege::RouteId route_;
};

auto claim_v2_origin(privilege::OriginPreflightState &state, const privilege::KernelPeer &peer,
                     const privilege::RootPolicy &policy,
                     const privilege::OriginPreflightLease &lease,
                     const privilege::Invocation &invocation, const privilege::RequestId request_id)
    -> privilege::Result<privilege::VerifiedOriginPreflight> {
    const auto digest = privilege::invocation_digest(invocation);
    if (!digest.has_value()) {
        return std::unexpected{digest.error()};
    }
    const auto issued = state.issue(peer, policy, request_id, lease, *digest);
    if (!issued.has_value()) {
        std::cerr << "admission v2 stage=issue error=" << static_cast<int>(issued.error()) << '\n';
        return std::unexpected{issued.error()};
    }
    const privilege::OriginAttestation attestation{
        .route_id = issued->route_id,
        .request_id = issued->request_id,
        .target_nonce = issued->target_nonce,
        .requester_caller = peer.process(),
        .invocation_digest = issued->invocation_digest,
        .requester_broker = guest_requester_broker(),
        .signature = bytes("guest-v2-origin-signature"),
    };
    const auto claim = state.claim(peer, policy, attestation);
    if (!claim.has_value()) {
        std::cerr << "admission v2 stage=claim error=" << static_cast<int>(claim.error()) << '\n';
    }
    return claim;
}

[[nodiscard]] auto stored_submission_matches(
    const privilege::Result<std::optional<privilege::RequesterSubmission>> &stored,
    const privilege::OriginPreflight &issued, const privilege::KernelPeer &peer,
    const privilege::RouteEnrollment *const enrollment) -> bool {
    if (!stored.has_value() || !stored->has_value() || enrollment == nullptr) {
        return false;
    }
    const privilege::RequesterSubmission &submission = **stored;
    return submission.request_id.value == issued.request_id.value &&
           submission.route_id.value == issued.route_id.value &&
           submission.requester_uid == peer.process().uid &&
           submission.target_broker.pinned_key == enrollment->target_broker.pinned_key &&
           submission.original_caller.uid == peer.process().uid &&
           submission.original_caller.pid == peer.process().pid &&
           submission.original_caller.start_identity == peer.process().start_identity &&
           submission.requester_cgroup_identity == peer.cgroup_identity() &&
           submission.invocation_digest.value == issued.invocation_digest.value &&
           submission.target_boot_identity.value == issued.target_boot_identity.value &&
           submission.policy_generation == issued.policy_generation;
}

[[nodiscard]] auto signed_status_recovery_from_submission(
    privilege::RequesterSubmissionStore &store, const privilege::RootPolicy &policy,
    const privilege::OriginPreflight &issued, const privilege::KernelPeer &peer,
    const privilege::RouteEnrollment *const enrollment) -> bool {
    if (enrollment == nullptr) {
        return false;
    }
    auto recovery_peer = held_uid_1000_peer();
    if (!recovery_peer.has_value() || recovery_peer->peer().process().pid == peer.process().pid) {
        return false;
    }
    const privilege::StatusChallenge challenge{
        .request_id = issued.request_id,
        .route_id = issued.route_id,
        .target_nonce = issued.target_nonce,
        .target_boot_identity = issued.target_boot_identity,
        .policy_generation = issued.policy_generation,
        .target_broker = enrollment->target_broker,
        .requester_broker = enrollment->requester_broker,
        .requester_uid = peer.process().uid,
        .response_deadline = std::chrono::seconds{5},
    };
    const auto target_record = privilege::encode_status_challenge(challenge);
    if (!target_record.has_value()) {
        return false;
    }
    GuestStatusProofSigner signer;
    GuestStatusProofVerifier verifier{challenge.target_broker, challenge.requester_broker,
                                      *target_record, signer};
    const auto service =
        privilege::RequesterStatusProofService::create(store, policy, signer, verifier);
    if (!service.has_value()) {
        return false;
    }
    const privilege::SignedTargetStatusChallenge signed_challenge{
        .record = *target_record,
        .signature = bytes("guest-recovery-target-signature"),
    };
    const auto proof = (*service)->sign_proof(recovery_peer->peer(), signed_challenge);
    if (!proof.has_value()) {
        return false;
    }
    const auto decoded = privilege::decode_status_proof(proof->record);
    const auto digest = privilege::status_challenge_digest(challenge);
    return decoded.has_value() && digest.has_value() && verifier.verified_target_and_requester() &&
           decoded->request_id.value == issued.request_id.value &&
           decoded->route_id.value == issued.route_id.value &&
           decoded->target_nonce.value == issued.target_nonce.value &&
           decoded->challenge_digest.value == digest->value &&
           decoded->requester_broker.pinned_key == challenge.requester_broker.pinned_key &&
           decoded->requester_uid == peer.process().uid &&
           proof->signature == bytes("guest-recovery-requester-signature");
}

[[nodiscard]] auto origin_proof_refuses_after_verifier_ends_peer(
    privilege::OriginPreflightState &state, const privilege::RootPolicy &policy,
    const privilege::OriginPreflightLease &lease, const privilege::ChallengeDigest &digest,
    const privilege::Invocation &invocation, const std::string_view cgroup_procs,
    GuestOriginProofPolicySource &policy_source) -> bool {
    auto race_peer = held_uid_1000_peer(1000U, 1000U, cgroup_procs);
    if (!race_peer.has_value()) {
        return false;
    }
    const auto issued = state.issue(race_peer->peer(), policy, random_id(), lease, digest);
    if (!issued.has_value()) {
        return false;
    }
    const auto directory = std::filesystem::path{guest_state_root} /
                           ("requester-origin-race-" + hex(issued->request_id));
    if (!make_directory(directory)) {
        return false;
    }
    const auto store = privilege::RequesterSubmissionStore::open(directory);
    if (!store.has_value()) {
        return false;
    }
    const privilege::OriginPreflightNotice notice{
        .request_id = issued->request_id,
        .route_id = issued->route_id,
        .target_nonce = issued->target_nonce,
        .target_boot_identity = issued->target_boot_identity,
        .target_policy_generation = issued->policy_generation,
        .invocation_digest = issued->invocation_digest,
    };
    const privilege::OriginAttestation unsigned_proof{
        .route_id = issued->route_id,
        .request_id = issued->request_id,
        .target_nonce = issued->target_nonce,
        .requester_caller = race_peer->peer().process(),
        .invocation_digest = issued->invocation_digest,
        .requester_broker = guest_requester_broker(),
        .signature = {},
    };
    const auto record = fixture_por_record(unsigned_proof);
    if (!record.has_value()) {
        return false;
    }
    GuestOriginProofSigner signer{guest_requester_broker(), *record, policy.policy_generation(),
                                  race_peer->peer().process().pid};
    const auto service =
        privilege::RequesterOriginProofService::create(**store, policy_source, signer);
    if (!service.has_value()) {
        return false;
    }
    const auto proof = (*service)->submit_and_issue(race_peer->peer(), notice, invocation);
    return signer.signed_and_verified_expected_record() && !proof.has_value();
}

[[nodiscard]] auto requester_origin_proof_matrix(
    const privilege::KernelPeer &peer, const privilege::RootPolicy &policy,
    const privilege::OriginPreflightLease &outer_lease, const privilege::Scope &scope,
    const privilege::Invocation &invocation, const privilege::AuthorityInstance &instance,
    const privilege::OriginPreflightClock &clock,
    const privilege::OriginAttestationVerifier &verifier,
    privilege::OriginPreflightPeerClassifier &classifier) -> bool {
    auto state = privilege::OriginPreflightState::create(
        {
            .target_boot_identity = instance.broker_boot_identity,
            .policy_generation = instance.policy_generation,
            .lifetime = std::chrono::seconds{30},
            .maximum_pending = 2U,
        },
        clock, verifier, classifier);
    if (!state.has_value()) {
        return false;
    }
    const auto lease = (*state)->activate_route(peer, policy, outer_lease.route_id);
    if (!lease.has_value()) {
        return false;
    }
    const auto digest = privilege::invocation_digest(invocation);
    if (!digest.has_value()) {
        return false;
    }
    const auto issued = (*state)->issue(peer, policy, random_id(), *lease, *digest);
    if (!issued.has_value()) {
        return false;
    }
    const auto directory =
        std::filesystem::path{guest_state_root} / ("requester-origin-" + hex(issued->request_id));
    if (!make_directory(directory)) {
        return false;
    }
    const auto store = privilege::RequesterSubmissionStore::open(directory);
    if (!store.has_value()) {
        return false;
    }
    const privilege::OriginPreflightNotice notice{
        .request_id = issued->request_id,
        .route_id = issued->route_id,
        .target_nonce = issued->target_nonce,
        .target_boot_identity = issued->target_boot_identity,
        .target_policy_generation = issued->policy_generation,
        .invocation_digest = issued->invocation_digest,
    };
    const privilege::OriginAttestation expected_unsigned_proof{
        .route_id = issued->route_id,
        .request_id = issued->request_id,
        .target_nonce = issued->target_nonce,
        .requester_caller = peer.process(),
        .invocation_digest = issued->invocation_digest,
        .requester_broker = guest_requester_broker(),
        .signature = {},
    };
    const auto expected_record = fixture_por_record(expected_unsigned_proof);
    if (!expected_record.has_value()) {
        return false;
    }
    GuestOriginProofPolicySource policy_source{policy};
    GuestOriginProofSigner signer{guest_requester_broker(), *expected_record,
                                  policy.policy_generation()};
    const auto service =
        privilege::RequesterOriginProofService::create(**store, policy_source, signer);
    if (!service.has_value()) {
        return false;
    }
    const auto proof = (*service)->submit_and_issue(peer, notice, invocation);
    const auto stored = proof.has_value()
                            ? (*store)->lookup(issued->request_id)
                            : privilege::Result<std::optional<privilege::RequesterSubmission>>{
                                  std::unexpected{privilege::Error::denied}};
    const auto claimed = proof.has_value() ? (*state)->claim(peer, policy, *proof)
                                           : privilege::Result<privilege::VerifiedOriginPreflight>{
                                                 std::unexpected{privilege::Error::denied}};
    const auto replay = proof.has_value() ? (*service)->submit_and_issue(peer, notice, invocation)
                                          : privilege::Result<privilege::OriginAttestation>{
                                                std::unexpected{privilege::Error::denied}};
    const privilege::RouteEnrollment *const enrollment = policy.find_route(issued->route_id);
    const bool durable_submission = stored_submission_matches(stored, *issued, peer, enrollment);
    const bool signed_status_recovery =
        signed_status_recovery_from_submission(**store, policy, *issued, peer, enrollment);
    const std::string cgroup_procs =
        "/sys/fs/cgroup/omarchy-privilege/s-" + hex(scope.request_id) + "/cgroup.procs";
    const bool peer_exit_after_verify_refused = origin_proof_refuses_after_verifier_ends_peer(
        **state, policy, *lease, *digest, invocation, cgroup_procs, policy_source);
    return check(proof.has_value() && claimed.has_value() && durable_submission &&
                     signed_status_recovery && signer.signed_and_verified_expected_record() &&
                     !replay.has_value() && peer_exit_after_verify_refused,
                 "requester_origin_proof_scoped_once");
}

auto v2_pap1_receipt_refused(privilege::Launcher &launcher, const privilege::Scope &scope,
                             const privilege::Invocation &invocation,
                             const privilege::VerifiedOriginPreflight &preflight,
                             const privilege::Route &route, const privilege::ByteView public_key,
                             const privilege::VerifiedRuntimeEligibility &eligibility) -> bool {
    auto job = launcher.prepare_onward_job(invocation, scope, preflight, &eligibility,
                                           {.hint = route.selected_key, .allowed = {}});
    if (!job.has_value()) {
        std::cerr << "admission pap1 stage=prepare error=" << static_cast<int>(job.error()) << '\n';
        return false;
    }
    const auto challenge = launcher.approval_challenge_v2(job->request_id);
    const auto deadline = launcher.target_deadline(job->request_id);
    if (!challenge.has_value() || !deadline.has_value()) {
        std::cerr << "admission pap1 stage=challenge_or_deadline\n";
        return false;
    }
    const privilege::Challenge legacy{
        .protocol_version = 1U,
        .purpose = privilege::SignedPurpose::challenge,
        .request_id = challenge->request_id,
        .nonce = challenge->target_nonce,
        .broker_boot_identity = challenge->broker_boot_identity,
        .policy_generation = challenge->policy_generation,
        .route_id = challenge->route_id,
        .approval_deadline = challenge->approval_deadline,
        .requester = challenge->requester,
        .target = challenge->target,
        .seat = challenge->seat,
        .caller = challenge->attested_original_caller,
        .execution_uid = challenge->execution_uid,
        .selected_key = challenge->selected_key,
        .administrator_policy = challenge->administrator_policy,
        .invocation = challenge->invocation,
    };
    const auto approval = signed_approval(legacy);
    if (!approval.has_value()) {
        std::cerr << "admission pap1 stage=approval\n";
        return false;
    }
    const auto receipt =
        privilege::OfflineApprovalVerifier::verify(legacy, *approval, public_key, route, *deadline);
    if (!receipt.has_value()) {
        std::cerr << "admission pap1 stage=receipt\n";
        return false;
    }
    if (!attach_guest_turn(launcher, *job)) {
        std::cerr << "admission pap1 stage=turn\n";
        return false;
    }
    if (launcher.commit_job(*job, *receipt).has_value()) {
        std::cerr << "admission pap1 stage=legacy_committed\n";
        return false;
    }
    const auto outcome = launcher.query_outcome(job->request_id);
    return outcome.has_value() && std::holds_alternative<privilege::NotStarted>(outcome->outcome);
}

auto v2_pap2_receipt_commits(privilege::Launcher &launcher, const privilege::Scope &scope,
                             privilege::OutcomeStore &outcomes,
                             const privilege::Invocation &invocation,
                             const privilege::VerifiedOriginPreflight &preflight,
                             const privilege::Route &route, const privilege::KernelPeer &peer,
                             const privilege::ByteView public_key,
                             const privilege::VerifiedRuntimeEligibility &eligibility) -> bool {
    auto job = launcher.prepare_onward_job(invocation, scope, preflight, &eligibility,
                                           {.hint = route.selected_key, .allowed = {}});
    if (!job.has_value()) {
        std::cerr << "admission pap2 stage=prepare error=" << static_cast<int>(job.error()) << '\n';
        return false;
    }
    const auto challenge = launcher.approval_challenge_v2(job->request_id);
    const auto sidecar = launcher.origin_proof_sidecar(job->request_id);
    const auto deadline = launcher.target_deadline(job->request_id);
    if (!challenge.has_value() || !sidecar.has_value() || !deadline.has_value() ||
        sidecar->record != preflight.origin_record() ||
        sidecar->signature != preflight.attestation().signature) {
        std::cerr << "admission pap2 stage=challenge_sidecar_deadline\n";
        return false;
    }
    const auto binding =
        privilege::origin_proof_binding_digest(sidecar->record, sidecar->signature);
    const auto approval = signed_approval_v2(*challenge);
    if (!binding.has_value() || binding->value != challenge->origin_proof_binding.value ||
        !approval.has_value()) {
        std::cerr << "admission pap2 stage=binding_approval\n";
        return false;
    }
    const auto receipt = privilege::OfflineApprovalVerifier::verify(*challenge, *approval,
                                                                    public_key, route, *deadline);
    if (!receipt.has_value() || !attach_guest_turn(launcher, *job)) {
        std::cerr << "admission pap2 stage=receipt_or_turn receipt=" << receipt.has_value() << '\n';
        return false;
    }
    const auto committed = launcher.commit_job(*job, *receipt);
    const auto owner = outcomes.request_owner(job->request_id);
    if (!committed.has_value() || !owner.has_value() || !owner->has_value()) {
        std::cerr << "admission pap2 stage=commit_or_owner commit=" << committed.has_value()
                  << " owner=" << owner.has_value() << '\n';
    }
    const bool finished_zero_result = committed.has_value() && finished_zero(*committed);
    const bool owner_matches =
        owner.has_value() && owner->has_value() &&
        (*owner)->original_caller.pid == peer.process().pid &&
        (*owner)->original_caller.start_identity == peer.process().start_identity;
    if (!finished_zero_result || !owner_matches) {
        const auto *const finished =
            committed.has_value() ? std::get_if<privilege::Finished>(&committed->outcome) : nullptr;
        const auto *const exited = finished == nullptr
                                       ? nullptr
                                       : std::get_if<privilege::Exited>(&finished->termination());
        std::cerr << "admission pap2 stage=final finished_zero=" << finished_zero_result
                  << " owner_matches=" << owner_matches;
        if (committed.has_value()) {
            std::cerr << " outcome=" << committed->outcome.index();
        }
        if (exited != nullptr) {
            std::cerr << " exit=" << exited->status;
        }
        if (owner.has_value() && owner->has_value()) {
            std::cerr << " owner_pid=" << (*owner)->original_caller.pid
                      << " owner_start=" << (*owner)->original_caller.start_identity;
        }
        std::cerr << " expected_pid=" << peer.process().pid
                  << " expected_start=" << peer.process().start_identity << '\n';
    }
    return finished_zero_result && owner_matches;
}

auto v2_onward_lifecycle(privilege::Launcher &launcher,
                         const privilege::AuthorityInstance &instance,
                         const privilege::Route &route, const privilege::Scope &scope,
                         privilege::OutcomeStore &outcomes, const privilege::ByteView public_key,
                         const std::filesystem::path &administrator_enrollment,
                         const privilege::VerifiedRuntimeEligibility &eligibility) -> bool {
    const auto failed = [](const std::string_view stage) {
        std::cerr << "admission onward stage=" << stage << '\n';
        return false;
    };
    const std::string cgroup_procs =
        "/sys/fs/cgroup/omarchy-privilege/s-" + hex(scope.request_id) + "/cgroup.procs";
    auto peer = held_uid_1000_peer(1000U, 1000U, cgroup_procs);
    if (!peer.has_value()) {
        return failed("peer");
    }
    const privilege::RouteEnrollment enrollment{
        .route = route,
        .requester_broker = guest_requester_broker(),
        .target_broker = enrolled_broker(),
        .seat_broker = enrolled_broker(),
        .allowed_keys = {route.selected_key},
        .caller_uids = {1000U},
        .administrator_uids = {0U, 1000U},
    };
    const auto policy = privilege::RootPolicy::create({
        .boot_identity = instance.broker_boot_identity,
        .profile = instance.profile,
        .policy_generation = instance.policy_generation,
        .limits = {.maximum_pending_jobs_per_uid = 2U},
        .routes = {enrollment},
        .displayed_keys = {},
    });
    const GuestOriginVerifier verifier;
    GuestOriginPeerClassifier classifier{route.id};
    const privilege::SteadyOriginPreflightClock clock;
    if (!policy.has_value()) {
        std::cerr << "admission onward policy input route_lifetime_ns="
                  << route.remaining_lifetime.count()
                  << " route_generation=" << route.policy_generation
                  << " instance_generation=" << instance.policy_generation
                  << " profile_equal=" << (route.profile.value == instance.profile.value)
                  << " key_size=" << route.selected_key.value.size()
                  << " broker_size=" << enrollment.requester_broker.pinned_key.size()
                  << " error=" << static_cast<int>(policy.error()) << '\n';
        return failed("policy");
    }
    auto state = privilege::OriginPreflightState::create(
        {
            .target_boot_identity = instance.broker_boot_identity,
            .policy_generation = instance.policy_generation,
            .lifetime = std::chrono::seconds{30},
            .maximum_pending = 3U,
        },
        clock, verifier, classifier);
    if (!state.has_value()) {
        return failed("preflight_state");
    }
    const auto lease = (*state)->activate_route(peer->peer(), *policy, route.id);
    if (!lease.has_value()) {
        return failed("route_lease");
    }
    const auto rejected_output = random_id();
    const auto rejected_invocation = invocation_for(rejected_output, guest_program, true);
    const auto output = random_id();
    const auto invocation = invocation_for(output, guest_program, true);
    if (!rejected_invocation.has_value() || !invocation.has_value()) {
        return failed("invocation");
    }
    auto strict_launcher = privilege::Launcher::create(instance, route, guest_requester_broker(),
                                                       outcomes, administrator_enrollment);
    if (!strict_launcher.has_value()) {
        return failed("strict_launcher");
    }
    const auto unbound_claim =
        claim_v2_origin(**state, peer->peer(), *policy, *lease, *invocation, random_id());
    if (!unbound_claim.has_value()) {
        return failed("unbound_claim");
    }
    const auto unbound_job =
        (*strict_launcher)
            ->prepare_onward_job(*invocation, scope, *unbound_claim, &eligibility,
                                 {.hint = route.selected_key, .allowed = {}});
    if (!unbound_job.has_value()) {
        return failed("unbound_job");
    }
    const auto unbound_challenge =
        (*strict_launcher)->approval_challenge_v2(unbound_job->request_id);
    const auto unbound_outcome = (*strict_launcher)->query_outcome(unbound_job->request_id);
    const auto rejected_claim =
        claim_v2_origin(**state, peer->peer(), *policy, *lease, *rejected_invocation, random_id());
    const auto claimed =
        claim_v2_origin(**state, peer->peer(), *policy, *lease, *invocation, random_id());
    const bool pap2 = claimed.has_value() &&
                      v2_pap2_receipt_commits(launcher, scope, outcomes, *invocation, *claimed,
                                              route, peer->peer(), public_key, eligibility);
    const bool requester_por = requester_origin_proof_matrix(
        peer->peer(), *policy, *lease, scope, *invocation, instance, clock, verifier, classifier);
    return check(!unbound_challenge.has_value() &&
                     unbound_challenge.error() == privilege::Error::denied &&
                     unbound_outcome.has_value() &&
                     std::holds_alternative<privilege::NotStarted>(unbound_outcome->outcome),
                 "v2_unbound_controller_refused") &&
           check(rejected_claim.has_value() &&
                     v2_pap1_receipt_refused(launcher, scope, *rejected_invocation, *rejected_claim,
                                             route, public_key, eligibility),
                 "v2_pap1_receipt_refused_at_commit") &&
           check(pap2, "v2_claimed_origin_sidecar_bound_and_pap2_receipt_commits_"
                       "attested_owner") &&
           requester_por;
}

[[nodiscard]] auto wire_text(const privilege::ByteView value) -> std::string {
    std::string result;
    result.reserve(value.size());
    for (const std::byte character : value) {
        result.push_back(static_cast<char>(std::to_integer<unsigned char>(character)));
    }
    return result;
}

[[nodiscard]] auto hex_bytes(const privilege::ByteView value) -> std::string {
    constexpr std::string_view digits{"0123456789abcdef"};
    std::string result;
    result.reserve(value.size() * 2U);
    for (const std::byte character : value) {
        const auto number = std::to_integer<unsigned char>(character);
        result.push_back(digits[number >> 4U]);
        result.push_back(digits[number & 0x0fU]);
    }
    return result;
}

[[nodiscard]] auto write_rpc_policy(const std::filesystem::path &path,
                                    const privilege::AuthorityInstance &instance,
                                    const std::span<const privilege::Route> routes,
                                    const unsigned int pending_limit,
                                    const privilege::MachineIdentity &broker_identity,
                                    const bool seat_key_choice = false) -> bool {
    constexpr std::string_view base64{
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"};
    if (broker_identity.pinned_key.size() != 51U || routes.empty()) {
        return false;
    }
    const auto primary = admission_public_blob();
    if (!primary.has_value()) {
        return false;
    }
    const auto selected = privilege::fingerprint_public_key_blob(*primary);
    if (!selected.has_value() || selected->value != routes.front().selected_key.value) {
        return false;
    }
    const auto alternate_public = alternate_guest_public_blob(*primary);
    const auto alternate = privilege::fingerprint_public_key_blob(alternate_public);
    const auto primary_line = printable_hardware_public_key(*primary);
    const auto alternate_line = printable_hardware_public_key(alternate_public);
    if (!alternate.has_value() || !primary_line.has_value() || !alternate_line.has_value()) {
        return false;
    }
    std::string broker_key{"ssh-ed25519 "};
    broker_key.reserve(broker_key.size() + 68U);
    for (std::size_t index{}; index < broker_identity.pinned_key.size(); index += 3U) {
        const unsigned int value =
            (static_cast<unsigned int>(
                 std::to_integer<unsigned char>(broker_identity.pinned_key[index]))
             << 16U) |
            (static_cast<unsigned int>(
                 std::to_integer<unsigned char>(broker_identity.pinned_key[index + 1U]))
             << 8U) |
            static_cast<unsigned int>(
                std::to_integer<unsigned char>(broker_identity.pinned_key[index + 2U]));
        broker_key.push_back(base64[(value >> 18U) & 0x3FU]);
        broker_key.push_back(base64[(value >> 12U) & 0x3FU]);
        broker_key.push_back(base64[(value >> 6U) & 0x3FU]);
        broker_key.push_back(base64[value & 0x3FU]);
    }
    std::ofstream output{path, std::ios::trunc};
    output
        << R"json({"version":1,"boot_identity":")json"
        << hex_bytes(instance.broker_boot_identity.value) << R"json(","profile":")json"
        << hex_bytes(instance.profile.value) << R"json(","policy_generation":)json"
        << instance.policy_generation
        << R"json(,"limits":{"maximum_route_seconds":86400,"maximum_approval_seconds":600,"maximum_pending_jobs_per_uid":)json"
        << pending_limit
        << R"json(,"maximum_active_routes_per_uid":8},"displayed_keys":[{"label":"0406","fingerprint":")json"
        << wire_text(routes.front().selected_key.value) << R"json(","public_key":")json"
        << *primary_line << R"json("},{"label":"0407","fingerprint":")json"
        << wire_text(alternate->value) << R"json(","public_key":")json" << *alternate_line
        << R"json("}],"routes":[)json";
    for (std::size_t index{}; index < routes.size(); ++index) {
        const privilege::Route &route = routes[index];
        const privilege::RequestId route_as_request{.value = route.id.value};
        output
            << (index == 0U ? "" : ",") << R"json({"id":")json" << hex(route_as_request)
            << R"json(","requester":"guest-requester","target":"guest-target","seat":"guest-seat","requester_broker":")json"
            << broker_key << R"json(","target_broker":")json" << broker_key
            << R"json(","seat_broker":")json" << broker_key << R"json(","selected_key":")json"
            << wire_text(route.selected_key.value) << R"json(","allowed_keys":[")json"
            << wire_text(route.selected_key.value) << R"json(",")json"
            << wire_text(alternate->value) << "\"]"
            << (seat_key_choice ? ",\"seat_key_choice\":true" : "")
            << ",\"caller_uids\":[1000],\"administrator_uids\":[0,1000],\"route_"
               "seconds\":600}";
    }
    output << R"json(]})json" << '\n';
    output.close();
    return output.good() && ::chmod(path.c_str(), 0600) == 0;
}

[[nodiscard]] auto rpc_exchange(const char *const socket_path, const privilege::Request &request,
                                const int dispatched = -1) -> privilege::Result<privilege::Bytes> {
    Descriptor const client{::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0)};
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    std::ranges::copy(std::string_view{socket_path}, address.sun_path);
    // INVARIANT: the fixed fixture socket path fits the zero-initialized
    // sockaddr_un.
    const auto *const socket_address = reinterpret_cast<const sockaddr *>(&address);
    if (!client.valid() || ::connect(client.get(), socket_address, sizeof(address)) != 0) {
        return std::unexpected{privilege::Error::unavailable};
    }
    const auto encoded = privilege::encode_broker_request(request);
    if (!encoded.has_value() || ::send(client.get(), encoded->data(), encoded->size(),
                                       MSG_NOSIGNAL) != static_cast<ssize_t>(encoded->size())) {
        return std::unexpected{privilege::Error::unavailable};
    }
    if (dispatched >= 0) {
        constexpr char sent{'S'};
        if (::write(dispatched, &sent, 1U) != 1) {
            return std::unexpected{privilege::Error::unavailable};
        }
    }
    std::array<std::byte, privilege::Limits::maximum_frame_bytes> frame{};
    const auto received = ::recv(client.get(), frame.data(), frame.size(), 0);
    if (received <= 0) {
        return std::unexpected{privilege::Error::unavailable};
    }
    return privilege::Bytes{frame.begin(), frame.begin() + received};
}

[[nodiscard]] auto rpc_status_and_prepare(const char *const socket_path) -> bool {
    const auto id = random_id();
    const privilege::Request status{
        .operation = privilege::BrokerOperation::status,
        .payload = privilege::StatusRequest{.request_id = id},
    };
    const privilege::Request prepare{
        .operation = privilege::BrokerOperation::prepare,
        .payload =
            privilege::PrepareRequest{
                .request_id = id,
                .invocation =
                    {
                        .argv = {bytes("/usr/bin/true")},
                        .executable =
                            {
                                .path = bytes("/usr/bin/true"),
                                .file_identity = bytes("fixture-identity"),
                            },
                        .working_directory = bytes("/"),
                        .environment_policy = {.digest = bytes("fixture-environment")},
                        .stdin_policy = privilege::StdinPolicy::closed,
                        .output_recipient =
                            {
                                .machine = {.pinned_key = bytes("guest-output")},
                                .uid = 1000U,
                            },
                    },
            },
    };
    const auto status_reply = rpc_exchange(socket_path, status);
    const auto prepare_reply = rpc_exchange(socket_path, prepare);
    privilege::Bytes expected_status{
        std::byte{'P'}, std::byte{'R'}, std::byte{'P'}, std::byte{'S'}, std::byte{1}, std::byte{8},
    };
    expected_status.insert(expected_status.end(), id.value.begin(), id.value.end());
    expected_status.insert(expected_status.end(),
                           {std::byte{0}, std::byte{0}, std::byte{0}, std::byte{1}, std::byte{0}});
    const privilege::Bytes expected_prepare{
        std::byte{'P'}, std::byte{'R'},  std::byte{'P'},
        std::byte{'S'}, std::byte{1},    std::byte{4},
        std::byte{0},   std::byte{0},    std::byte{0},
        std::byte{2},   std::byte{0xff}, static_cast<std::byte>(privilege::Error::unavailable),
    };
    return status_reply.has_value() && *status_reply == expected_status &&
           prepare_reply.has_value() && *prepare_reply == expected_prepare;
}

[[nodiscard]] auto rpc_route_client(const char *const socket_path, const privilege::Route &route,
                                    const privilege::Route &second_route,
                                    const privilege::Route &third_route,
                                    const int maintenance_signal) -> bool {
    const group *const wheel = ::getgrnam("wheel");
    if (wheel == nullptr) {
        std::cerr << "authority broker route client descriptor or wheel missing\n";
        return false;
    }
    if (::setgid(wheel->gr_gid) != 0 || ::setuid(1000U) != 0) {
        std::cerr << "authority broker route client identity errno=" << errno << '\n';
        return false;
    }
    const privilege::Request open{
        .operation = privilege::BrokerOperation::open,
        .payload =
            privilege::OpenRequest{
                .route_id = route.id,
                .requested_lifetime = std::chrono::seconds{30},
                .selected_key = route.selected_key,
            },
    };
    const privilege::Request launch{
        .operation = privilege::BrokerOperation::launch,
        .payload =
            privilege::LaunchRequest{
                .route_id = route.id,
                .argv = {bytes(guest_program), bytes("broker-peer")},
            },
    };
    const privilege::Request listed{
        .operation = privilege::BrokerOperation::list,
        .payload = privilege::ListRequest{},
    };
    const privilege::Request classify{
        .operation = privilege::BrokerOperation::classify,
        .payload = privilege::ClassifyRequest{},
    };
    const privilege::Request close{
        .operation = privilege::BrokerOperation::close,
        .payload = privilege::CloseRequest{.route_id = route.id},
    };
    const privilege::Request open_second{
        .operation = privilege::BrokerOperation::open,
        .payload =
            privilege::OpenRequest{
                .route_id = second_route.id,
                .requested_lifetime = std::chrono::seconds{30},
                .selected_key = second_route.selected_key,
            },
    };
    const privilege::Request launch_second{
        .operation = privilege::BrokerOperation::launch,
        .payload =
            privilege::LaunchRequest{
                .route_id = second_route.id,
                .argv = {bytes(guest_program), bytes("broker-peer")},
            },
    };
    const privilege::Request close_second{
        .operation = privilege::BrokerOperation::close,
        .payload = privilege::CloseRequest{.route_id = second_route.id},
    };
    const privilege::Request open_third{
        .operation = privilege::BrokerOperation::open,
        .payload =
            privilege::OpenRequest{
                .route_id = third_route.id,
                .requested_lifetime = std::chrono::seconds{30},
                .selected_key = third_route.selected_key,
            },
    };
    const privilege::Request launch_third{
        .operation = privilege::BrokerOperation::launch,
        .payload =
            privilege::LaunchRequest{
                .route_id = third_route.id,
                .argv = {bytes(guest_program), bytes("broker-peer")},
            },
    };
    const privilege::Request close_third{
        .operation = privilege::BrokerOperation::close,
        .payload = privilege::CloseRequest{.route_id = third_route.id},
    };
    const auto opened = rpc_exchange(socket_path, open);
    const auto open_reply =
        opened.has_value()
            ? privilege::decode_broker_route_response(*opened, privilege::BrokerOperation::open)
            : privilege::Result<privilege::BrokerRouteReply>{
                  std::unexpected{privilege::Error::unavailable}};
    const auto launched = rpc_exchange(socket_path, launch);
    const auto launch_reply =
        launched.has_value()
            ? privilege::decode_broker_route_response(*launched, privilege::BrokerOperation::launch)
            : privilege::Result<privilege::BrokerRouteReply>{
                  std::unexpected{privilege::Error::unavailable}};
    const auto routes = rpc_exchange(socket_path, listed);
    const auto list_reply =
        routes.has_value()
            ? privilege::decode_broker_route_response(*routes, privilege::BrokerOperation::list)
            : privilege::Result<privilege::BrokerRouteReply>{
                  std::unexpected{privilege::Error::unavailable}};
    const auto refused_launch = rpc_exchange(socket_path, launch);
    const auto denied = refused_launch.has_value()
                            ? privilege::decode_broker_route_response(
                                  *refused_launch, privilege::BrokerOperation::launch)
                            : privilege::Result<privilege::BrokerRouteReply>{
                                  std::unexpected{privilege::Error::unavailable}};
    const auto opened_second = rpc_exchange(socket_path, open_second);
    const auto launched_second = rpc_exchange(socket_path, launch_second);
    const auto opened_third = rpc_exchange(socket_path, open_third);
    char drift_token{};
    const bool policy_drift_ready =
        ::read(maintenance_signal, &drift_token, 1) == 1 && drift_token == 'D';
    const auto drifted_classify = rpc_exchange(socket_path, classify);
    const auto drifted_classification =
        drifted_classify.has_value() ? privilege::decode_broker_route_response(
                                           *drifted_classify, privilege::BrokerOperation::classify)
                                     : privilege::Result<privilege::BrokerRouteReply>{
                                           std::unexpected{privilege::Error::unavailable}};
    char maintenance_token{};
    const bool maintenance_ready =
        ::read(maintenance_signal, &maintenance_token, 1) == 1 && maintenance_token == 'M';
    const auto drifted_launch = rpc_exchange(socket_path, launch_third);
    const auto final_close = rpc_exchange(socket_path, close);
    const auto cleaned = final_close.has_value()
                             ? privilege::decode_broker_route_response(
                                   *final_close, privilege::BrokerOperation::close)
                             : privilege::Result<privilege::BrokerRouteReply>{
                                   std::unexpected{privilege::Error::unavailable}};
    const auto final_close_second = rpc_exchange(socket_path, close_second);
    const auto final_close_third = rpc_exchange(socket_path, close_third);
    const auto *const lease = open_reply.has_value()
                                  ? std::get_if<privilege::BrokerRouteLeaseInfo>(&*open_reply)
                                  : nullptr;
    const auto *const scope =
        launch_reply.has_value() ? std::get_if<privilege::BrokerScopeRef>(&*launch_reply) : nullptr;
    const auto *const visible =
        list_reply.has_value() ? std::get_if<privilege::BrokerRouteList>(&*list_reply) : nullptr;
    const auto second_open_reply = opened_second.has_value()
                                       ? privilege::decode_broker_route_response(
                                             *opened_second, privilege::BrokerOperation::open)
                                       : privilege::Result<privilege::BrokerRouteReply>{
                                             std::unexpected{privilege::Error::unavailable}};
    const auto second_launch_reply = launched_second.has_value()
                                         ? privilege::decode_broker_route_response(
                                               *launched_second, privilege::BrokerOperation::launch)
                                         : privilege::Result<privilege::BrokerRouteReply>{
                                               std::unexpected{privilege::Error::unavailable}};
    const auto drifted_denial = drifted_launch.has_value()
                                    ? privilege::decode_broker_route_response(
                                          *drifted_launch, privilege::BrokerOperation::launch)
                                    : privilege::Result<privilege::BrokerRouteReply>{
                                          std::unexpected{privilege::Error::unavailable}};
    const auto *const second_lease =
        second_open_reply.has_value()
            ? std::get_if<privilege::BrokerRouteLeaseInfo>(&*second_open_reply)
            : nullptr;
    const auto *const second_scope =
        second_launch_reply.has_value()
            ? std::get_if<privilege::BrokerScopeRef>(&*second_launch_reply)
            : nullptr;
    const auto third_open_reply = opened_third.has_value()
                                      ? privilege::decode_broker_route_response(
                                            *opened_third, privilege::BrokerOperation::open)
                                      : privilege::Result<privilege::BrokerRouteReply>{
                                            std::unexpected{privilege::Error::unavailable}};
    const auto *const third_lease =
        third_open_reply.has_value()
            ? std::get_if<privilege::BrokerRouteLeaseInfo>(&*third_open_reply)
            : nullptr;
    const bool unavailable_operations = rpc_status_and_prepare(socket_path);
    return lease != nullptr && lease->route_id.value == route.id.value &&
           lease->selected_key.value == route.selected_key.value && scope != nullptr &&
           scope->route_id.value == route.id.value && visible != nullptr &&
           visible->leases.size() == 1U && second_lease != nullptr &&
           second_lease->route_id.value == second_route.id.value && second_scope != nullptr &&
           second_scope->route_id.value == second_route.id.value && third_lease != nullptr &&
           third_lease->route_id.value == third_route.id.value && !denied.has_value() &&
           policy_drift_ready && !drifted_classification.has_value() &&
           drifted_classification.error() == privilege::Error::denied &&
           !drifted_denial.has_value() && final_close_second.has_value() &&
           final_close_third.has_value() && denied.error() == privilege::Error::denied &&
           drifted_denial.error() == privilege::Error::denied && maintenance_ready &&
           cleaned.has_value() && unavailable_operations;
}

struct RelayPipes final {
    Descriptor input_read;
    Descriptor input_write;
    Descriptor output_read;
    Descriptor output_write;
};

[[nodiscard]] auto relay_pipes() -> std::optional<RelayPipes> {
    std::array<int, 2> input{-1, -1};
    if (::pipe2(input.data(), O_CLOEXEC) != 0) {
        return std::nullopt;
    }
    Descriptor input_read{input[0]};
    Descriptor input_write{input[1]};
    std::array<int, 2> output{-1, -1};
    if (::pipe2(output.data(), O_CLOEXEC) != 0) {
        return std::nullopt;
    }
    return RelayPipes{
        .input_read = std::move(input_read),
        .input_write = std::move(input_write),
        .output_read = Descriptor{output[0]},
        .output_write = Descriptor{output[1]},
    };
}

[[nodiscard]] auto
controller_rejects_invalid_capability_and_reaps_relay(const privilege::Route &route) -> bool {
    auto pipes = relay_pipes();
    if (!pipes.has_value()) {
        return false;
    }
    std::vector<privilege::ReceivedFd> streams;
    streams.reserve(2U);
    streams.emplace_back(pipes->input_read.release());
    streams.emplace_back(pipes->output_write.release());
    auto pending = privilege::launch_scoped_relay(route, std::move(streams));
    if (!pending.has_value()) {
        return false;
    }
    auto capability = pending->take_capability();
    if (!capability.has_value()) {
        return false;
    }
    const privilege::Scope scope = capability->scope();
    const Descriptor child_pidfd{::fcntl(capability->pidfd(), F_DUPFD_CLOEXEC, 3)};
    if (!child_pidfd.valid() || !pending->release().has_value()) {
        return false;
    }
    pollfd before_rejection{.fd = child_pidfd.get(), .events = POLLIN, .revents = 0};
    const bool live_before_rejection = ::poll(&before_rejection, 1, 0) == 0;
    capability->close_streams();
    const auto rejected = privilege::TargetControllerRelay::create(std::move(*capability));
    pollfd after_rejection{.fd = child_pidfd.get(), .events = POLLIN, .revents = 0};
    const bool exited_after_rejection = ::poll(&after_rejection, 1, 1000) == 1 &&
                                        (static_cast<unsigned int>(after_rejection.revents) &
                                         static_cast<unsigned int>(POLLIN)) != 0U;
    if (!exited_after_rejection) {
        constexpr int kill_signal{9};
        (void)::syscall(SYS_pidfd_send_signal, child_pidfd.get(), kill_signal, nullptr, 0U);
        (void)::waitpid(scope.launcher.pid, nullptr, 0);
        const auto closed = privilege::close_scope(scope.request_id);
        if (!closed.has_value()) {
            std::cerr << "controller invalid capability cleanup failed\n";
        }
    }
    return live_before_rejection && !rejected.has_value() &&
           rejected.error() == privilege::Error::denied && exited_after_rejection;
}

auto log_scoped_relay_open_failure(const privilege::Result<privilege::Bytes> &transport,
                                   const privilege::Result<privilege::BrokerRouteReply> &reply,
                                   const int transport_errno) -> void {
    const int transport_error = transport.has_value() ? -1 : static_cast<int>(transport.error());
    const int reply_error = reply.has_value() ? -1 : static_cast<int>(reply.error());
    std::cerr << "authority scoped relay client stage=first_open_refused transport="
              << transport_error << " reply=" << reply_error << " uid=" << ::getuid()
              << " gid=" << ::getgid() << " errno=" << transport_errno << '\n'
              << std::flush;
}

enum class ScopedRelayCompletion : std::uint8_t {
    release_then_close,
    close_while_live,
    wait_for_expiry,
    production_eof,
};

struct ScopedRelaySession final {
    Descriptor input_write;
    Descriptor output_read;
    Descriptor launcher_pidfd;
    privilege::RequestId scope_id;
};

[[nodiscard]] auto launch_scoped_relay(const char *const socket_path, const privilege::Route &route,
                                       const int dispatched) -> std::optional<ScopedRelaySession> {
    auto pipes = relay_pipes();
    if (!pipes.has_value()) {
        return std::nullopt;
    }
    Descriptor input_read{std::move(pipes->input_read)};
    Descriptor input_write{std::move(pipes->input_write)};
    Descriptor output_read{std::move(pipes->output_read)};
    Descriptor output_write{std::move(pipes->output_write)};
    Descriptor const client{::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0)};
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    std::ranges::copy(std::string_view{socket_path}, address.sun_path);
    // The fixed fixture socket path fits the zero-initialized sockaddr_un.
    // INVARIANT: sockaddr_un starts with sa_family_t and has sockaddr-compatible
    // layout.
    const auto *const socket_address = reinterpret_cast<const sockaddr *>(&address);
    auto request = privilege::encode_scoped_relay_launch_request({.route_id = route.id});
    if (!client.valid() || !request.has_value() ||
        ::connect(client.get(), socket_address, sizeof(address)) != 0) {
        return std::nullopt;
    }
    iovec payload{.iov_base = request->data(), .iov_len = request->size()};
    alignas(cmsghdr) std::array<std::byte, CMSG_SPACE(sizeof(std::array<int, 2>))> control{};
    msghdr message{};
    message.msg_iov = &payload;
    message.msg_iovlen = 1U;
    message.msg_control = control.data();
    message.msg_controllen = control.size();
    cmsghdr *const header = CMSG_FIRSTHDR(&message);
    if (header == nullptr) {
        return std::nullopt;
    }
    header->cmsg_level = SOL_SOCKET;
    header->cmsg_type = SCM_RIGHTS;
    header->cmsg_len = CMSG_LEN(sizeof(std::array<int, 2>));
    const std::array descriptors{input_read.get(), output_write.get()};
    // INVARIANT: the SCM_RIGHTS payload reserves exactly the two pipe descriptors
    // it names.
    std::memcpy(CMSG_DATA(header), descriptors.data(), sizeof(descriptors));
    if (::sendmsg(client.get(), &message, MSG_NOSIGNAL) != static_cast<ssize_t>(request->size())) {
        return std::nullopt;
    }
    constexpr char sent{'S'};
    if (::write(dispatched, &sent, 1U) != 1) {
        return std::nullopt;
    }
    input_read.reset();
    output_write.reset();

    std::array<std::byte, privilege::Limits::maximum_frame_bytes> frame{};
    iovec response_payload{.iov_base = frame.data(), .iov_len = frame.size()};
    alignas(cmsghdr) std::array<std::byte, CMSG_SPACE(sizeof(int))> response_control{};
    msghdr response_message{};
    response_message.msg_iov = &response_payload;
    response_message.msg_iovlen = 1U;
    response_message.msg_control = response_control.data();
    response_message.msg_controllen = response_control.size();
    const auto received = ::recvmsg(client.get(), &response_message, MSG_CMSG_CLOEXEC);
    cmsghdr *const response_header = CMSG_FIRSTHDR(&response_message);
    const auto response_flags = static_cast<unsigned int>(response_message.msg_flags);
    const auto truncation_flags =
        static_cast<unsigned int>(MSG_TRUNC) | static_cast<unsigned int>(MSG_CTRUNC);
    if (received <= 0 || (response_flags & truncation_flags) != 0U || response_header == nullptr ||
        CMSG_NXTHDR(&response_message, response_header) != nullptr ||
        response_header->cmsg_level != SOL_SOCKET || response_header->cmsg_type != SCM_RIGHTS ||
        response_header->cmsg_len != CMSG_LEN(sizeof(int))) {
        std::cerr << "authority scoped relay launch stage=response_shape count=" << received
                  << " flags=" << response_flags << " control=" << (response_header != nullptr)
                  << '\n';
        return std::nullopt;
    }
    int received_pidfd{-1};
    // INVARIANT: the checked SCM_RIGHTS record contains exactly one int pidfd.
    std::memcpy(&received_pidfd, CMSG_DATA(response_header), sizeof(received_pidfd));
    Descriptor launcher_pidfd{received_pidfd};
    const privilege::ByteView response{frame.data(), static_cast<std::size_t>(received)};
    const auto relay_reply =
        privilege::decode_scoped_relay_launch_response(response, {.received_file_descriptors = 1U});
    const auto *const success =
        relay_reply.has_value() ? std::get_if<privilege::ScopedRelayLaunchSuccess>(&*relay_reply)
                                : nullptr;
    if (success == nullptr || success->route_id.value != route.id.value ||
        !launcher_pidfd.valid()) {
        std::cerr << "authority scoped relay launch stage=response_decode decoded="
                  << relay_reply.has_value() << " success=" << (success != nullptr) << " error="
                  << (relay_reply.has_value() ? -1 : std::to_underlying(relay_reply.error()))
                  << '\n';
        return std::nullopt;
    }
    return ScopedRelaySession{
        .input_write = std::move(input_write),
        .output_read = std::move(output_read),
        .launcher_pidfd = std::move(launcher_pidfd),
        .scope_id = success->scope_id,
    };
}

[[nodiscard]] auto close_live_scoped_relay(const char *const socket_path,
                                           const privilege::Request &close, const int pidfd,
                                           const int dispatched) -> bool {
    const auto closed = rpc_exchange(socket_path, close, dispatched);
    const auto close_reply =
        closed.has_value()
            ? privilege::decode_broker_route_response(*closed, privilege::BrokerOperation::close)
            : privilege::Result<privilege::BrokerRouteReply>{
                  std::unexpected{privilege::Error::unavailable}};
    pollfd launcher_exited{.fd = pidfd, .events = POLLIN, .revents = 0};
    const bool exited = ::poll(&launcher_exited, 1, 3000) == 1 &&
                        (static_cast<unsigned int>(launcher_exited.revents) &
                         static_cast<unsigned int>(POLLIN)) != 0U;
    if (!close_reply.has_value() || !exited) {
        std::cerr << "authority scoped relay close reply="
                  << (close_reply.has_value() ? -1 : static_cast<int>(close_reply.error()))
                  << " pidfd_exited=" << exited << '\n';
    }
    return close_reply.has_value() && exited;
}

[[nodiscard]] auto close_production_relay_on_eof(const char *const socket_path,
                                                 const privilege::Request &close,
                                                 ScopedRelaySession &relay, const int dispatched)
    -> bool {
    relay.input_write.reset();
    const auto *const close_request = std::get_if<privilege::CloseRequest>(&close.payload);
    pollfd launcher_exited{.fd = relay.launcher_pidfd.get(), .events = POLLIN, .revents = 0};
    const bool exited = ::poll(&launcher_exited, 1, 3000) == 1 &&
                        (static_cast<unsigned int>(launcher_exited.revents) &
                         static_cast<unsigned int>(POLLIN)) != 0U;
    const auto closed = rpc_exchange(socket_path, close, dispatched);
    const auto close_reply =
        closed.has_value()
            ? privilege::decode_broker_route_response(*closed, privilege::BrokerOperation::close)
            : privilege::Result<privilege::BrokerRouteReply>{
                  std::unexpected{privilege::Error::unavailable}};
    const auto *const closed_lease =
        close_reply.has_value() ? std::get_if<privilege::BrokerRouteLeaseInfo>(&*close_reply)
                                : nullptr;
    const bool close_valid = close.operation == privilege::BrokerOperation::close &&
                             close_request != nullptr && closed_lease != nullptr &&
                             closed_lease->route_id.value == close_request->route_id.value &&
                             closed_lease->remaining_lifetime == std::chrono::nanoseconds{};
    pollfd output_event{.fd = relay.output_read.get(), .events = POLLIN, .revents = 0};
    const bool output_ready =
        close_valid && ::poll(&output_event, 1, 3000) == 1 &&
        (static_cast<unsigned int>(output_event.revents) &
         (static_cast<unsigned int>(POLLIN) | static_cast<unsigned int>(POLLHUP))) != 0U;
    char unexpected_output{};
    const bool output_closed =
        output_ready && ::read(relay.output_read.get(), &unexpected_output, 1U) == 0;
    if (!exited || !close_valid || !output_closed) {
        std::cerr << "authority root relay eof exited=" << exited << " closed=" << close_valid
                  << " output_closed=" << output_closed << '\n';
    }
    return exited && output_closed && close_valid;
}

[[nodiscard]] auto release_scoped_relay_and_close(const char *const socket_path,
                                                  const privilege::Request &close,
                                                  const ScopedRelaySession &relay,
                                                  const int dispatched) -> bool {
    constexpr char release{'R'};
    const auto released = ::write(relay.input_write.get(), &release, 1U);
    const int release_errno = released == 1 ? 0 : errno;
    if (released != 1) {
        std::cerr << "authority scoped relay release stage=write count=" << released
                  << " errno=" << release_errno << '\n';
        return false;
    }
    pollfd output_ready{.fd = relay.output_read.get(), .events = POLLIN, .revents = 0};
    const int output_polled = ::poll(&output_ready, 1, 3000);
    const int output_poll_errno = output_polled < 0 ? errno : 0;
    if (output_polled != 1 || (static_cast<unsigned int>(output_ready.revents) &
                               static_cast<unsigned int>(POLLIN)) == 0U) {
        std::cerr << "authority scoped relay release stage=output_poll result=" << output_polled
                  << " revents=" << output_ready.revents << " errno=" << output_poll_errno << '\n';
        return false;
    }
    std::array<char, 160> relay_output{};
    const auto output_count =
        ::read(relay.output_read.get(), relay_output.data(), relay_output.size());
    const int output_read_errno = output_count < 0 ? errno : 0;
    if (output_count <= 0) {
        std::cerr << "authority scoped relay release stage=output_read count=" << output_count
                  << " errno=" << output_read_errno << '\n';
        return false;
    }
    const std::string_view output_text{relay_output.data(), static_cast<std::size_t>(output_count)};
    pollfd launcher_exited{.fd = relay.launcher_pidfd.get(), .events = POLLIN, .revents = 0};
    const int launcher_polled = ::poll(&launcher_exited, 1, 3000);
    const int launcher_poll_errno = launcher_polled < 0 ? errno : 0;
    const bool exited =
        launcher_polled == 1 && (static_cast<unsigned int>(launcher_exited.revents) &
                                 static_cast<unsigned int>(POLLIN)) != 0U;
    const auto closed = rpc_exchange(socket_path, close, dispatched);
    const auto close_reply =
        closed.has_value()
            ? privilege::decode_broker_route_response(*closed, privilege::BrokerOperation::close)
            : privilege::Result<privilege::BrokerRouteReply>{
                  std::unexpected{privilege::Error::unavailable}};
    const bool output_valid = output_text.starts_with("relay /omarchy-privilege/s-");
    const bool close_valid = close_reply.has_value();
    if (!output_valid || !exited || !close_valid) {
        std::cerr << "authority scoped relay release output=" << output_valid
                  << " pidfd_exited=" << exited << " pidfd_poll=" << launcher_polled
                  << " pidfd_revents=" << launcher_exited.revents
                  << " pidfd_errno=" << launcher_poll_errno << " close=" << close_valid
                  << " close_error=" << (close_valid ? -1 : static_cast<int>(close_reply.error()))
                  << '\n';
    }
    return output_valid && exited && close_valid;
}

[[nodiscard]] auto scoped_relay_client(const char *const socket_path, const privilege::Route &route,
                                       const ScopedRelayCompletion completion,
                                       const std::chrono::nanoseconds lifetime,
                                       const int dispatched) -> bool {
    const group *const wheel = ::getgrnam("wheel");
    if (wheel == nullptr) {
        std::cerr << "authority scoped relay client stage=wheel_lookup_failed\n" << std::flush;
        return false;
    }
    if (::setgid(wheel->gr_gid) != 0) {
        std::cerr << "authority scoped relay client stage=setgid_failed errno=" << errno << '\n'
                  << std::flush;
        return false;
    }
    if (::setuid(1000U) != 0) {
        std::cerr << "authority scoped relay client stage=setuid_failed errno=" << errno << '\n'
                  << std::flush;
        return false;
    }
    const privilege::Request open{
        .operation = privilege::BrokerOperation::open,
        .payload =
            privilege::OpenRequest{
                .route_id = route.id,
                .requested_lifetime = lifetime,
                .selected_key = route.selected_key,
            },
    };
    const privilege::Request close{
        .operation = privilege::BrokerOperation::close,
        .payload = privilege::CloseRequest{.route_id = route.id},
    };
    const auto opened = rpc_exchange(socket_path, open, dispatched);
    const int open_errno = errno;
    const auto open_reply =
        opened.has_value()
            ? privilege::decode_broker_route_response(*opened, privilege::BrokerOperation::open)
            : privilege::Result<privilege::BrokerRouteReply>{
                  std::unexpected{privilege::Error::unavailable}};
    const auto *const lease = open_reply.has_value()
                                  ? std::get_if<privilege::BrokerRouteLeaseInfo>(&*open_reply)
                                  : nullptr;
    if (lease == nullptr || lease->route_id.value != route.id.value) {
        log_scoped_relay_open_failure(opened, open_reply, open_errno);
        return false;
    }

    auto relay = launch_scoped_relay(socket_path, route, dispatched);
    if (!relay.has_value()) {
        return false;
    }
    if (completion == ScopedRelayCompletion::close_while_live) {
        return close_live_scoped_relay(socket_path, close, relay->launcher_pidfd.get(), dispatched);
    }
    if (completion == ScopedRelayCompletion::wait_for_expiry) {
        pollfd launcher_exited{.fd = relay->launcher_pidfd.get(), .events = POLLIN, .revents = 0};
        return ::poll(&launcher_exited, 1, 3000) == 1 &&
               (static_cast<unsigned int>(launcher_exited.revents) &
                static_cast<unsigned int>(POLLIN)) != 0U;
    }
    if (completion == ScopedRelayCompletion::production_eof) {
        return close_production_relay_on_eof(socket_path, close, *relay, dispatched);
    }
    return release_scoped_relay_and_close(socket_path, close, *relay, dispatched);
}

[[nodiscard]] auto rpc_fixture_directory(const char *const directory,
                                         const privilege::BrokerSocketEndpoint &endpoint,
                                         const char *const policy_path,
                                         const std::string_view tamper_assertion) -> bool {
    bool created = false;
    if (::mkdir(directory, 0700U) == 0) {
        created = true;
    } else if (errno != EEXIST) {
        return false;
    }
    if (created && (::chown(directory, 0, endpoint.group) != 0 || ::chmod(directory, 0750U) != 0)) {
        return false;
    }
    struct stat metadata{};
    if (::lstat(directory, &metadata) != 0 || !S_ISDIR(metadata.st_mode) || metadata.st_uid != 0 ||
        metadata.st_gid != endpoint.group || (metadata.st_mode & 0777U) != 0750U) {
        return false;
    }
    const bool symlink_planted = ::symlink(policy_path, endpoint.path.c_str()) == 0;
    const bool socket_symlink_refused =
        symlink_planted && !privilege::BrokerStatusServer::create(endpoint).has_value();
    if (symlink_planted) {
        (void)::unlink(endpoint.path.c_str());
    }
    const bool mode_changed = ::chmod(directory, 0770U) == 0;
    const bool writable_directory_refused =
        mode_changed && !privilege::BrokerStatusServer::create(endpoint).has_value();
    return ::chmod(directory, 0750U) == 0 &&
           check(socket_symlink_refused && writable_directory_refused, tamper_assertion);
}

[[nodiscard]] auto rpc_excluded_group_refused(const char *const socket_path) -> bool {
    const int excluded = ::fork();
    if (excluded == 0) {
        Descriptor const outsider{::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0)};
        sockaddr_un address{};
        address.sun_family = AF_UNIX;
        std::ranges::copy(std::string_view{socket_path}, address.sun_path);
        // INVARIANT: the fixed socket path fits the zero-initialized sockaddr_un.
        const auto *const socket_address = reinterpret_cast<const sockaddr *>(&address);
        const bool rejected = outsider.valid() && ::setgid(65534U) == 0 && ::setuid(1001U) == 0 &&
                              ::connect(outsider.get(), socket_address, sizeof(address)) != 0 &&
                              errno == EACCES;
        _exit(rejected ? 0 : 1);
    }
    int excluded_status{};
    return check(excluded > 0 && ::waitpid(excluded, &excluded_status, 0) == excluded &&
                     excluded_status == 0,
                 "broker_route_rpc_unauthorized_group_refused");
}

[[nodiscard]] auto rpc_takeover_fake_socket(const privilege::BrokerSocketEndpoint &endpoint)
    -> bool {
    struct stat metadata{};
    return ::lstat(endpoint.path.c_str(), &metadata) == 0 && S_ISSOCK(metadata.st_mode) &&
           metadata.st_uid == endpoint.owner && metadata.st_gid == endpoint.group &&
           (metadata.st_mode & 0777U) == endpoint.mode && ::unlink(endpoint.path.c_str()) == 0;
}

class FixedBrokerAvailability final {
  public:
    explicit FixedBrokerAvailability(Descriptor listener) noexcept
        : listener_{std::move(listener)} {}
    FixedBrokerAvailability(const FixedBrokerAvailability &) = delete;
    auto operator=(const FixedBrokerAvailability &) -> FixedBrokerAvailability & = delete;
    FixedBrokerAvailability(FixedBrokerAvailability &&) = delete;
    auto operator=(FixedBrokerAvailability &&) -> FixedBrokerAvailability & = delete;
    ~FixedBrokerAvailability() {
        listener_.reset();
        (void)::unlink("/run/omarchy-privilege-broker/broker.sock");
        (void)::rmdir("/run/omarchy-privilege-broker");
    }

  private:
    Descriptor listener_;
};

[[nodiscard]] auto fixed_broker_availability_socket() -> std::unique_ptr<FixedBrokerAvailability> {
    constexpr char directory[]{"/run/omarchy-privilege-broker"};
    constexpr char path[]{"/run/omarchy-privilege-broker/broker.sock"};
    const group *const wheel = ::getgrnam("wheel");
    if (wheel == nullptr) {
        return {};
    }
    const privilege::BrokerSocketEndpoint endpoint{
        .path = path,
        .owner = 0,
        .group = wheel->gr_gid,
        .mode = 0660U,
    };
    struct stat existing_socket{};
    const int lookup_socket = ::lstat(endpoint.path.c_str(), &existing_socket);
    if ((lookup_socket == 0 && !rpc_takeover_fake_socket(endpoint)) ||
        (lookup_socket != 0 && errno != ENOENT)) {
        return {};
    }
    const bool created = ::mkdir(directory, 0700U) == 0;
    if ((!created && errno != EEXIST) ||
        (created && (::chown(directory, endpoint.owner, endpoint.group) != 0 ||
                     ::chmod(directory, 0750U) != 0))) {
        return {};
    }
    struct stat directory_metadata{};
    if (::lstat(directory, &directory_metadata) != 0 || !S_ISDIR(directory_metadata.st_mode) ||
        directory_metadata.st_uid != endpoint.owner ||
        directory_metadata.st_gid != endpoint.group ||
        (directory_metadata.st_mode & 0777U) != 0750U) {
        return {};
    }
    Descriptor listener{::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0)};
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    std::ranges::copy(std::string_view{path}, address.sun_path);
    // INVARIANT: path fits the zero-initialized sockaddr_un.
    const auto *const socket_address = reinterpret_cast<const sockaddr *>(&address);
    if (!listener.valid() || ::bind(listener.get(), socket_address, sizeof(address)) != 0 ||
        ::chown(path, endpoint.owner, endpoint.group) != 0 || ::chmod(path, endpoint.mode) != 0 ||
        ::listen(listener.get(), 16) != 0) {
        (void)::unlink(path);
        if (created) {
            (void)::rmdir(directory);
        }
        return {};
    }
    return std::make_unique<FixedBrokerAvailability>(std::move(listener));
}

[[nodiscard]] auto maintenance_mode_ready() -> bool {
    constexpr char mode_path[]{"/var/lib/omarchy-privilege/mode"};
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{10};
    while (std::chrono::steady_clock::now() < deadline) {
        struct stat metadata{};
        std::ifstream mode{mode_path};
        std::string value;
        if (::lstat(mode_path, &metadata) == 0 && S_ISREG(metadata.st_mode) &&
            metadata.st_uid == 0 && (metadata.st_mode & 0777U) == 0600U &&
            std::getline(mode, value) && value == "maintenance") {
            return true;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds{10});
    }
    return false;
}

[[nodiscard]] auto serve_next_rpc(privilege::BrokerStatusServer &server) -> bool {
    if (server.has_client()) {
        const auto previous = server.serve_request();
        if (previous.has_value() || server.has_client()) {
            return false;
        }
    }
    for (unsigned int attempt{}; attempt < 1000U; ++attempt) {
        const auto accepted = server.accept_client_for(std::chrono::milliseconds{10});
        if (!accepted.has_value()) {
            continue;
        }
        const auto handled = server.serve_request();
        if (handled.has_value()) {
            return true;
        }
        if (server.has_client()) {
            return false;
        }
    }
    std::cerr << "authority rpc stage=accept_timeout\n";
    return false;
}

[[nodiscard]] auto serve_requester_proof_rpc(privilege::BrokerStatusServer &server) -> bool {
    return server.has_client() ? server.serve_request().has_value() : serve_next_rpc(server);
}

struct ChildExit final {
    bool reaped{};
    bool succeeded{};
};

[[nodiscard]] auto wait_for_child_exit(const int child,
                                       const std::chrono::steady_clock::duration timeout)
    -> ChildExit {
    if (child <= 0) {
        return {};
    }
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    while (std::chrono::steady_clock::now() < deadline) {
        int status{};
        const auto reaped = ::waitpid(child, &status, WNOHANG);
        if (reaped == child) {
            return {.reaped = true, .succeeded = status == 0};
        }
        if (reaped < 0 && errno != EINTR) {
            return {};
        }
        std::this_thread::sleep_for(std::chrono::milliseconds{10});
    }
    return {};
}

auto terminate_unreaped_child(const int child, const std::string_view label) -> void {
    if (child <= 0) {
        return;
    }
    std::cerr << label << " did not exit; terminating fixture child\n" << std::flush;
    constexpr int linux_sigkill{9};
    (void)::syscall(SYS_kill, child, linux_sigkill);
    while (::waitpid(child, nullptr, 0) < 0 && errno == EINTR) {
    }
}

struct ScopedRelayRun final {
    bool opened{};
    bool launched{};
    bool completed{};
    bool child_succeeded{};
};

[[nodiscard]] auto serve_scoped_relay_dispatch(privilege::BrokerStatusServer &server,
                                               const int dispatched) -> bool {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{5};
    while (std::chrono::steady_clock::now() < deadline) {
        pollfd ready{.fd = dispatched, .events = POLLIN, .revents = 0};
        const int polled = ::poll(&ready, 1U, 100);
        if (polled < 0 && errno != EINTR) {
            std::cerr << "authority scoped relay dispatch stage=poll_error errno=" << errno << '\n';
            return false;
        }
        if (polled == 0) {
            continue;
        }
        if ((static_cast<unsigned int>(ready.revents) & static_cast<unsigned int>(POLLIN)) == 0U) {
            std::cerr << "authority scoped relay dispatch stage=non_input result=" << polled
                      << " revents=" << ready.revents << '\n';
            return false;
        }
        char marker{};
        const auto read_count = ::read(dispatched, &marker, 1U);
        const int read_errno = read_count == 1 ? 0 : errno;
        if (read_count != 1 || marker != 'S') {
            std::cerr << "authority scoped relay dispatch stage=marker count=" << read_count
                      << " marker=" << static_cast<int>(marker) << " errno=" << read_errno << '\n';
            return false;
        }
        const bool served = serve_next_rpc(server);
        if (!served) {
            std::cerr << "authority scoped relay dispatch stage=serve_request\n";
        }
        return served;
    }
    std::cerr << "authority scoped relay dispatch stage=timeout\n";
    return false;
}

[[nodiscard]] auto serve_target_admission_relay_request(privilege::BrokerStatusServer &server)
    -> bool {
    constexpr unsigned int maximum_accepted_clients{64U};
    constexpr auto peer_probe_lifetime = std::chrono::milliseconds{100};
    constexpr auto peer_probe_interval = std::chrono::milliseconds{1};
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{5};
    unsigned int accepted_count{};
    unsigned int clean_disconnect_count{};

    const auto wait_for_peer =
        [&](const std::chrono::steady_clock::time_point peer_deadline) -> std::optional<bool> {
        while (std::chrono::steady_clock::now() < peer_deadline) {
            const auto discarded = server.discard_clean_disconnect();
            if (!discarded.has_value()) {
                std::cerr << "authority target admission "
                             "dispatch=clean_disconnect_error accepted="
                          << accepted_count << " error=" << std::to_underlying(discarded.error())
                          << '\n';
                return std::nullopt;
            }
            if (discarded->has_value()) {
                return *discarded;
            }
            std::this_thread::sleep_for(peer_probe_interval);
        }
        std::cerr << "authority target admission dispatch=pending_peer_timeout accepted="
                  << accepted_count << " clean_disconnects=" << clean_disconnect_count << '\n';
        return std::nullopt;
    };

    const auto serve_packet = [&] -> bool {
        const auto handled = server.serve_request();
        if (handled.has_value()) {
            return true;
        }
        std::cerr << "authority target admission dispatch=non_clean_client_error "
                     "accepted="
                  << accepted_count << " clean_disconnects=" << clean_disconnect_count
                  << " error=" << std::to_underlying(handled.error())
                  << " still_open=" << server.has_client() << '\n';
        return false;
    };

    if (server.has_client()) {
        const auto existing_deadline =
            std::min(deadline, std::chrono::steady_clock::now() + peer_probe_lifetime);
        const auto existing = wait_for_peer(existing_deadline);
        if (!existing.has_value()) {
            return false;
        }
        if (*existing) {
            ++clean_disconnect_count;
        } else {
            return serve_packet();
        }
    }

    while (accepted_count < maximum_accepted_clients &&
           std::chrono::steady_clock::now() < deadline) {
        const auto accepted = server.accept_client_for(std::chrono::milliseconds{10});
        if (!accepted.has_value()) {
            continue;
        }
        ++accepted_count;

        const auto peer_deadline =
            std::min(deadline, std::chrono::steady_clock::now() + peer_probe_lifetime);
        const auto disconnected = wait_for_peer(peer_deadline);
        if (!disconnected.has_value()) {
            return false;
        }
        if (*disconnected) {
            ++clean_disconnect_count;
            continue;
        }
        return serve_packet();
    }
    std::cerr << "authority target admission dispatch=accept_limit accepted=" << accepted_count
              << " clean_disconnects=" << clean_disconnect_count
              << " maximum=" << maximum_accepted_clients << '\n';
    return false;
}

[[nodiscard]] auto serve_target_admission_relay_dispatch(privilege::BrokerStatusServer &server,
                                                         const int dispatched) -> bool {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{5};
    while (std::chrono::steady_clock::now() < deadline) {
        pollfd ready{.fd = dispatched, .events = POLLIN, .revents = 0};
        const int polled = ::poll(&ready, 1U, 100);
        if (polled < 0 && errno != EINTR) {
            return false;
        }
        if (polled == 0) {
            continue;
        }
        if ((static_cast<unsigned int>(ready.revents) & static_cast<unsigned int>(POLLIN)) == 0U) {
            return false;
        }
        char marker{};
        return ::read(dispatched, &marker, 1U) == 1 && marker == 'S' &&
               serve_target_admission_relay_request(server);
    }
    std::cerr << "authority target admission dispatch=marker_timeout\n";
    return false;
}

[[nodiscard]] auto
run_scoped_relay_case(privilege::BrokerStatusServer &server, const char *const socket_path,
                      const privilege::Route &route, const ScopedRelayCompletion completion,
                      const std::chrono::nanoseconds lifetime, const std::string_view label)
    -> ScopedRelayRun {
    std::array<int, 2> dispatched{-1, -1};
    if (::pipe2(dispatched.data(), O_CLOEXEC) != 0) {
        return {};
    }
    Descriptor dispatch_read{dispatched[0]};
    Descriptor dispatch_write{dispatched[1]};
    const int child = ::fork();
    if (child == 0) {
        dispatch_read.reset();
        _exit(scoped_relay_client(socket_path, route, completion, lifetime, dispatch_write.get())
                  ? 0
                  : 1);
    }
    dispatch_write.reset();
    const bool opened = child > 0 && serve_scoped_relay_dispatch(server, dispatch_read.get());
    const bool launched = opened && serve_scoped_relay_dispatch(server, dispatch_read.get());
    bool completed{};
    if (completion == ScopedRelayCompletion::wait_for_expiry) {
        std::this_thread::sleep_for(std::chrono::milliseconds{200});
        completed = launched && server.tick().has_value();
    } else {
        completed = launched && serve_scoped_relay_dispatch(server, dispatch_read.get());
    }
    const auto child_wait = completed ? std::chrono::seconds{4} : std::chrono::milliseconds{100};
    const ChildExit exit = wait_for_child_exit(child, child_wait);
    if (!exit.reaped) {
        terminate_unreaped_child(child, label);
    }
    if (!opened || !launched || !completed || !exit.succeeded) {
        std::cerr << label << " opened=" << opened << " launched=" << launched
                  << " completed=" << completed << " reaped=" << exit.reaped
                  << " child_succeeded=" << exit.succeeded << '\n';
    }
    return {
        .opened = opened,
        .launched = launched,
        .completed = completed,
        .child_succeeded = exit.succeeded,
    };
}

[[nodiscard]] auto process_start_identity(const privilege::ProcessId pid)
    -> std::optional<privilege::ProcessStartIdentity> {
    if (pid <= 0) {
        return std::nullopt;
    }
    std::ifstream input{"/proc/" + std::to_string(pid) + "/stat"};
    std::string stat_line;
    if (!std::getline(input, stat_line) || stat_line.size() > 16'384U) {
        return std::nullopt;
    }
    const auto executable_end = stat_line.rfind(')');
    if (executable_end == std::string::npos || executable_end + 2U >= stat_line.size()) {
        return std::nullopt;
    }
    std::string_view fields{stat_line};
    fields.remove_prefix(executable_end + 2U);
    for (unsigned int field{3U}; field < 22U; ++field) {
        const auto separator = fields.find(' ');
        if (separator == std::string_view::npos) {
            return std::nullopt;
        }
        fields.remove_prefix(separator + 1U);
    }
    const auto separator = fields.find(' ');
    const std::string_view start_text = fields.substr(0U, separator);
    privilege::ProcessStartIdentity start{};
    const auto [end, error] =
        std::from_chars(start_text.data(), start_text.data() + start_text.size(), start);
    if (error != std::errc{} || end != start_text.data() + start_text.size() || start == 0U) {
        return std::nullopt;
    }
    return start;
}

[[nodiscard]] auto scoped_relay_process(const privilege::RequestId &scope_id)
    -> std::optional<privilege::ProcessIdentity> {
    const std::filesystem::path processes =
        "/sys/fs/cgroup/omarchy-privilege/s-" + hex(scope_id) + "/cgroup.procs";
    std::ifstream input{processes};
    std::string process_text;
    if (!std::getline(input, process_text) || process_text.empty()) {
        return std::nullopt;
    }
    privilege::ProcessId pid{};
    const auto [end, error] =
        std::from_chars(process_text.data(), process_text.data() + process_text.size(), pid);
    if (error != std::errc{} || end != process_text.data() + process_text.size() || pid <= 0) {
        return std::nullopt;
    }
    struct stat metadata{};
    if (::stat(("/proc/" + std::to_string(pid)).c_str(), &metadata) != 0 ||
        metadata.st_uid != 1000U) {
        return std::nullopt;
    }
    const auto start = process_start_identity(pid);
    return start.has_value() ? std::optional<privilege::ProcessIdentity>{{
                                   .uid = 1000U,
                                   .pid = pid,
                                   .start_identity = *start,
                               }}
                             : std::nullopt;
}

[[nodiscard]] auto random_nonce() -> std::optional<privilege::Nonce> {
    privilege::Nonce nonce;
    const auto count = ::getrandom(nonce.value.data(), nonce.value.size(), 0U);
    return std::cmp_equal(count, nonce.value.size()) ? std::optional<privilege::Nonce>{nonce}
                                                     : std::nullopt;
}

[[nodiscard]] auto scoped_relay_exited(const Descriptor &launcher_pidfd) -> bool {
    pollfd event{.fd = launcher_pidfd.get(), .events = POLLIN, .revents = 0};
    return ::poll(&event, 1U, 0) == 1 &&
           (static_cast<unsigned int>(event.revents) & static_cast<unsigned int>(POLLIN)) != 0U;
}

[[nodiscard]] auto scoped_relay_pidfd(const privilege::ProcessId pid) -> Descriptor {
    if (pid <= 0) {
        return Descriptor{};
    }
    const auto descriptor = ::syscall(SYS_pidfd_open, pid, 0U);
    return descriptor >= 0 && descriptor <= INT_MAX ? Descriptor{static_cast<int>(descriptor)}
                                                    : Descriptor{};
}

struct LiveScopedRelay final {
    privilege::ProcessIdentity process;
    Descriptor pidfd;
};

[[nodiscard]] auto live_scoped_relay(const privilege::RequestId &scope_id)
    -> std::optional<LiveScopedRelay> {
    const auto process = scoped_relay_process(scope_id);
    if (!process.has_value()) {
        return std::nullopt;
    }
    Descriptor pidfd = scoped_relay_pidfd(process->pid);
    if (!pidfd.valid()) {
        return std::nullopt;
    }
    return LiveScopedRelay{.process = *process, .pidfd = std::move(pidfd)};
}

[[nodiscard]] auto target_admission_probe_relay_client(const char *const socket_path,
                                                       const privilege::Route &route,
                                                       const std::chrono::nanoseconds lifetime,
                                                       const int command, const int response,
                                                       const int dispatched) -> bool {
    const group *const wheel = ::getgrnam("wheel");
    if (wheel == nullptr || ::setgid(wheel->gr_gid) != 0 || ::setuid(1000U) != 0) {
        return false;
    }
    const privilege::Request open{
        .operation = privilege::BrokerOperation::open,
        .payload =
            privilege::OpenRequest{
                .route_id = route.id,
                .requested_lifetime = lifetime,
                .selected_key = route.selected_key,
            },
    };
    const privilege::Request close{
        .operation = privilege::BrokerOperation::close,
        .payload = privilege::CloseRequest{.route_id = route.id},
    };
    const auto opened = rpc_exchange(socket_path, open, dispatched);
    const auto open_reply =
        opened.has_value()
            ? privilege::decode_broker_route_response(*opened, privilege::BrokerOperation::open)
            : privilege::Result<privilege::BrokerRouteReply>{
                  std::unexpected{privilege::Error::unavailable}};
    const auto *const lease = open_reply.has_value()
                                  ? std::get_if<privilege::BrokerRouteLeaseInfo>(&*open_reply)
                                  : nullptr;
    if (lease == nullptr || lease->route_id.value != route.id.value) {
        return false;
    }
    auto relay = launch_scoped_relay(socket_path, route, dispatched);
    if (!relay.has_value() ||
        !write_bytes(response, std::span<const std::byte>{relay->scope_id.value})) {
        return false;
    }
    bool exchanged = true;
    while (true) {
        const auto request = read_relay_frame(command);
        if (!request.has_value()) {
            break;
        }
        constexpr char sent{'S'};
        if (!write_relay_frame(relay->input_write.get(), *request) ||
            ::write(dispatched, &sent, 1U) != 1) {
            std::cerr << "authority target admission relay write=failed\n";
            exchanged = false;
            break;
        }
        const auto relay_response = read_relay_frame(relay->output_read.get());
        if (!relay_response.has_value() || !write_relay_frame(response, *relay_response)) {
            std::cerr << "authority target admission relay response="
                      << (relay_response.has_value() ? "forward_failed" : "missing")
                      << " launcher_exited=" << scoped_relay_exited(relay->launcher_pidfd) << '\n';
            exchanged = false;
            break;
        }
    }
    return exchanged && close_production_relay_on_eof(socket_path, close, *relay, dispatched);
}

class TargetAdmissionProbePump final {
  public:
    TargetAdmissionProbePump(Descriptor command_write, Descriptor response_read,
                             Descriptor dispatch_read, const int child,
                             privilege::RequestId scope_id) noexcept
        : command_write_{std::move(command_write)}, response_read_{std::move(response_read)},
          dispatch_read_{std::move(dispatch_read)}, child_{child}, scope_id_{scope_id} {}

    TargetAdmissionProbePump(const TargetAdmissionProbePump &) = delete;
    auto operator=(const TargetAdmissionProbePump &) -> TargetAdmissionProbePump & = delete;
    TargetAdmissionProbePump(TargetAdmissionProbePump &&) noexcept = default;
    auto operator=(TargetAdmissionProbePump &&) noexcept -> TargetAdmissionProbePump & = default;
    ~TargetAdmissionProbePump() = default;

    [[nodiscard]] static auto start(privilege::BrokerStatusServer &server, const char *socket_path,
                                    const privilege::Route &route)
        -> std::optional<TargetAdmissionProbePump>;
    [[nodiscard]] auto exchange(privilege::BrokerStatusServer &server, privilege::ByteView request)
        -> std::optional<privilege::Bytes>;
    [[nodiscard]] auto finish(privilege::BrokerStatusServer &server) -> bool;
    [[nodiscard]] auto scope_id() const noexcept -> const privilege::RequestId & {
        return scope_id_;
    }

  private:
    Descriptor command_write_;
    Descriptor response_read_;
    Descriptor dispatch_read_;
    int child_{};
    privilege::RequestId scope_id_;
};

auto TargetAdmissionProbePump::start(privilege::BrokerStatusServer &server, const char *socket_path,
                                     const privilege::Route &route)
    -> std::optional<TargetAdmissionProbePump> {
    std::array<int, 2> command{-1, -1};
    std::array<int, 2> response{-1, -1};
    std::array<int, 2> dispatched{-1, -1};
    if (::pipe2(command.data(), O_CLOEXEC) != 0 || ::pipe2(response.data(), O_CLOEXEC) != 0 ||
        ::pipe2(dispatched.data(), O_CLOEXEC) != 0) {
        close_descriptors(command);
        close_descriptors(response);
        close_descriptors(dispatched);
        return std::nullopt;
    }
    Descriptor command_read{command[0]};
    Descriptor command_write{command[1]};
    Descriptor response_read{response[0]};
    Descriptor response_write{response[1]};
    Descriptor dispatch_read{dispatched[0]};
    Descriptor dispatch_write{dispatched[1]};
    const int child = ::fork();
    if (child == 0) {
        command_write.reset();
        response_read.reset();
        dispatch_read.reset();
        _exit(target_admission_probe_relay_client(socket_path, route, std::chrono::seconds{30},
                                                  command_read.get(), response_write.get(),
                                                  dispatch_write.get())
                  ? 0
                  : 1);
    }
    command_read.reset();
    response_write.reset();
    dispatch_write.reset();
    if (child <= 0 || !serve_scoped_relay_dispatch(server, dispatch_read.get()) ||
        !serve_scoped_relay_dispatch(server, dispatch_read.get())) {
        if (child > 0) {
            terminate_unreaped_child(child, "authority target admission probe startup");
        }
        return std::nullopt;
    }
    privilege::RequestId scope_id;
    if (!read_exact(response_read.get(), scope_id.value.data(), scope_id.value.size())) {
        command_write.reset();
        (void)serve_scoped_relay_dispatch(server, dispatch_read.get());
        terminate_unreaped_child(child, "authority target admission probe scope");
        return std::nullopt;
    }
    return TargetAdmissionProbePump{std::move(command_write), std::move(response_read),
                                    std::move(dispatch_read), child, scope_id};
}

auto TargetAdmissionProbePump::exchange(privilege::BrokerStatusServer &server,
                                        const privilege::ByteView request)
    -> std::optional<privilege::Bytes> {
    const privilege::TargetExchangePacketMetadata metadata{};
    const auto decoded = privilege::decode_target_exchange_wire_request(request, metadata);
    const bool prepare = decoded.has_value() &&
                         std::holds_alternative<privilege::TargetPrepareWireRequest>(*decoded);
    if (!write_relay_frame(command_write_.get(), request) ||
        !serve_target_admission_relay_dispatch(server, dispatch_read_.get()) ||
        (prepare && !serve_target_admission_relay_request(server))) {
        return std::nullopt;
    }
    return read_relay_frame(response_read_.get());
}

auto TargetAdmissionProbePump::finish(privilege::BrokerStatusServer &server) -> bool {
    command_write_.reset();
    const bool closed = serve_scoped_relay_dispatch(server, dispatch_read_.get());
    const ChildExit exit = wait_for_child_exit(child_, std::chrono::seconds{4});
    if (!exit.reaped) {
        terminate_unreaped_child(child_, "authority target admission probe relay client");
    }
    child_ = -1;
    return closed && exit.succeeded;
}

[[nodiscard]] auto finish_target_admission_probe_failure(TargetAdmissionProbePump &pump,
                                                         privilege::BrokerStatusServer &server,
                                                         const std::string_view stage) -> bool {
    std::cerr << "authority target admission stage=" << stage << '\n';
    (void)pump.finish(server);
    return false;
}

void log_target_admission_probe_finish(const bool verified, const bool finished) {
    if (!verified || !finished) {
        std::cerr << "authority target admission stage=finish verified=" << verified
                  << " finished=" << finished << '\n';
    }
}

[[nodiscard]] auto target_admission_probe_preflight(TargetAdmissionProbePump &pump,
                                                    privilege::BrokerStatusServer &server,
                                                    const privilege::Route &route,
                                                    const privilege::Invocation &invocation)
    -> std::optional<privilege::OriginRelayPreflightSuccess> {
    const auto digest = privilege::invocation_digest(invocation);
    if (!digest.has_value()) {
        return std::nullopt;
    }
    const privilege::BrokerPacketMetadata metadata{};
    const auto activate_request = privilege::encode_origin_relay_request(
        privilege::OriginRelayRequest{privilege::OriginRelayActivateRequest{.route_id = route.id}});
    if (!activate_request.has_value()) {
        return std::nullopt;
    }
    const auto activate_response = pump.exchange(server, *activate_request);
    if (!activate_response.has_value()) {
        return std::nullopt;
    }
    const auto activated = privilege::decode_origin_relay_response(*activate_response, metadata);
    if (!activated.has_value()) {
        return std::nullopt;
    }
    const auto *const activation = std::get_if<privilege::OriginRelayActivateSuccess>(&*activated);
    if (activation == nullptr || activation->route_id.value != route.id.value) {
        return std::nullopt;
    }
    const privilege::RequestId request_id = random_id();
    const auto preflight_request = privilege::encode_origin_relay_request(
        privilege::OriginRelayRequest{privilege::OriginRelayPreflightRequest{
            .request_id = request_id,
            .invocation_digest = *digest,
        }});
    if (!preflight_request.has_value()) {
        return std::nullopt;
    }
    const auto preflight_response = pump.exchange(server, *preflight_request);
    if (!preflight_response.has_value()) {
        return std::nullopt;
    }
    const auto preflight_reply =
        privilege::decode_origin_relay_response(*preflight_response, metadata);
    if (!preflight_reply.has_value()) {
        return std::nullopt;
    }
    const auto *const preflight =
        std::get_if<privilege::OriginRelayPreflightSuccess>(&*preflight_reply);
    if (preflight == nullptr || preflight->request_id.value != request_id.value ||
        preflight->route_id.value != route.id.value) {
        return std::nullopt;
    }
    return *preflight;
}

[[nodiscard]] auto target_admission_preflight_ready(TargetAdmissionProbePump &pump,
                                                    privilege::BrokerStatusServer &server,
                                                    const privilege::Route &route,
                                                    const privilege::Invocation &invocation,
                                                    const Descriptor &relay_pidfd)
    -> std::optional<privilege::OriginRelayPreflightSuccess> {
    auto preflight = target_admission_probe_preflight(pump, server, route, invocation);
    if (!preflight.has_value()) {
        std::cerr << "authority target admission stage=preflight\n";
        return std::nullopt;
    }
    if (scoped_relay_exited(relay_pidfd)) {
        std::cerr << "authority target admission stage=relay_post_preflight_dead\n";
        return std::nullopt;
    }
    return preflight;
}

struct LiveTargetPreparation final {
    TargetAdmissionProbePump pump;
    LiveScopedRelay relay;
    privilege::OriginRelayPreflightSuccess preflight;
    privilege::SignedChallengeV2 signed_challenge;
    const privilege::RouteEnrollment *enrollment{};
};

[[nodiscard]] auto
prepare_live_target_admission(privilege::BrokerStatusServer &server, const char *const socket_path,
                              const privilege::RootPolicy &policy, const privilege::Route &route)
    -> std::optional<LiveTargetPreparation> {
    auto pump = TargetAdmissionProbePump::start(server, socket_path, route);
    if (!pump.has_value()) {
        std::cerr << "authority target admission stage=pump_start\n";
        return std::nullopt;
    }
    const auto fail =
        [&pump, &server](const std::string_view stage) -> std::optional<LiveTargetPreparation> {
        (void)finish_target_admission_probe_failure(*pump, server, stage);
        return std::nullopt;
    };
    auto relay = live_scoped_relay(pump->scope_id());
    const auto requester_identity = admission_broker_identity();
    const auto invocation = invocation_for(random_id());
    if (!relay.has_value() || !requester_identity.has_value() || !invocation.has_value()) {
        return fail("preflight_inputs");
    }
    const auto preflight =
        target_admission_preflight_ready(*pump, server, route, *invocation, relay->pidfd);
    if (!preflight.has_value()) {
        return fail("preflight_sequence");
    }
    const auto attestation = privilege::sign_origin_attestation(
        policy, {
                    .attestation =
                        {
                            .route_id = preflight->route_id,
                            .request_id = preflight->request_id,
                            .target_nonce = preflight->target_nonce,
                            .requester_caller = relay->process,
                            .invocation_digest = preflight->invocation_digest,
                            .requester_broker = *requester_identity,
                            .signature = {},
                        },
                    .private_key = broker_private_key_path,
                });
    if (!attestation.has_value()) {
        return fail("origin_attestation");
    }
    const auto origin_record = privilege::encode_origin_attestation_record(*attestation);
    if (!origin_record.has_value()) {
        return fail("origin_record");
    }
    const auto prepare_request = privilege::encode_target_exchange_wire_request(
        privilege::TargetExchangeWireRequest{privilege::TargetPrepareWireRequest{
            .invocation = *invocation,
            .attestation = *attestation,
            .origin_record = *origin_record,
            .origin_signature = attestation->signature,
        }});
    if (!prepare_request.has_value()) {
        return fail("prepare_encode");
    }
    const auto prepare_response = pump->exchange(server, *prepare_request);
    if (!prepare_response.has_value()) {
        return fail("prepare_exchange");
    }
    const privilege::TargetExchangePacketMetadata metadata{};
    const auto prepared = privilege::decode_target_exchange_wire_response(
        *prepare_response, metadata, privilege::TargetExchangeOperation::prepare);
    const auto *const challenge = prepared.has_value()
                                      ? std::get_if<privilege::TargetPrepareWireSuccess>(&*prepared)
                                      : nullptr;
    if (challenge == nullptr ||
        challenge->challenge.challenge.request_id.value != preflight->request_id.value ||
        challenge->challenge.challenge.route_id.value != route.id.value) {
        return fail("prepare_decode");
    }
    const privilege::RouteEnrollment *const enrollment = policy.find_route(route.id);
    const auto verified_challenge =
        enrollment != nullptr &&
                challenge->challenge.signer.pinned_key == enrollment->target_broker.pinned_key
            ? privilege::verify_target_challenge_record_root_owned(enrollment->target_broker,
                                                                   challenge->challenge.frame,
                                                                   challenge->challenge.signature)
            : privilege::Result<void>{std::unexpected{privilege::Error::denied}};
    if (!verified_challenge.has_value()) {
        return fail("prepare_signature");
    }
    return LiveTargetPreparation{
        .pump = std::move(*pump),
        .relay = std::move(*relay),
        .preflight = *preflight,
        .signed_challenge = challenge->challenge,
        .enrollment = enrollment,
    };
}

[[nodiscard]] auto
retire_target_admission_probe(TargetAdmissionProbePump &pump, privilege::BrokerStatusServer &server,
                              const privilege::TargetExchangePacketMetadata &metadata,
                              const privilege::RouteEnrollment &enrollment,
                              const privilege::SignedChallengeV2 &prepared,
                              const privilege::StatusHelperCrypto &crypto) -> bool {
    const auto digest = privilege::onward_challenge_digest(prepared.challenge);
    if (!digest.has_value()) {
        return false;
    }
    const auto cancel_request = privilege::encode_target_exchange_wire_request(
        privilege::TargetExchangeWireRequest{privilege::TargetCancelWireRequest{
            .request_id = prepared.challenge.request_id,
        }});
    if (!cancel_request.has_value()) {
        return false;
    }
    const auto cancel_response = pump.exchange(server, *cancel_request);
    if (!cancel_response.has_value()) {
        return false;
    }
    const auto decoded = privilege::decode_target_exchange_wire_response(
        *cancel_response, metadata, privilege::TargetExchangeOperation::cancel);
    const auto *const cancelled =
        decoded.has_value() ? std::get_if<privilege::TargetCancelWireSuccess>(&*decoded) : nullptr;
    return cancelled != nullptr &&
           cancelled->result.state.operation == privilege::TargetExchangeOperation::cancel &&
           cancelled->result.state.outcome.request_id.value ==
               prepared.challenge.request_id.value &&
           cancelled->result.state.outcome.route_id.value == prepared.challenge.route_id.value &&
           cancelled->result.state.outcome.target_nonce.value ==
               prepared.challenge.target_nonce.value &&
           cancelled->result.state.outcome.challenge_digest.value == digest->value &&
           std::holds_alternative<privilege::NotStarted>(cancelled->result.state.outcome.outcome) &&
           crypto.verify_target_result(cancelled->result, enrollment.target_broker).has_value();
}

[[nodiscard]] auto cancel_and_retire_target_admission_probe(
    TargetAdmissionProbePump &pump, privilege::BrokerStatusServer &server,
    const privilege::TargetExchangePacketMetadata &metadata,
    const privilege::RouteEnrollment &enrollment, const privilege::SignedChallengeV2 &prepared,
    const privilege::StatusHelperCrypto &crypto) -> bool {
    if (!retire_target_admission_probe(pump, server, metadata, enrollment, prepared, crypto)) {
        std::cerr << "authority target admission stage=cancel\n";
        (void)pump.finish(server);
        return false;
    }
    if (!pump.finish(server)) {
        std::cerr << "authority target admission stage=relay_close\n";
        return false;
    }
    const bool retired = server.tick().has_value();
    if (!retired) {
        std::cerr << "authority target admission stage=retire\n";
    }
    return retired;
}

[[nodiscard]] auto target_admission_probe_response(
    const privilege::Result<privilege::TargetExchangeWireResponse> &probed,
    const privilege::RequestId &request_id, const privilege::RouteId &route_id,
    const privilege::Nonce &seat_nonce) -> const privilege::SignedTargetAdmissionProbe * {
    const auto *const proof =
        probed.has_value() ? std::get_if<privilege::TargetAdmissionProbeWireSuccess>(&*probed)
                           : nullptr;
    if (proof != nullptr && proof->proof.probe.request_id.value == request_id.value &&
        proof->proof.probe.route_id.value == route_id.value &&
        proof->proof.probe.seat_nonce.value == seat_nonce.value &&
        !proof->proof.signature.empty()) {
        return &proof->proof;
    }
    const auto *const refusal =
        probed.has_value() ? std::get_if<privilege::TargetExchangeWireRefusal>(&*probed) : nullptr;
    const int error = refusal != nullptr
                          ? std::to_underlying(refusal->error)
                          : (probed.has_value() ? -1 : std::to_underlying(probed.error()));
    std::cerr << "authority target admission probe result decoded=" << probed.has_value()
              << " refused=" << (refusal != nullptr) << " error=" << error << '\n';
    return nullptr;
}

[[nodiscard]] auto target_admission_probe_live_scoped(privilege::BrokerStatusServer &server,
                                                      const char *const socket_path,
                                                      const privilege::RootPolicy &policy,
                                                      const privilege::Route &route) -> bool {
    auto pump = TargetAdmissionProbePump::start(server, socket_path, route);
    if (!pump.has_value()) {
        std::cerr << "authority target admission stage=pump_start\n";
        return false;
    }
    auto relay = live_scoped_relay(pump->scope_id());
    const auto requester_identity = admission_broker_identity();
    const auto invocation = invocation_for(random_id());
    if (!relay.has_value() || !requester_identity.has_value() || !invocation.has_value()) {
        return finish_target_admission_probe_failure(*pump, server, "preflight_inputs");
    }
    const privilege::TargetExchangePacketMetadata target_metadata{};
    const auto preflight =
        target_admission_preflight_ready(*pump, server, route, *invocation, relay->pidfd);
    if (!preflight.has_value()) {
        return finish_target_admission_probe_failure(*pump, server, "preflight_sequence");
    }
    // This root-lab signer represents the remote requester broker response. The
    // target still checks the enrolled requester signature and the live scoped
    // relay's kernel identity.
    const auto attestation = privilege::sign_origin_attestation(
        policy, {
                    .attestation =
                        {
                            .route_id = preflight->route_id,
                            .request_id = preflight->request_id,
                            .target_nonce = preflight->target_nonce,
                            .requester_caller = relay->process,
                            .invocation_digest = preflight->invocation_digest,
                            .requester_broker = *requester_identity,
                            .signature = {},
                        },
                    .private_key = broker_private_key_path,
                });
    if (!attestation.has_value()) {
        return finish_target_admission_probe_failure(*pump, server, "origin_attestation");
    }
    const auto origin_record = privilege::encode_origin_attestation_record(*attestation);
    if (!origin_record.has_value()) {
        return finish_target_admission_probe_failure(*pump, server, "origin_record");
    }
    const auto prepare_request = privilege::encode_target_exchange_wire_request(
        privilege::TargetExchangeWireRequest{privilege::TargetPrepareWireRequest{
            .invocation = *invocation,
            .attestation = *attestation,
            .origin_record = *origin_record,
            .origin_signature = attestation->signature,
        }});
    if (!prepare_request.has_value()) {
        return finish_target_admission_probe_failure(*pump, server, "prepare_encode");
    }
    const auto prepare_response = pump->exchange(server, *prepare_request);
    if (!prepare_response.has_value()) {
        return finish_target_admission_probe_failure(*pump, server, "prepare_exchange");
    }
    const auto prepared = privilege::decode_target_exchange_wire_response(
        *prepare_response, target_metadata, privilege::TargetExchangeOperation::prepare);
    const auto *const challenge = prepared.has_value()
                                      ? std::get_if<privilege::TargetPrepareWireSuccess>(&*prepared)
                                      : nullptr;
    if (challenge == nullptr ||
        challenge->challenge.challenge.request_id.value != preflight->request_id.value ||
        challenge->challenge.challenge.route_id.value != route.id.value) {
        return finish_target_admission_probe_failure(*pump, server, "prepare_decode");
    }
    const privilege::RouteEnrollment *const enrollment = policy.find_route(route.id);
    const auto verified_challenge =
        enrollment != nullptr &&
                challenge->challenge.signer.pinned_key == enrollment->target_broker.pinned_key
            ? privilege::verify_target_challenge_record_root_owned(enrollment->target_broker,
                                                                   challenge->challenge.frame,
                                                                   challenge->challenge.signature)
            : privilege::Result<void>{std::unexpected{privilege::Error::denied}};
    if (!verified_challenge.has_value()) {
        return finish_target_admission_probe_failure(*pump, server, "prepare_signature");
    }
    const auto seat_nonce = random_nonce();
    if (!seat_nonce.has_value()) {
        return finish_target_admission_probe_failure(*pump, server, "seat_nonce");
    }
    const auto probe_request = privilege::encode_target_exchange_wire_request(
        privilege::TargetExchangeWireRequest{privilege::TargetAdmissionProbeWireRequest{
            .request_id = preflight->request_id,
            .route_id = route.id,
            .seat_nonce = *seat_nonce,
        }});
    if (!probe_request.has_value()) {
        return finish_target_admission_probe_failure(*pump, server, "probe_encode");
    }
    const auto probe_response = pump->exchange(server, *probe_request);
    if (!probe_response.has_value()) {
        return finish_target_admission_probe_failure(*pump, server, "probe_exchange");
    }
    const auto probed = privilege::decode_target_exchange_wire_response(
        *probe_response, target_metadata, privilege::TargetExchangeOperation::admission_probe);
    const auto *const proof =
        target_admission_probe_response(probed, preflight->request_id, route.id, *seat_nonce);
    if (proof == nullptr) {
        return finish_target_admission_probe_failure(*pump, server, "probe_decode");
    }
    if (proof->signer.pinned_key != enrollment->target_broker.pinned_key) {
        return finish_target_admission_probe_failure(*pump, server, "probe_signer");
    }
    const auto approval =
        privilege::approval_record_v2_for_challenge(challenge->challenge.challenge);
    const auto challenge_wire_boot =
        privilege::canonical_wire_boot_identity(policy.boot_identity());
    if (!approval.has_value() || !challenge_wire_boot.has_value() ||
        proof->probe.challenge_digest.value != approval->challenge_digest.value ||
        proof->probe.target_boot_identity.value != policy.boot_identity().value ||
        challenge->challenge.challenge.broker_boot_identity.value != challenge_wire_boot->value ||
        proof->probe.remaining_lifetime <= std::chrono::nanoseconds{0} ||
        proof->probe.remaining_lifetime > challenge->challenge.challenge.approval_deadline) {
        return finish_target_admission_probe_failure(*pump, server, "probe_challenge");
    }
    const auto canonical_probe = privilege::encode_target_admission_probe_record(proof->probe);
    const auto crypto =
        privilege::StatusHelperCrypto::create({.signing_key = broker_private_key_path});
    if (!canonical_probe.has_value() || proof->record != *canonical_probe || !crypto.has_value()) {
        return finish_target_admission_probe_failure(*pump, server, "probe_canonical");
    }
    const bool relay_alive_before_cancel = !scoped_relay_exited(relay->pidfd);
    const bool retired = cancel_and_retire_target_admission_probe(
        *pump, server, target_metadata, *enrollment, challenge->challenge, **crypto);
    const bool verified =
        (*crypto)->verify_target_admission_probe(*proof, enrollment->target_broker).has_value();
    if (!relay_alive_before_cancel) {
        std::cerr << "authority target admission stage=relay_dead_before_cancel\n";
    }
    log_target_admission_probe_finish(verified, retired);
    return relay_alive_before_cancel && retired && verified;
}

[[nodiscard]] auto replace_policy_text(std::string &value, std::string_view old_text,
                                       std::string_view new_text) -> std::size_t;

[[nodiscard]] auto write_policy_text(const std::filesystem::path &path,
                                     const std::string_view contents) -> bool {
    std::ofstream output{path, std::ios::trunc};
    output << contents;
    output.close();
    return output.good();
}

[[nodiscard]] auto
target_approve_refuses_at_authority_before_verify(LiveTargetPreparation &prepared,
                                                  privilege::BrokerStatusServer &server) -> bool {
    const auto approval = signed_onward_approval(prepared.signed_challenge.challenge,
                                                 prepared.signed_challenge.challenge.hint_key);
    const auto encoded =
        approval.has_value()
            ? privilege::encode_target_exchange_wire_request(privilege::TargetExchangeWireRequest{
                  privilege::TargetApproveWireRequest{.approval = *approval}})
            : privilege::Result<privilege::Bytes>{std::unexpected{approval.error()}};
    auto capture = StandardErrorCapture::start();
    const auto response = capture.has_value() && encoded.has_value()
                              ? prepared.pump.exchange(server, *encoded)
                              : std::optional<privilege::Bytes>{};
    const auto output = capture.has_value() ? capture->finish() : std::optional<std::string>{};
    const privilege::TargetExchangePacketMetadata metadata{};
    const auto decoded = response.has_value()
                             ? privilege::decode_target_exchange_wire_response(
                                   *response, metadata, privilege::TargetExchangeOperation::approve)
                             : privilege::Result<privilege::TargetExchangeWireResponse>{
                                   std::unexpected{privilege::Error::denied}};
    const auto *const refusal = decoded.has_value()
                                    ? std::get_if<privilege::TargetExchangeWireRefusal>(&*decoded)
                                    : nullptr;
    return refusal != nullptr && refusal->error == privilege::Error::denied && output.has_value() &&
           output->contains("broker target-approve stage=authority_before_verify");
}

struct V4KeyRotationMaterial final {
    privilege::HardwareKeyFingerprint alternate;
    privilege::HardwareKeyFingerprint third;
    std::string primary_line;
    std::string alternate_line;
    std::string third_line;
};

[[nodiscard]] auto v4_key_rotation_material(const privilege::RootPolicy &policy,
                                            const privilege::RouteEnrollment &enrollment,
                                            const privilege::Route &route)
    -> std::optional<V4KeyRotationMaterial> {
    if (policy.routes().size() != 1U || policy.displayed_keys().size() != 2U ||
        enrollment.allowed_keys.size() != 2U) {
        return std::nullopt;
    }
    const auto alternate = std::ranges::find_if(
        enrollment.allowed_keys, [&route](const privilege::HardwareKeyFingerprint &key) {
            return key.value != route.selected_key.value;
        });
    if (alternate == enrollment.allowed_keys.end()) {
        return std::nullopt;
    }
    const auto primary = admission_public_blob();
    if (!primary.has_value()) {
        return std::nullopt;
    }
    const privilege::Bytes alternate_public = alternate_guest_public_blob(*primary);
    const privilege::Bytes third_public = alternate_guest_public_blob(*primary, std::byte{0x20});
    const auto third = privilege::fingerprint_public_key_blob(third_public);
    const auto primary_line = printable_hardware_public_key(*primary);
    const auto alternate_line = printable_hardware_public_key(alternate_public);
    const auto third_line = printable_hardware_public_key(third_public);
    if (!third.has_value() || !primary_line.has_value() || !alternate_line.has_value() ||
        !third_line.has_value()) {
        return std::nullopt;
    }
    if (third->value == route.selected_key.value || third->value == alternate->value) {
        return std::nullopt;
    }
    return V4KeyRotationMaterial{
        .alternate = *alternate,
        .third = *third,
        .primary_line = *primary_line,
        .alternate_line = *alternate_line,
        .third_line = *third_line,
    };
}

struct V4NarrowedPolicy final {
    std::string original;
    bool fixture_shape{};
    bool one_route{};
    bool one_display{};
    bool rewritten{};
    std::optional<privilege::RootPolicy> reread;
};

[[nodiscard]] auto rewrite_v4_narrowed_policy(const std::filesystem::path &policy_path,
                                              const privilege::Route &route,
                                              const V4KeyRotationMaterial &material)
    -> V4NarrowedPolicy {
    std::ifstream input{policy_path, std::ios::binary};
    V4NarrowedPolicy result{
        .original = {std::istreambuf_iterator<char>{input}, std::istreambuf_iterator<char>{}},
        .fixture_shape = input.is_open(),
        .reread = std::nullopt,
    };
    if (!result.fixture_shape) {
        return result;
    }
    std::string changed = result.original;
    const privilege::RequestId route_as_request{.value = route.id.value};
    const std::string route_prefix = R"({"id":")" + hex(route_as_request) + R"(",)";
    const std::string route_before = R"("selected_key":")" + wire_text(route.selected_key.value) +
                                     R"(","allowed_keys":[")" +
                                     wire_text(route.selected_key.value) + R"(",")" +
                                     wire_text(material.alternate.value) + R"("])";
    const std::string route_after = R"("selected_key":")" + wire_text(material.alternate.value) +
                                    R"(","allowed_keys":[")" + wire_text(material.third.value) +
                                    R"(",")" + wire_text(material.alternate.value) + R"("])";
    const std::size_t route_start = changed.find(route_prefix);
    if (route_start == std::string::npos ||
        changed.find(route_prefix, route_start + route_prefix.size()) != std::string::npos) {
        return result;
    }
    const std::size_t route_end = changed.find('}', route_start);
    const std::size_t route_fields = changed.find(route_before, route_start);
    if (route_end == std::string::npos || route_fields == std::string::npos ||
        route_fields >= route_end ||
        changed.find(route_before, route_fields + route_before.size()) != std::string::npos) {
        return result;
    }
    changed.replace(route_fields, route_before.size(), route_after);
    result.one_route = true;
    const std::string displayed_before =
        R"("displayed_keys":[{"label":"0406","fingerprint":")" +
        wire_text(route.selected_key.value) + R"(","public_key":")" + material.primary_line +
        R"("},{"label":"0407","fingerprint":")" + wire_text(material.alternate.value) +
        R"(","public_key":")" + material.alternate_line + R"("}])";
    const std::string displayed_after =
        R"("displayed_keys":[{"label":"0406","fingerprint":")" + wire_text(material.third.value) +
        R"(","public_key":")" + material.third_line + R"("},{"label":"0407","fingerprint":")" +
        wire_text(material.alternate.value) + R"(","public_key":")" + material.alternate_line +
        R"("}])";
    const std::size_t display_fields = changed.find(displayed_before);
    if (display_fields == std::string::npos ||
        changed.find(displayed_before, display_fields + displayed_before.size()) !=
            std::string::npos) {
        return result;
    }
    changed.replace(display_fields, displayed_before.size(), displayed_after);
    result.one_display = true;
    result.rewritten = write_policy_text(policy_path, changed);
    if (!result.rewritten) {
        return result;
    }
    auto reread = privilege::RootPolicy::load_root_owned(policy_path);
    if (reread.has_value()) {
        result.reread = std::move(*reread);
    }
    return result;
}

[[nodiscard]] auto v4_narrowed_policy_is_valid(const V4NarrowedPolicy &policy,
                                               const privilege::Route &route,
                                               const V4KeyRotationMaterial &material) -> bool {
    if (!policy.reread.has_value() || policy.reread->routes().size() != 1U ||
        policy.reread->displayed_keys().size() != 2U) {
        return false;
    }
    const privilege::RouteEnrollment *const narrowed = policy.reread->find_route(route.id);
    if (narrowed == nullptr || narrowed->route.selected_key.value != material.alternate.value ||
        narrowed->allowed_keys.size() != 2U) {
        return false;
    }
    const bool third_allowed = std::ranges::any_of(
        narrowed->allowed_keys, [&material](const privilege::HardwareKeyFingerprint &key) {
            return key.value == material.third.value;
        });
    const bool alternate_allowed = std::ranges::any_of(
        narrowed->allowed_keys, [&material](const privilege::HardwareKeyFingerprint &key) {
            return key.value == material.alternate.value;
        });
    const bool primary_absent = std::ranges::none_of(
        narrowed->allowed_keys, [&route](const privilege::HardwareKeyFingerprint &key) {
            return key.value == route.selected_key.value;
        });
    const bool third_displayed =
        std::ranges::any_of(policy.reread->displayed_keys(),
                            [&material](const privilege::DisplayedHardwareKeyEnrollment &key) {
                                return key.fingerprint.value == material.third.value;
                            });
    const bool alternate_displayed =
        std::ranges::any_of(policy.reread->displayed_keys(),
                            [&material](const privilege::DisplayedHardwareKeyEnrollment &key) {
                                return key.fingerprint.value == material.alternate.value;
                            });
    return third_allowed && alternate_allowed && primary_absent && third_displayed &&
           alternate_displayed;
}

[[nodiscard]] auto v4_removed_key_refuses_at_authority_before_verify(
    privilege::BrokerStatusServer &server, const char *const socket_path,
    const privilege::RootPolicy &policy, const privilege::Route &route,
    const std::filesystem::path &policy_path) -> bool {
    auto prepared = prepare_live_target_admission(server, socket_path, policy, route);
    if (!prepared.has_value() || prepared->enrollment == nullptr ||
        prepared->signed_challenge.challenge.protocol_version != 4U ||
        prepared->signed_challenge.challenge.purpose != privilege::SignedPurpose::challenge_v4) {
        std::cerr << "authority v4 removed_key stage=prepare\n";
        if (prepared.has_value()) {
            (void)prepared->pump.finish(server);
        }
        return false;
    }
    const auto approval =
        signed_onward_approval(prepared->signed_challenge.challenge, route.selected_key);
    const auto public_key = policy.public_key_for_selected(route.selected_key);
    const bool valid_pap4 = approval.has_value() && public_key.has_value() &&
                            privilege::OfflineApprovalVerifier::verify(
                                prepared->signed_challenge.challenge, *approval, *public_key, route,
                                std::chrono::steady_clock::now() +
                                    prepared->signed_challenge.challenge.approval_deadline)
                                .has_value();
    const auto material = v4_key_rotation_material(policy, *prepared->enrollment, route);
    std::ifstream original_input{policy_path, std::ios::binary};
    V4NarrowedPolicy narrowed{
        .original =
            {
                std::istreambuf_iterator<char>{original_input},
                std::istreambuf_iterator<char>{},
            },
        .reread = std::nullopt,
    };
    if (material.has_value()) {
        narrowed = rewrite_v4_narrowed_policy(policy_path, route, *material);
    }
    const bool valid_narrowed =
        material.has_value() && v4_narrowed_policy_is_valid(narrowed, route, *material);
    const bool policy_changed = valid_narrowed && narrowed.reread.has_value() &&
                                !privilege::root_policies_equal(policy, *narrowed.reread);
    const bool refused = valid_pap4 && policy_changed &&
                         target_approve_refuses_at_authority_before_verify(*prepared, server);
    const bool restored = write_policy_text(policy_path, narrowed.original);
    const auto crypto =
        privilege::StatusHelperCrypto::create({.signing_key = broker_private_key_path});
    const privilege::TargetExchangePacketMetadata metadata{};
    const bool retired = restored && crypto.has_value() &&
                         cancel_and_retire_target_admission_probe(
                             prepared->pump, server, metadata, *prepared->enrollment,
                             prepared->signed_challenge, **crypto);
    if (!valid_pap4) {
        std::cerr << "authority v4 removed_key stage=valid_pap4\n";
    }
    if (!narrowed.rewritten || !valid_narrowed) {
        std::cerr << "authority v4 removed_key stage=policy_rewrite rewritten="
                  << narrowed.rewritten << " reread=" << narrowed.reread.has_value()
                  << " fixture_shape=" << narrowed.fixture_shape
                  << " one_route=" << narrowed.one_route << " one_display=" << narrowed.one_display
                  << " valid_narrowed=" << valid_narrowed << '\n';
    }
    if (!refused) {
        std::cerr << "authority v4 removed_key stage=authority_refusal\n";
    }
    if (!restored) {
        std::cerr << "authority v4 removed_key stage=policy_restore\n";
    }
    if (!retired) {
        std::cerr << "authority v4 removed_key stage=precommit_cleanup\n";
    }
    return refused && restored && retired;
}

[[nodiscard]] auto v4_seat_boot_challenge(LiveTargetPreparation &prepared,
                                          privilege::BrokerStatusServer &server,
                                          const privilege::TargetExchangePacketMetadata &metadata)
    -> std::optional<privilege::SeatFreshnessChallenge> {
    const auto seat_boot_identity = privilege::current_boot_identity();
    if (!seat_boot_identity.has_value()) {
        return std::nullopt;
    }
    const privilege::SeatBootProof boot_proof{
        .request_id = prepared.signed_challenge.challenge.request_id,
        .route_id = prepared.signed_challenge.challenge.route_id,
        .target_preflight_nonce = prepared.signed_challenge.challenge.target_nonce,
        .target_broker = prepared.enrollment->target_broker,
        .target_route = prepared.enrollment->route.target,
        .seat_broker = prepared.enrollment->seat_broker,
        .seat_route = prepared.enrollment->route.seat,
        .target_boot_identity = prepared.signed_challenge.challenge.broker_boot_identity,
        .seat_boot_identity = *seat_boot_identity,
    };
    const auto record = privilege::encode_seat_boot_proof_record(boot_proof);
    const auto signature =
        record.has_value() ? broker_signature(*record, "seat-boot-proof-v1")
                           : privilege::Result<privilege::Bytes>{std::unexpected{record.error()}};
    const auto request =
        signature.has_value()
            ? privilege::encode_target_exchange_wire_request(privilege::TargetExchangeWireRequest{
                  privilege::TargetSeatBootProofWireRequest{
                      .proof =
                          {
                              .proof = boot_proof,
                              .signature = *signature,
                          },
                  },
              })
            : privilege::Result<privilege::Bytes>{std::unexpected{signature.error()}};
    const auto response = request.has_value() ? prepared.pump.exchange(server, *request)
                                              : std::optional<privilege::Bytes>{};
    const auto decoded =
        response.has_value()
            ? privilege::decode_target_exchange_wire_response(
                  *response, metadata, privilege::TargetExchangeOperation::seat_boot_proof)
            : privilege::Result<privilege::TargetExchangeWireResponse>{
                  std::unexpected{privilege::Error::denied}};
    const auto *const boot = decoded.has_value()
                                 ? std::get_if<privilege::TargetSeatBootProofWireSuccess>(&*decoded)
                                 : nullptr;
    return boot == nullptr ? std::nullopt
                           : std::optional<privilege::SeatFreshnessChallenge>{boot->challenge};
}

[[nodiscard]] auto
v4_submit_seat_observation(LiveTargetPreparation &prepared, privilege::BrokerStatusServer &server,
                           const privilege::TargetExchangePacketMetadata &metadata,
                           const privilege::SeatFreshnessChallenge &challenge) -> bool {
    const privilege::SeatObservation observation{
        .context = challenge.context,
        .freshness_nonce = challenge.freshness_nonce,
        .sequence = challenge.sequence,
        .state = privilege::SeatObservationState::unlocked,
    };
    const auto record = privilege::encode_seat_observation_record(observation);
    const auto signature =
        record.has_value() ? broker_signature(*record, "seat-observation-v1")
                           : privilege::Result<privilege::Bytes>{std::unexpected{record.error()}};
    const auto request =
        signature.has_value()
            ? privilege::encode_target_exchange_wire_request(privilege::TargetExchangeWireRequest{
                  privilege::TargetSeatObservationWireRequest{
                      .observation =
                          {
                              .observation = observation,
                              .signature = *signature,
                          },
                  },
              })
            : privilege::Result<privilege::Bytes>{std::unexpected{signature.error()}};
    const auto response = request.has_value() ? prepared.pump.exchange(server, *request)
                                              : std::optional<privilege::Bytes>{};
    const auto decoded =
        response.has_value()
            ? privilege::decode_target_exchange_wire_response(
                  *response, metadata, privilege::TargetExchangeOperation::seat_observation)
            : privilege::Result<privilege::TargetExchangeWireResponse>{
                  std::unexpected{privilege::Error::denied}};
    return decoded.has_value() &&
           std::holds_alternative<privilege::TargetSeatObservationWireSuccess>(*decoded);
}

[[nodiscard]] auto v4_target_result_is_bound(const privilege::SignedTargetExecutionResult &result,
                                             const privilege::TargetExchangeOperation operation,
                                             const privilege::ChallengeV2 &challenge,
                                             const privilege::ApprovalRecordV2 &expected,
                                             const privilege::RouteEnrollment &enrollment,
                                             const privilege::StatusHelperCrypto &crypto) -> bool {
    return result.state.operation == operation &&
           result.state.outcome.request_id.value == challenge.request_id.value &&
           result.state.outcome.route_id.value == challenge.route_id.value &&
           result.state.outcome.target_nonce.value == challenge.target_nonce.value &&
           result.state.outcome.challenge_digest.value == expected.challenge_digest.value &&
           crypto.verify_target_result(result, enrollment.target_broker).has_value();
}

[[nodiscard]] auto v4_terminal_status(const privilege::StatusOutcome &outcome)
    -> std::optional<int> {
    const auto *const finished = std::get_if<privilege::Finished>(&outcome.outcome);
    if (finished == nullptr) {
        return std::nullopt;
    }
    const auto *const exited = std::get_if<privilege::Exited>(&finished->termination());
    return exited == nullptr ? std::nullopt : std::optional<int>{exited->status};
}

enum class V4ActiveState {
    pending,
    succeeded,
    failed,
};

[[nodiscard]] auto v4_active_state(LiveTargetPreparation &prepared,
                                   privilege::BrokerStatusServer &server,
                                   const privilege::TargetExchangePacketMetadata &metadata,
                                   const privilege::ApprovalRecordV2 &expected,
                                   const privilege::StatusHelperCrypto &crypto) -> V4ActiveState {
    const auto request =
        privilege::encode_target_exchange_wire_request(privilege::TargetExchangeWireRequest{
            privilege::TargetActiveResultWireRequest{
                .request_id = prepared.signed_challenge.challenge.request_id,
            },
        });
    const auto response = request.has_value() ? prepared.pump.exchange(server, *request)
                                              : std::optional<privilege::Bytes>{};
    const auto decoded =
        response.has_value()
            ? privilege::decode_target_exchange_wire_response(
                  *response, metadata, privilege::TargetExchangeOperation::active_result)
            : privilege::Result<privilege::TargetExchangeWireResponse>{
                  std::unexpected{privilege::Error::denied}};
    const auto *const active =
        decoded.has_value() ? std::get_if<privilege::TargetActiveResultWireSuccess>(&*decoded)
                            : nullptr;
    const auto *const refusal = decoded.has_value()
                                    ? std::get_if<privilege::TargetExchangeWireRefusal>(&*decoded)
                                    : nullptr;
    if (active == nullptr) {
        if (refusal != nullptr && refusal->error == privilege::Error::unavailable) {
            return V4ActiveState::pending;
        }
        std::cerr << "authority v4 success stage=active_response\n";
        return V4ActiveState::failed;
    }
    if (!v4_target_result_is_bound(
            active->result, privilege::TargetExchangeOperation::active_result,
            prepared.signed_challenge.challenge, expected, *prepared.enrollment, crypto)) {
        std::cerr << "authority v4 success stage=active_binding\n";
        return V4ActiveState::failed;
    }
    const auto status = v4_terminal_status(active->result.state.outcome);
    if (status.has_value()) {
        if (*status == 0) {
            return V4ActiveState::succeeded;
        }
        std::cerr << "authority v4 success stage=active_exit status=" << *status << '\n';
        return V4ActiveState::failed;
    }
    if (!std::holds_alternative<privilege::Committed>(active->result.state.outcome.outcome)) {
        std::cerr << "authority v4 success stage=active_outcome\n";
        return V4ActiveState::failed;
    }
    return V4ActiveState::pending;
}

[[nodiscard]] auto
v4_wait_for_finished_zero(LiveTargetPreparation &prepared, privilege::BrokerStatusServer &server,
                          const privilege::TargetExchangePacketMetadata &metadata,
                          const privilege::ApprovalRecordV2 &expected,
                          const privilege::SignedTargetExecutionResult &approved,
                          const privilege::StatusHelperCrypto &crypto) -> bool {
    const auto initial_status = v4_terminal_status(approved.state.outcome);
    if (initial_status.has_value()) {
        if (*initial_status != 0) {
            std::cerr << "authority v4 success stage=approval_exit status=" << *initial_status
                      << '\n';
        }
        return *initial_status == 0;
    }
    if (!std::holds_alternative<privilege::Committed>(approved.state.outcome.outcome)) {
        std::cerr << "authority v4 success stage=approval_outcome\n";
        return false;
    }
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{10};
    while (std::chrono::steady_clock::now() < deadline) {
        const V4ActiveState state = v4_active_state(prepared, server, metadata, expected, crypto);
        if (state == V4ActiveState::succeeded) {
            return true;
        }
        if (state == V4ActiveState::failed || !server.tick().has_value()) {
            if (state != V4ActiveState::failed) {
                std::cerr << "authority v4 success stage=tick\n";
            }
            return false;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds{25});
    }
    std::cerr << "authority v4 success stage=active_timeout\n";
    return false;
}

[[nodiscard]] auto v4_approve_and_finish(LiveTargetPreparation &prepared,
                                         privilege::BrokerStatusServer &server,
                                         const privilege::TargetExchangePacketMetadata &metadata,
                                         const privilege::Route &route,
                                         const privilege::StatusHelperCrypto &crypto) -> bool {
    const auto approval =
        signed_onward_approval(prepared.signed_challenge.challenge, route.selected_key);
    const auto expected = privilege::approval_record_for_onward_challenge(
        prepared.signed_challenge.challenge, route.selected_key);
    const auto request =
        approval.has_value()
            ? privilege::encode_target_exchange_wire_request(privilege::TargetExchangeWireRequest{
                  privilege::TargetApproveWireRequest{
                      .approval = *approval,
                  },
              })
            : privilege::Result<privilege::Bytes>{std::unexpected{approval.error()}};
    const auto response = request.has_value() ? prepared.pump.exchange(server, *request)
                                              : std::optional<privilege::Bytes>{};
    const auto decoded = response.has_value()
                             ? privilege::decode_target_exchange_wire_response(
                                   *response, metadata, privilege::TargetExchangeOperation::approve)
                             : privilege::Result<privilege::TargetExchangeWireResponse>{
                                   std::unexpected{privilege::Error::denied}};
    const auto *const approved =
        decoded.has_value() ? std::get_if<privilege::TargetApproveWireSuccess>(&*decoded) : nullptr;
    const bool valid =
        expected.has_value() && approved != nullptr &&
        v4_target_result_is_bound(approved->result, privilege::TargetExchangeOperation::approve,
                                  prepared.signed_challenge.challenge, *expected,
                                  *prepared.enrollment, crypto);
    if (!valid) {
        std::cerr << "authority v4 success stage=approval\n";
        (void)prepared.pump.finish(server);
        return false;
    }
    const bool finished =
        v4_wait_for_finished_zero(prepared, server, metadata, *expected, approved->result, crypto);
    const bool closed = prepared.pump.finish(server);
    if (!closed) {
        std::cerr << "authority v4 success stage=finish\n";
    }
    return finished && closed;
}

[[nodiscard]] auto finish_v4_precommit_failure(
    LiveTargetPreparation &prepared, privilege::BrokerStatusServer &server,
    const privilege::TargetExchangePacketMetadata &metadata,
    const privilege::Result<std::unique_ptr<privilege::StatusHelperCrypto>> &crypto,
    const std::string_view stage) -> bool {
    std::cerr << "authority v4 success stage=" << stage << '\n';
    const bool retired =
        crypto.has_value() && cancel_and_retire_target_admission_probe(
                                  prepared.pump, server, metadata, *prepared.enrollment,
                                  prepared.signed_challenge, **crypto);
    if (!retired) {
        std::cerr << "authority v4 success stage=precommit_cleanup retired=" << retired << '\n';
    }
    return false;
}

[[nodiscard]] auto v4_signed_seat_proof_commits_and_finishes_zero(
    privilege::BrokerStatusServer &server, const char *const socket_path,
    const privilege::RootPolicy &policy, const privilege::Route &route) -> bool {
    auto prepared = prepare_live_target_admission(server, socket_path, policy, route);
    if (!prepared.has_value() || prepared->enrollment == nullptr ||
        prepared->signed_challenge.challenge.protocol_version != 4U ||
        prepared->signed_challenge.challenge.purpose != privilege::SignedPurpose::challenge_v4) {
        std::cerr << "authority v4 success stage=prepare\n";
        if (prepared.has_value()) {
            (void)prepared->pump.finish(server);
        }
        return false;
    }
    const privilege::TargetExchangePacketMetadata metadata{};
    const auto crypto =
        privilege::StatusHelperCrypto::create({.signing_key = broker_private_key_path});
    if (!crypto.has_value()) {
        return finish_v4_precommit_failure(*prepared, server, metadata, crypto, "crypto");
    }
    const auto boot = v4_seat_boot_challenge(*prepared, server, metadata);
    if (!boot.has_value()) {
        return finish_v4_precommit_failure(*prepared, server, metadata, crypto, "seat_boot_proof");
    }
    if (!v4_submit_seat_observation(*prepared, server, metadata, *boot)) {
        return finish_v4_precommit_failure(*prepared, server, metadata, crypto, "seat_observation");
    }
    return v4_approve_and_finish(*prepared, server, metadata, route, **crypto);
}

[[nodiscard]] auto v4_lowered_flag_settles_pending_job_not_started(
    std::unique_ptr<privilege::BrokerStatusServer> &server,
    const privilege::BrokerSocketEndpoint &endpoint, const char *const socket_path,
    const privilege::RootPolicy &policy, const privilege::AuthorityInstance &instance,
    const privilege::Route &route, const privilege::BrokerRuntimePaths &paths) -> bool {
    if (!server) {
        std::cerr << "authority v4 lowered_flag stage=server\n";
        return false;
    }
    auto prepared = prepare_live_target_admission(*server, socket_path, policy, route);
    if (!prepared.has_value() || prepared->signed_challenge.challenge.protocol_version != 4U ||
        prepared->signed_challenge.challenge.purpose != privilege::SignedPurpose::challenge_v4) {
        std::cerr << "authority v4 lowered_flag stage=prepare\n";
        if (prepared.has_value()) {
            (void)prepared->pump.finish(*server);
        }
        return false;
    }
    std::ifstream input{paths.policy, std::ios::binary};
    const std::string original{std::istreambuf_iterator<char>{input},
                               std::istreambuf_iterator<char>{}};
    std::string lowered = original;
    const bool rewritten = input.is_open() &&
                           replace_policy_text(lowered, "\"seat_key_choice\":true",
                                               "\"seat_key_choice\":false") == 1U &&
                           write_policy_text(paths.policy, lowered);
    const auto lowered_policy =
        rewritten
            ? privilege::RootPolicy::load_root_owned(paths.policy)
            : privilege::Result<privilege::RootPolicy>{std::unexpected{privilege::Error::denied}};
    const bool ticked = lowered_policy.has_value() &&
                        !privilege::root_policies_equal(policy, *lowered_policy) &&
                        (*server).tick().has_value();
    const privilege::RequestId request_id = prepared->signed_challenge.challenge.request_id;
    const bool closed = prepared->pump.finish(*server);
    server.reset();
    bool settled_not_started{};
    {
        const auto outcomes = privilege::OutcomeStore::open(paths.outcomes);
        const auto settled =
            outcomes.has_value()
                ? (*outcomes)->query(request_id)
                : privilege::Result<privilege::ExecutionResult>{std::unexpected{outcomes.error()}};
        settled_not_started =
            settled.has_value() && std::holds_alternative<privilege::NotStarted>(settled->outcome);
    }
    auto fresh = lowered_policy.has_value()
                     ? privilege::BrokerStatusServer::create_with_routes(endpoint, *lowered_policy,
                                                                         instance, paths)
                     : privilege::Result<std::unique_ptr<privilege::BrokerStatusServer>>{
                           std::unexpected{privilege::Error::denied}};
    auto fresh_prepared = fresh.has_value() ? prepare_live_target_admission(**fresh, socket_path,
                                                                            *lowered_policy, route)
                                            : std::optional<LiveTargetPreparation>{};
    const auto crypto =
        privilege::StatusHelperCrypto::create({.signing_key = broker_private_key_path});
    const privilege::TargetExchangePacketMetadata metadata{};
    const bool fresh_v2 = fresh_prepared.has_value() && crypto.has_value() &&
                          fresh_prepared->signed_challenge.challenge.protocol_version == 2U &&
                          fresh_prepared->signed_challenge.challenge.purpose ==
                              privilege::SignedPurpose::challenge_v2 &&
                          fresh_prepared->enrollment != nullptr &&
                          cancel_and_retire_target_admission_probe(
                              fresh_prepared->pump, **fresh, metadata, *fresh_prepared->enrollment,
                              fresh_prepared->signed_challenge, **crypto);
    if (fresh.has_value()) {
        fresh->reset();
    }
    const bool restored = write_policy_text(paths.policy, original);
    if (!rewritten || !lowered_policy.has_value()) {
        std::cerr << "authority v4 lowered_flag stage=policy_rewrite\n";
    }
    if (!ticked) {
        std::cerr << "authority v4 lowered_flag stage=tick\n";
    }
    if (!closed) {
        std::cerr << "authority v4 lowered_flag stage=finish\n";
    }
    if (!settled_not_started) {
        std::cerr << "authority v4 lowered_flag stage=not_started\n";
    }
    if (!fresh_v2) {
        std::cerr << "authority v4 lowered_flag stage=lowered_v2\n";
    }
    if (!restored) {
        std::cerr << "authority v4 lowered_flag stage=policy_restore\n";
    }
    return ticked && closed && settled_not_started && fresh_v2 && restored;
}

[[nodiscard]] auto serve_route_rpc_step(privilege::BrokerStatusServer &server,
                                        const std::string_view stage) -> bool {
    std::cerr << "authority route rpc stage=" << stage << " begin\n";
    const bool served = serve_next_rpc(server);
    std::cerr << "authority route rpc stage=" << stage << " served=" << served << '\n';
    return served;
}

[[nodiscard]] auto serve_rpc_route_sequence(privilege::BrokerStatusServer &server,
                                            const char *const policy_path,
                                            Descriptor &maintenance_write,
                                            bool &maintenance_entered,
                                            const unsigned int first_index) -> bool {
    bool served = true;
    int transition_pid = -1;
    std::ofstream changed{policy_path, std::ios::trunc};
    changed << "{\n";
    changed.close();
    served = changed.good();
    if (served) {
        transition_pid = ::fork();
        if (transition_pid == 0) {
            maintenance_write.reset();
            _exit(privilege::enter_maintenance().has_value() ? 0 : 1);
        }
        const char token = 'M';
        served = transition_pid > 0 && maintenance_mode_ready() &&
                 ::write(maintenance_write.get(), &token, 1) == 1;
    }
    for (unsigned int index{first_index}; index < 13U; ++index) {
        served = serve_route_rpc_step(server, "maintenance") && served;
        if (!served) {
            break;
        }
        if (index == 7U && transition_pid > 0) {
            int transition_status{};
            maintenance_entered =
                ::waitpid(transition_pid, &transition_status, 0) == transition_pid &&
                transition_status == 0;
            transition_pid = -1;
            served = served && maintenance_entered;
        }
    }
    if (transition_pid > 0) {
        constexpr int linux_sigkill = 9;
        (void)::syscall(SYS_kill, transition_pid, linux_sigkill);
        (void)::waitpid(transition_pid, nullptr, 0);
    }
    return served;
}

struct ServicePrepareProof final {
    bool first_refused{};
    bool second_refused{};
};

[[nodiscard]] auto receive_broker_peer(int listener)
    -> std::optional<std::pair<Descriptor, privilege::KernelPeer>>;
[[nodiscard]] auto service_prepare_proof(privilege::BrokerStatusServer &server, int peer_listener)
    -> ServicePrepareProof;

[[nodiscard]] auto requester_proof_refused(const RequesterProofSocketClient &client,
                                           privilege::BrokerStatusServer &server,
                                           const privilege::ByteView request) -> bool {
    if (!client.send(request) || !serve_requester_proof_rpc(server)) {
        return false;
    }
    const auto response = client.receive();
    if (!response.has_value()) {
        return false;
    }
    const auto decoded = privilege::decode_requester_proof_wire_response(*response, {});
    const auto *const refusal = decoded.has_value()
                                    ? std::get_if<privilege::RequesterProofWireRefusal>(&*decoded)
                                    : nullptr;
    return refusal != nullptr && refusal->error == privilege::Error::denied;
}

[[nodiscard]] auto serve_requester_status_proof_rpc(privilege::BrokerStatusServer &server) -> bool {
    return server.has_client() ? server.serve_request().has_value() : serve_next_rpc(server);
}

[[nodiscard]] auto release_finished_requester_client(privilege::BrokerStatusServer &server)
    -> bool {
    if (!server.has_client()) {
        return true;
    }
    return !server.serve_request().has_value() && !server.has_client();
}

[[nodiscard]] auto requester_status_proof_refused(const RequesterProofSocketClient &client,
                                                  privilege::BrokerStatusServer &server,
                                                  const privilege::ByteView request) -> bool {
    if (!client.send(request) || !serve_requester_status_proof_rpc(server)) {
        return false;
    }
    const auto response = client.receive();
    if (!response.has_value()) {
        return false;
    }
    const auto decoded = privilege::decode_requester_status_proof_wire_response(*response, {});
    const auto *const refusal =
        decoded.has_value() ? std::get_if<privilege::RequesterStatusProofWireRefusal>(&*decoded)
                            : nullptr;
    return refusal != nullptr && refusal->error == privilege::Error::denied;
}

[[nodiscard]] auto
issue_requester_proof_notice(const privilege::KernelPeer &peer, const privilege::RootPolicy &policy,
                             const privilege::AuthorityInstance &instance,
                             const privilege::Route &route, const privilege::Invocation &invocation)
    -> std::optional<privilege::OriginPreflightNotice> {
    const auto digest = privilege::invocation_digest(invocation);
    if (!digest.has_value()) {
        return std::nullopt;
    }
    const GuestOriginVerifier verifier;
    GuestOriginPeerClassifier classifier{route.id};
    const privilege::SteadyOriginPreflightClock clock;
    const auto state = privilege::OriginPreflightState::create(
        {
            .target_boot_identity = instance.broker_boot_identity,
            .policy_generation = instance.policy_generation,
            .lifetime = std::chrono::seconds{30},
            .maximum_pending = 1U,
        },
        clock, verifier, classifier);
    if (!state.has_value()) {
        return std::nullopt;
    }
    const auto lease = (*state)->activate_route(peer, policy, route.id);
    if (!lease.has_value()) {
        return std::nullopt;
    }
    const auto issued = (*state)->issue(peer, policy, random_id(), *lease, *digest);
    if (!issued.has_value()) {
        return std::nullopt;
    }
    return privilege::OriginPreflightNotice{
        .request_id = issued->request_id,
        .route_id = issued->route_id,
        .target_nonce = issued->target_nonce,
        .target_boot_identity = issued->target_boot_identity,
        .target_policy_generation = issued->policy_generation,
        .invocation_digest = issued->invocation_digest,
    };
}

[[nodiscard]] auto requester_proof_success_matches(
    const privilege::ByteView response, const privilege::OriginPreflightNotice &notice,
    const privilege::KernelPeer &peer, const privilege::MachineIdentity &broker_identity) -> bool {
    const auto decoded = privilege::decode_requester_proof_wire_response(response, {});
    const auto *const success = decoded.has_value()
                                    ? std::get_if<privilege::RequesterProofWireSuccess>(&*decoded)
                                    : nullptr;
    return success != nullptr && success->attestation.request_id.value == notice.request_id.value &&
           success->attestation.route_id.value == notice.route_id.value &&
           success->attestation.target_nonce.value == notice.target_nonce.value &&
           success->attestation.requester_caller.uid == peer.process().uid &&
           success->attestation.requester_caller.pid == peer.process().pid &&
           success->attestation.requester_caller.start_identity == peer.process().start_identity &&
           success->attestation.requester_broker.pinned_key == broker_identity.pinned_key &&
           !success->record.empty() && !success->signature.empty();
}

[[nodiscard]] auto
requester_status_proof_success_matches(const privilege::ByteView response,
                                       const privilege::StatusChallenge &challenge,
                                       const privilege::MachineIdentity &requester_broker,
                                       const privilege::StatusRecordVerifier &verifier) -> bool {
    const auto decoded = privilege::decode_requester_status_proof_wire_response(response, {});
    const auto *const success =
        decoded.has_value() ? std::get_if<privilege::RequesterStatusProofWireSuccess>(&*decoded)
                            : nullptr;
    if (success == nullptr) {
        return false;
    }
    const auto proof = privilege::decode_status_proof(success->proof.record);
    const auto digest = privilege::status_challenge_digest(challenge);
    const auto verified =
        verifier.verify_status(privilege::StatusSignaturePurpose::recovery_status_v1,
                               requester_broker, success->proof.record, success->proof.signature);
    return proof.has_value() && digest.has_value() && verified.has_value() &&
           proof->request_id.value == challenge.request_id.value &&
           proof->route_id.value == challenge.route_id.value &&
           proof->target_nonce.value == challenge.target_nonce.value &&
           proof->challenge_digest.value == digest->value &&
           proof->requester_broker.pinned_key == requester_broker.pinned_key &&
           proof->requester_uid == challenge.requester_uid;
}

struct RequesterProofRpcResult final {
    bool success_and_replay{};
    bool original_caller_exited{};
    privilege::OriginPreflightNotice notice{};
    privilege::ProcessIdentity original_caller{};
};

[[nodiscard]] auto requester_proof_rpc_exchange(privilege::BrokerStatusServer &server,
                                                const privilege::RootPolicy &policy,
                                                const privilege::AuthorityInstance &instance,
                                                const privilege::Route &route,
                                                const privilege::Scope &scope,
                                                const privilege::MachineIdentity &broker_identity,
                                                const gid_t wheel_gid) -> RequesterProofRpcResult {
    const std::string cgroup_procs =
        "/sys/fs/cgroup/omarchy-privilege/s-" + hex(scope.request_id) + "/cgroup.procs";
    auto client = RequesterProofSocketClient::create(
        "/run/omarchy-privilege-requester-proof/broker.sock", wheel_gid, cgroup_procs);
    const auto invocation = invocation_for(random_id());
    if (client == nullptr || !invocation.has_value()) {
        return {};
    }
    const auto notice =
        issue_requester_proof_notice(client->peer(), policy, instance, route, *invocation);
    if (!notice.has_value()) {
        return {};
    }
    const auto request = privilege::encode_requester_proof_wire_request({
        .notice = *notice,
        .invocation = *invocation,
    });
    if (!request.has_value()) {
        std::cerr << "requester proof rpc stage=encode\n";
        return {};
    }
    if (!client->send(*request)) {
        std::cerr << "requester proof rpc stage=first_send\n";
        return {};
    }
    if (!serve_requester_proof_rpc(server)) {
        std::cerr << "requester proof rpc stage=first_serve\n";
        return {};
    }
    const auto first_response = client->receive();
    if (!first_response.has_value()) {
        std::cerr << "requester proof rpc stage=first_receive\n";
        return {};
    }
    const auto first_decoded = privilege::decode_requester_proof_wire_response(*first_response, {});
    const auto *const first_refusal =
        first_decoded.has_value()
            ? std::get_if<privilege::RequesterProofWireRefusal>(&*first_decoded)
            : nullptr;
    if (!requester_proof_success_matches(*first_response, *notice, client->peer(),
                                         broker_identity)) {
        std::cerr << "requester proof rpc stage=first_response decoded="
                  << first_decoded.has_value() << " refusal=" << (first_refusal != nullptr)
                  << " error="
                  << (first_refusal != nullptr ? static_cast<int>(first_refusal->error) : -1)
                  << '\n';
        return {};
    }
    if (!requester_proof_refused(*client, server, *request)) {
        std::cerr << "requester proof rpc stage=replay\n";
        return {};
    }
    return {
        .success_and_replay = true,
        .original_caller_exited = client->finish(),
        .notice = *notice,
        .original_caller = client->peer().process(),
    };
}

struct RequesterStatusRpcResult final {
    bool recovered_after_original_exit{};
    bool modified_target_signature_refused{};
    bool scoped_requester_refused{};
};

[[nodiscard]] auto requester_status_proof_rpc_exchange(
    privilege::BrokerStatusServer &server, const privilege::OriginPreflightNotice &notice,
    const privilege::ProcessIdentity &original_caller,
    const privilege::MachineIdentity &broker_identity, const privilege::Scope &scope,
    const gid_t wheel_gid) -> RequesterStatusRpcResult {
    if (!release_finished_requester_client(server)) {
        return {};
    }
    const auto crypto =
        privilege::StatusHelperCrypto::create({.signing_key = broker_private_key_path});
    const privilege::StatusChallenge challenge{
        .request_id = notice.request_id,
        .route_id = notice.route_id,
        .target_nonce = notice.target_nonce,
        .target_boot_identity = notice.target_boot_identity,
        .policy_generation = notice.target_policy_generation,
        .target_broker = broker_identity,
        .requester_broker = broker_identity,
        .requester_uid = 1000U,
        .response_deadline = std::chrono::seconds{5},
    };
    const auto record = privilege::encode_status_challenge(challenge);
    if (!crypto.has_value() || !record.has_value()) {
        return {};
    }
    const auto signature =
        (*crypto)->sign_status(privilege::StatusSignaturePurpose::recovery_status_v1, *record);
    if (!signature.has_value() || signature->empty() ||
        !(*crypto)
             ->verify_status(privilege::StatusSignaturePurpose::recovery_status_v1,
                             challenge.target_broker, *record, *signature)
             .has_value()) {
        return {};
    }
    const privilege::SignedTargetStatusChallenge signed_challenge{
        .record = *record,
        .signature = *signature,
    };
    const auto request = privilege::encode_requester_status_proof_wire_request({
        .challenge = signed_challenge,
    });
    auto local_client = RequesterProofSocketClient::create(
        "/run/omarchy-privilege-requester-proof/broker.sock", wheel_gid, {});
    if (!request.has_value() || local_client == nullptr ||
        local_client->peer().process().pid == original_caller.pid ||
        local_client->peer().process().uid != 1000U || !local_client->send(*request) ||
        !serve_requester_status_proof_rpc(server)) {
        return {};
    }
    const auto response = local_client->receive();
    privilege::Bytes modified_signature = *signature;
    modified_signature.front() ^= std::byte{1};
    const auto modified_request = privilege::encode_requester_status_proof_wire_request({
        .challenge = {.record = *record, .signature = modified_signature},
    });
    const bool modified_refused =
        modified_request.has_value() &&
        requester_status_proof_refused(*local_client, server, *modified_request);
    const bool local_finished = local_client->finish();
    if (!response.has_value() || !local_finished || !release_finished_requester_client(server)) {
        return {};
    }
    const std::string cgroup_procs =
        "/sys/fs/cgroup/omarchy-privilege/s-" + hex(scope.request_id) + "/cgroup.procs";
    auto scoped_client = RequesterProofSocketClient::create(
        "/run/omarchy-privilege-requester-proof/broker.sock", wheel_gid, cgroup_procs);
    const bool scoped_refused = scoped_client != nullptr &&
                                requester_status_proof_refused(*scoped_client, server, *request);
    const bool scoped_finished = scoped_client != nullptr && scoped_client->finish();
    const bool scoped_released = release_finished_requester_client(server);
    return {
        .recovered_after_original_exit = requester_status_proof_success_matches(
            *response, challenge, challenge.requester_broker, **crypto),
        .modified_target_signature_refused = modified_refused,
        .scoped_requester_refused = scoped_refused && scoped_finished && scoped_released,
    };
}

[[nodiscard]] auto requester_proof_invalid_policy_refusal(
    privilege::BrokerStatusServer &server, const privilege::RootPolicy &policy,
    const privilege::AuthorityInstance &instance, const privilege::Route &route,
    const privilege::Scope &scope, const std::filesystem::path &submissions,
    const char *const policy_path, const gid_t wheel_gid) -> bool {
    const std::string cgroup_procs =
        "/sys/fs/cgroup/omarchy-privilege/s-" + hex(scope.request_id) + "/cgroup.procs";
    auto client = RequesterProofSocketClient::create(
        "/run/omarchy-privilege-requester-proof/broker.sock", wheel_gid, cgroup_procs);
    const auto invocation = invocation_for(random_id());
    if (client == nullptr || !invocation.has_value()) {
        return false;
    }
    const auto notice =
        issue_requester_proof_notice(client->peer(), policy, instance, route, *invocation);
    const auto request =
        notice.has_value()
            ? privilege::encode_requester_proof_wire_request({
                  .notice = *notice,
                  .invocation = *invocation,
              })
            : privilege::Result<privilege::Bytes>{std::unexpected{privilege::Error::invalid_input}};
    const privilege::RequestId request_id = notice.has_value() ? notice->request_id : random_id();
    std::ofstream invalid_policy{policy_path, std::ios::trunc};
    invalid_policy << "{}\n";
    invalid_policy.close();
    if (!request.has_value() || !invalid_policy.good() || ::chmod(policy_path, 0600U) != 0) {
        return false;
    }
    const bool refused = requester_proof_refused(*client, server, *request);
    const auto store = privilege::RequesterSubmissionStore::open(submissions);
    const auto stored = store.has_value()
                            ? (*store)->lookup(request_id)
                            : privilege::Result<std::optional<privilege::RequesterSubmission>>{
                                  std::unexpected{privilege::Error::denied}};
    const bool finished = client->finish();
    return refused && finished && stored.has_value() && !stored->has_value();
}

[[nodiscard]] auto
broker_requester_proof_rpc_matrix(const privilege::AuthorityInstance &instance,
                                  const privilege::Route &route, const privilege::Scope &scope,
                                  const std::filesystem::path &administrator_enrollment) -> bool {
    constexpr char policy_path[]{"/run/omarchy-privilege-lab/requester-proof-policy.json"};
    constexpr char outcomes_path[]{"/run/omarchy-privilege-lab/requester-proof-outcomes"};
    constexpr char socket_directory[]{"/run/omarchy-privilege-requester-proof"};
    constexpr char socket_path[]{"/run/omarchy-privilege-requester-proof/broker.sock"};
    const auto broker_identity = admission_broker_identity();
    const group *const wheel = ::getgrnam("wheel");
    if (!broker_identity.has_value() || wheel == nullptr) {
        std::cerr << "authority requester rpc stage=identity_or_group\n";
        return false;
    }
    const std::array routes{route};
    const auto policy = broker_policy(instance, routes, 2U, *broker_identity);
    const auto submissions =
        std::filesystem::path{guest_state_root} / ("requester-proof-rpc-" + hex(random_id()));
    if (!policy.has_value() || !make_directory(outcomes_path) || !make_directory(submissions) ||
        !write_rpc_policy(policy_path, instance, routes, 2U, *broker_identity)) {
        std::cerr << "authority requester rpc stage=policy_or_directories\n";
        return false;
    }
    std::ofstream no_backup{submissions / ".nobackup"};
    no_backup.close();
    if (!no_backup.good() || ::chmod((submissions / ".nobackup").c_str(), 0600U) != 0) {
        std::cerr << "authority requester rpc stage=nobackup\n";
        return false;
    }
    const privilege::BrokerSocketEndpoint endpoint{
        .path = socket_path,
        .owner = 0,
        .group = wheel->gr_gid,
        .mode = 0660U,
    };
    if ((::mkdir(socket_directory, 0700U) != 0 && errno != EEXIST) ||
        ::chown(socket_directory, endpoint.owner, endpoint.group) != 0 ||
        ::chmod(socket_directory, 0750U) != 0) {
        std::cerr << "authority requester rpc stage=socket_directory errno=" << errno << '\n';
        return false;
    }
    auto server = privilege::BrokerStatusServer::create_with_routes(
        endpoint, *policy, instance,
        {
            .policy = policy_path,
            .outcomes = outcomes_path,
            .administrator_enrollment = administrator_enrollment,
            .requester_submissions = submissions,
            .requester_signing_key = broker_private_key_path,
            .requester_status_signing_key = broker_private_key_path,
        });
    if (!server.has_value()) {
        std::cerr << "authority requester rpc stage=server error="
                  << static_cast<int>(server.error()) << '\n';
        return false;
    }
    const auto result = requester_proof_rpc_exchange(**server, *policy, instance, route, scope,
                                                     *broker_identity, wheel->gr_gid);
    const auto status_result =
        result.success_and_replay && result.original_caller_exited
            ? requester_status_proof_rpc_exchange(**server, result.notice, result.original_caller,
                                                  *broker_identity, scope, wheel->gr_gid)
            : RequesterStatusRpcResult{};
    const bool invalid_policy_refused =
        status_result.recovered_after_original_exit &&
        status_result.modified_target_signature_refused && status_result.scoped_requester_refused &&
        requester_proof_invalid_policy_refusal(**server, *policy, instance, route, scope,
                                               submissions, policy_path, wheel->gr_gid);
    (*server).reset();
    (void)::unlink(policy_path);
    (void)::rmdir(socket_directory);
    return check(result.success_and_replay,
                 "broker_requester_proof_rpc_success_and_replay_refused") &&
           check(status_result.recovered_after_original_exit,
                 "broker_requester_status_proof_rpc_recovers_after_original_"
                 "caller_exits") &&
           check(status_result.modified_target_signature_refused,
                 "broker_requester_status_proof_rpc_modified_target_signature_"
                 "refused") &&
           check(status_result.scoped_requester_refused,
                 "broker_requester_status_proof_rpc_scoped_requester_refused") &&
           check(invalid_policy_refused, "broker_requester_proof_rpc_invalid_"
                                         "policy_refused_before_submission");
}

[[nodiscard]] auto replace_policy_text(std::string &value, const std::string_view old_text,
                                       const std::string_view new_text) -> std::size_t {
    std::size_t count{};
    std::size_t offset{};
    while ((offset = value.find(old_text, offset)) != std::string::npos) {
        value.replace(offset, old_text.size(), new_text);
        offset += new_text.size();
        ++count;
    }
    return count;
}

[[nodiscard]] auto
public_key_drift_refused_at_admission(const privilege::BrokerSocketEndpoint &endpoint,
                                      const privilege::RootPolicy &policy,
                                      const privilege::AuthorityInstance &instance,
                                      const privilege::BrokerRuntimePaths &paths) -> bool {
    std::ifstream input{paths.policy, std::ios::binary};
    const std::string original{std::istreambuf_iterator<char>{input},
                               std::istreambuf_iterator<char>{}};
    if (!input.is_open() || policy.displayed_keys().size() != 2U) {
        return false;
    }
    const auto &enrolled = policy.displayed_keys()[1];
    auto changed_blob = enrolled.public_key;
    constexpr std::size_t second_key_byte = 4U + 26U + 4U + 1U;
    if (changed_blob.size() <= second_key_byte) {
        return false;
    }
    changed_blob[second_key_byte] ^= std::byte{0x20};
    const auto old_line = printable_hardware_public_key(enrolled.public_key);
    const auto new_line = printable_hardware_public_key(changed_blob);
    const auto new_fingerprint = privilege::fingerprint_public_key_blob(changed_blob);
    if (!old_line.has_value() || !new_line.has_value() || !new_fingerprint.has_value()) {
        return false;
    }
    std::string changed = original;
    const auto line_replacements = replace_policy_text(changed, *old_line, *new_line);
    const auto fingerprint_replacements = replace_policy_text(
        changed, wire_text(enrolled.fingerprint.value), wire_text(new_fingerprint->value));
    if (line_replacements != 1U || fingerprint_replacements < 2U) {
        return false;
    }
    {
        std::ofstream output{paths.policy, std::ios::trunc};
        output << changed;
        if (!output.good()) {
            return false;
        }
    }
    const auto changed_enrollment = privilege::RootPolicy::load_root_owned(paths.policy);
    const auto refused =
        privilege::BrokerStatusServer::create_with_routes(endpoint, policy, instance, paths);
    {
        std::ofstream output{paths.policy, std::ios::trunc};
        output << original;
        if (!output.good()) {
            return false;
        }
    }
    return changed_enrollment.has_value() && !refused.has_value();
}

[[nodiscard]] auto serve_policy_drift_classification(privilege::BrokerStatusServer &server,
                                                     const char *const policy_path,
                                                     const int signal_descriptor) -> bool {
    std::ifstream policy_input{policy_path, std::ios::binary};
    const std::string original_policy{std::istreambuf_iterator<char>{policy_input},
                                      std::istreambuf_iterator<char>{}};
    policy_input.close();
    std::ofstream changed_policy{policy_path, std::ios::trunc};
    changed_policy << "{\n";
    changed_policy.close();
    const char drift_token = 'D';
    const bool served = !original_policy.empty() && changed_policy.good() &&
                        ::write(signal_descriptor, &drift_token, 1) == 1 &&
                        serve_route_rpc_step(server, "policy_drift_classify");
    std::ofstream restored_policy{policy_path, std::ios::trunc};
    restored_policy << original_policy;
    restored_policy.close();
    return served && restored_policy.good();
}

[[nodiscard]] auto report_broker_route_rpc_matrix(const bool completed,
                                                  const bool public_key_drift_refused,
                                                  const bool drift_classification_served,
                                                  const bool maintenance_entered,
                                                  const ServicePrepareProof &proof) -> bool {
    return check(completed, "broker_route_rpc_open_launch_and_close") &&
           check(public_key_drift_refused, "broker_route_rpc_changed_enrolled_"
                                           "public_key_refused_at_admission") &&
           check(completed, "broker_route_rpc_policy_drift_refuses_launch") &&
           check(completed && drift_classification_served,
                 "broker_route_rpc_policy_drift_refuses_classify") &&
           check(completed && maintenance_entered, "broker_route_rpc_maintenance_closes_scope") &&
           check(completed, "broker_route_rpc_status_unknown_and_prepare_unavailable") &&
           check(proof.first_refused && proof.second_refused,
                 "broker_service_legacy_prepare_refused");
}

[[nodiscard]] auto broker_route_rpc_matrix(const privilege::AuthorityInstance &instance,
                                           const privilege::Route &route,
                                           const std::filesystem::path &administrator_enrollment)
    -> bool {
    constexpr char policy_path[]{"/run/omarchy-privilege-lab/broker-route-policy.json"};
    constexpr char outcomes_path[]{"/run/omarchy-privilege-lab/broker-route-outcomes"};
    constexpr char socket_directory[]{"/run/omarchy-privilege-relay"};
    constexpr char socket_path[]{"/run/omarchy-privilege-relay/broker.sock"};
    privilege::Route second_route = route;
    second_route.id.value = random_id().value;
    privilege::Route third_route = route;
    third_route.id.value = random_id().value;
    const std::array routes{route, second_route, third_route};
    const auto policy = broker_policy(instance, routes, 2U);
    const group *const wheel = ::getgrnam("wheel");
    if (!policy.has_value() || wheel == nullptr || !make_directory(outcomes_path) ||
        !write_rpc_policy(policy_path, instance, routes, 2U, enrolled_broker())) {
        return false;
    }
    const privilege::BrokerSocketEndpoint endpoint{
        .path = socket_path,
        .owner = 0,
        .group = wheel->gr_gid,
        .mode = 0660U,
    };
    const bool public_key_drift_refused = public_key_drift_refused_at_admission(
        endpoint, *policy, instance,
        {
            .policy = policy_path,
            .outcomes = outcomes_path,
            .administrator_enrollment = administrator_enrollment,
        });
    struct stat existing_socket{};
    const int lookup_socket = ::lstat(endpoint.path.c_str(), &existing_socket);
    if ((lookup_socket == 0 && !rpc_takeover_fake_socket(endpoint)) ||
        (lookup_socket != 0 && errno != ENOENT)) {
        return false;
    }
    const auto availability = fixed_broker_availability_socket();
    if (!availability || !rpc_fixture_directory(socket_directory, endpoint, policy_path,
                                                "broker_route_rpc_socket_tamper_refused")) {
        return false;
    }
    (void)::unlink(broker_peer_socket);
    Descriptor const peer_listener{::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0)};
    sockaddr_un peer_address{};
    peer_address.sun_family = AF_UNIX;
    std::ranges::copy(std::string_view{broker_peer_socket}, peer_address.sun_path);
    // INVARIANT: broker_peer_socket fits the zero-initialized sockaddr_un.
    const auto *const peer_socket_address = reinterpret_cast<const sockaddr *>(&peer_address);
    if (!peer_listener.valid() ||
        ::bind(peer_listener.get(), peer_socket_address, sizeof(peer_address)) != 0 ||
        ::chown(broker_peer_socket, 1000U, 1000U) != 0 || ::chmod(broker_peer_socket, 0600U) != 0 ||
        ::listen(peer_listener.get(), 1) != 0 ||
        !privilege::KernelPeer::enable_capture(peer_listener.get()).has_value()) {
        return false;
    }
    auto server = privilege::BrokerStatusServer::create_with_routes(
        {.path = socket_path, .owner = 0, .group = wheel->gr_gid, .mode = 0660U}, *policy, instance,
        {
            .policy = policy_path,
            .outcomes = outcomes_path,
            .administrator_enrollment = administrator_enrollment,
        });
    if (!server.has_value()) {
        std::cerr << "authority broker route server error=" << static_cast<int>(server.error())
                  << '\n';
        return false;
    }
    if (!rpc_excluded_group_refused(socket_path)) {
        return false;
    }
    std::array<int, 2> maintenance_pipe{};
    if (::pipe2(maintenance_pipe.data(), O_CLOEXEC) != 0) {
        return false;
    }
    Descriptor maintenance_read{maintenance_pipe[0]};
    Descriptor maintenance_write{maintenance_pipe[1]};
    const int child = ::fork();
    if (child == 0) {
        maintenance_write.reset();
        _exit(
            rpc_route_client(socket_path, route, second_route, third_route, maintenance_read.get())
                ? 0
                : 1);
    }
    maintenance_read.reset();
    (void)::alarm(30U);
    if (child < 0) {
        return false;
    }
    const bool opened = serve_route_rpc_step(**server, "open");
    const bool launched = opened && serve_route_rpc_step(**server, "launch") &&
                          serve_route_rpc_step(**server, "list") &&
                          serve_route_rpc_step(**server, "duplicate_launch") &&
                          serve_route_rpc_step(**server, "open_second") &&
                          serve_route_rpc_step(**server, "launch_second") &&
                          serve_route_rpc_step(**server, "open_third");
    const ServicePrepareProof proof =
        launched ? service_prepare_proof(**server, peer_listener.get()) : ServicePrepareProof{};
    const bool drift_classification_served =
        launched &&
        serve_policy_drift_classification(**server, policy_path, maintenance_write.get());
    bool maintenance_entered = false;
    const bool served =
        launched && drift_classification_served &&
        serve_rpc_route_sequence(**server, policy_path, maintenance_write, maintenance_entered, 7U);
    int status{};
    maintenance_write.reset();
    const bool child_exited = ::waitpid(child, &status, 0) == child && status == 0;
    (void)::alarm(0U);
    (void)::unlink(policy_path);
    (*server).reset();
    (void)::rmdir(socket_directory);
    const bool completed = served && child_exited;
    return report_broker_route_rpc_matrix(completed, public_key_drift_refused,
                                          drift_classification_served, maintenance_entered, proof);
}

[[nodiscard]] auto root_relay_artifact_launches(privilege::BrokerStatusServer &server,
                                                const char *const socket_path,
                                                const privilege::Route &route) -> bool {
    constexpr char launcher_path[]{"/usr/libexec/omarchy-privilege/privilege-scoped-relay"};
    constexpr char candidate_path[] =
        "/usr/libexec/omarchy-privilege/privilege-scoped-relay-candidate";
    constexpr char backup_path[] =
        "/usr/libexec/omarchy-privilege/privilege-scoped-relay-fixture-backup";
    struct stat backup{};
    const int backup_lookup = ::lstat(backup_path, &backup);
    const int backup_errno = errno;
    if (backup_lookup == 0 || backup_errno != ENOENT) {
        std::cerr << "authority root relay backup exists or lookup failed errno=" << backup_errno
                  << '\n';
        return false;
    }
    if (std::rename(launcher_path, backup_path) != 0) {
        std::cerr << "authority root relay backup rename failed errno=" << errno << '\n';
        return false;
    }
    std::error_code copy_error;
    const bool copied = std::filesystem::copy_file(candidate_path, launcher_path,
                                                   std::filesystem::copy_options::none, copy_error);
    const auto proof = copied && !copy_error
                           ? run_scoped_relay_case(
                                 server, socket_path, route, ScopedRelayCompletion::production_eof,
                                 std::chrono::seconds{30}, "authority root relay artifact client")
                           : ScopedRelayRun{};
    const bool restored = std::rename(backup_path, launcher_path) == 0;
    if (!copied || copy_error || !proof.completed || !proof.child_succeeded || !restored) {
        std::cerr << "authority root relay artifact copied=" << copied
                  << " copy_error=" << copy_error.value() << " launched=" << proof.launched
                  << " completed=" << proof.completed << " child=" << proof.child_succeeded
                  << " restored=" << restored << '\n';
    }
    return copied && !copy_error && proof.completed && proof.child_succeeded && restored;
}

[[nodiscard]] auto root_relay_artifact_target_admission_probe(privilege::BrokerStatusServer &server,
                                                              const char *const socket_path,
                                                              const privilege::RootPolicy &policy,
                                                              const privilege::Route &route)
    -> bool {
    constexpr char launcher_path[]{"/usr/libexec/omarchy-privilege/privilege-scoped-relay"};
    constexpr char candidate_path[] =
        "/usr/libexec/omarchy-privilege/privilege-scoped-relay-candidate";
    constexpr char backup_path[] =
        "/usr/libexec/omarchy-privilege/privilege-scoped-relay-fixture-backup";
    struct stat backup{};
    const int backup_lookup = ::lstat(backup_path, &backup);
    const int backup_errno = errno;
    if (backup_lookup == 0 || backup_errno != ENOENT ||
        std::rename(launcher_path, backup_path) != 0) {
        return false;
    }
    std::error_code copy_error;
    const bool copied = std::filesystem::copy_file(candidate_path, launcher_path,
                                                   std::filesystem::copy_options::none, copy_error);
    const bool proved = copied && !copy_error &&
                        target_admission_probe_live_scoped(server, socket_path, policy, route);
    const bool restored = std::rename(backup_path, launcher_path) == 0;
    if (!proved || !restored) {
        std::cerr << "authority root relay admission copied=" << copied
                  << " copy_error=" << copy_error.value() << " restored=" << restored << '\n';
    }
    return proved && restored;
}

struct V4PolicyDriftProof final {
    bool signed_success{};
    bool removed_key{};
    bool lowered_flag{};
    bool relay_restored{};
};

[[nodiscard]] auto root_relay_artifact_v4_policy_drift_probes(
    const privilege::BrokerSocketEndpoint &endpoint, const char *const socket_path,
    const privilege::RootPolicy &policy, const privilege::AuthorityInstance &instance,
    const privilege::Route &route, const privilege::BrokerRuntimePaths &paths)
    -> V4PolicyDriftProof {
    constexpr char launcher_path[]{"/usr/libexec/omarchy-privilege/privilege-scoped-relay"};
    constexpr char candidate_path[] =
        "/usr/libexec/omarchy-privilege/privilege-scoped-relay-candidate";
    constexpr char backup_path[] =
        "/usr/libexec/omarchy-privilege/privilege-scoped-relay-fixture-backup";
    struct stat backup{};
    const int backup_lookup = ::lstat(backup_path, &backup);
    const int backup_errno = errno;
    if (backup_lookup == 0 || backup_errno != ENOENT ||
        std::rename(launcher_path, backup_path) != 0) {
        return {};
    }
    std::error_code copy_error;
    const bool copied = std::filesystem::copy_file(candidate_path, launcher_path,
                                                   std::filesystem::copy_options::none, copy_error);
    auto success_server =
        copied && !copy_error
            ? privilege::BrokerStatusServer::create_with_routes(endpoint, policy, instance, paths)
            : privilege::Result<std::unique_ptr<privilege::BrokerStatusServer>>{
                  std::unexpected{privilege::Error::denied}};
    const bool signed_success =
        success_server.has_value() && v4_signed_seat_proof_commits_and_finishes_zero(
                                          **success_server, socket_path, policy, route);
    if (success_server.has_value()) {
        success_server->reset();
    }
    auto removed_key_server =
        copied && !copy_error
            ? privilege::BrokerStatusServer::create_with_routes(endpoint, policy, instance, paths)
            : privilege::Result<std::unique_ptr<privilege::BrokerStatusServer>>{
                  std::unexpected{privilege::Error::denied}};
    const bool removed_key = removed_key_server.has_value() &&
                             v4_removed_key_refuses_at_authority_before_verify(
                                 **removed_key_server, socket_path, policy, route, paths.policy);
    if (removed_key_server.has_value()) {
        removed_key_server->reset();
    }
    auto lowered_flag_server =
        copied && !copy_error
            ? privilege::BrokerStatusServer::create_with_routes(endpoint, policy, instance, paths)
            : privilege::Result<std::unique_ptr<privilege::BrokerStatusServer>>{
                  std::unexpected{privilege::Error::denied}};
    const bool lowered_flag =
        lowered_flag_server.has_value() &&
        v4_lowered_flag_settles_pending_job_not_started(*lowered_flag_server, endpoint, socket_path,
                                                        policy, instance, route, paths);
    const bool restored = std::rename(backup_path, launcher_path) == 0;
    if (!signed_success || !removed_key || !lowered_flag || !restored) {
        std::cerr << "authority root relay v4 copied=" << copied
                  << " copy_error=" << copy_error.value() << " signed_success=" << signed_success
                  << " removed_key=" << removed_key << " lowered_flag=" << lowered_flag
                  << " restored=" << restored << '\n';
    }
    return {
        .signed_success = copied && !copy_error && signed_success,
        .removed_key = copied && !copy_error && removed_key,
        .lowered_flag = copied && !copy_error && lowered_flag,
        .relay_restored = restored,
    };
}

struct AdmissionChildExit final {
    int pid{};
    ChildExit exit;
};

[[nodiscard]] auto run_target_admission_child(
    const privilege::BrokerSocketEndpoint &endpoint, const char *const socket_path,
    const char *const policy_path, const privilege::RootPolicy &policy,
    const privilege::AuthorityInstance &instance, const privilege::Route &route,
    const privilege::MachineIdentity &broker_identity, const privilege::BrokerRuntimePaths &paths)
    -> AdmissionChildExit {
    const int child = ::fork();
    if (child == 0) {
        auto server =
            privilege::BrokerStatusServer::create_with_routes(endpoint, policy, instance, paths);
        bool proved{};
        if (server.has_value()) {
            proved =
                root_relay_artifact_target_admission_probe(**server, socket_path, policy, route);
            (*server).reset();
        }
        const std::array routes{route};
        const auto v4_policy = broker_policy(instance, routes, 2U, broker_identity, true);
        const bool written =
            v4_policy.has_value() &&
            write_rpc_policy(policy_path, instance, routes, 2U, broker_identity, true);
        const V4PolicyDriftProof v4 =
            written ? root_relay_artifact_v4_policy_drift_probes(endpoint, socket_path, *v4_policy,
                                                                 instance, route, paths)
                    : V4PolicyDriftProof{};
        (void)::unlink(socket_path);
        const bool v4_ok = check(v4.signed_success && v4.relay_restored,
                                 "v4_signed_seat_proof_commits_and_finishes_zero") &&
                           check(v4.removed_key && v4.relay_restored,
                                 "v4_removed_key_refuses_at_authority_before_verify") &&
                           check(v4.lowered_flag && v4.relay_restored,
                                 "v4_lowered_flag_settles_pending_job_not_started");
        _exit(proved && v4_ok ? 0 : 1);
    }
    return {
        .pid = child,
        .exit = wait_for_child_exit(child, std::chrono::seconds{20}),
    };
}

[[nodiscard]] auto
broker_scoped_relay_rpc_matrix(const privilege::AuthorityInstance &instance,
                               const privilege::Route &route,
                               const std::filesystem::path &administrator_enrollment) -> bool {
    constexpr char policy_path[]{"/run/omarchy-privilege-lab/broker-relay-policy.json"};
    constexpr char outcomes_path[]{"/run/omarchy-privilege-lab/broker-relay-outcomes"};
    constexpr char socket_directory[]{"/run/omarchy-privilege-broker"};
    constexpr char socket_path[]{"/run/omarchy-privilege-broker/broker.sock"};
    const std::array routes{route};
    const auto broker_identity = admission_broker_identity();
    if (!broker_identity.has_value()) {
        return false;
    }
    const auto policy = broker_policy(instance, routes, 2U, *broker_identity);
    const group *const wheel = ::getgrnam("wheel");
    if (!policy.has_value() || wheel == nullptr || !make_directory(outcomes_path) ||
        !write_rpc_policy(policy_path, instance, routes, 2U, *broker_identity)) {
        return false;
    }
    const privilege::BrokerSocketEndpoint endpoint{
        .path = socket_path,
        .owner = 0,
        .group = wheel->gr_gid,
        .mode = 0660U,
    };
    if (!rpc_takeover_fake_socket(endpoint) ||
        !rpc_fixture_directory(socket_directory, endpoint, policy_path,
                               "broker_scoped_relay_rpc_socket_tamper_refused")) {
        return false;
    }
    auto server = privilege::BrokerStatusServer::create_with_routes(
        endpoint, *policy, instance,
        {
            .policy = policy_path,
            .outcomes = outcomes_path,
            .administrator_enrollment = administrator_enrollment,
            .target_challenge_signing_key = broker_private_key_path,
        });
    if (!server.has_value()) {
        return false;
    }
    (void)::alarm(30U);
    const auto completed = run_scoped_relay_case(
        **server, socket_path, route, ScopedRelayCompletion::release_then_close,
        std::chrono::seconds{30}, "authority scoped relay rpc client");
    const auto live =
        completed.child_succeeded
            ? run_scoped_relay_case(**server, socket_path, route,
                                    ScopedRelayCompletion::close_while_live,
                                    std::chrono::seconds{30}, "authority scoped relay close client")
            : ScopedRelayRun{};
    const auto expiry = live.child_succeeded
                            ? run_scoped_relay_case(**server, socket_path, route,
                                                    ScopedRelayCompletion::wait_for_expiry,
                                                    std::chrono::milliseconds{100},
                                                    "authority scoped relay expiry client")
                            : ScopedRelayRun{};
    const bool invalid_capability_reaped =
        expiry.child_succeeded && controller_rejects_invalid_capability_and_reaps_relay(route);
    const bool production_relay =
        invalid_capability_reaped && root_relay_artifact_launches(**server, socket_path, route);
    (*server).reset();
    (void)::unlink(socket_path);
    (void)::alarm(0U);
    const privilege::BrokerRuntimePaths paths{
        .policy = policy_path,
        .outcomes = outcomes_path,
        .administrator_enrollment = administrator_enrollment,
        .target_challenge_signing_key = broker_private_key_path,
    };
    const AdmissionChildExit admission = run_target_admission_child(
        endpoint, socket_path, policy_path, *policy, instance, route, *broker_identity, paths);
    if (admission.pid > 0 && !admission.exit.reaped) {
        terminate_unreaped_child(admission.pid, "authority target admission probe");
    }
    constexpr char launcher_path[]{"/usr/libexec/omarchy-privilege/privilege-scoped-relay"};
    constexpr char backup_path[]{
        "/usr/libexec/omarchy-privilege/privilege-scoped-relay-fixture-backup",
    };
    struct stat backup{};
    const int backup_lookup = ::lstat(backup_path, &backup);
    const int backup_errno = errno;
    const bool original_restored = backup_lookup == 0
                                       ? S_ISREG(backup.st_mode) && backup.st_uid == 0U &&
                                             ::rename(backup_path, launcher_path) == 0
                                       : backup_errno == ENOENT;
    const bool target_admission_probe = admission.exit.succeeded && original_restored;
    (void)::unlink(socket_path);
    (void)::unlink(policy_path);
    (void)::rmdir(socket_directory);
    return check(completed.completed && completed.child_succeeded,
                 "broker_scoped_relay_rpc_launches_after_ack") &&
           check(completed.completed && completed.child_succeeded,
                 "broker_scoped_relay_rpc_returns_exactly_one_pidfd_and_streams") &&
           check(live.completed && live.child_succeeded,
                 "broker_scoped_relay_rpc_close_reaps_unclaimed_relay") &&
           check(expiry.completed && expiry.child_succeeded,
                 "broker_scoped_relay_rpc_expiry_reaps_unclaimed_relay") &&
           check(production_relay, "broker_scoped_relay_rpc_root_artifact_launches") &&
           check(target_admission_probe, "broker_target_admission_probe_live_scoped_precommit") &&
           check(invalid_capability_reaped,
                 "controller_invalid_capability_reaps_relay_before_return");
}

auto receive_broker_peer(int listener)
    -> std::optional<std::pair<Descriptor, privilege::KernelPeer>> {
    pollfd incoming{.fd = listener, .events = POLLIN, .revents = 0};
    if (::poll(&incoming, 1, 10'000) != 1 ||
        (static_cast<unsigned int>(incoming.revents) & static_cast<unsigned int>(POLLIN)) == 0U) {
        return std::nullopt;
    }
    Descriptor client{::accept4(listener, nullptr, nullptr, SOCK_CLOEXEC)};
    if (!client.valid() || !privilege::KernelPeer::enable_capture(client.get()).has_value()) {
        return std::nullopt;
    }
    pollfd message{.fd = client.get(), .events = POLLIN, .revents = 0};
    if (::poll(&message, 1, 10'000) != 1 ||
        (static_cast<unsigned int>(message.revents) & static_cast<unsigned int>(POLLIN)) == 0U) {
        return std::nullopt;
    }
    std::array<std::byte, 1> payload{};
    auto received = privilege::KernelPeer::receive(client.get(), payload);
    if (!received.has_value() || received->second != 1U || payload.front() != std::byte{'B'}) {
        return std::nullopt;
    }
    return std::pair{std::move(client), std::move(received->first)};
}

auto service_prepare_proof(privilege::BrokerStatusServer &server, const int peer_listener)
    -> ServicePrepareProof {
    std::cerr << "authority route rpc stage=first_peer begin\n";
    auto peer = receive_broker_peer(peer_listener);
    std::cerr << "authority route rpc stage=first_peer received=" << peer.has_value() << '\n';
    std::cerr << "authority route rpc stage=second_peer begin\n";
    auto second_peer = receive_broker_peer(peer_listener);
    std::cerr << "authority route rpc stage=second_peer received=" << second_peer.has_value()
              << '\n';
    const auto first_invocation = invocation_for(random_id());
    const auto second_invocation = invocation_for(random_id());
    if (!peer.has_value() || !second_peer.has_value() || !first_invocation.has_value() ||
        !second_invocation.has_value()) {
        return {};
    }
    const auto first = server.prepare_internal(
        peer->second, {.request_id = random_id(), .invocation = *first_invocation});
    const auto second = server.prepare_internal(
        second_peer->second, {.request_id = random_id(), .invocation = *second_invocation});
    return {
        .first_refused = !first.has_value(),
        .second_refused = !second.has_value(),
    };
}

auto broker_route_management_matrix(const privilege::AuthorityInstance &instance,
                                    privilege::Route route) -> bool {
    const auto failed = [](const std::string_view stage) {
        std::cerr << "route management stage=" << stage << '\n';
        return false;
    };
    route.remaining_lifetime = std::chrono::minutes{2};
    const auto broker_identity = admission_broker_identity();
    auto policy =
        broker_identity.has_value()
            ? broker_policy(instance, route, 2U, *broker_identity)
            : privilege::Result<privilege::RootPolicy>{std::unexpected{privilege::Error::denied}};
    auto broker = policy.has_value() ? privilege::Broker::create(*policy)
                                     : privilege::Result<std::unique_ptr<privilege::Broker>>{
                                           std::unexpected{privilege::Error::denied}};
    if (!broker.has_value()) {
        return failed("broker");
    }
    const privilege::OpenRequest open{
        .route_id = route.id,
        .requested_lifetime = route.remaining_lifetime,
        .selected_key = route.selected_key,
    };
    privilege::ProcessIdentity opener_identity{};
    {
        auto opener = held_uid_1000_peer();
        if (!opener.has_value()) {
            return failed("opener");
        }
        opener_identity = opener->peer().process();
        const auto opened = (*broker)->handle(
            opener->peer(), {.operation = privilege::BrokerOperation::open, .payload = open});
        if (!opened.has_value() || !std::holds_alternative<privilege::RouteLease>(*opened)) {
            return failed("open");
        }
    }
    auto later = held_uid_1000_peer();
    auto wrong_uid = held_uid_1000_peer(1001U, 1001U);
    if (!later.has_value() || !wrong_uid.has_value()) {
        return failed("later_or_wrong_uid");
    }
    const privilege::Request list{
        .operation = privilege::BrokerOperation::list,
        .payload = privilege::ListRequest{},
    };
    const privilege::LaunchRequest launch{
        .route_id = route.id,
        .argv = {bytes(guest_program), bytes("broker-peer")},
    };
    const privilege::Request close{
        .operation = privilege::BrokerOperation::close,
        .payload = privilege::CloseRequest{.route_id = route.id},
    };
    const auto wrong_list = (*broker)->handle(wrong_uid->peer(), list);
    const auto wrong_launch = (*broker)->handle(
        wrong_uid->peer(), {.operation = privilege::BrokerOperation::launch, .payload = launch});
    const auto wrong_close = (*broker)->handle(wrong_uid->peer(), close);
    const auto *const wrong_routes =
        wrong_list.has_value() ? std::get_if<privilege::RouteList>(&*wrong_list) : nullptr;
    const bool wrong_uid_refused =
        wrong_routes != nullptr && wrong_routes->leases.empty() && !wrong_launch.has_value() &&
        wrong_launch.error() == privilege::Error::denied && !wrong_close.has_value() &&
        wrong_close.error() == privilege::Error::denied;
    (void)::unlink(broker_peer_socket);
    Descriptor const listener{::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0)};
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    std::ranges::copy(std::string_view{broker_peer_socket}, address.sun_path);
    // INVARIANT: sockaddr_un begins with sa_family_t and broker_peer_socket fits
    // sun_path.
    const auto *socket_address = reinterpret_cast<const sockaddr *>(&address);
    if (!listener.valid() || ::bind(listener.get(), socket_address, sizeof(address)) != 0 ||
        ::chown(broker_peer_socket, 1000U, 1000U) != 0 || ::chmod(broker_peer_socket, 0600) != 0 ||
        ::listen(listener.get(), 1) != 0 ||
        !privilege::KernelPeer::enable_capture(listener.get()).has_value()) {
        return failed("listener");
    }
    const auto launched = (*broker)->handle(
        later->peer(), {.operation = privilege::BrokerOperation::launch, .payload = launch});
    const auto *const scope =
        launched.has_value() ? std::get_if<privilege::Scope>(&*launched) : nullptr;
    if (scope == nullptr) {
        return failed("launch");
    }
    ScopeGuard const scope_guard{*scope, false};
    auto scoped_child = receive_broker_peer(listener.get());
    if (!scoped_child.has_value()) {
        return failed("scoped_child");
    }
    const auto listed = (*broker)->handle(later->peer(), list);
    const auto *const routes =
        listed.has_value() ? std::get_if<privilege::RouteList>(&*listed) : nullptr;
    const privilege::RouteLease *const lease =
        routes != nullptr && routes->leases.size() == 1U ? &routes->leases.front() : nullptr;
    const auto closed = (*broker)->handle(later->peer(), close);
    const bool opener_retained = lease != nullptr && lease->owner.uid == opener_identity.uid &&
                                 lease->owner.pid == opener_identity.pid &&
                                 lease->owner.start_identity == opener_identity.start_identity;
    const bool scope_bound =
        lease != nullptr && lease->scope.has_value() &&
        lease->scope->request_id.value == scope->request_id.value &&
        lease->scope->launcher.uid == scope->launcher.uid &&
        lease->scope->launcher.pid == scope->launcher.pid &&
        lease->scope->launcher.start_identity == scope->launcher.start_identity &&
        lease->scope->cgroup_identity == scope->cgroup_identity &&
        scoped_child->second.process().uid == scope->launcher.uid &&
        scoped_child->second.process().pid == scope->launcher.pid &&
        scoped_child->second.process().start_identity == scope->launcher.start_identity &&
        scoped_child->second.cgroup_identity() == scope->cgroup_identity;
    return wrong_uid_refused && opener_retained && scope_bound && closed.has_value();
}

auto expired_route_lease_refuses_captured_scope(privilege::Broker &broker, HeldPeer &owner,
                                                const privilege::Route &route, const int listener)
    -> bool {
    const privilege::OpenRequest open{
        .route_id = route.id,
        .requested_lifetime = std::chrono::seconds{1},
        .selected_key = route.selected_key,
    };
    const auto opened = broker.handle(
        owner.peer(), {.operation = privilege::BrokerOperation::open, .payload = open});
    const auto *const lease =
        opened.has_value() ? std::get_if<privilege::RouteLease>(&*opened) : nullptr;
    if (lease == nullptr) {
        return false;
    }
    const privilege::LaunchRequest launch{
        .route_id = route.id,
        .argv = {bytes(guest_program), bytes("broker-peer")},
    };
    const auto launched = broker.handle(
        owner.peer(), {.operation = privilege::BrokerOperation::launch, .payload = launch});
    const auto *const scope =
        launched.has_value() ? std::get_if<privilege::Scope>(&*launched) : nullptr;
    const auto lease_deadline =
        std::chrono::duration_cast<std::chrono::nanoseconds>(lease->deadline.time_since_epoch());
    if (scope == nullptr || scope->deadline != lease_deadline) {
        return false;
    }
    ScopeGuard const scope_guard{*scope, false};
    auto captured = receive_broker_peer(listener);
    if (!captured.has_value()) {
        return false;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds{1'200});
    const auto classification = privilege::classify_caller(captured->second);
    const auto active_scope = broker.active_scope_for_remote_peer_internal(captured->second);
    return classification.has_value() &&
           classification->disposition == privilege::ScopeDisposition::refuse &&
           !active_scope.has_value() && active_scope.error() == privilege::Error::denied;
}

auto broker_expiry_matrix(const privilege::AuthorityInstance &instance, privilege::Route route)
    -> bool {
    route.remaining_lifetime = std::chrono::minutes{2};
    const auto broker_identity = admission_broker_identity();
    if (!broker_identity.has_value()) {
        return false;
    }
    auto policy = broker_policy(instance, route, 2U, *broker_identity);
    auto broker = policy.has_value() ? privilege::Broker::create(*policy)
                                     : privilege::Result<std::unique_ptr<privilege::Broker>>{
                                           std::unexpected{privilege::Error::denied}};
    auto owner = held_uid_1000_peer();
    if (!broker.has_value() || !owner.has_value()) {
        return false;
    }
    (void)::unlink(broker_peer_socket);
    Descriptor const listener{::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0)};
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    std::ranges::copy(std::string_view{broker_peer_socket}, address.sun_path);
    // INVARIANT: sockaddr_un begins with sa_family_t and broker_peer_socket fits
    // sun_path.
    const auto *socket_address = reinterpret_cast<const sockaddr *>(&address);
    if (!listener.valid() || ::bind(listener.get(), socket_address, sizeof(address)) != 0 ||
        ::chown(broker_peer_socket, 1000U, 1000U) != 0 || ::chmod(broker_peer_socket, 0600) != 0 ||
        ::listen(listener.get(), 1) != 0 ||
        !privilege::KernelPeer::enable_capture(listener.get()).has_value()) {
        return false;
    }
    return expired_route_lease_refuses_captured_scope(**broker, *owner, route, listener.get());
}

// This disposable guest exercises broker admission without a production relay
// capability. The production BrokerStatusServer always supplies a
// controller-backed binder before challenge retrieval; this fixture proves that
// the Broker calls its mandatory seam on every accepted job.
class FixtureOnwardPrecommitBinder final : public privilege::OnwardPrecommitBinder {
  public:
    [[nodiscard]] auto bind(const privilege::OwnedJob &) -> privilege::Result<void> override {
        ++bind_calls;
        return {};
    }

    unsigned int bind_calls{};
};

auto broker_admission_matrix(const privilege::AuthorityInstance &instance, privilege::Route route,
                             privilege::OutcomeStore &outcomes,
                             const std::filesystem::path &administrator_enrollment,
                             const privilege::VerifiedRuntimeEligibility &eligibility) -> bool {
    const auto failed = [](const std::string_view stage) {
        std::cerr << "admission broker stage=" << stage << '\n';
        return false;
    };
    route.remaining_lifetime = std::chrono::minutes{2};
    const auto broker_identity = admission_broker_identity();
    if (!broker_identity.has_value()) {
        return failed("identity");
    }
    const privilege::MachineIdentity &identity = *broker_identity;
    auto policy = broker_policy(instance, route, 2U, identity);
    if (!policy.has_value()) {
        return failed("policy");
    }
    auto broker = privilege::Broker::create(*policy);
    if (!broker.has_value()) {
        return failed("create");
    }
    privilege::LauncherOptions options;
    options.controller_requirement =
        privilege::LauncherOptions::ControllerRequirement::disposable_guest_compatibility;
    auto launcher = privilege::Launcher::create(instance, route, identity, outcomes,
                                                administrator_enrollment, options);
    auto owner = held_uid_1000_peer();
    if (!launcher.has_value() || !owner.has_value()) {
        return failed("launcher_or_owner");
    }
    const privilege::OpenRequest bad_key{
        .route_id = route.id,
        .requested_lifetime = route.remaining_lifetime,
        .selected_key = {.value = bytes("wrong-key")},
    };
    const auto key_refused =
        !(*broker)
             ->handle(owner->peer(),
                      {.operation = privilege::BrokerOperation::open, .payload = bad_key})
             .has_value();
    const privilege::OpenRequest open{
        .route_id = route.id,
        .requested_lifetime = route.remaining_lifetime,
        .selected_key = route.selected_key,
    };
    if (!key_refused || !(*broker)
                             ->handle(owner->peer(),
                                      {
                                          .operation = privilege::BrokerOperation::open,
                                          .payload = open,
                                      })
                             .has_value()) {
        return failed("open");
    }
    (void)::unlink(broker_peer_socket);
    Descriptor const listener{::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0)};
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    std::ranges::copy(std::string_view{broker_peer_socket}, address.sun_path);
    // INVARIANT: sockaddr_un begins with sa_family_t and broker_peer_socket fits
    // sun_path.
    const auto *socket_address = reinterpret_cast<const sockaddr *>(&address);
    if (!listener.valid() || ::bind(listener.get(), socket_address, sizeof(address)) != 0 ||
        ::chown(broker_peer_socket, 1000U, 1000U) != 0 || ::chmod(broker_peer_socket, 0600) != 0 ||
        ::listen(listener.get(), 1) != 0 ||
        !privilege::KernelPeer::enable_capture(listener.get()).has_value()) {
        return failed("listener");
    }
    const privilege::LaunchRequest launch{
        .route_id = route.id,
        .argv = {bytes(guest_program), bytes("broker-peer")},
    };
    auto launched = (*broker)->handle(
        owner->peer(), {.operation = privilege::BrokerOperation::launch, .payload = launch});
    if (!launched.has_value()) {
        return failed("launch");
    }
    const auto *const leased_scope = std::get_if<privilege::Scope>(&*launched);
    if (leased_scope == nullptr) {
        return failed("scope");
    }
    ScopeGuard const leased_scope_guard{*leased_scope, false};
    auto received = receive_broker_peer(listener.get());
    if (!received.has_value()) {
        return failed("peer");
    }
    auto invocation = invocation_for(random_id());
    if (!invocation.has_value()) {
        return failed("invocation");
    }
    const std::array bindings{
        privilege::BrokerLauncherBinding{
            .route_id = route.id,
            .launcher = **launcher,
        },
    };
    FixtureOnwardPrecommitBinder binder;
    const auto activated = (*broker)->activate_origin_route_internal(received->second, route.id);
    if (!activated.has_value()) {
        return failed("activate");
    }
    const auto first_origin = signed_origin_attestation(*(*broker), *policy, received->second,
                                                        *invocation, random_id(), identity);
    if (!first_origin.has_value()) {
        return failed("first_origin");
    }
    const privilege::OnwardPrepareAndSignRequest first{
        .scope = *leased_scope,
        .invocation = *invocation,
        .attestation = *first_origin,
        .private_key = broker_private_key_path,
    };
    const std::array wrong_bindings{
        privilege::BrokerLauncherBinding{
            .route_id = {.value = random_id().value},
            .launcher = **launcher,
        },
    };
    const auto wrong_route_refused =
        !(*broker)
             ->prepare_and_sign_onward_internal(received->second, first, instance, wrong_bindings,
                                                &eligibility, binder)
             .has_value();
    const auto root_cgroup_procs =
        "/sys/fs/cgroup/omarchy-privilege/s-" + hex(leased_scope->request_id) + "/cgroup.procs";
    auto wrong_uid = held_uid_1000_peer(0U, 0U, root_cgroup_procs);
    if (!wrong_uid.has_value()) {
        return failed("wrong_uid_peer");
    }
    const auto wrong_uid_refused =
        !(*broker)
             ->prepare_and_sign_onward_internal(wrong_uid->peer(), first, instance, bindings,
                                                &eligibility, binder)
             .has_value();
    auto other_scope = privilege::launch_scope(route, {bytes(guest_program), bytes("broker-peer")});
    if (!other_scope.has_value()) {
        return failed("other_scope");
    }
    ScopeGuard const other_scope_guard{*other_scope, false};
    auto other = receive_broker_peer(listener.get());
    if (!other.has_value()) {
        return failed("other_peer");
    }
    const auto wrong_cgroup_refused =
        !(*broker)
             ->prepare_and_sign_onward_internal(other->second, first, instance, bindings,
                                                &eligibility, binder)
             .has_value();
    const auto legacy_refused =
        !(*broker)
             ->prepare_internal(received->second,
                                {.request_id = random_id(), .invocation = *invocation}, instance,
                                bindings)
             .has_value();
    const auto accepted = (*broker)->prepare_and_sign_onward_internal(
        received->second, first, instance, bindings, &eligibility, binder);
    const auto duplicate = (*broker)->prepare_and_sign_onward_internal(
        received->second, first, instance, bindings, &eligibility, binder);
    const privilege::AuthorityInstance stale{};
    const auto authority_refused = (*broker)->prepare_and_sign_onward_internal(
        received->second, first, stale, bindings, &eligibility, binder);
    const auto second_origin = signed_origin_attestation(*(*broker), *policy, received->second,
                                                         *invocation, random_id(), identity);
    if (!accepted.has_value()) {
        const auto classification = privilege::classify_caller(received->second);
        const auto context = (*launcher)->matches_admission_context(instance, route, identity);
        const auto scope_valid = privilege::verify_scope(*leased_scope);
        const auto instance_valid = privilege::verify_instance(instance);
        std::cerr << "admission first prepare error=" << static_cast<int>(accepted.error())
                  << " wrong_route_refused=" << wrong_route_refused
                  << " wrong_uid_refused=" << wrong_uid_refused
                  << " wrong_cgroup_refused=" << wrong_cgroup_refused
                  << " classified=" << classification.has_value()
                  << " peer_descriptors=" << received->second.transferred_descriptor_count()
                  << " peer_uid=" << received->second.process().uid
                  << " scope_uid=" << leased_scope->launcher.uid
                  << " peer_cgroup=" << received->second.cgroup_identity()
                  << " scope_cgroup=" << leased_scope->cgroup_identity
                  << " context=" << context.has_value() << " scope=" << scope_valid.has_value()
                  << " instance=" << instance_valid.has_value() << '\n';
        return failed("first_accepted");
    }
    if (!second_origin.has_value()) {
        return failed("second_origin");
    }
    const privilege::OnwardPrepareAndSignRequest second{
        .scope = *leased_scope,
        .invocation = *invocation,
        .attestation = *second_origin,
        .private_key = broker_private_key_path,
    };
    const auto second_accepted = (*broker)->prepare_and_sign_onward_internal(
        received->second, second, instance, bindings, &eligibility, binder);
    const auto cap_origin = signed_origin_attestation(*(*broker), *policy, received->second,
                                                      *invocation, random_id(), identity);
    if (!second_accepted.has_value() || !cap_origin.has_value()) {
        return failed("second_accepted_or_cap_origin");
    }
    const privilege::OnwardPrepareAndSignRequest capped{
        .scope = *leased_scope,
        .invocation = *invocation,
        .attestation = *cap_origin,
        .private_key = broker_private_key_path,
    };
    const auto cap_refused = (*broker)->prepare_and_sign_onward_internal(
        received->second, capped, instance, bindings, &eligibility, binder);
    const auto cancelled = (*launcher)->cancel_job(accepted->job.request_id);
    const auto second_cancelled = (*launcher)->cancel_job(second_accepted->job.request_id);
    const auto retired_origin = signed_origin_attestation(*(*broker), *policy, received->second,
                                                          *invocation, random_id(), identity);
    if (!retired_origin.has_value()) {
        return failed("retired_origin");
    }
    const privilege::OnwardPrepareAndSignRequest retired_request{
        .scope = *leased_scope,
        .invocation = *invocation,
        .attestation = *retired_origin,
        .private_key = broker_private_key_path,
    };
    const auto retired = (*broker)->prepare_and_sign_onward_internal(
        received->second, retired_request, instance, bindings, &eligibility, binder);
    if (!retired.has_value()) {
        return failed("retired");
    }
    const auto closed = (*broker)->close_origin_route_internal(route.id, bindings);
    const auto closed_outcome = outcomes.query(retired->job.request_id);
    const std::array assertions{
        check(wrong_route_refused, "broker_wrong_route_binding_refused"),
        check(wrong_uid_refused, "broker_wrong_uid_refused"),
        check(wrong_cgroup_refused, "broker_wrong_cgroup_refused"),
        check(legacy_refused, "broker_legacy_prepare_refused"),
        check(accepted.has_value(), "broker_accepts_exact_scoped_kernel_peer"),
        check(!duplicate.has_value(), "broker_duplicate_request_refused"),
        check(!authority_refused.has_value(), "broker_invalid_authority_refused"),
        check(second_accepted.has_value(), "broker_second_pending_job_accepted"),
        check(!cap_refused.has_value(), "broker_pending_cap_refused"),
        check(cancelled.has_value(), "broker_fixture_cancels_prepared_request"),
        check(second_cancelled.has_value(), "broker_fixture_cancels_second_request"),
        check(retired.has_value(), "broker_terminal_pending_request_retires"),
        check(binder.bind_calls == 3U, "broker_onward_precommit_binds_before_challenge"),
        check(closed.has_value() && closed_outcome.has_value() &&
                  std::holds_alternative<privilege::NotStarted>(closed_outcome->outcome),
              "broker_target_close_cancels_prepared_request"),
    };
    return std::ranges::all_of(assertions, [](const bool passed) { return passed; });
}

auto owner_matches(const privilege::Result<std::optional<privilege::RequestOwner>> &record,
                   const privilege::Route &route, const privilege::Scope &scope) -> bool {
    if (!record.has_value() || !record->has_value()) {
        return false;
    }
    const privilege::RequestOwner &owner = **record;
    return owner.route_id.value == route.id.value &&
           owner.scope_id.value == scope.request_id.value &&
           owner.scope_cgroup == scope.cgroup_identity &&
           owner.requester_broker.pinned_key == guest_requester_broker().pinned_key &&
           owner.caller_uid == scope.launcher.uid &&
           owner.original_caller.uid == scope.launcher.uid &&
           owner.original_caller.pid == scope.launcher.pid &&
           owner.original_caller.start_identity == scope.launcher.start_identity;
}

auto verified_owner_persists(const privilege::RequestId &finished_id, privilege::Launcher &launcher,
                             privilege::OutcomeStore &outcomes, const privilege::Route &route,
                             const privilege::Scope &scope) -> bool {
    if (!owner_matches(outcomes.request_owner(finished_id), route, scope)) {
        std::cerr << "authority owner stage=finished_record\n";
        return false;
    }
    const auto cancelled_output = random_id();
    auto cancelled_invocation = invocation_for(cancelled_output);
    if (!cancelled_invocation.has_value()) {
        std::cerr << "authority owner stage=cancelled_invocation\n";
        return false;
    }
    auto cancelled_job = launcher.prepare_job(*cancelled_invocation, scope, random_id());
    if (!cancelled_job.has_value()) {
        std::cerr << "authority owner stage=cancelled_prepare\n";
        return false;
    }
    if (!launcher.cancel_job(cancelled_job->request_id).has_value()) {
        std::cerr << "authority owner stage=cancelled_cancel\n";
        return false;
    }
    if (!owner_matches(outcomes.request_owner(cancelled_job->request_id), route, scope)) {
        std::cerr << "authority owner stage=cancelled_record\n";
        return false;
    }
    auto reopened =
        privilege::OutcomeStore::open(std::filesystem::path{guest_state_root} / "outcomes");
    // request_owner() reads and validates the durable record on every call.
    // Reopening the same directory while this writer remains alive must fail
    // under the single-writer lock.
    if (reopened.has_value() || reopened.error() != privilege::Error::unavailable) {
        std::cerr << "authority owner stage=second_writer_not_refused\n";
        return false;
    }
    return true;
}

auto prove_reuse(privilege::Launcher &launcher, const privilege::Route &route,
                 const privilege::Scope &scope, const privilege::RequestId &request_id,
                 const privilege::ApprovalReceipt &receipt, const privilege::ByteView public_key)
    -> bool {
    const auto second_output = random_id();
    auto second_invocation = invocation_for(second_output);
    if (!second_invocation.has_value()) {
        return false;
    }
    auto second_job = launcher.prepare_job(*second_invocation, scope);
    if (!second_job.has_value() ||
        !check(second_job->request_id.value != request_id.value &&
                   second_job->request_id.value != scope.request_id.value,
               "two_jobs_one_scope_fresh_ids")) {
        return false;
    }
    if (!attach_guest_turn(launcher, *second_job)) {
        return false;
    }
    auto const replay = launcher.commit_job(*second_job, receipt);
    auto replay_outcome = launcher.query_outcome(second_job->request_id);
    if (!check(!replay.has_value() && replay_outcome.has_value() &&
                   std::holds_alternative<privilege::NotStarted>(replay_outcome->outcome) &&
                   second_job->parent.pid == 0 && second_job->child.pid == 0 &&
                   !std::filesystem::exists(observation_path(second_output)),
               "old_receipt_refused_for_new_job")) {
        return false;
    }
    const auto third_output = random_id();
    auto third_invocation = invocation_for(third_output);
    if (!third_invocation.has_value()) {
        return false;
    }
    auto third_job = launcher.prepare_job(*third_invocation, scope);
    if (!third_job.has_value() || third_job->request_id.value == second_job->request_id.value ||
        third_job->request_id.value == request_id.value) {
        return false;
    }
    auto third_receipt = verified_receipt(launcher, *third_job, route, public_key);
    if (!third_receipt.has_value() || !attach_guest_turn(launcher, *third_job)) {
        return false;
    }
    auto third_result = launcher.commit_job(*third_job, *third_receipt);
    auto authenticated = launcher.authentication_observed(third_job->request_id);
    return check(third_result.has_value() && finished_zero(*third_result) &&
                     authenticated.has_value() && *authenticated &&
                     std::filesystem::exists(observation_path(third_output)) &&
                     !std::filesystem::exists(observation_path(second_output)),
                 "second_fresh_approval_required");
}

auto run_multiple(privilege::Launcher &launcher, const privilege::Route &route,
                  const privilege::Scope &scope, const privilege::ByteView public_key) -> bool {
    const auto first_output = random_id();
    auto first_invocation = invocation_for(first_output);
    if (!first_invocation.has_value()) {
        return false;
    }
    auto first_job = launcher.prepare_job(*first_invocation, scope);
    if (!first_job.has_value()) {
        std::cerr << "authority multiple stage=first_prepare\n";
        return false;
    }
    auto first_receipt = verified_receipt(launcher, *first_job, route, public_key);
    if (!first_receipt.has_value() || !attach_guest_turn(launcher, *first_job)) {
        std::cerr << "authority multiple stage=first_receipt_or_turn\n";
        return false;
    }
    auto first_result = launcher.commit_job(*first_job, *first_receipt);
    auto authenticated = launcher.authentication_observed(first_job->request_id);
    if (!first_result.has_value() || !finished_zero(*first_result) || !authenticated.has_value() ||
        !*authenticated || !std::filesystem::exists(observation_path(first_output))) {
        std::cerr << "authority multiple stage=first_commit\n";
        return false;
    }
    return prove_reuse(launcher, route, scope, first_job->request_id, *first_receipt, public_key);
}

auto prove_disallowed(const privilege::AuthorityInstance &instance, const privilege::Route &route,
                      const privilege::Scope &scope, privilege::OutcomeStore &outcomes,
                      const privilege::ByteView public_key) -> bool {
    const std::filesystem::path disallowed_enrollment =
        std::filesystem::path{guest_state_root} / "disallowed-administrator";
    {
        std::ofstream output{disallowed_enrollment};
        output << "version=1\nuid=65534\n";
    }
    if (::chmod(disallowed_enrollment.c_str(), 0600) != 0) {
        return false;
    }
    auto restricted_launcher = privilege::Launcher::create(
        instance, route, guest_requester_broker(), outcomes, disallowed_enrollment,
        privilege::LauncherOptions{
            .pending_approval_timeout = std::chrono::seconds{3},
            .controller_requirement =
                privilege::LauncherOptions::ControllerRequirement::disposable_guest_compatibility,
        });
    if (!restricted_launcher.has_value()) {
        std::cerr << "authority disallowed stage=launcher_create error="
                  << static_cast<int>(restricted_launcher.error()) << '\n';
        return false;
    }
    const auto disallowed_output = random_id();
    auto disallowed_invocation = invocation_for(disallowed_output);
    if (!disallowed_invocation.has_value()) {
        std::cerr << "authority disallowed stage=invocation error="
                  << static_cast<int>(disallowed_invocation.error()) << '\n';
        return false;
    }
    auto disallowed_job = (*restricted_launcher)->prepare_job(*disallowed_invocation, scope);
    if (!disallowed_job.has_value()) {
        std::cerr << "authority disallowed stage=prepare error="
                  << static_cast<int>(disallowed_job.error()) << '\n';
        return false;
    }
    auto disallowed_receipt =
        verified_receipt(**restricted_launcher, *disallowed_job, route, public_key);
    if (!disallowed_receipt.has_value()) {
        std::cerr << "authority disallowed stage=receipt\n";
        return false;
    }
    if (!attach_guest_turn(**restricted_launcher, *disallowed_job)) {
        std::cerr << "authority disallowed stage=turn\n";
        return false;
    }
    auto const disallowed_result =
        (*restricted_launcher)->commit_job(*disallowed_job, *disallowed_receipt);
    auto identity_refused =
        (*restricted_launcher)->identity_refusal_observed(disallowed_job->request_id);
    return check(disallowed_result.has_value() && identity_refused.has_value() &&
                     *identity_refused &&
                     !std::filesystem::exists(observation_path(disallowed_output)),
                 "disallowed_identity_rejected");
}

auto prove_forms_and_paths(privilege::Launcher &launcher, const privilege::Scope &scope,
                           const privilege::Invocation &original_invocation) -> bool {
    const auto rejected_before_approval =
        [&launcher, &scope](const privilege::Invocation &invocation,
                            const privilege::RequestId &output, const std::string_view name) {
            return check(!launcher.prepare_job(invocation, scope, random_id()).has_value() &&
                             !std::filesystem::exists(observation_path(output)),
                         name);
        };
    const auto relative_output = random_id();
    auto malformed = original_invocation;
    malformed.executable.path = bytes("usr/local/libexec/privilege_authority_suite");
    malformed.argv.front() = malformed.executable.path;
    malformed.argv.back() = bytes(hex(relative_output));
    if (!rejected_before_approval(malformed, relative_output, "relative_path_refused")) {
        return false;
    }
    const auto unsupported_output = random_id();
    malformed = original_invocation;
    malformed.working_directory = bytes("/tmp");
    malformed.argv.back() = bytes(hex(unsupported_output));
    if (!rejected_before_approval(malformed, unsupported_output, "unsupported_form_refused")) {
        return false;
    }

    const std::filesystem::path writable =
        std::filesystem::path{guest_executable_root} / "writable";
    {
        std::ofstream output{writable};
        output << "#!/bin/sh\nexit 0\n";
    }
    if (::chmod(writable.c_str(), 0757) != 0) {
        return false;
    }
    const auto writable_output = random_id();
    malformed = original_invocation;
    malformed.executable.path = bytes(writable.native());
    malformed.argv.front() = malformed.executable.path;
    malformed.argv.back() = bytes(hex(writable_output));
    if (!check(
            !privilege::measure_executable_identity(malformed.executable.path, 1000U).has_value() &&
                !launcher.prepare_job(malformed, scope, random_id()).has_value() &&
                !std::filesystem::exists(observation_path(writable_output)),
            "writable_executable_refused")) {
        return false;
    }
    const std::filesystem::path writable_parent =
        std::filesystem::path{guest_executable_root} / "writable-parent";
    if (!std::filesystem::create_directory(writable_parent) ||
        ::chmod(writable_parent.c_str(), 0777) != 0) {
        return false;
    }
    {
        std::ofstream const marker{writable_parent / ".nobackup"};
    }
    const std::filesystem::path inside = writable_parent / "command";
    {
        std::ofstream output{inside};
        output << "#!/bin/sh\nexit 0\n";
    }
    if (::chmod(inside.c_str(), 0755) != 0) {
        return false;
    }
    const auto ancestor_output = random_id();
    malformed = original_invocation;
    malformed.executable.path = bytes(inside.native());
    malformed.argv.front() = malformed.executable.path;
    malformed.argv.back() = bytes(hex(ancestor_output));
    if (!check(
            !privilege::measure_executable_identity(malformed.executable.path, 1000U).has_value() &&
                !launcher.prepare_job(malformed, scope, random_id()).has_value() &&
                !std::filesystem::exists(observation_path(ancestor_output)),
            "writable_ancestor_refused")) {
        return false;
    }
    const std::filesystem::path nonexecutable =
        std::filesystem::path{guest_executable_root} / "nonexecutable";
    {
        std::ofstream output{nonexecutable};
        output << "test\n";
    }
    if (::chmod(nonexecutable.c_str(), 0644) != 0) {
        return false;
    }
    const auto permissions_output = random_id();
    malformed = original_invocation;
    malformed.executable.path = bytes(nonexecutable.native());
    malformed.argv.front() = malformed.executable.path;
    malformed.argv.back() = bytes(hex(permissions_output));
    if (!check(
            !privilege::measure_executable_identity(malformed.executable.path, 1000U).has_value() &&
                !launcher.prepare_job(malformed, scope, random_id()).has_value() &&
                !std::filesystem::exists(observation_path(permissions_output)),
            "invalid_permissions_refused")) {
        return false;
    }

    const std::filesystem::path replaceable =
        std::filesystem::path{guest_executable_root} / "replaceable";
    std::error_code copy_error;
    std::filesystem::copy_file(guest_program, replaceable,
                               std::filesystem::copy_options::overwrite_existing, copy_error);
    if (copy_error || ::chmod(replaceable.c_str(), 0755) != 0) {
        return false;
    }
    const auto replaced_output = random_id();
    auto replaceable_invocation = invocation_for(replaced_output, replaceable.native());
    if (!replaceable_invocation.has_value()) {
        return false;
    }
    auto replacement_job = launcher.prepare_job(*replaceable_invocation, scope, random_id());
    if (!replacement_job.has_value() ||
        !launcher.approval_challenge(replacement_job->request_id).has_value()) {
        return false;
    }
    const std::filesystem::path old_binary = replaceable.string() + ".old";
    std::filesystem::rename(replaceable, old_binary, copy_error);
    std::filesystem::copy_file(guest_program, replaceable,
                               std::filesystem::copy_options::overwrite_existing, copy_error);
    if (copy_error || ::chmod(replaceable.c_str(), 0755) != 0) {
        return false;
    }
    const auto replacement_challenge = launcher.approval_challenge(replacement_job->request_id);
    const auto replacement_result = launcher.query_outcome(replacement_job->request_id);
    return check(!replacement_challenge.has_value() && replacement_result.has_value() &&
                     std::holds_alternative<privilege::NotStarted>(replacement_result->outcome) &&
                     !std::filesystem::exists(observation_path(replaced_output)),
                 "executable_replacement_refused");
}

auto report_failed_commit(privilege::Launcher &launcher, const privilege::RequestId &request_id,
                          const privilege::Result<privilege::ExecutionResult> &result) -> void {
    std::cerr << "authority stage=commit_result";
    if (!result.has_value()) {
        std::cerr << " error=" << static_cast<int>(result.error());
    } else if (const auto *finished = std::get_if<privilege::Finished>(&result->outcome)) {
        if (const auto *exited = std::get_if<privilege::Exited>(&finished->termination())) {
            std::cerr << " exit=" << exited->status;
        } else {
            std::cerr << " termination=signal";
        }
    } else {
        std::cerr << " outcome=nonterminal";
    }
    const auto observed = launcher.authentication_observed(request_id);
    const auto identity_refused = launcher.identity_refusal_observed(request_id);
    std::cerr << " response2=" << (observed.has_value() && *observed ? 1 : 0)
              << " identity_refused=" << (identity_refused.has_value() && *identity_refused ? 1 : 0)
              << '\n';
}

struct SplitCommitProof final {
    bool committed{};
    bool returned_promptly{};
    bool command_started_before_poll{};
    bool initial_poll_pending{};
    bool independent_job_progressed{};
    std::optional<privilege::ExecutionResult> terminal;
};

[[nodiscard]] auto wait_for_held_command_start(privilege::Launcher &launcher,
                                               privilege::OwnedJob &job) -> bool {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{5};
    while (std::chrono::steady_clock::now() < deadline) {
        const auto polled = launcher.poll_committed_job(job);
        if (!polled.has_value() || polled->has_value()) {
            return false;
        }
        std::ifstream observation{observation_path(job.request_id)};
        const std::string contents{std::istreambuf_iterator<char>{observation},
                                   std::istreambuf_iterator<char>{}};
        if (report_number(contents, "command_end_ns=").has_value()) {
            return false;
        }
        if (report_number(contents, "command_start_ns=").has_value()) {
            return true;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds{10});
    }
    return false;
}

auto exercise_split_commit(privilege::Launcher &launcher, privilege::OwnedJob &job,
                           const privilege::ApprovalReceipt &receipt, const privilege::Scope &scope)
    -> SplitCommitProof {
    SplitCommitProof proof;
    const auto commit_started = std::chrono::steady_clock::now();
    const auto committed = launcher.begin_commit(job, receipt);
    proof.returned_promptly =
        std::chrono::steady_clock::now() - commit_started < std::chrono::seconds{2};
    if (!committed.has_value() ||
        !std::holds_alternative<privilege::Committed>(committed->outcome) ||
        !proof.returned_promptly) {
        return proof;
    }
    proof.committed = true;
    proof.command_started_before_poll = wait_for_held_command_start(launcher, job);
    if (!proof.command_started_before_poll) {
        return proof;
    }
    const auto first_poll = launcher.poll_committed_job(job);
    if (!first_poll.has_value() || first_poll->has_value()) {
        return proof;
    }
    proof.initial_poll_pending = true;

    const auto second_output = random_id();
    const auto second_invocation = invocation_for(second_output);
    if (!second_invocation.has_value()) {
        return proof;
    }
    const auto second_job = launcher.prepare_job(*second_invocation, scope, random_id());
    if (!second_job.has_value() ||
        !launcher.approval_challenge(second_job->request_id).has_value()) {
        return proof;
    }
    const auto second_cancel = launcher.cancel_job(second_job->request_id);
    if (!second_cancel.has_value() ||
        !std::holds_alternative<privilege::NotStarted>(second_cancel->outcome) ||
        std::filesystem::exists(observation_path(second_output))) {
        return proof;
    }
    const auto still_running = launcher.poll_committed_job(job);
    if (!still_running.has_value() || still_running->has_value()) {
        return proof;
    }
    proof.independent_job_progressed = true;

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{6};
    while (std::chrono::steady_clock::now() < deadline) {
        const auto polled = launcher.poll_committed_job(job);
        if (!polled.has_value()) {
            return proof;
        }
        if (polled->has_value()) {
            proof.terminal = **polled;
            return proof;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds{20});
    }
    return proof;
}

auto split_commit_succeeded(const SplitCommitProof &proof, privilege::Launcher &launcher,
                            privilege::OutcomeStore &outcomes, const privilege::Route &route,
                            const privilege::Scope &scope, const privilege::RequestId &request_id)
    -> bool {
    if (!proof.committed || !proof.returned_promptly || !proof.command_started_before_poll ||
        !proof.initial_poll_pending || !proof.independent_job_progressed ||
        !proof.terminal.has_value()) {
        return false;
    }
    if (!finished_zero(*proof.terminal)) {
        std::cerr << "authority split_commit stage=terminal_not_zero\n";
        return false;
    }
    return verified_owner_persists(request_id, launcher, outcomes, route, scope);
}

auto committed_result_never_not_started(const SplitCommitProof &proof) -> bool {
    return proof.terminal.has_value() &&
           !std::holds_alternative<privilege::NotStarted>(proof.terminal->outcome);
}

struct TurnContenderResult final {
    bool reported{};
    bool exited{};
    char blocked{};
    std::int64_t acquired{};
};

auto finish_turn_contender(const int contender_pid, const Descriptor &report,
                           const bool command_completed) -> TurnContenderResult {
    TurnContenderResult result;
    if (!command_completed) {
        (void)::syscall(SYS_kill, contender_pid, 9);
    }
    result.reported = command_completed &&
                      read_exact(report.get(), &result.blocked, sizeof(result.blocked)) &&
                      read_exact(report.get(), &result.acquired, sizeof(result.acquired));
    if (!result.reported) {
        (void)::syscall(SYS_kill, contender_pid, 9);
    }
    int status{};
    result.exited = ::waitpid(contender_pid, &status, 0) == contender_pid && status == 0;
    return result;
}

auto run_with_launcher(privilege::Launcher &launcher, const privilege::AuthorityInstance &instance,
                       privilege::OutcomeStore &outcomes, const privilege::Route &route,
                       const privilege::Scope &scope, const privilege::ByteView public_key,
                       const bool one_request) -> int {
    const auto request_id = random_id();
    auto invocation = invocation_for(request_id, guest_program, true);
    if (!invocation.has_value()) {
        std::cerr << "authority stage=invocation error=" << static_cast<int>(invocation.error())
                  << '\n';
        return 1;
    }
    auto job = launcher.prepare_job(*invocation, scope, request_id);
    if (!job.has_value()) {
        std::cerr << "authority stage=prepare error=" << static_cast<int>(job.error()) << '\n';
        return 1;
    }
    if (!check(prepared_approval_mutations_rejected(launcher, *job, route, public_key),
               "mutated_or_reused_approval_refused_before_commit")) {
        return 1;
    }
    auto receipt = verified_receipt(launcher, *job, route, public_key);
    if (!receipt.has_value()) {
        return 1;
    }
    if (!check(reject_unrelated_turn(launcher, *job), "unrelated_turn_sender_rejected")) {
        std::cerr << "authority stage=unrelated_turn\n";
        return 1;
    }
    if (!attach_guest_turn(launcher, *job)) {
        std::cerr << "authority stage=scoped_turn\n";
        return 1;
    }
    const auto [contender_pid, contender_descriptor] = start_turn_contender();
    if (contender_pid <= 0 || contender_descriptor < 0) {
        std::cerr << "authority stage=turn_contender\n";
        return 1;
    }
    Descriptor const contender_report{contender_descriptor};
    const auto split_commit = exercise_split_commit(launcher, *job, *receipt, scope);
    const auto contender =
        finish_turn_contender(contender_pid, contender_report, split_commit.terminal.has_value());
    if (!split_commit_succeeded(split_commit, launcher, outcomes, route, scope, job->request_id)) {
        std::cerr << "authority split_commit committed=" << split_commit.committed
                  << " prompt_return=" << split_commit.returned_promptly
                  << " command_started=" << split_commit.command_started_before_poll
                  << " first_poll_pending=" << split_commit.initial_poll_pending
                  << " independent_progress=" << split_commit.independent_job_progressed
                  << " completed=" << split_commit.terminal.has_value() << '\n';
        return 1;
    }
    if (!check(split_commit.initial_poll_pending,
               "committed_job_polls_pending_while_held_command_runs") ||
        !check(split_commit.independent_job_progressed,
               "independent_job_progresses_during_committed_execution") ||
        !check(committed_result_never_not_started(split_commit),
               "committed_result_never_becomes_not_started")) {
        return 1;
    }
    auto authenticated = launcher.authentication_observed(request_id);
    auto authenticated_at = launcher.authentication_time(request_id);
    if (!check(authenticated.has_value() && *authenticated, "root_sender_subject_uid_accepted")) {
        return 1;
    }
    std::ifstream observation{observation_path(request_id)};
    std::string const contents{std::istreambuf_iterator<char>{observation},
                               std::istreambuf_iterator<char>{}};
    if (!check(contents.contains("uid=0\neuid=0\n") && contents.contains("env_clean=1\n") &&
                   contents.contains("stdin_null=1\n"),
               "real_uid_and_environment") ||
        !check(contents.contains("cwd_root=1\n"), "command_cwd_is_root") ||
        !check(contents.contains("fd9_closed=1\n") && contents.contains("fd10_closed=1\n"),
               "fd9_released_at_command_start")) {
        return 1;
    }
    const auto command_end = report_number(contents, "command_end_ns=");
    if (!check(contender.reported && contender.exited && contender.blocked == 'B' &&
                   authenticated_at.has_value() && command_end.has_value() &&
                   contender.acquired >= std::chrono::duration_cast<std::chrono::nanoseconds>(
                                             authenticated_at->time_since_epoch())
                                             .count() &&
                   contender.acquired < *command_end,
               "target_turn_blocks_then_releases_during_command")) {
        return 1;
    }

    if (one_request) {
        return 0;
    }

    if (!prove_reuse(launcher, route, scope, request_id, *receipt, public_key) ||
        !prove_disallowed(instance, route, scope, outcomes, public_key) ||
        !prove_forms_and_paths(launcher, scope, *invocation)) {
        return 1;
    }
    return 0;
}

struct ActiveLedgerContext final {
    privilege::AuthorityInstance instance;
    privilege::Route route;
    privilege::Bytes public_key;
    std::unique_ptr<privilege::BrokerStatusServer> replacement_host;
    std::unique_ptr<privilege::OutcomeStore> outcomes;
    std::unique_ptr<ScopeGuard> scope;
    std::unique_ptr<privilege::Launcher> launcher;
};

auto active_route_is_bound(const privilege::AuthorityInstance &instance,
                           const privilege::RootPolicy &policy,
                           const privilege::RouteEnrollment &enrollment,
                           const privilege::ByteView public_key) -> bool {
    const privilege::Route &route = enrollment.route;
    return policy.routes().size() == 1U &&
           policy.boot_identity().value == instance.broker_boot_identity.value &&
           policy.profile().value == instance.profile.value &&
           policy.policy_generation() == instance.policy_generation &&
           route.profile.value == instance.profile.value &&
           route.policy_generation == instance.policy_generation &&
           !route.requester.pinned_key.empty() && !route.target.pinned_key.empty() &&
           !route.seat.pinned_key.empty() && !enrollment.requester_broker.pinned_key.empty() &&
           std::ranges::find(enrollment.caller_uids, 1000U) != enrollment.caller_uids.end() &&
           std::ranges::find(enrollment.administrator_uids, 1000U) !=
               enrollment.administrator_uids.end() &&
           privilege::public_key_matches_fingerprint(public_key, route.selected_key);
}

auto make_active_ledger_context() -> std::optional<ActiveLedgerContext> {
    const auto active = privilege::load_active_instance();
    if (!active.has_value() || !privilege::verify_instance(*active).has_value() ||
        !check(active.has_value(), "active_ledger_loaded_active_instance")) {
        std::cerr << "authority active_ledger stage=active_instance\n";
        return std::nullopt;
    }
    const auto eligibility = privilege::VerifiedRuntimeEligibility::capture_active(*active);
    if (!eligibility.has_value() || !eligibility->matches(*active) ||
        !check(eligibility.has_value(), "active_ledger_runtime_eligibility_captured")) {
        std::cerr << "authority active_ledger stage=runtime_eligibility\n";
        return std::nullopt;
    }
    const auto policy =
        privilege::RootPolicy::load_root_owned(std::filesystem::path{active_root_policy_path});
    if (!policy.has_value() || policy->routes().size() != 1U) {
        std::cerr << "authority active_ledger stage=root_policy\n";
        return std::nullopt;
    }
    const privilege::RouteEnrollment &enrollment = policy->routes().front();
    const privilege::Route &route = enrollment.route;
    const auto public_key = policy->public_key_for_selected(route.selected_key);
    if (!public_key.has_value() ||
        !active_route_is_bound(*active, *policy, enrollment, *public_key) ||
        !check(true, "active_ledger_actual_route_bound")) {
        std::cerr << "authority active_ledger stage=route\n";
        return std::nullopt;
    }
    const auto invocation = active_true_invocation();
    if (!invocation.has_value() || !eligibility->allows(*invocation)) {
        std::cerr << "authority active_ledger stage=reviewed_true_mapping\n";
        return std::nullopt;
    }
    const group *const wheel = ::getgrnam("wheel");
    if (wheel == nullptr) {
        std::cerr << "authority active_ledger stage=replacement_broker_wheel\n";
        return std::nullopt;
    }
    auto replacement_host = privilege::BrokerStatusServer::create(
        {.path = active_broker_socket_path, .owner = 0U, .group = wheel->gr_gid, .mode = 0660U});
    if (!replacement_host.has_value()) {
        std::cerr << "authority active_ledger stage=replacement_broker error="
                  << static_cast<int>(replacement_host.error()) << '\n';
        return std::nullopt;
    }
    auto outcomes = privilege::OutcomeStore::open(active_outcomes_path);
    if (!outcomes.has_value()) {
        std::cerr << "authority active_ledger stage=outcomes error="
                  << static_cast<int>(outcomes.error()) << '\n';
        return std::nullopt;
    }
    (void)::unlink(scope_turn_socket);
    const auto scope =
        privilege::launch_scope(route, {bytes(guest_program), bytes("scope-turn-holder")});
    if (!scope.has_value()) {
        std::cerr << "authority active_ledger stage=scope\n";
        return std::nullopt;
    }
    auto held_scope = std::make_unique<ScopeGuard>(*scope);
    privilege::LauncherOptions options;
    options.controller_requirement =
        privilege::LauncherOptions::ControllerRequirement::disposable_guest_compatibility;
    auto launcher = privilege::Launcher::create(
        *active, route, enrollment.requester_broker, **outcomes,
        std::filesystem::path{active_administrator_enrollment_path}, options);
    if (!launcher.has_value()) {
        std::cerr << "authority active_ledger stage=launcher\n";
        return std::nullopt;
    }
    return ActiveLedgerContext{
        .instance = *active,
        .route = route,
        .public_key = *public_key,
        .replacement_host = std::move(*replacement_host),
        .outcomes = std::move(*outcomes),
        .scope = std::move(held_scope),
        .launcher = std::move(*launcher),
    };
}

auto export_active_ledger_snapshot(ActiveLedgerContext &context,
                                   const privilege::RequestId &request_id,
                                   const std::string_view state, const std::string_view assertion)
    -> bool {
    const auto snapshot = read_active_ledger_snapshot(context.instance, context.route,
                                                      context.scope->get(), request_id, state);
    return snapshot.has_value() && export_active_ledger_snapshot(state, *snapshot) &&
           check(true, assertion);
}

auto poll_active_launcher(privilege::Launcher &launcher, privilege::OwnedJob &job)
    -> std::optional<privilege::ExecutionResult> {
    std::optional<privilege::ExecutionResult> terminal;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{6};
    while (std::chrono::steady_clock::now() < deadline) {
        const auto polled = launcher.poll_committed_job(job);
        if (!polled.has_value()) {
            return std::nullopt;
        }
        if (polled->has_value()) {
            terminal = **polled;
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds{20});
    }
    return terminal;
}

class PreparedJobCleanup final {
  public:
    PreparedJobCleanup(privilege::Launcher &launcher, const privilege::OwnedJob &job)
        : launcher_{launcher}, job_{job} {}
    PreparedJobCleanup(const PreparedJobCleanup &) = delete;
    auto operator=(const PreparedJobCleanup &) -> PreparedJobCleanup & = delete;
    PreparedJobCleanup(PreparedJobCleanup &&) = delete;
    auto operator=(PreparedJobCleanup &&) -> PreparedJobCleanup & = delete;
    ~PreparedJobCleanup() {
        if (!armed_) {
            return;
        }
        const auto cancelled = launcher_.cancel_job(job_.request_id);
        if (!cancelled.has_value()) {
            std::cerr << "authority active_ledger stage=prepared_cleanup error="
                      << static_cast<int>(cancelled.error()) << '\n';
        }
    }

    void disarm_after_commit() {
        if (job_.state != privilege::ExecutionState::not_started) {
            armed_ = false;
        }
    }

  private:
    privilege::Launcher &launcher_;
    const privilege::OwnedJob &job_;
    bool armed_{true};
};

[[nodiscard]] auto audits_interrupted_outcome(ActiveLedgerContext &context,
                                              const privilege::RequestId &id) -> bool {
    const auto audited = context.outcomes->audit_finished_for_lifecycle(id);
    const auto boot = privilege::OutcomeStore::capture_boot_identity();
    if (!audited.has_value() || !boot.has_value()) {
        return false;
    }
    const auto *const signal = std::get_if<privilege::Signaled>(&audited->terminal.termination());
    const auto &scope = context.scope->get();
    std::ifstream file{std::filesystem::path{active_outcomes_path} / ("o-" + hex(id)),
                       std::ios::binary};
    const std::string persisted{std::istreambuf_iterator<char>{file}, {}};
    const bool bytes_match = std::ranges::equal(
        persisted, audited->bytes, [](const char value, const std::uint8_t byte) {
            return static_cast<unsigned char>(value) == byte;
        });
    return signal != nullptr && signal->signal == 15 && bytes_match &&
           audited->boot_identity == boot->bytes() &&
           audited->owner.route_id.value == context.route.id.value &&
           audited->owner.scope_id.value == scope.request_id.value &&
           audited->owner.scope_cgroup == scope.cgroup_identity &&
           audited->owner.original_caller.pid == scope.launcher.pid &&
           audited->owner.original_caller.start_identity == scope.launcher.start_identity;
}

// This suite runs only in the disposable guest. Restore the captured pre-retirement bytes
// after testing modern cleanup to model a legacy guest with the same real terminal outcome.
[[nodiscard]] auto guest_restores_legacy_snapshot(ActiveLedgerContext &context,
                                                  const privilege::RequestId &id,
                                                  const std::string &snapshot) -> bool {
    context.launcher.reset();
    context.scope.reset();
    context.replacement_host.reset();
    context.outcomes.reset();
    const auto directory = active_ledger_directory();
    if (!directory.has_value()) {
        return false;
    }
    const std::string name = hex(id);
    const Descriptor record{
        ::openat(directory->get(), name.c_str(), O_WRONLY | O_TRUNC | O_CLOEXEC | O_NOFOLLOW)};
    if (!record.valid() ||
        !std::cmp_equal(::write(record.get(), snapshot.data(), snapshot.size()), snapshot.size()) ||
        ::fsync(record.get()) != 0) {
        return false;
    }
    const auto pin = privilege::PinnedClosingManagedAuthority::capture();
    if (!pin.has_value() || pin->exited() != privilege::Result<bool>{false}) {
        std::cerr << "authority active_ledger stage=pin_live_managed_authority\n";
        return false;
    }
    const auto premature_replacement = pin->observe_stock_replacement();
    if (premature_replacement != std::unexpected{privilege::Error::denied}) {
        std::cerr << "authority active_ledger stage=live_managed_authority_replacement\n";
        return false;
    }
    const auto &old_authority = pin->observation();
    if (old_authority.process.pid != context.instance.authority_process.pid ||
        old_authority.process.start_identity != context.instance.authority_process.start_identity ||
        old_authority.mount_namespace != context.instance.mount_namespace ||
        old_authority.system_bus_owner != context.instance.system_bus_owner ||
        old_authority.boot.value != context.instance.broker_boot_identity.value ||
        old_authority.generation != context.instance.policy_generation ||
        old_authority.record_digest.size() != 32U) {
        std::cerr << "authority active_ledger stage=closing_managed_authority\n";
        return false;
    }
    std::ofstream fixture_id{guest_interrupted_id_path};
    fixture_id << name << '\n';
    fixture_id.close();
    const auto ledger =
        privilege::AuthenticationSettlementLedger::audit_interrupted_for_lifecycle(id);
    return fixture_id.good() && ledger.has_value() && ledger->bytes == snapshot;
}

[[nodiscard]] auto active_launcher_retires_interrupted_agent(ActiveLedgerContext &context) -> bool {
    const auto invocation = active_true_invocation();
    if (!invocation.has_value()) {
        return false;
    }
    auto job = context.launcher->prepare_job(*invocation, context.scope->get());
    if (!job.has_value()) {
        return false;
    }
    PreparedJobCleanup cleanup{*context.launcher, *job};
    const auto receipt =
        verified_receipt(*context.launcher, *job, context.route, context.public_key);
    if (!receipt.has_value() || !attach_guest_turn(*context.launcher, *job)) {
        return false;
    }
    const auto committed = context.launcher->begin_commit(*job, *receipt);
    cleanup.disarm_after_commit();
    const auto legacy_snapshot = read_active_ledger_snapshot(
        context.instance, context.route, context.scope->get(), job->request_id, "authenticating");
    if (!committed.has_value() ||
        !std::holds_alternative<privilege::Committed>(committed->outcome) ||
        !legacy_snapshot.has_value()) {
        return false;
    }
    if (context.outcomes->audit_finished_for_lifecycle(job->request_id).has_value()) {
        return false;
    }
    constexpr int termination_signal{15};
    const Descriptor pidfd{static_cast<int>(::syscall(SYS_pidfd_open, job->child.pid, 0U))};
    if (!pidfd.valid() || process_start_identity(job->child.pid) != job->child.start_identity ||
        ::syscall(SYS_pidfd_send_signal, pidfd.get(), termination_signal, nullptr, 0U) != 0) {
        return false;
    }
    const auto terminal = poll_active_launcher(*context.launcher, *job);
    const auto persisted = context.launcher->query_outcome(job->request_id);
    const auto authenticated = context.launcher->authentication_observed(job->request_id);
    const auto signaled = [](const privilege::ExecutionResult &result) {
        const auto *const finished = std::get_if<privilege::Finished>(&result.outcome);
        const auto *const signal = finished == nullptr
                                       ? nullptr
                                       : std::get_if<privilege::Signaled>(&finished->termination());
        return signal != nullptr && signal->signal == termination_signal;
    };
    return terminal.has_value() && signaled(*terminal) && persisted.has_value() &&
           signaled(*persisted) && authenticated.has_value() && !*authenticated &&
           audits_interrupted_outcome(context, job->request_id) &&
           read_active_ledger_snapshot(context.instance, context.route, context.scope->get(),
                                       job->request_id, "settled")
               .has_value() &&
           guest_restores_legacy_snapshot(context, job->request_id, *legacy_snapshot);
}

auto run_active_launcher_ledger() -> int {
    auto context = make_active_ledger_context();
    if (!context.has_value()) {
        return 1;
    }
    const auto invocation = active_true_invocation();
    auto job =
        invocation.has_value()
            ? context->launcher->prepare_job(*invocation, context->scope->get())
            : privilege::Result<privilege::OwnedJob>{std::unexpected{privilege::Error::denied}};
    if (!job.has_value()) {
        std::cerr << "authority active_ledger stage=prepared\n";
        return 1;
    }
    PreparedJobCleanup prepared_cleanup{*context->launcher, *job};
    if (!export_active_ledger_snapshot(*context, job->request_id, "prepared",
                                       "active_ledger_prepared_before_challenge")) {
        std::cerr << "authority active_ledger stage=prepared\n";
        return 1;
    }
    const auto receipt =
        verified_receipt(*context->launcher, *job, context->route, context->public_key);
    const auto committed = receipt.has_value() && attach_guest_turn(*context->launcher, *job)
                               ? context->launcher->begin_commit(*job, *receipt)
                               : privilege::Result<privilege::ExecutionResult>{
                                     std::unexpected{privilege::Error::denied}};
    prepared_cleanup.disarm_after_commit();
    if (!committed.has_value() ||
        !std::holds_alternative<privilege::Committed>(committed->outcome) ||
        !export_active_ledger_snapshot(*context, job->request_id, "authenticating",
                                       "active_ledger_authenticating_before_first_poll")) {
        std::cerr << "authority active_ledger stage=begin_or_authenticating\n";
        return 1;
    }
    const auto terminal = poll_active_launcher(*context->launcher, *job);
    const auto authenticated = context->launcher->authentication_observed(job->request_id);
    const auto persisted = context->launcher->query_outcome(job->request_id);
    const bool truthful_outcome = terminal.has_value() && persisted.has_value() &&
                                  finished_zero(*terminal) && finished_zero(*persisted) &&
                                  authenticated.has_value() && *authenticated;
    if (!truthful_outcome ||
        !export_active_ledger_snapshot(*context, job->request_id, "settled",
                                       "active_ledger_settled_after_polkit_receipt") ||
        !check(truthful_outcome, "active_ledger_truthful_finished_zero") ||
        !check(true, "active_ledger_disposable_guest_compatibility_limited")) {
        std::cerr << "authority active_ledger stage=settled_snapshot_or_outcome\n";
        return 1;
    }
    if (!active_launcher_retires_interrupted_agent(*context)) {
        std::cerr << "authority active_ledger stage=interrupted_agent_retirement\n";
        return 1;
    }
    return 0;
}

[[nodiscard]] auto guest_interrupted_request() -> std::optional<privilege::RequestId> {
    std::ifstream file{guest_interrupted_id_path};
    std::string name;
    privilege::RequestId id{};
    if (!std::getline(file, name) || name.size() != id.value.size() * 2U) {
        return std::nullopt;
    }
    for (std::size_t index{}; index < id.value.size(); ++index) {
        const auto digits = std::string_view{name}.substr(index * 2U, 2U);
        unsigned int value{};
        const auto result =
            std::from_chars(digits.data(), digits.data() + digits.size(), value, 16);
        if (result.ec != std::errc{} || result.ptr != digits.data() + digits.size()) {
            return std::nullopt;
        }
        id.value[index] = static_cast<std::byte>(value);
    }
    return id;
}

// Only the disposable guest runs this after the launcher fixture has recorded its immutable
// evidence and the guest has stopped both production units.
[[nodiscard]] auto guest_reconcile_after_failed_sync(const privilege::RequestId &id) -> bool {
    struct stat ledger{};
    if (::stat("/var/lib/omarchy-privilege/authentication-settlement-v1", &ledger) != 0) {
        return false;
    }
    ledger_sync_to_interrupt() = ledger;
    const auto first = privilege::recover_interrupted_authentication(id);
    if (first != std::unexpected{privilege::Error::unavailable} ||
        ledger_sync_to_interrupt().has_value() ||
        privilege::AuthenticationSettlementLedger::audit_interrupted_for_lifecycle(id)
            .has_value() ||
        privilege::acquire_lifecycle_write_lock().has_value()) {
        return false;
    }
    char executable[] = "/usr/libexec/omarchy-privilege/privilege-reactivation-quiesce";
    char operation[] = "--recover-interrupted";
    std::string name = hex(id);
    char *const arguments[]{executable, operation, name.data(), nullptr};
    char *const environment[]{nullptr};
    int child{};
    int status{};
    return ::posix_spawn(&child, executable, nullptr, nullptr, arguments, environment) == 0 &&
           ::waitpid(child, &status, 0) == child && status == 0;
}

[[nodiscard]] auto guest_bind_legacy_broker(const privilege::RequestId &id,
                                            const privilege::ProcessId pid) -> bool {
    const auto audit =
        privilege::AuthenticationSettlementLedger::audit_interrupted_for_lifecycle(id);
    const auto start = process_start_identity(pid);
    const auto directory = active_ledger_directory();
    if (!audit.has_value() || !start.has_value() || !directory.has_value()) {
        return false;
    }
    const std::string original =
        "broker_pid=" + std::to_string(audit->evidence.broker_pid) +
        "\nbroker_start_identity=" + std::to_string(audit->evidence.broker_start_identity) + '\n';
    const auto position = audit->bytes.find(original);
    if (position == std::string::npos) {
        return false;
    }
    std::string changed = audit->bytes;
    changed.replace(position, original.size(),
                    "broker_pid=" + std::to_string(pid) +
                        "\nbroker_start_identity=" + std::to_string(*start) + '\n');
    const auto name = hex(id);
    const Descriptor record{
        ::openat(directory->get(), name.c_str(), O_WRONLY | O_TRUNC | O_CLOEXEC | O_NOFOLLOW)};
    return record.valid() &&
           std::cmp_equal(::write(record.get(), changed.data(), changed.size()), changed.size()) &&
           ::fsync(record.get()) == 0;
}

[[nodiscard]] auto guest_interrupt_mask_publication(const privilege::RequestId &id) -> bool {
    const int worker = ::fork();
    if (worker == 0) {
        interrupt_after_broker_mask_record() = true;
        const auto result = privilege::recover_interrupted_authentication(id);
        ::_exit(result.has_value() ? 0 : 1);
    }
    int status{};
    // Linux wait status stores a normal exit code in bits 8 through 15.
    constexpr int mask_interrupted_status{mask_interrupted_exit * 256};
    return worker > 0 && ::waitpid(worker, &status, 0) == worker &&
           status == mask_interrupted_status &&
           !privilege::acquire_lifecycle_write_lock().has_value();
}

[[nodiscard]] auto guest_interrupt_teardown(const privilege::RequestId &id,
                                            const std::filesystem::path &directory) -> bool {
    const auto pin = privilege::PinnedClosingManagedAuthority::capture();
    if (!pin.has_value() ||
        privilege::publish_interrupted_authority_retirement(id, *pin).has_value()) {
        return false;
    }
    const int worker = ::fork();
    if (worker == 0) {
        interrupt_after_polkit_teardown() = true;
        const auto result = privilege::recover_interrupted_authentication(id);
        ::_exit(result.has_value() ? 0 : 1);
    }
    int status{};
    // Linux wait status stores a normal exit code in bits 8 through 15.
    constexpr int teardown_interrupted_status{teardown_interrupted_exit * 256};
    if (worker < 0 || ::waitpid(worker, &status, 0) != worker ||
        status != teardown_interrupted_status) {
        return false;
    }
    const std::string name = hex(id);
    return pin->observe_stock_replacement().has_value() &&
           std::filesystem::exists(directory / ("teardown-" + name)) &&
           !std::filesystem::exists(directory / ("retired-" + name)) &&
           !privilege::acquire_lifecycle_write_lock().has_value();
}

auto verify_guest_stock_replacement(const privilege::ProcessId broker) -> int {
    const std::filesystem::path directory{
        "/var/lib/omarchy-privilege/interrupted-authentication-archive-v1"};
    const auto id = guest_interrupted_request();
    if (!id.has_value() || !guest_bind_legacy_broker(*id, broker)) {
        std::cerr << "authority replacement stage=archive_request\n";
        return 1;
    }
    const auto receipt = directory / ("retired-" + hex(*id));
    const auto pending = directory.parent_path() / privilege::interrupted_recovery_name;
    if (!guest_interrupt_mask_publication(*id) || !guest_interrupt_teardown(*id, directory) ||
        process_start_identity(broker).has_value()) {
        std::cerr << "authority replacement stage=retire_running_broker\n";
        return 1;
    }
    std::ifstream pending_file{pending, std::ios::binary};
    const std::string original_journal{std::istreambuf_iterator<char>{pending_file}, {}};
    if (!guest_reconcile_after_failed_sync(*id) ||
        !privilege::acquire_lifecycle_write_lock().has_value()) {
        std::cerr << "authority replacement stage=reconcile_retired_ledger\n";
        return 1;
    }
    std::ifstream proof{receipt, std::ios::binary};
    const std::string bytes{std::istreambuf_iterator<char>{proof}, {}};
    if (!bytes.starts_with("OMARCHY-INTERRUPTED-AUTHORITY-RETIREMENT-V1\n")) {
        return 1;
    }
    std::ifstream journal{directory / ("journal-" + hex(*id)), std::ios::binary};
    const std::string preserved{std::istreambuf_iterator<char>{journal}, {}};
    if (original_journal.empty() || preserved != original_journal ||
        std::filesystem::exists(pending)) {
        return 1;
    }
    const auto unsettled = privilege::AuthenticationSettlementLedger::has_unsettled_records();
    auto outcomes = privilege::OutcomeStore::open_audit_for_lifecycle(active_outcomes_path);
    if (unsettled != privilege::Result<bool>{false} || !outcomes.has_value()) {
        return 1;
    }
    const auto durable = (*outcomes)->audit_finished_for_lifecycle(*id);
    const auto *const signal =
        durable.has_value() ? std::get_if<privilege::Signaled>(&durable->terminal.termination())
                            : nullptr;
    return signal != nullptr && signal->signal == 15 ? 0 : 1;
}

auto lifecycle_job(privilege::Launcher &launcher, const privilege::Scope &scope,
                   const privilege::RequestId &output, const bool hold_command = false)
    -> privilege::Result<privilege::OwnedJob> {
    auto invocation = invocation_for(output, guest_program, hold_command);
    if (!invocation.has_value()) {
        return std::unexpected{invocation.error()};
    }
    return launcher.prepare_job(*invocation, scope, random_id());
}

auto run_agent_death(privilege::Launcher &launcher, const privilege::Route &route,
                     const privilege::Scope &scope, const privilege::ByteView public_key,
                     const int report_descriptor, const int process_socket) -> bool {
    const auto output = random_id();
    auto job = lifecycle_job(launcher, scope, output);
    if (!job.has_value()) {
        std::cerr << "authority lifecycle=death stage=prepare\n";
        return false;
    }
    auto receipt = verified_receipt(launcher, *job, route, public_key);
    if (!receipt.has_value() || !attach_guest_turn(launcher, *job)) {
        std::cerr << "authority lifecycle=death stage=receipt_or_turn\n";
        return false;
    }
    auto handoff = privilege::ProcessHandoff::create(process_socket);
    if (!handoff.has_value()) {
        std::cerr << "authority lifecycle=death stage=handoff_channel\n";
        return false;
    }
    Descriptor const interlock{
        ::open(agent_death_path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600)};
    if (!interlock.valid() ||
        ::write(interlock.get(), agent_death_token.data(), agent_death_token.size()) !=
            static_cast<ssize_t>(agent_death_token.size()) ||
        ::fsync(interlock.get()) != 0) {
        std::cerr << "authority lifecycle=death stage=interlock\n";
        (void)::unlink(agent_death_path);
        return false;
    }
    const DeathReport report{
        .job = job->request_id,
        .output = output,
        .scope = scope.request_id,
        .scope_launcher_pid = scope.launcher.pid,
    };
    if (report_descriptor < 0 ||
        !write_bytes(report_descriptor, std::as_bytes(std::span{&report, 1}))) {
        std::cerr << "authority lifecycle=death stage=report\n";
        return false;
    }
    const auto committed = launcher.commit_job(*job, *receipt, &*handoff);
    std::cerr << "authority lifecycle=death stage=unexpected_commit_return"
              << " error=" << (committed.has_value() ? -1 : static_cast<int>(committed.error()))
              << '\n';
    return false;
}

auto run_native_denial(privilege::Launcher &launcher, const privilege::Route &route,
                       const privilege::Scope &scope, const privilege::ByteView public_key)
    -> bool {
    const auto output = random_id();
    auto job = lifecycle_job(launcher, scope, output);
    if (!job.has_value()) {
        return false;
    }
    auto receipt = verified_receipt(launcher, *job, route, public_key);
    if (!receipt.has_value() || !attach_guest_turn(launcher, *job)) {
        return false;
    }
    auto result = launcher.commit_job(*job, *receipt);
    const auto authenticated = launcher.authentication_observed(job->request_id);
    const auto callback = launcher.authentication_callback_observed(job->request_id);
    const auto *finished =
        result.has_value() ? std::get_if<privilege::Finished>(&result->outcome) : nullptr;
    const auto *exited =
        finished == nullptr ? nullptr : std::get_if<privilege::Exited>(&finished->termination());
    return check(exited != nullptr && exited->status != 0 && authenticated.has_value() &&
                     !*authenticated && callback.has_value() && !*callback &&
                     !std::filesystem::exists(observation_path(output)),
                 "native_denial_preserved");
}

auto run_implicit(privilege::Launcher &launcher, const privilege::Route &route,
                  const privilege::Scope &scope, const privilege::ByteView public_key) -> bool {
    const auto abandoned_output = random_id();
    auto abandoned = lifecycle_job(launcher, scope, abandoned_output);
    if (!abandoned.has_value()) {
        return false;
    }
    auto abandoned_challenge = launcher.approval_challenge(abandoned->request_id);
    auto cancelled = launcher.cancel_job(abandoned->request_id);
    if (!abandoned_challenge.has_value() || !cancelled.has_value() ||
        !std::holds_alternative<privilege::NotStarted>(cancelled->outcome) ||
        std::filesystem::exists(observation_path(abandoned_output))) {
        return false;
    }
    const auto output = random_id();
    auto job = lifecycle_job(launcher, scope, output);
    if (!job.has_value()) {
        return false;
    }
    auto challenge = launcher.approval_challenge(job->request_id);
    auto deadline = launcher.target_deadline(job->request_id);
    const privilege::Approval no_approval{};
    if (!challenge.has_value() || !deadline.has_value() ||
        challenge->nonce.value == abandoned_challenge->nonce.value ||
        privilege::OfflineApprovalVerifier::verify(*challenge, no_approval, public_key, route,
                                                   *deadline)
            .has_value() ||
        std::filesystem::exists(observation_path(output))) {
        return false;
    }
    auto receipt = verified_receipt(launcher, *job, route, public_key);
    if (!receipt.has_value() || !attach_guest_turn(launcher, *job)) {
        return false;
    }
    auto result = launcher.commit_job(*job, *receipt);
    const auto authenticated = launcher.authentication_observed(job->request_id);
    const auto callback = launcher.authentication_callback_observed(job->request_id);
    return check(result.has_value() && finished_zero(*result) && authenticated.has_value() &&
                     !*authenticated && callback.has_value() && !*callback &&
                     std::filesystem::exists(observation_path(output)),
                 "implicit_authorization_requires_approval");
}

auto run_timing_cancel(privilege::Launcher &launcher, const privilege::Route &route,
                       const privilege::Scope &scope, const privilege::ByteView public_key)
    -> bool {
    const auto output = random_id();
    auto job = lifecycle_job(launcher, scope, output);
    if (!job.has_value()) {
        std::cerr << "authority timing=cancel stage=prepare\n";
        return false;
    }
    auto receipt = verified_receipt(launcher, *job, route, public_key);
    if (!receipt.has_value() || !attach_guest_turn(launcher, *job)) {
        std::cerr << "authority timing=cancel stage=receipt_or_turn\n";
        return false;
    }
    fail_next_outcome_fsync() = true;
    const auto interrupted = launcher.cancel_job(job->request_id);
    const auto held_challenge = launcher.approval_challenge(job->request_id);
    auto second_writer =
        privilege::OutcomeStore::open(std::filesystem::path{guest_state_root} / "outcomes");
    const auto restart_outcome = launcher.query_outcome(job->request_id);
    auto cancelled = launcher.cancel_job(job->request_id);
    auto stale_commit = launcher.commit_job(*job, *receipt);
    auto durable = launcher.query_outcome(job->request_id);
    const bool refused =
        !interrupted.has_value() && held_challenge.has_value() && !second_writer.has_value() &&
        second_writer.error() == privilege::Error::unavailable && restart_outcome.has_value() &&
        std::holds_alternative<privilege::Unknown>(restart_outcome->outcome) &&
        cancelled.has_value() && stale_commit.has_value() && durable.has_value() &&
        std::holds_alternative<privilege::NotStarted>(cancelled->outcome) &&
        std::holds_alternative<privilege::NotStarted>(stale_commit->outcome) &&
        std::holds_alternative<privilege::NotStarted>(durable->outcome) && job->parent.pid == 0 &&
        job->child.pid == 0 && !std::filesystem::exists(observation_path(output));
    return check(refused, "cancel_before_commit_is_not_started");
}

auto run_timing_expiry(privilege::Launcher &launcher, const privilege::Route &route,
                       const privilege::Scope &scope, const privilege::ByteView public_key)
    -> bool {
    const auto output = random_id();
    auto job = lifecycle_job(launcher, scope, output);
    if (!job.has_value()) {
        std::cerr << "authority timing=expiry stage=prepare\n";
        return false;
    }
    auto deadline = launcher.target_deadline(job->request_id);
    auto receipt = verified_receipt(launcher, *job, route, public_key);
    if (!deadline.has_value() || !receipt.has_value() ||
        std::chrono::steady_clock::now() >= *deadline || !attach_guest_turn(launcher, *job)) {
        std::cerr << "authority timing=expiry stage=receipt_or_turn\n";
        return false;
    }
    while (std::chrono::steady_clock::now() < *deadline) {
        (void)::poll(nullptr, 0U, 10);
    }
    auto refused_commit = launcher.commit_job(*job, *receipt);
    auto durable = launcher.query_outcome(job->request_id);
    const bool refused =
        !refused_commit.has_value() && refused_commit.error() == privilege::Error::denied &&
        durable.has_value() && std::holds_alternative<privilege::NotStarted>(durable->outcome) &&
        job->parent.pid == 0 && job->child.pid == 0 &&
        !std::filesystem::exists(observation_path(output));
    return check(refused, "expiry_before_commit_refuses");
}

struct RootLossController final {
    int process;
    Descriptor command;
    Descriptor seat;
    Descriptor transport;
    Descriptor peer;
    Descriptor event_report;
};

enum class RootLossEvent { seat_lock, disconnect, seat_death };

auto root_loss_controller_child(const RootLossEvent event, const Descriptor &command_read,
                                Descriptor &command_write, Descriptor &seat, Descriptor &transport,
                                Descriptor &peer, Descriptor &event_read,
                                const Descriptor &event_write) -> void {
    (void)::close(marker_descriptor);
    command_write.reset();
    event_read.reset();
    transport.reset();
    if (event == RootLossEvent::seat_lock) {
        peer.reset();
    } else if (event == RootLossEvent::disconnect) {
        seat.reset();
    }
    char command{};
    const char expected =
        event == RootLossEvent::seat_lock ? 'L' : (event == RootLossEvent::disconnect ? 'D' : 'S');
    if (::read(command_read.get(), &command, 1U) != 1 || command != expected) {
        _exit(75);
    }
    if (event != RootLossEvent::disconnect) {
        const std::uint64_t locked{1U};
        if (::write(seat.get(), &locked, sizeof(locked)) != static_cast<ssize_t>(sizeof(locked))) {
            _exit(76);
        }
    }
    if (event != RootLossEvent::seat_lock) {
        peer.reset();
    }
    const auto event_ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
                              std::chrono::steady_clock::now().time_since_epoch())
                              .count();
    if (::write(event_write.get(), &event_ns, sizeof(event_ns)) !=
        static_cast<ssize_t>(sizeof(event_ns))) {
        _exit(77);
    }
    _exit(0);
}

auto start_root_loss_controller(const RootLossEvent event) -> std::optional<RootLossController> {
    Descriptor seat{::eventfd(0U, EFD_CLOEXEC | EFD_NONBLOCK)};
    std::array<int, 2> sockets{};
    if (!seat.valid() ||
        ::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sockets.data()) != 0) {
        return std::nullopt;
    }
    Descriptor transport{sockets[0]};
    Descriptor peer{sockets[1]};
    std::array<int, 2> commands{};
    if (::pipe2(commands.data(), O_CLOEXEC) != 0) {
        return std::nullopt;
    }
    Descriptor command_read{commands[0]};
    Descriptor command_write{commands[1]};
    std::array<int, 2> event_report{};
    if (::pipe2(event_report.data(), O_CLOEXEC) != 0) {
        return std::nullopt;
    }
    Descriptor event_read{event_report[0]};
    Descriptor event_write{event_report[1]};
    const auto child = ::fork();
    if (child == 0) {
        root_loss_controller_child(event, command_read, command_write, seat, transport, peer,
                                   event_read, event_write);
    }
    command_read.reset();
    event_write.reset();
    if (child <= 0) {
        return std::nullopt;
    }
    if (event != RootLossEvent::seat_lock) {
        peer.reset();
    }
    return RootLossController{
        .process = child,
        .command = std::move(command_write),
        .seat = std::move(seat),
        .transport = std::move(transport),
        .peer = std::move(peer),
        .event_report = std::move(event_read),
    };
}

auto trigger_root_loss_controller(RootLossController &controller, const char command) -> bool {
    const bool sent = ::write(controller.command.get(), &command, 1U) == 1;
    controller.command.reset();
    const auto status = wait_for_death_worker(controller.process);
    controller.process = -1;
    std::int64_t event_ns{};
    return sent && status.has_value() && *status == 0 &&
           read_exact(controller.event_report.get(), &event_ns, sizeof(event_ns)) && event_ns > 0;
}

struct ControlledJob final {
    privilege::OwnedJob job;
    privilege::ApprovalReceipt receipt;
    privilege::RequestId output;
};

auto prepare_controlled_job(privilege::Launcher &launcher, const privilege::Route &route,
                            const privilege::Scope &scope, const privilege::ByteView public_key,
                            const privilege::PrecommitSources &sources,
                            const bool hold_command = false, const bool attach_turn = true)
    -> std::optional<ControlledJob> {
    const auto output = random_id();
    auto job = lifecycle_job(launcher, scope, output, hold_command);
    if (!job.has_value()) {
        return std::nullopt;
    }
    if (!launcher.bind_precommit_sources(*job, sources).has_value()) {
        const auto cancelled = launcher.cancel_job(job->request_id);
        if (!cancelled.has_value()) {
            std::cerr << "authority seat_loss stage=cleanup_after_bind\n";
        }
        return std::nullopt;
    }
    auto receipt = verified_receipt(launcher, *job, route, public_key);
    if (!receipt.has_value() || (attach_turn && !attach_guest_turn(launcher, *job))) {
        const auto cancelled = launcher.cancel_job(job->request_id);
        if (!cancelled.has_value()) {
            std::cerr << "authority seat_loss stage=cleanup_after_receipt\n";
        }
        return std::nullopt;
    }
    return ControlledJob{.job = *job, .receipt = std::move(*receipt), .output = output};
}

auto target_turn_released() -> bool {
    Descriptor const turn{::open(target_turn_path, O_RDWR | O_CLOEXEC | O_NOFOLLOW)};
    if (!turn.valid()) {
        return false;
    }
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{1};
    while (std::chrono::steady_clock::now() < deadline) {
        if (::flock(turn.get(), LOCK_EX | LOCK_NB) == 0) {
            return true;
        }
        if (errno != EWOULDBLOCK) {
            return false;
        }
        (void)::poll(nullptr, 0U, 10);
    }
    return false;
}

struct ResourceIdentity final {
    dev_t device;
    ino_t inode;
};

auto resource_identity(const int descriptor) -> std::optional<ResourceIdentity> {
    struct stat metadata{};
    if (descriptor < 0 || ::fstat(descriptor, &metadata) != 0) {
        return std::nullopt;
    }
    return ResourceIdentity{.device = metadata.st_dev, .inode = metadata.st_ino};
}

auto owned_resources_closed(const ResourceIdentity seat, const ResourceIdentity transport) -> bool {
    std::error_code error;
    const std::filesystem::directory_iterator end{};
    for (std::filesystem::directory_iterator current{"/proc/self/fd", error};
         !error && current != end; current.increment(error)) {
        const auto name = current->path().filename().string();
        int descriptor{-1};
        const auto parsed = std::from_chars(name.data(), name.data() + name.size(), descriptor);
        if (parsed.ec != std::errc{} || parsed.ptr != name.data() + name.size()) {
            return false;
        }
        struct stat metadata{};
        if (::fstat(descriptor, &metadata) != 0) {
            return false;
        }
        const bool matched_seat = metadata.st_dev == seat.device && metadata.st_ino == seat.inode;
        const bool matched_transport =
            metadata.st_dev == transport.device && metadata.st_ino == transport.inode;
        if (matched_seat || matched_transport) {
            return false;
        }
        const auto target = std::filesystem::read_symlink(current->path(), error);
        if (error || target == guest_program || target == target_turn_path) {
            return false;
        }
    }
    return !error && target_turn_released();
}

auto controlled_refusal(privilege::Launcher &launcher, ControlledJob &controlled,
                        const bool event_delivered) -> bool {
    auto refused = launcher.commit_job(controlled.job, controlled.receipt);
    auto durable = launcher.query_outcome(controlled.job.request_id);
    auto replay = launcher.commit_job(controlled.job, controlled.receipt);
    const auto challenge = launcher.approval_challenge(controlled.job.request_id);
    const bool turn_released = target_turn_released();
    const bool passed =
        event_delivered && !refused.has_value() && refused.error() == privilege::Error::denied &&
        durable.has_value() && replay.has_value() &&
        std::holds_alternative<privilege::NotStarted>(durable->outcome) &&
        std::holds_alternative<privilege::NotStarted>(replay->outcome) && !challenge.has_value() &&
        turn_released && controlled.job.parent.pid == 0 && controlled.job.child.pid == 0 &&
        !std::filesystem::exists(observation_path(controlled.output));
    return passed;
}

auto run_seat_loss_case(privilege::Launcher &launcher, const privilege::Route &route,
                        const privilege::Scope &scope, const privilege::ByteView public_key,
                        const bool seat_lock) -> bool {
    auto controller = start_root_loss_controller(seat_lock ? RootLossEvent::seat_lock
                                                           : RootLossEvent::disconnect);
    if (!controller.has_value()) {
        std::cerr << "authority seat_loss stage=controller\n";
        return false;
    }
    auto sources =
        privilege::PrecommitSources::create(controller->seat.get(), controller->transport.get());
    auto job = sources.has_value()
                   ? prepare_controlled_job(launcher, route, scope, public_key, *sources)
                   : std::nullopt;
    const char event = job.has_value() ? (seat_lock ? 'L' : 'D') : 'X';
    const bool delivered = trigger_root_loss_controller(*controller, event);
    if (!job.has_value()) {
        std::cerr << "authority seat_loss stage=prepare\n";
        return false;
    }
    const bool refused = controlled_refusal(launcher, *job, delivered);
    job.reset();
    return check(refused, seat_lock ? "seat_lock_before_commit_refuses"
                                    : "disconnect_before_commit_refuses");
}

auto run_precommit_seat_death(privilege::Launcher &launcher, const privilege::Route &route,
                              const privilege::Scope &scope, const privilege::ByteView public_key)
    -> bool {
    auto controller = start_root_loss_controller(RootLossEvent::seat_death);
    if (!controller.has_value()) {
        return false;
    }
    const auto seat = resource_identity(controller->seat.get());
    const auto transport = resource_identity(controller->transport.get());
    bool refused = false;
    {
        auto sources = privilege::PrecommitSources::create(controller->seat.get(),
                                                           controller->transport.get());
        auto job = sources.has_value()
                       ? prepare_controlled_job(launcher, route, scope, public_key, *sources)
                       : std::nullopt;
        const bool delivered =
            trigger_root_loss_controller(*controller, job.has_value() ? 'S' : 'X');
        if (job.has_value()) {
            refused = controlled_refusal(launcher, *job, delivered);
        }
    }
    controller->seat.reset();
    controller->transport.reset();
    controller->event_report.reset();
    return check(seat.has_value() && transport.has_value() && refused &&
                     owned_resources_closed(*seat, *transport),
                 "seat_death_before_commit_closes_resources");
}

auto seat_death_probe() -> int {
    auto controller = start_root_loss_controller(RootLossEvent::seat_death);
    if (!controller.has_value()) {
        return 1;
    }
    auto sources =
        privilege::PrecommitSources::create(controller->seat.get(), controller->transport.get());
    const bool initially_live = sources.has_value() && sources->live();
    const bool delivered = trigger_root_loss_controller(*controller, 'S');
    std::array<pollfd, 2> watched{
        pollfd{.fd = controller->seat.get(), .events = POLLIN, .revents = 0},
        pollfd{.fd = controller->transport.get(), .events = POLLRDHUP, .revents = 0},
    };
    const bool observed =
        ::poll(watched.data(), watched.size(), 0) == 2 &&
        (static_cast<unsigned int>(watched[0].revents) & static_cast<unsigned int>(POLLIN)) != 0U &&
        (static_cast<unsigned int>(watched[1].revents) &
         static_cast<unsigned int>(POLLRDHUP | POLLHUP)) != 0U;
    return initially_live && delivered && observed && !sources->live() ? 0 : 1;
}

auto watch_commit_then_end_seat(const int notice_socket, const privilege::RequestId &request_id,
                                const int command, const int report) -> void {
    (void)::close(marker_descriptor);
    struct pollfd ready{.fd = notice_socket, .events = POLLIN, .revents = 0};
    if (::poll(&ready, 1U, 12'000) <= 0 ||
        (static_cast<unsigned int>(ready.revents) & static_cast<unsigned int>(POLLIN)) == 0U) {
        _exit(78);
    }
    auto processes = receive_death_processes(notice_socket);
    if (!processes.has_value() || processes->report.job.value != request_id.value ||
        !pidfd_names_process(processes->parent.get(), processes->report.parent) ||
        !pidfd_names_process(processes->child.get(), processes->report.child)) {
        _exit(79);
    }
    ready.revents = 0;
    if (::poll(&ready, 1U, 12'000) <= 0 ||
        (static_cast<unsigned int>(ready.revents) & static_cast<unsigned int>(POLLIN)) == 0U) {
        _exit(80);
    }
    privilege::DurableCommitNotice notice{};
    const auto count = ::recv(notice_socket, &notice, sizeof(notice), MSG_DONTWAIT);
    if (std::cmp_not_equal(count, sizeof(notice)) || notice.job.value != request_id.value ||
        notice.tag != privilege::durable_commit_notice_tag) {
        _exit(81);
    }
    constexpr char death{'S'};
    constexpr char observed{'C'};
    const bool delivered = ::write(command, &death, 1U) == 1 && ::write(report, &observed, 1U) == 1;
    _exit(delivered ? 0 : 82);
}

auto log_postcommit_failure(const bool result_ok, const bool watcher_ok, const bool controller_ok,
                            const bool event_before_end, const bool cancel_safe,
                            const std::optional<int> watcher_status,
                            const std::optional<int> controller_status) -> void {
    std::cerr << "authority seat_death stage=postcommit"
              << " result=" << result_ok << " watcher=" << watcher_ok
              << " controller=" << controller_ok << " event_before_end=" << event_before_end
              << " cancel=" << cancel_safe << " watcher_status=" << watcher_status.value_or(-1)
              << " controller_status=" << controller_status.value_or(-1) << '\n';
}

auto run_postcommit_seat_death(privilege::Launcher &launcher, const privilege::Route &route,
                               const privilege::Scope &scope, const privilege::ByteView public_key)
    -> bool {
    auto controller = start_root_loss_controller(RootLossEvent::seat_death);
    if (!controller.has_value()) {
        return false;
    }
    const auto seat = resource_identity(controller->seat.get());
    const auto transport = resource_identity(controller->transport.get());
    bool after_commit = false;
    bool cancel_safe = false;
    {
        auto sources = privilege::PrecommitSources::create(controller->seat.get(),
                                                           controller->transport.get());
        auto job = sources.has_value() ? prepare_controlled_job(launcher, route, scope, public_key,
                                                                *sources, true, false)
                                       : std::nullopt;
        if (!job.has_value()) {
            std::cerr << "authority seat_death stage=postcommit_prepare\n";
            (void)trigger_root_loss_controller(*controller, 'X');
            return false;
        }
        std::array<int, 2> reports{};
        if (::pipe2(reports.data(), O_CLOEXEC) != 0) {
            (void)trigger_root_loss_controller(*controller, 'S');
            return false;
        }
        Descriptor const report_read{reports[0]};
        Descriptor report_write{reports[1]};
        std::array<int, 2> notices{};
        if (::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, notices.data()) != 0) {
            (void)trigger_root_loss_controller(*controller, 'S');
            return false;
        }
        Descriptor notice_receiver{notices[0]};
        Descriptor notice_sender{notices[1]};
        // Fork before attaching the target turn so the watcher cannot retain it.
        const auto watcher = ::fork();
        if (watcher == 0) {
            (void)::close(report_read.get());
            notice_sender.reset();
            watch_commit_then_end_seat(notice_receiver.get(), job->job.request_id,
                                       controller->command.get(), report_write.get());
        }
        notice_receiver.reset();
        report_write.reset();
        controller->command.reset();
        if (watcher <= 0) {
            (void)wait_for_death_worker(controller->process);
            controller->process = -1;
            return false;
        }
        auto handoff = privilege::ProcessHandoff::create(notice_sender.get());
        notice_sender.reset();
        if (!handoff.has_value()) {
            (void)::syscall(SYS_kill, watcher, 9);
            (void)::waitpid(watcher, nullptr, 0);
            (void)wait_for_death_worker(controller->process);
            controller->process = -1;
            return false;
        }
        if (!attach_guest_turn(launcher, job->job)) {
            (void)::syscall(SYS_kill, watcher, 9);
            (void)::waitpid(watcher, nullptr, 0);
            (void)wait_for_death_worker(controller->process);
            controller->process = -1;
            return false;
        }
        auto result = launcher.commit_job(job->job, job->receipt, &*handoff);
        char observed{};
        const bool reported = read_exact(report_read.get(), &observed, 1U) && observed == 'C';
        const auto watcher_status = wait_for_death_worker(watcher);
        const auto controller_status = wait_for_death_worker(controller->process);
        controller->process = -1;
        std::int64_t death_ns{};
        const bool event_reported =
            read_exact(controller->event_report.get(), &death_ns, sizeof(death_ns));
        const auto cancelled = launcher.cancel_job(job->job.request_id);
        const auto queried = launcher.query_outcome(job->job.request_id);
        const auto replay = launcher.commit_job(job->job, job->receipt);
        std::ifstream observation{observation_path(job->output)};
        const std::string contents{std::istreambuf_iterator<char>{observation},
                                   std::istreambuf_iterator<char>{}};
        const auto command_end = report_number(contents, "command_end_ns=");
        const bool result_ok = result.has_value() && finished_zero(*result);
        const bool watcher_ok = reported && watcher_status.has_value() && *watcher_status == 0;
        const bool controller_ok =
            controller_status.has_value() && *controller_status == 0 && event_reported;
        const bool event_before_end =
            command_end.has_value() && death_ns > 0 && death_ns < *command_end;
        after_commit = result_ok && watcher_ok && controller_ok && event_before_end;
        cancel_safe = cancelled.has_value() && queried.has_value() && replay.has_value() &&
                      std::holds_alternative<privilege::Finished>(cancelled->outcome) &&
                      std::holds_alternative<privilege::Finished>(queried->outcome) &&
                      std::holds_alternative<privilege::Finished>(replay->outcome) &&
                      job->job.parent.pid > 0 && job->job.child.pid > 0;
        if (!after_commit || !cancel_safe) {
            log_postcommit_failure(result_ok, watcher_ok, controller_ok, event_before_end,
                                   cancel_safe, watcher_status, controller_status);
            if (!result_ok) {
                report_failed_commit(launcher, job->job.request_id, result);
            }
        }
    }
    controller->seat.reset();
    controller->transport.reset();
    controller->event_report.reset();
    const bool closed =
        seat.has_value() && transport.has_value() && owned_resources_closed(*seat, *transport);
    return check(after_commit && closed, "seat_death_after_commit_closes_resources") &&
           check(cancel_safe, "post_commit_cancel_never_promises_nonexecution");
}

auto run_selected_mode(const RunMode mode, privilege::Launcher &launcher,
                       const privilege::AuthorityInstance &instance,
                       privilege::OutcomeStore &outcomes, const privilege::Route &route,
                       const privilege::Scope &scope, const privilege::ByteView public_key,
                       const int death_report_descriptor, const int death_process_socket) -> int {
    switch (mode) {
    case RunMode::admission: {
        const auto invocation = invocation_for(random_id());
        return invocation.has_value() && prove_forms_and_paths(launcher, scope, *invocation) ? 0
                                                                                             : 1;
    }
    case RunMode::agent_death:
        return run_agent_death(launcher, route, scope, public_key, death_report_descriptor,
                               death_process_socket)
                   ? 0
                   : 1;
    case RunMode::native_denial:
        return run_native_denial(launcher, route, scope, public_key) ? 0 : 1;
    case RunMode::implicit:
        return run_implicit(launcher, route, scope, public_key) ? 0 : 1;
    case RunMode::timing:
        return run_timing_cancel(launcher, route, scope, public_key) &&
                       run_timing_expiry(launcher, route, scope, public_key)
                   ? 0
                   : 1;
    case RunMode::seat_loss:
        return run_seat_loss_case(launcher, route, scope, public_key, true) &&
                       run_seat_loss_case(launcher, route, scope, public_key, false)
                   ? 0
                   : 1;
    case RunMode::multiple:
        return run_multiple(launcher, route, scope, public_key) ? 0 : 1;
    case RunMode::seat_death:
        return run_precommit_seat_death(launcher, route, scope, public_key) &&
                       run_postcommit_seat_death(launcher, route, scope, public_key)
                   ? 0
                   : 1;
    case RunMode::one_request:
    case RunMode::full:
        return run_with_launcher(launcher, instance, outcomes, route, scope, public_key,
                                 mode == RunMode::one_request);
    }
    return 1;
}

auto parse_run_mode(const std::string_view command) -> std::optional<RunMode> {
    constexpr std::array<std::pair<std::string_view, RunMode>, 10> names{
        {
            {"run", RunMode::full},
            {"run-one", RunMode::one_request},
            {"run-admission", RunMode::admission},
            {"run-lifecycle-death", RunMode::agent_death},
            {"run-lifecycle-deny", RunMode::native_denial},
            {"run-lifecycle-implicit", RunMode::implicit},
            {"run-timing", RunMode::timing},
            {"run-seat-loss", RunMode::seat_loss},
            {"run-multiple", RunMode::multiple},
            {"run-seat-death", RunMode::seat_death},
        },
    };
    const auto found = std::ranges::find_if(
        names, [command](const auto &entry) { return entry.first == command; });
    if (found == names.end()) {
        return std::nullopt;
    }
    return found->second;
}

struct ActivatedRuntimeEligibility final {
    privilege::AuthorityInstance instance;
    privilege::VerifiedRuntimeEligibility eligibility;
};

auto activate_runtime_eligibility(const privilege::ProfileManifest &profile)
    -> privilege::Result<ActivatedRuntimeEligibility> {
    auto instance = privilege::activate_profile(profile);
    if (!instance.has_value()) {
        std::cerr << "activation error=" << static_cast<int>(instance.error()) << '\n';
        return std::unexpected{instance.error()};
    }
    if (::chmod("/var/lib/omarchy-privilege", 0755U) != 0) {
        std::cerr << "settlement state directory errno=" << errno << '\n';
        return std::unexpected{privilege::Error::unavailable};
    }
    const auto ledger = privilege::AuthenticationSettlementLedger::initialize_root_owned();
    if (!ledger.has_value()) {
        std::cerr << "settlement ledger error=" << static_cast<int>(ledger.error()) << '\n';
        return std::unexpected{ledger.error()};
    }
    auto eligibility = privilege::VerifiedRuntimeEligibility::capture_active(*instance);
    if (!eligibility.has_value()) {
        std::cerr << "eligibility error=" << static_cast<int>(eligibility.error()) << '\n';
        return std::unexpected{eligibility.error()};
    }
    return ActivatedRuntimeEligibility{
        .instance = std::move(*instance),
        .eligibility = std::move(*eligibility),
    };
}

auto run(const std::filesystem::path &image, const std::filesystem::path &enrollment,
         const std::filesystem::path &review, const std::filesystem::path &administrator_enrollment,
         const std::filesystem::path &public_key_file, const RunMode mode,
         const int death_report_descriptor = -1, const int death_process_socket = -1) -> int {
    std::ifstream key_input{public_key_file, std::ios::binary};
    const std::string key_text{std::istreambuf_iterator<char>{key_input},
                               std::istreambuf_iterator<char>{}};
    if (!key_input.is_open() || key_text.empty() || key_text.size() > 8192U) {
        std::cerr << "authority stage=key_input\n";
        return 1;
    }
    privilege::Bytes public_key;
    public_key.reserve(key_text.size());
    for (const char value : key_text) {
        public_key.push_back(static_cast<std::byte>(static_cast<unsigned char>(value)));
    }
    if (!make_directory(guest_state_root)) {
        std::cerr << "authority stage=state_directory\n";
        return 1;
    }
    if (!make_directory(std::filesystem::path{guest_state_root} / "outcomes")) {
        std::cerr << "authority stage=outcome_directory\n";
        return 1;
    }
    if (!make_directory(std::filesystem::path{guest_state_root} / "observations")) {
        std::cerr << "authority stage=observation_directory\n";
        return 1;
    }
    if (!make_executable_directory()) {
        std::cerr << "authority stage=executable_directory\n";
        return 1;
    }
    auto profile = privilege::capture_profile(sources(image, enrollment, review));
    if (!profile.has_value()) {
        std::cerr << "capture error=" << static_cast<int>(profile.error()) << '\n';
        return 1;
    }
    auto active = activate_runtime_eligibility(*profile);
    if (!active.has_value()) {
        return 1;
    }
    const privilege::AuthorityInstance &instance = active->instance;
    const privilege::VerifiedRuntimeEligibility &eligibility = active->eligibility;
    auto outcomes =
        privilege::OutcomeStore::open(std::filesystem::path{guest_state_root} / "outcomes");
    if (!outcomes.has_value()) {
        std::cerr << "authority stage=outcome_store error=" << static_cast<int>(outcomes.error())
                  << '\n';
        return 1;
    }
    auto route = route_for(instance, public_key);
    if (!route.has_value()) {
        std::cerr << "authority stage=route error=" << static_cast<int>(route.error()) << '\n';
        return 1;
    }
    (void)::unlink(scope_turn_socket);
    auto scope =
        privilege::launch_scope(*route, {bytes(guest_program), bytes("scope-turn-holder")});
    if (!scope.has_value()) {
        std::cerr << "scope error=" << static_cast<int>(scope.error()) << '\n';
        return 1;
    }
    ScopeGuard const held_scope{*scope};
    privilege::LauncherOptions options;
    options.controller_requirement =
        privilege::LauncherOptions::ControllerRequirement::disposable_guest_compatibility;
    if (mode == RunMode::timing) {
        options.pending_approval_timeout = std::chrono::seconds{5};
    }
    auto launcher = privilege::Launcher::create(instance, *route, guest_requester_broker(),
                                                **outcomes, administrator_enrollment, options);
    if (!launcher.has_value()) {
        std::cerr << "launcher error=" << static_cast<int>(launcher.error()) << '\n';
        return 1;
    }

    const int selected =
        run_selected_mode(mode, **launcher, instance, **outcomes, *route, held_scope.get(),
                          public_key, death_report_descriptor, death_process_socket);
    // The route RPC proof deliberately enters maintenance, so exercise the live
    // authority first.
    const bool v2_onward =
        (mode != RunMode::full && mode != RunMode::admission) ||
        v2_onward_lifecycle(**launcher, instance, *route, held_scope.get(), **outcomes, public_key,
                            administrator_enrollment, eligibility);
    const bool broker_admission = mode != RunMode::admission ||
                                  (broker_route_management_matrix(instance, *route) &&
                                   broker_expiry_matrix(instance, *route) &&
                                   broker_admission_matrix(instance, *route, **outcomes,
                                                           administrator_enrollment, eligibility));
    const bool broker_rpc =
        mode != RunMode::admission ||
        (broker_admission &&
         broker_requester_proof_rpc_matrix(instance, *route, held_scope.get(),
                                           administrator_enrollment) &&
         broker_scoped_relay_rpc_matrix(instance, *route, administrator_enrollment) &&
         broker_route_rpc_matrix(instance, *route, administrator_enrollment));
    if (mode == RunMode::admission &&
        (selected != 0 || !broker_admission || !broker_rpc || !v2_onward)) {
        std::cerr << "admission selected=" << selected << " broker=" << broker_admission
                  << " rpc=" << broker_rpc << " onward=" << v2_onward << '\n';
    }
    return broker_admission && broker_rpc && v2_onward && selected == 0 ? 0 : 1;
}

struct ReverseProof final {
    privilege::RouteId route;
    privilege::RequestId job;
    privilege::RequestId output;
    privilege::NamespaceIdentity queue_mount_namespace{};
    char direction{};
    privilege::Bytes frame;
};

struct ReverseQueue final {
    dev_t device{};
    ino_t inode{};
};

auto reverse_readable(const int socket) -> bool {
    struct pollfd item{.fd = socket, .events = POLLIN, .revents = 0};
    return ::poll(&item, 1U, 30'000) > 0 &&
           (static_cast<unsigned int>(item.revents) & static_cast<unsigned int>(POLLIN)) != 0U;
}

auto reverse_channel_timeout(const int socket) -> bool {
    constexpr struct timeval timeout{.tv_sec = 30, .tv_usec = 0};
    return ::setsockopt(socket, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0;
}

auto reverse_send_bytes(const int socket, const privilege::ByteView value) -> bool {
    const std::size_t length = value.size();
    return length > 0U && length <= 65'536U &&
           write_bytes(socket, std::as_bytes(std::span{&length, 1})) && write_bytes(socket, value);
}

auto reverse_receive_bytes(const int socket) -> std::optional<privilege::Bytes> {
    std::size_t length{};
    if (!reverse_readable(socket) || !read_exact(socket, &length, sizeof(length)) || length == 0U ||
        length > 65'536U) {
        return std::nullopt;
    }
    privilege::Bytes result(length);
    if (!read_exact(socket, result.data(), result.size())) {
        return std::nullopt;
    }
    return result;
}

auto reverse_send_proof(const int socket, const ReverseProof &proof) -> bool {
    return write_bytes(socket, proof.route.value) && write_bytes(socket, proof.job.value) &&
           write_bytes(socket, proof.output.value) &&
           write_bytes(socket, std::as_bytes(std::span{&proof.queue_mount_namespace, 1})) &&
           ::write(socket, &proof.direction, 1U) == 1 && reverse_send_bytes(socket, proof.frame);
}

auto reverse_receive_proof(const int socket) -> std::optional<ReverseProof> {
    if (!reverse_readable(socket)) {
        return std::nullopt;
    }
    ReverseProof proof{};
    if (!read_exact(socket, proof.route.value.data(), proof.route.value.size()) ||
        !read_exact(socket, proof.job.value.data(), proof.job.value.size()) ||
        !read_exact(socket, proof.output.value.data(), proof.output.value.size()) ||
        !read_exact(socket, &proof.queue_mount_namespace, sizeof(proof.queue_mount_namespace)) ||
        !read_exact(socket, &proof.direction, 1U)) {
        return std::nullopt;
    }
    auto frame = reverse_receive_bytes(socket);
    if (!frame.has_value()) {
        return std::nullopt;
    }
    proof.frame = std::move(*frame);
    return proof;
}

auto reverse_send_token(const int socket, const char token) -> bool {
    return ::write(socket, &token, 1U) == 1;
}

auto reverse_receive_token(const int socket, const char expected) -> bool {
    char actual{};
    return reverse_readable(socket) && read_exact(socket, &actual, 1U) && actual == expected;
}

auto reverse_send_queue(const int socket, const ReverseQueue queue) -> bool {
    return reverse_send_token(socket, 'V') &&
           write_bytes(socket, std::as_bytes(std::span{&queue.device, 1})) &&
           write_bytes(socket, std::as_bytes(std::span{&queue.inode, 1}));
}

auto reverse_receive_queue(const int socket) -> std::optional<ReverseQueue> {
    ReverseQueue queue{};
    if (!reverse_receive_token(socket, 'V') ||
        !read_exact(socket, &queue.device, sizeof(queue.device)) ||
        !read_exact(socket, &queue.inode, sizeof(queue.inode))) {
        return std::nullopt;
    }
    return queue;
}

auto isolate_reverse_queue() -> bool {
    if (::unshare(CLONE_NEWNS) != 0 ||
        ::mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr) != 0 ||
        ::mount("tmpfs", "/run/user/1000/omarchy-auth-prompts", "tmpfs", MS_NODEV | MS_NOSUID,
                "size=65536,mode=0700,uid=1000,gid=1000") != 0) {
        return false;
    }
    struct stat directory{};
    return ::stat("/run/user/1000/omarchy-auth-prompts", &directory) == 0 &&
           S_ISDIR(directory.st_mode) && directory.st_uid == 1000U &&
           (directory.st_mode & 0777U) == 0700U;
}

auto observed_queue_mount_namespace() -> std::optional<privilege::NamespaceIdentity> {
    struct stat namespace_metadata{};
    if (::stat("/proc/self/ns/mnt", &namespace_metadata) != 0 || namespace_metadata.st_ino == 0U) {
        return std::nullopt;
    }
    return namespace_metadata.st_ino;
}

struct ReverseWorkerContext final {
    privilege::AuthorityInstance instance;
    privilege::Route route;
    std::unique_ptr<privilege::OutcomeStore> outcomes;
    std::unique_ptr<ScopeGuard> scope;
    std::unique_ptr<privilege::Launcher> launcher;
};

auto reverse_worker_context(const char direction,
                            const privilege::AuthorityInstance &shared_instance,
                            const std::filesystem::path &administrator_enrollment,
                            const privilege::ByteView public_key)
    -> std::optional<ReverseWorkerContext> {
    if (!isolate_reverse_queue()) {
        std::cerr << "authority reverse stage=mount direction=" << direction << '\n';
        return std::nullopt;
    }
    if (!privilege::verify_instance(shared_instance).has_value()) {
        std::cerr << "authority reverse stage=profile direction=" << direction << '\n';
        return std::nullopt;
    }
    auto route = route_for(shared_instance, public_key);
    if (!route.has_value()) {
        return std::nullopt;
    }
    route->requester.pinned_key =
        bytes(direction == 'A' ? "reverse-machine-A" : "reverse-machine-B");
    route->target.pinned_key = bytes(direction == 'A' ? "reverse-machine-B" : "reverse-machine-A");
    route->seat.pinned_key = bytes(direction == 'A' ? "reverse-seat-A" : "reverse-seat-B");
    const auto outcome_path = std::filesystem::path{guest_state_root} /
                              (direction == 'A' ? "reverse-a-outcomes" : "reverse-b-outcomes");
    auto outcomes = privilege::OutcomeStore::open(outcome_path);
    if (!outcomes.has_value()) {
        std::cerr << "authority reverse stage=outcomes direction=" << direction << '\n';
        return std::nullopt;
    }
    auto scope =
        privilege::launch_scope(*route, {bytes(guest_program), bytes("scope-turn-holder")});
    if (!scope.has_value()) {
        std::cerr << "authority reverse stage=scope direction=" << direction << '\n';
        return std::nullopt;
    }
    auto owned_scope = std::make_unique<ScopeGuard>(*scope);
    privilege::LauncherOptions options;
    options.controller_requirement =
        privilege::LauncherOptions::ControllerRequirement::disposable_guest_compatibility;
    auto launcher = privilege::Launcher::create(shared_instance, *route, guest_requester_broker(),
                                                **outcomes, administrator_enrollment, options);
    if (!launcher.has_value()) {
        std::cerr << "authority reverse stage=launcher direction=" << direction << '\n';
        return std::nullopt;
    }
    return ReverseWorkerContext{
        .instance = shared_instance,
        .route = std::move(*route),
        .outcomes = std::move(*outcomes),
        .scope = std::move(owned_scope),
        .launcher = std::move(*launcher),
    };
}

auto reverse_worker_failure(const char direction, const std::string_view stage) -> int {
    std::cerr << "authority reverse stage=" << stage << " direction=" << direction << '\n';
    return 1;
}

auto reverse_worker(const char direction, const int channel,
                    const privilege::AuthorityInstance &shared_instance,
                    const std::filesystem::path &administrator_enrollment,
                    const privilege::ByteView public_key) -> int {
    auto context =
        reverse_worker_context(direction, shared_instance, administrator_enrollment, public_key);
    if (!context.has_value()) {
        return 1;
    }
    const auto output = random_id();
    auto invocation = invocation_for(output, guest_program, true);
    auto job =
        invocation.has_value()
            ? context->launcher->prepare_job(*invocation, context->scope->get())
            : privilege::Result<privilege::OwnedJob>{std::unexpected{privilege::Error::denied}};
    if (!job.has_value()) {
        return reverse_worker_failure(direction, "prepare");
    }
    const auto queue_namespace = observed_queue_mount_namespace();
    auto challenge = context->launcher->approval_challenge(job->request_id);
    auto deadline = context->launcher->target_deadline(job->request_id);
    auto frame =
        challenge.has_value()
            ? privilege::encode_challenge(*challenge)
            : privilege::Result<privilege::Bytes>{std::unexpected{privilege::Error::denied}};
    if (!challenge.has_value() || !deadline.has_value() || !frame.has_value() ||
        !queue_namespace.has_value() ||
        !reverse_send_proof(channel, ReverseProof{
                                         .route = context->route.id,
                                         .job = job->request_id,
                                         .output = output,
                                         .queue_mount_namespace = *queue_namespace,
                                         .direction = direction,
                                         .frame = *frame,
                                     })) {
        return reverse_worker_failure(direction, "proof_frame");
    }
    auto foreign_signature = reverse_receive_bytes(channel);
    if (!foreign_signature.has_value()) {
        return reverse_worker_failure(direction, "foreign_receive");
    }
    const auto foreign_approval = approval_for(*challenge, std::move(*foreign_signature));
    auto foreign_receipt =
        foreign_approval.has_value()
            ? privilege::OfflineApprovalVerifier::verify(*challenge, *foreign_approval, public_key,
                                                         context->route, *deadline)
            : privilege::Result<privilege::ApprovalReceipt>{
                  std::unexpected{foreign_approval.error()}};
    if (foreign_receipt.has_value()) {
        return reverse_worker_failure(direction, "foreign_accepted");
    }
    if (foreign_receipt.error() != privilege::Error::denied) {
        std::cerr << "authority reverse stage=foreign_error code="
                  << static_cast<int>(foreign_receipt.error()) << " direction=" << direction
                  << '\n';
        return 1;
    }
    if (!reverse_send_token(channel, 'X')) {
        return reverse_worker_failure(direction, "foreign_ack");
    }
    auto own_signature = reverse_receive_bytes(channel);
    const auto own_approval =
        own_signature.has_value()
            ? approval_for(*challenge, std::move(*own_signature))
            : privilege::Result<privilege::Approval>{std::unexpected{privilege::Error::denied}};
    auto receipt =
        own_approval.has_value()
            ? privilege::OfflineApprovalVerifier::verify(*challenge, *own_approval, public_key,
                                                         context->route, *deadline)
            : privilege::Result<privilege::ApprovalReceipt>{std::unexpected{own_approval.error()}};
    if (!receipt.has_value() || !attach_guest_turn(*context->launcher, *job)) {
        return reverse_worker_failure(direction, "own_receipt_or_turn");
    }
    struct stat queue{};
    if (::stat(target_turn_path, &queue) != 0 || !S_ISREG(queue.st_mode) || queue.st_uid != 1000U ||
        (queue.st_mode & 0777U) != 0600U ||
        !reverse_send_queue(channel, ReverseQueue{.device = queue.st_dev, .inode = queue.st_ino}) ||
        !reverse_receive_token(channel, 'G')) {
        return reverse_worker_failure(direction, "queue_or_go");
    }
    auto result = context->launcher->commit_job(*job, *receipt);
    auto authenticated = context->launcher->authentication_observed(job->request_id);
    if (!result.has_value() || !finished_zero(*result) || !authenticated.has_value() ||
        !*authenticated || !std::filesystem::exists(observation_path(output))) {
        report_failed_commit(*context->launcher, job->request_id, result);
        return reverse_worker_failure(direction, "commit");
    }
    return 0;
}

struct ReverseExchange final {
    ReverseProof first;
    ReverseProof second;
    ReverseQueue first_queue;
    ReverseQueue second_queue;
};

auto reverse_proofs_valid(const ReverseProof &first, const ReverseProof &second) -> bool {
    auto first_challenge = privilege::decode_challenge(first.frame);
    auto second_challenge = privilege::decode_challenge(second.frame);
    return first.direction == 'A' && second.direction == 'B' &&
           first.route.value != second.route.value && first.job.value != second.job.value &&
           first.output.value != second.output.value &&
           first.queue_mount_namespace != second.queue_mount_namespace &&
           first_challenge.has_value() && second_challenge.has_value() &&
           first_challenge->route_id.value == first.route.value &&
           second_challenge->route_id.value == second.route.value &&
           first_challenge->request_id.value == first.job.value &&
           second_challenge->request_id.value == second.job.value &&
           first_challenge->nonce.value != second_challenge->nonce.value &&
           first_challenge->requester.pinned_key == bytes("reverse-machine-A") &&
           first_challenge->target.pinned_key == bytes("reverse-machine-B") &&
           second_challenge->requester.pinned_key == bytes("reverse-machine-B") &&
           second_challenge->target.pinned_key == bytes("reverse-machine-A");
}

auto coordinate_reverse(const int first_socket, const int second_socket)
    -> std::optional<ReverseExchange> {
    auto first = reverse_receive_proof(first_socket);
    auto second = reverse_receive_proof(second_socket);
    if (first.has_value() && second.has_value() &&
        first->queue_mount_namespace == second->queue_mount_namespace) {
        std::cerr << "authority reverse stage=queue_namespace_same\n";
        return std::nullopt;
    }
    if (!first.has_value() || !second.has_value() || !reverse_proofs_valid(*first, *second)) {
        std::cerr << "authority reverse stage=proof_exchange\n";
        return std::nullopt;
    }
    const auto first_challenge = privilege::decode_challenge(first->frame);
    const auto second_challenge = privilege::decode_challenge(second->frame);
    const auto first_record = first_challenge.has_value()
                                  ? privilege::approval_record_for_challenge(*first_challenge)
                                  : privilege::Result<privilege::ApprovalRecord>{
                                        std::unexpected{privilege::Error::denied}};
    const auto second_record = second_challenge.has_value()
                                   ? privilege::approval_record_for_challenge(*second_challenge)
                                   : privilege::Result<privilege::ApprovalRecord>{
                                         std::unexpected{privilege::Error::denied}};
    const auto first_frame =
        first_record.has_value()
            ? privilege::encode_approval_record(*first_record)
            : privilege::Result<privilege::Bytes>{std::unexpected{first_record.error()}};
    const auto second_frame =
        second_record.has_value()
            ? privilege::encode_approval_record(*second_record)
            : privilege::Result<privilege::Bytes>{std::unexpected{second_record.error()}};
    auto first_signature =
        first_frame.has_value()
            ? proof_signature(*first_frame)
            : privilege::Result<privilege::Bytes>{std::unexpected{first_frame.error()}};
    auto second_signature =
        second_frame.has_value()
            ? proof_signature(*second_frame)
            : privilege::Result<privilege::Bytes>{std::unexpected{second_frame.error()}};
    if (!first_signature.has_value() || !second_signature.has_value() ||
        *first_signature == *second_signature ||
        !reverse_send_bytes(first_socket, *second_signature) ||
        !reverse_send_bytes(second_socket, *first_signature) ||
        !reverse_receive_token(first_socket, 'X') || !reverse_receive_token(second_socket, 'X')) {
        std::cerr << "authority reverse stage=foreign_replay\n";
        return std::nullopt;
    }
    if (!reverse_send_bytes(first_socket, *first_signature) ||
        !reverse_send_bytes(second_socket, *second_signature)) {
        return std::nullopt;
    }
    auto first_queue = reverse_receive_queue(first_socket);
    auto second_queue = reverse_receive_queue(second_socket);
    if (!first_queue.has_value() || !second_queue.has_value() ||
        (first_queue->device == second_queue->device &&
         first_queue->inode == second_queue->inode) ||
        !reverse_send_token(first_socket, 'G') || !reverse_send_token(second_socket, 'G')) {
        std::cerr << "authority reverse stage=queue_barrier\n";
        return std::nullopt;
    }
    return ReverseExchange{
        .first = std::move(*first),
        .second = std::move(*second),
        .first_queue = *first_queue,
        .second_queue = *second_queue,
    };
}

auto reverse_observation_interval(const privilege::RequestId &id)
    -> std::optional<std::pair<std::int64_t, std::int64_t>> {
    std::ifstream input{observation_path(id)};
    const std::string contents{std::istreambuf_iterator<char>{input},
                               std::istreambuf_iterator<char>{}};
    auto start = report_number(contents, "command_start_ns=");
    auto end = report_number(contents, "command_end_ns=");
    if (!start.has_value() || !end.has_value() || *start >= *end) {
        return std::nullopt;
    }
    return std::pair{*start, *end};
}

auto reverse_key(const std::filesystem::path &file) -> std::optional<privilege::Bytes> {
    std::ifstream input{file, std::ios::binary};
    const std::string text{std::istreambuf_iterator<char>{input}, std::istreambuf_iterator<char>{}};
    if (!input.is_open() || text.empty() || text.size() > 8192U) {
        return std::nullopt;
    }
    return bytes(text);
}

auto reverse_directories_ready() -> bool {
    const auto root = std::filesystem::path{guest_state_root};
    return make_directory(root) && make_directory(root / "observations") &&
           make_directory(root / "reverse-a-outcomes") &&
           make_directory(root / "reverse-b-outcomes") && make_executable_directory();
}

auto run_reverse_supervised(const std::filesystem::path &image,
                            const std::filesystem::path &enrollment,
                            const std::filesystem::path &review,
                            const std::filesystem::path &administrator_enrollment,
                            const std::filesystem::path &public_key_file) -> int {
    auto public_key = reverse_key(public_key_file);
    if (!public_key.has_value() || !reverse_directories_ready()) {
        std::cerr << "authority reverse stage=setup\n";
        return 1;
    }
    auto profile = privilege::capture_profile(sources(image, enrollment, review));
    auto instance = profile.has_value() ? privilege::activate_profile(*profile)
                                        : privilege::Result<privilege::AuthorityInstance>{
                                              std::unexpected{privilege::Error::denied}};
    if (!instance.has_value()) {
        std::cerr << "authority reverse stage=profile_once\n";
        return 1;
    }
    std::array<int, 2> first_channel{};
    std::array<int, 2> second_channel{};
    if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, first_channel.data()) != 0) {
        return 1;
    }
    Descriptor first_receiver{first_channel[0]};
    Descriptor first_sender{first_channel[1]};
    if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, second_channel.data()) != 0) {
        return 1;
    }
    Descriptor second_receiver{second_channel[0]};
    Descriptor second_sender{second_channel[1]};
    if (!reverse_channel_timeout(first_receiver.get()) ||
        !reverse_channel_timeout(first_sender.get()) ||
        !reverse_channel_timeout(second_receiver.get()) ||
        !reverse_channel_timeout(second_sender.get())) {
        return 1;
    }
    const auto first = ::fork();
    if (first == 0) {
        (void)::close(marker_descriptor);
        first_receiver.reset();
        second_receiver.reset();
        second_sender.reset();
        _exit(reverse_worker('A', first_sender.get(), *instance, administrator_enrollment,
                             *public_key));
    }
    first_sender.reset();
    if (first <= 0) {
        return 1;
    }
    const auto second = ::fork();
    if (second == 0) {
        (void)::close(marker_descriptor);
        first_receiver.reset();
        second_receiver.reset();
        _exit(reverse_worker('B', second_sender.get(), *instance, administrator_enrollment,
                             *public_key));
    }
    second_sender.reset();
    if (second <= 0) {
        first_receiver.reset();
        (void)wait_for_death_worker(first);
        return 1;
    }
    auto exchange = coordinate_reverse(first_receiver.get(), second_receiver.get());
    first_receiver.reset();
    second_receiver.reset();
    const auto first_status = wait_for_death_worker(first);
    const auto second_status = wait_for_death_worker(second);
    auto first_interval =
        exchange.has_value() ? reverse_observation_interval(exchange->first.output) : std::nullopt;
    auto second_interval =
        exchange.has_value() ? reverse_observation_interval(exchange->second.output) : std::nullopt;
    const bool overlap = first_interval.has_value() && second_interval.has_value() &&
                         first_interval->first < second_interval->second &&
                         second_interval->first < first_interval->second;
    return check(exchange.has_value() && first_status == 0 && second_status == 0 && overlap,
                 "simultaneous_reverse_routes_no_deadlock")
               ? 0
               : 1;
}

auto reverse_probe_worker(const int socket, const char direction) -> int {
    ReverseProof proof{};
    proof.route.value.front() = direction == 'A' ? std::byte{0x41} : std::byte{0x42};
    proof.job.value.front() = proof.route.value.front();
    proof.output.value.front() = proof.route.value.front();
    proof.queue_mount_namespace = direction == 'A' ? 1U : 2U;
    proof.direction = direction;
    proof.frame = bytes(direction == 'A' ? "frame-A" : "frame-B");
    if (!reverse_send_proof(socket, proof)) {
        return 1;
    }
    auto foreign = reverse_receive_bytes(socket);
    const auto expected_foreign = bytes(direction == 'A' ? "signature-B" : "signature-A");
    if (!foreign.has_value() || *foreign != expected_foreign || !reverse_send_token(socket, 'X')) {
        return 1;
    }
    auto own = reverse_receive_bytes(socket);
    const auto expected_own = bytes(direction == 'A' ? "signature-A" : "signature-B");
    if (!own.has_value() || *own != expected_own ||
        !reverse_send_queue(socket,
                            ReverseQueue{.device = 1U, .inode = direction == 'A' ? 1U : 2U}) ||
        !reverse_receive_token(socket, 'G')) {
        return 1;
    }
    return 0;
}

auto reverse_barrier_probe() -> int {
    std::array<int, 2> first_channel{};
    std::array<int, 2> second_channel{};
    if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, first_channel.data()) != 0) {
        return 1;
    }
    Descriptor first_receiver{first_channel[0]};
    Descriptor first_sender{first_channel[1]};
    if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, second_channel.data()) != 0) {
        return 1;
    }
    Descriptor second_receiver{second_channel[0]};
    Descriptor second_sender{second_channel[1]};
    const auto first = ::fork();
    if (first == 0) {
        (void)::close(marker_descriptor);
        first_receiver.reset();
        second_receiver.reset();
        second_sender.reset();
        _exit(reverse_probe_worker(first_sender.get(), 'A'));
    }
    first_sender.reset();
    if (first <= 0) {
        return 1;
    }
    const auto second = ::fork();
    if (second == 0) {
        (void)::close(marker_descriptor);
        first_receiver.reset();
        second_receiver.reset();
        _exit(reverse_probe_worker(second_sender.get(), 'B'));
    }
    second_sender.reset();
    if (second <= 0) {
        first_receiver.reset();
        (void)wait_for_death_worker(first);
        return 1;
    }
    auto first_proof = reverse_receive_proof(first_receiver.get());
    auto second_proof = reverse_receive_proof(second_receiver.get());
    const bool exchanged = first_proof.has_value() && second_proof.has_value() &&
                           first_proof->frame == bytes("frame-A") &&
                           second_proof->frame == bytes("frame-B") &&
                           reverse_send_bytes(first_receiver.get(), bytes("signature-B")) &&
                           reverse_send_bytes(second_receiver.get(), bytes("signature-A")) &&
                           reverse_receive_token(first_receiver.get(), 'X') &&
                           reverse_receive_token(second_receiver.get(), 'X') &&
                           reverse_send_bytes(first_receiver.get(), bytes("signature-A")) &&
                           reverse_send_bytes(second_receiver.get(), bytes("signature-B"));
    auto first_queue = exchanged ? reverse_receive_queue(first_receiver.get()) : std::nullopt;
    auto second_queue = exchanged ? reverse_receive_queue(second_receiver.get()) : std::nullopt;
    const bool released = first_queue.has_value() && second_queue.has_value() &&
                          first_queue->inode != second_queue->inode &&
                          reverse_send_token(first_receiver.get(), 'G') &&
                          reverse_send_token(second_receiver.get(), 'G');
    first_receiver.reset();
    second_receiver.reset();
    const auto first_status = wait_for_death_worker(first);
    const auto second_status = wait_for_death_worker(second);
    return released && first_status == 0 && second_status == 0 ? 0 : 1;
}

auto reverse_shared_profile_worker(const int channel, const char direction,
                                   const privilege::AuthorityInstance &instance) -> int {
    ReverseProof proof{};
    proof.direction = direction;
    const auto queue_namespace = observed_queue_mount_namespace();
    if (!queue_namespace.has_value()) {
        return 1;
    }
    proof.queue_mount_namespace = *queue_namespace;
    proof.route.value.front() = std::byte{static_cast<unsigned char>(instance.mount_namespace)};
    proof.frame = instance.profile.value;
    proof.job.value.front() = direction == 'A' ? std::byte{0x41} : std::byte{0x42};
    return reverse_send_proof(channel, proof) ? 0 : 1;
}

auto reverse_shared_profile_probe() -> int {
    privilege::AuthorityInstance activated{};
    activated.profile.value = bytes("one-activated-profile");
    activated.mount_namespace = 1U;
    struct stat queue_namespace{};
    if (::stat("/proc/self/ns/mnt", &queue_namespace) != 0 || queue_namespace.st_ino == 0U ||
        queue_namespace.st_ino == activated.mount_namespace) {
        return 1;
    }
    std::array<int, 2> first_channel{};
    std::array<int, 2> second_channel{};
    if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, first_channel.data()) != 0) {
        return 1;
    }
    Descriptor first_receiver{first_channel[0]};
    Descriptor first_sender{first_channel[1]};
    if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, second_channel.data()) != 0) {
        return 1;
    }
    Descriptor second_receiver{second_channel[0]};
    Descriptor second_sender{second_channel[1]};
    const auto first = ::fork();
    if (first == 0) {
        (void)::close(marker_descriptor);
        first_receiver.reset();
        second_receiver.reset();
        second_sender.reset();
        _exit(reverse_shared_profile_worker(first_sender.get(), 'A', activated));
    }
    first_sender.reset();
    if (first <= 0) {
        return 1;
    }
    const auto second = ::fork();
    if (second == 0) {
        (void)::close(marker_descriptor);
        first_receiver.reset();
        second_receiver.reset();
        _exit(reverse_shared_profile_worker(second_sender.get(), 'B', activated));
    }
    second_sender.reset();
    if (second <= 0) {
        first_receiver.reset();
        (void)wait_for_death_worker(first);
        return 1;
    }
    auto first_proof = reverse_receive_proof(first_receiver.get());
    auto second_proof = reverse_receive_proof(second_receiver.get());
    first_receiver.reset();
    second_receiver.reset();
    const auto first_status = wait_for_death_worker(first);
    const auto second_status = wait_for_death_worker(second);
    return first_proof.has_value() && second_proof.has_value() && first_status == 0 &&
                   second_status == 0 && first_proof->direction == 'A' &&
                   second_proof->direction == 'B' &&
                   first_proof->job.value != second_proof->job.value &&
                   first_proof->frame == activated.profile.value &&
                   second_proof->frame == activated.profile.value &&
                   first_proof->queue_mount_namespace == queue_namespace.st_ino &&
                   second_proof->queue_mount_namespace == queue_namespace.st_ino &&
                   first_proof->route.value.front() == std::byte{1} &&
                   second_proof->route.value.front() == std::byte{1}
               ? 0
               : 1;
}

auto wait_for_death_worker(const int worker) -> std::optional<int> {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{15};
    int status{};
    while (std::chrono::steady_clock::now() < deadline) {
        const auto waited = ::waitpid(worker, &status, WNOHANG);
        if (waited == worker) {
            return status;
        }
        if (waited < 0 && errno != EINTR) {
            break;
        }
        (void)::poll(nullptr, 0U, 20);
    }
    (void)::syscall(SYS_kill, worker, 9);
    (void)::waitpid(worker, nullptr, 0);
    return std::nullopt;
}

auto cleanup_dead_scope(const DeathReport &report, const int scope_pidfd) -> bool {
    const bool signaled =
        scope_pidfd >= 0 && ::syscall(SYS_pidfd_send_signal, scope_pidfd, 15, nullptr, 0U) == 0;
    const auto closed = privilege::close_scope(report.scope);
    (void)::unlink(scope_turn_socket);
    return signaled && closed.has_value();
}

auto death_outcome(const DeathReport &report) -> privilege::Result<privilege::ExecutionResult> {
    auto outcomes =
        privilege::OutcomeStore::open(std::filesystem::path{guest_state_root} / "outcomes");
    if (!outcomes.has_value()) {
        return std::unexpected{outcomes.error()};
    }
    return (*outcomes)->query(report.job);
}

auto log_death_failure(const bool reported, const bool processes_bound, const NaturalExit processes,
                       const bool scope_closed, const std::optional<int> status,
                       const privilege::Result<privilege::ExecutionResult> &outcome) -> void {
    std::cerr << "authority lifecycle=death stage=supervisor"
              << " reported=" << (reported ? 1 : 0)
              << " processes_bound=" << (processes_bound ? 1 : 0)
              << " parent_exited=" << (processes.parent ? 1 : 0)
              << " child_exited=" << (processes.child ? 1 : 0)
              << " scope_closed=" << (scope_closed ? 1 : 0) << " status=" << status.value_or(-1)
              << " outcome="
              << (outcome.has_value() ? static_cast<int>(outcome->outcome.index()) : -1) << '\n';
}

auto run_death_supervised(char *const *const argv) -> int {
    std::array<int, 2> channel{};
    std::array<int, 2> process_channel{};
    if (::pipe2(channel.data(), O_CLOEXEC) != 0 ||
        ::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, process_channel.data()) != 0) {
        return 1;
    }
    Descriptor report_read{channel[0]};
    Descriptor report_write{channel[1]};
    Descriptor process_read{process_channel[0]};
    Descriptor process_write{process_channel[1]};
    const auto worker = ::fork();
    if (worker == 0) {
        report_read.reset();
        process_read.reset();
        (void)::close(marker_descriptor);
        _exit(run(argv[2], argv[3], argv[4], argv[5], argv[6], RunMode::agent_death,
                  report_write.get(), process_write.get()));
    }
    report_write.reset();
    process_write.reset();
    if (worker <= 0) {
        return 1;
    }
    DeathReport report{};
    struct pollfd ready{.fd = report_read.get(), .events = POLLIN, .revents = 0};
    const bool reported =
        ::poll(&ready, 1U, 30'000) > 0 && read_exact(report_read.get(), &report, sizeof(report));
    struct pollfd process_ready{.fd = process_read.get(), .events = POLLIN, .revents = 0};
    auto processes = reported && ::poll(&process_ready, 1U, 15'000) > 0
                         ? receive_death_processes(process_read.get())
                         : std::nullopt;
    const bool processes_bound =
        processes.has_value() && processes->report.job.value == report.job.value &&
        pidfd_names_process(processes->parent.get(), processes->report.parent) &&
        pidfd_names_process(processes->child.get(), processes->report.child);
    Descriptor const scope_pidfd{
        reported ? static_cast<int>(::syscall(SYS_pidfd_open, report.scope_launcher_pid, 0U)) : -1};
    const auto status = wait_for_death_worker(worker);
    const auto exits =
        processes_bound
            ? observe_natural_exits(processes->parent.get(), processes->child.get(),
                                    std::chrono::steady_clock::now() + std::chrono::seconds{10})
            : NaturalExit{};
    const bool scope_closed = reported && cleanup_dead_scope(report, scope_pidfd.get());
    (void)::unlink(agent_death_path);
    (void)::poll(nullptr, 0U, 1000);
    const auto outcome = reported ? death_outcome(report)
                                  : privilege::Result<privilege::ExecutionResult>{
                                        std::unexpected{privilege::Error::unavailable}};
    // Linux wait status stores a normal exit code in bits 8 through 15.
    const bool passed = reported && processes_bound && exits.parent && exits.child &&
                        scope_closed && status.has_value() && *status == 73 * 256 &&
                        outcome.has_value() &&
                        !std::holds_alternative<privilege::NotStarted>(outcome->outcome) &&
                        !std::filesystem::exists(observation_path(report.output));
    if (!passed) {
        log_death_failure(reported, processes_bound, exits, scope_closed, status, outcome);
    }
    return check(passed, "agent_death_has_no_fallback") ? 0 : 1;
}

auto guarded_probe(const std::string_view command, char *const executable) -> std::optional<int> {
    if (!marker_probe_enabled()) {
        return std::nullopt;
    }
    if (command == "death-handshake-probe") {
        return death_handshake_probe();
    }
    if (command == "death-delayed-probe") {
        return death_delayed_probe();
    }
    if (command == "marker-probe-child") {
        return marker_probe_child();
    }
    if (command == "marker-probe") {
        return marker_probe(executable);
    }
    if (command == "seat-death-probe") {
        return seat_death_probe();
    }
    if (command == "reverse-barrier-probe") {
        return reverse_barrier_probe();
    }
    if (command == "reverse-shared-profile-probe") {
        return reverse_shared_profile_probe();
    }
    return std::nullopt;
}
[[nodiscard]] auto run_guest_launcher_phase(const int argc, char *const *const argv)
    -> std::optional<int> {
    if (::getuid() != 0U || ::geteuid() != 0U) {
        return std::nullopt;
    }
    if (argc < 2) {
        return std::nullopt;
    }
    const std::string_view command{argv[1]};
    if (argc == 2 && command == "prepare-guest-running-recovery") {
        return privilege::persist_maintenance_for_upgrade_closure().has_value() ? 0 : 1;
    }
    if (argc == 3 && command == "verify-guest-stock-replacement") {
        const std::string_view text{argv[2]};
        privilege::ProcessId pid{};
        const auto result = std::from_chars(text.data(), text.data() + text.size(), pid);
        return result.ec == std::errc{} && result.ptr == text.data() + text.size() && pid > 0
                   ? verify_guest_stock_replacement(pid)
                   : 1;
    }
    if (argc != 2 || command != "run-active-launcher-ledger") {
        return std::nullopt;
    }
    if (!activate_marker_channel(0U)) {
        std::cerr << "authority stage=marker_channel\n";
        return 1;
    }
    (void)std::signal(13, +[](int) {});
    return run_active_launcher_ledger();
}

} // namespace

auto main(const int argc, char *const *const argv) -> int {
    const auto probe = argc == 2 ? guarded_probe(argv[1], argv[0]) : std::nullopt;
    if (probe.has_value()) {
        return *probe;
    }
    if (!guest_only()) {
        std::cerr << "authority stage=guest_guard\n";
        return 69;
    }
    if (argc == 3 && (std::string_view{argv[1]} == "observe-command" ||
                      std::string_view{argv[1]} == "observe-hold-command")) {
        return observe_command(argc, argv);
    }
    if (argc == 2 && std::string_view{argv[1]} == "scope-turn-holder" && ::getuid() == 1000U &&
        ::geteuid() == 1000U) {
        return scoped_turn_holder();
    }
    if (argc == 2 && std::string_view{argv[1]} == "broker-peer" && ::getuid() == 1000U &&
        ::geteuid() == 1000U) {
        return broker_peer();
    }
    const auto launcher_phase = run_guest_launcher_phase(argc, argv);
    if (launcher_phase.has_value()) {
        return *launcher_phase;
    }
    if (argc == 7 && std::string_view{argv[1]} == "run-reverse" && ::geteuid() == 0) {
        if (!activate_marker_channel(0U)) {
            std::cerr << "authority stage=marker_channel\n";
            return 1;
        }
        (void)std::signal(13, +[](int) {});
        return run_reverse_supervised(argv[2], argv[3], argv[4], argv[5], argv[6]);
    }
    const auto mode = argc == 7 ? parse_run_mode(argv[1]) : std::nullopt;
    if (mode.has_value() && ::geteuid() == 0) {
        if (!activate_marker_channel(0U)) {
            std::cerr << "authority stage=marker_channel\n";
            return 1;
        }
        (void)std::signal(13, +[](int) {});
        if (*mode == RunMode::agent_death) {
            return run_death_supervised(argv);
        }
        return run(argv[2], argv[3], argv[4], argv[5], argv[6], *mode);
    }
    std::cerr << "usage: privilege_authority_suite run|run-one|run-admission|"
                 "run-lifecycle-death|run-lifecycle-deny|run-lifecycle-implicit|"
                 "run-timing|"
                 "run-seat-loss|run-multiple|run-seat-death|run-reverse "
                 "<image> <enrollment> "
                 "<review> "
                 "<administrator-enrollment> <public-key-blob-file>\n"
                 "or: privilege_authority_suite run-active-launcher-ledger\n";
    return 64;
}
