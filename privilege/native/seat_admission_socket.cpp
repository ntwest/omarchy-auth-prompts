#include "seat_admission_socket.hpp"

#include "root_seat_admission_controller.hpp"
#include "seat_activation_gate.hpp"
#include "seat_admission_wire.hpp"
#include "seat_hardware_signer.hpp"
#include "types.hpp"

#include <array>
#include <asm-generic/socket.h>
#include <bits/types/struct_iovec.h>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstring>
#include <exception>
#include <expected>
#include <fcntl.h>
#include <filesystem>
#include <functional>
#include <future>
#include <iostream>
#include <limits>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <sys/poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>
#include <utility>
#include <variant>
#include <vector>

namespace omarchy::privilege {
namespace {

constexpr UserId root_uid{0U};
constexpr char socket_directory[]{"/run/omarchy-privilege-seat"};
constexpr char socket_path[]{"/run/omarchy-privilege-seat/admission.sock"};
constexpr mode_t directory_mode{0711U};
constexpr mode_t socket_mode{0666U};
constexpr int packet_wait_milliseconds{1'000};
constexpr std::size_t maximum_pending_clients{16U};
constexpr std::size_t maximum_accepts_per_progress{8U};

// Socket events intentionally avoid peer identity fields, request IDs and packet contents. The
// journal timestamp and the serial admission flow are sufficient to join these records with the
// controller's fixed-name events.
auto log_socket_event(const char *const event) -> void {
    std::cerr << "omarchy-privilege seat-admission-socket event=" << event << '\n';
}

auto log_socket_event(const char *const event, const bool approval) -> void {
    std::cerr << "omarchy-privilege seat-admission-socket event=" << event
              << " approval=" << (approval ? 1 : 0) << '\n';
}

[[nodiscard]] auto peer_is_unavailable(pollfd &peer_state, const bool approval) -> bool {
    constexpr auto closed_events = static_cast<short>(POLLERR | POLLHUP | POLLNVAL | POLLRDHUP);
    if (::poll(&peer_state, 1U, 0) < 0) {
        log_socket_event("peer_poll_failed", approval);
        return true;
    }
    if (std::bit_and<short>{}(peer_state.revents, closed_events) != 0) {
        log_socket_event("peer_closed", approval);
        return true;
    }
    return false;
}

class Descriptor final {
  public:
    explicit Descriptor(const int descriptor = -1) noexcept : descriptor_{descriptor} {}
    Descriptor(const Descriptor &) = delete;
    auto operator=(const Descriptor &) -> Descriptor & = delete;
    Descriptor(Descriptor &&other) noexcept : descriptor_{std::exchange(other.descriptor_, -1)} {}
    auto operator=(Descriptor &&other) noexcept -> Descriptor & {
        if (this != &other) {
            reset(other.release());
        }
        return *this;
    }
    ~Descriptor() { reset(); }

    [[nodiscard]] auto get() const noexcept -> int { return descriptor_; }
    [[nodiscard]] auto valid() const noexcept -> bool { return descriptor_ >= 0; }
    [[nodiscard]] auto release() noexcept -> int { return std::exchange(descriptor_, -1); }
    auto reset(const int replacement = -1) noexcept -> void {
        if (descriptor_ >= 0) {
            static_cast<void>(::close(descriptor_));
        }
        descriptor_ = replacement;
    }

  private:
    int descriptor_;
};

class BoundSocketPath final {
  public:
    BoundSocketPath(std::filesystem::path path, const struct stat &bound) noexcept
        : path_{std::move(path)}, device_{bound.st_dev}, inode_{bound.st_ino} {}
    BoundSocketPath(const BoundSocketPath &) = delete;
    auto operator=(const BoundSocketPath &) -> BoundSocketPath & = delete;
    BoundSocketPath(BoundSocketPath &&other) noexcept
        : path_{std::move(other.path_)}, device_{other.device_}, inode_{other.inode_},
          active_{std::exchange(other.active_, false)} {}
    auto operator=(BoundSocketPath &&other) noexcept -> BoundSocketPath & {
        if (this != &other) {
            cleanup();
            path_ = std::move(other.path_);
            device_ = other.device_;
            inode_ = other.inode_;
            active_ = std::exchange(other.active_, false);
        }
        return *this;
    }
    ~BoundSocketPath() { cleanup(); }

  private:
    auto cleanup() noexcept -> void {
        if (!active_) {
            return;
        }
        struct stat current{};
        if (::lstat(path_.c_str(), &current) == 0 && S_ISSOCK(current.st_mode) &&
            current.st_dev == device_ && current.st_ino == inode_) {
            static_cast<void>(::unlink(path_.c_str()));
        }
        active_ = false;
    }

    std::filesystem::path path_;
    dev_t device_{};
    ino_t inode_{};
    bool active_{true};
};

[[nodiscard]] auto process_start_identity(const ProcessId pid)
    -> std::optional<ProcessStartIdentity> {
    if (pid <= 0) {
        return std::nullopt;
    }
    const std::string path = "/proc/" + std::to_string(pid) + "/stat";
    const Descriptor file{::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW)};
    if (!file.valid()) {
        return std::nullopt;
    }
    std::array<char, 4'096U> contents{};
    const ssize_t count = ::read(file.get(), contents.data(), contents.size());
    if (count <= 0 || std::cmp_equal(count, contents.size())) {
        return std::nullopt;
    }
    const std::string_view line{contents.data(), static_cast<std::size_t>(count)};
    const std::size_t closing_parenthesis = line.rfind(')');
    if (closing_parenthesis == std::string_view::npos || closing_parenthesis + 2U >= line.size()) {
        return std::nullopt;
    }
    std::string_view fields = line.substr(closing_parenthesis + 2U);
    for (std::size_t field{}; field < 19U; ++field) {
        const std::size_t separator = fields.find(' ');
        if (separator == std::string_view::npos || separator + 1U >= fields.size()) {
            return std::nullopt;
        }
        fields.remove_prefix(separator + 1U);
    }
    const std::size_t separator = fields.find(' ');
    const std::string_view value = fields.substr(0U, separator);
    ProcessStartIdentity result{};
    for (const char character : value) {
        if (character < '0' || character > '9') {
            return std::nullopt;
        }
        const auto digit = static_cast<ProcessStartIdentity>(character - '0');
        if (result > (std::numeric_limits<ProcessStartIdentity>::max() - digit) / 10U) {
            return std::nullopt;
        }
        result = result * 10U + digit;
    }
    return result == 0U ? std::nullopt : std::optional{result};
}

[[nodiscard]] auto is_creating_root_process(const ProcessId creator_pid,
                                            const ProcessStartIdentity creator_start) -> bool {
    const auto kernel_pid = ::getpid();
    if (creator_pid <= 0 || creator_start == 0U || kernel_pid <= 0 ||
        std::cmp_greater(kernel_pid, std::numeric_limits<ProcessId>::max())) {
        return false;
    }
    const auto current_pid = static_cast<ProcessId>(kernel_pid);
    return current_pid == creator_pid &&
           process_start_identity(current_pid) == std::optional{creator_start};
}

[[nodiscard]] auto peer_identity(const int descriptor, const UserId expected_uid)
    -> Result<ProcessIdentity> {
    ucred credentials{};
    socklen_t size = sizeof(credentials);
    if (::getsockopt(descriptor, SOL_SOCKET, SO_PEERCRED, &credentials, &size) != 0 ||
        size != sizeof(credentials) || credentials.pid <= 0 ||
        std::cmp_greater(credentials.pid, std::numeric_limits<ProcessId>::max()) ||
        static_cast<UserId>(credentials.uid) != expected_uid) {
        return std::unexpected{Error::denied};
    }
    const auto pid = static_cast<ProcessId>(credentials.pid);
    const auto start = process_start_identity(pid);
    if (!start.has_value()) {
        return std::unexpected{Error::denied};
    }
    return ProcessIdentity{.uid = expected_uid, .pid = pid, .start_identity = *start};
}

auto close_received_descriptors(msghdr &message) noexcept -> void {
    for (cmsghdr *header = CMSG_FIRSTHDR(&message); header != nullptr;
         header = CMSG_NXTHDR(&message, header)) {
        if (header->cmsg_level != SOL_SOCKET || header->cmsg_type != SCM_RIGHTS) {
            continue;
        }
        if (header->cmsg_len < CMSG_LEN(0U)) {
            return;
        }
        const std::size_t payload_bytes = header->cmsg_len - CMSG_LEN(0U);
        const std::size_t count = payload_bytes / sizeof(int);
        for (std::size_t index{}; index < count; ++index) {
            int received{};
            // INVARIANT: SCM_RIGHTS carries a contiguous sequence of complete int descriptors.
            std::memcpy(&received, CMSG_DATA(header) + index * sizeof(int), sizeof(received));
            static_cast<void>(::close(received));
        }
    }
}

[[nodiscard]] auto receive_packet(const int descriptor) -> Result<Bytes> {
    pollfd poll_descriptor{.fd = descriptor, .events = POLLIN, .revents = 0};
    const int waited = ::poll(&poll_descriptor, 1U, packet_wait_milliseconds);
    if (waited == 0) {
        return std::unexpected{Error::expired};
    }
    if (waited < 0 ||
        std::bit_and<short>{}(poll_descriptor.revents, static_cast<short>(POLLIN)) == 0) {
        return std::unexpected{Error::unavailable};
    }
    std::array<std::byte, Limits::maximum_frame_bytes + 1U> packet{};
    std::array<std::byte, CMSG_SPACE(sizeof(int) * 4U)> control{};
    iovec payload{.iov_base = packet.data(), .iov_len = packet.size()};
    msghdr message{};
    message.msg_iov = &payload;
    message.msg_iovlen = 1U;
    message.msg_control = control.data();
    message.msg_controllen = control.size();
    const ssize_t count = ::recvmsg(descriptor, &message, MSG_CMSG_CLOEXEC);
    const bool unsafe =
        count <= 0 || std::bit_and<int>{}(message.msg_flags, MSG_TRUNC | MSG_CTRUNC) != 0 ||
        CMSG_FIRSTHDR(&message) != nullptr || std::cmp_greater(count, Limits::maximum_frame_bytes);
    close_received_descriptors(message);
    if (unsafe) {
        return std::unexpected{Error::denied};
    }
    return Bytes(packet.begin(), packet.begin() + count);
}

// An empty value means that this accepted peer has not yet supplied its one packet. The caller
// retains the descriptor and polls it again before its fixed deadline.
[[nodiscard]] auto try_receive_packet(const int descriptor) -> Result<std::optional<Bytes>> {
    std::array<std::byte, Limits::maximum_frame_bytes + 1U> packet{};
    std::array<std::byte, CMSG_SPACE(sizeof(int) * 4U)> control{};
    iovec payload{.iov_base = packet.data(), .iov_len = packet.size()};
    msghdr message{};
    message.msg_iov = &payload;
    message.msg_iovlen = 1U;
    message.msg_control = control.data();
    message.msg_controllen = control.size();
    const ssize_t count = ::recvmsg(descriptor, &message, MSG_CMSG_CLOEXEC | MSG_DONTWAIT);
    if (count < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
        return std::optional<Bytes>{};
    }
    const bool unsafe =
        count <= 0 || std::bit_and<int>{}(message.msg_flags, MSG_TRUNC | MSG_CTRUNC) != 0 ||
        CMSG_FIRSTHDR(&message) != nullptr || std::cmp_greater(count, Limits::maximum_frame_bytes);
    close_received_descriptors(message);
    if (count < 0) {
        return std::unexpected{Error::unavailable};
    }
    if (unsafe) {
        return std::unexpected{Error::denied};
    }
    return std::optional<Bytes>{Bytes(packet.begin(), packet.begin() + count)};
}

[[nodiscard]] auto send_packet(const int descriptor, const ByteView packet) -> Result<void> {
    if (packet.empty() || packet.size() > Limits::maximum_frame_bytes ||
        ::send(descriptor, packet.data(), packet.size(), MSG_NOSIGNAL | MSG_DONTWAIT) !=
            static_cast<ssize_t>(packet.size())) {
        return std::unexpected{Error::unavailable};
    }
    return {};
}

[[nodiscard]] auto send_response_pending(const int descriptor, const ByteView packet,
                                         const bool approval) -> bool {
    const auto sent = send_packet(descriptor, packet);
    if (sent.has_value()) {
        log_socket_event("response_sent", approval);
        return false;
    }
    if (sent.error() == Error::unavailable && errno == EAGAIN) {
        return true;
    }
    log_socket_event("response_send_failed", approval);
    return false;
}

[[nodiscard]] auto safe_root_directory() -> bool {
    if (::mkdir(socket_directory, directory_mode) != 0 && errno != EEXIST) {
        return false;
    }
    struct stat directory{};
    return ::lstat(socket_directory, &directory) == 0 && S_ISDIR(directory.st_mode) &&
           directory.st_uid == root_uid && directory.st_gid == root_uid &&
           (directory.st_mode & 0777U) == directory_mode;
}

[[nodiscard]] auto address_for(const std::filesystem::path &path) -> std::optional<sockaddr_un> {
    const std::string &native = path.native();
    if (native.empty() || native.size() >= sizeof(sockaddr_un::sun_path)) {
        return std::nullopt;
    }
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    // INVARIANT: native has been checked to fit the zero-initialized sun_path.
    std::memcpy(address.sun_path, native.data(), native.size());
    return address;
}

[[nodiscard]] auto bind_listener(const std::filesystem::path &path, const bool root_owned)
    -> Result<std::pair<Descriptor, BoundSocketPath>> {
    if (path.empty() || (root_owned && !safe_root_directory())) {
        return std::unexpected{Error::denied};
    }
    const auto address = address_for(path);
    if (!address.has_value()) {
        return std::unexpected{Error::invalid_input};
    }
    struct stat existing{};
    if (::lstat(path.c_str(), &existing) == 0 || errno != ENOENT) {
        return std::unexpected{Error::denied};
    }
    Descriptor listener{::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0)};
    if (!listener.valid() ||
        ::bind(listener.get(),
               // INVARIANT: sockaddr_un begins with sa_family_t and is fully initialized.
               reinterpret_cast<const sockaddr *>(&*address), sizeof(*address)) != 0) {
        return std::unexpected{Error::unavailable};
    }
    struct stat bound{};
    if (::lstat(path.c_str(), &bound) != 0 || !S_ISSOCK(bound.st_mode)) {
        return std::unexpected{Error::unavailable};
    }
    BoundSocketPath bound_path{path, bound};
    if ((root_owned && (::chown(path.c_str(), root_uid, root_uid) != 0 ||
                        ::chmod(path.c_str(), socket_mode) != 0)) ||
        ::listen(listener.get(), 16) != 0) {
        return std::unexpected{Error::denied};
    }
    return std::pair{std::move(listener), std::move(bound_path)};
}

class CompletedResponse final : public detail::SeatAdmissionResponseTask {
  public:
    explicit CompletedResponse(SeatAdmissionWireResponse response) noexcept
        : response_{std::move(response)} {}
    [[nodiscard]] auto poll() -> std::optional<SeatAdmissionWireResponse> override {
        return std::exchange(response_, std::nullopt);
    }

  private:
    std::optional<SeatAdmissionWireResponse> response_;
};

class HardwareResponse final : public detail::SeatAdmissionResponseTask {
  public:
    HardwareResponse(RootSeatAdmissionController &controller, SeatHardwareApprovalSigner &signer,
                     RequestId request_id)
        : controller_{controller}, request_id_{request_id},
          result_{
              std::async(std::launch::async,
                         [&controller, &signer, request_id] {
                             return controller.sign_approval(request_id, signer);
                         }),
          } {}
    HardwareResponse(const HardwareResponse &) = delete;
    auto operator=(const HardwareResponse &) -> HardwareResponse & = delete;
    HardwareResponse(HardwareResponse &&) = delete;
    auto operator=(HardwareResponse &&) -> HardwareResponse & = delete;
    ~HardwareResponse() override {
        if (result_.valid()) {
            const bool completed =
                result_.wait_for(std::chrono::seconds{0}) == std::future_status::ready;
            std::cerr << "omarchy-privilege seat-admission-socket event=approval_task_cleanup"
                      << " completed=" << (completed ? 1 : 0) << " action=cancel\n";
            const auto cancelled =
                controller_.handle(SeatAdmissionCancelWireRequest{.request_id = request_id_});
            static_cast<void>(cancelled);
            result_.wait();
        }
    }

    [[nodiscard]] auto poll() -> std::optional<SeatAdmissionWireResponse> override {
        if (!result_.valid() ||
            result_.wait_for(std::chrono::seconds{0}) != std::future_status::ready) {
            return std::nullopt;
        }
        try {
            auto value = result_.get();
            if (!value.has_value()) {
                return SeatAdmissionWireRefusal{
                    .operation = SeatAdmissionOperation::approval,
                    .error = value.error(),
                };
            }
            return SeatAdmissionApprovalWireSuccess{
                .approval_record = std::move(value->record),
                .signature = std::move(value->signature),
            };
        } catch (const std::exception &) {
            return SeatAdmissionWireRefusal{
                .operation = SeatAdmissionOperation::approval,
                .error = Error::unavailable,
            };
        }
    }

  private:
    RootSeatAdmissionController &controller_;
    RequestId request_id_;
    std::future<Result<SignedSeatHardwareApproval>> result_;
};

class RootControllerEndpoint final : public detail::SeatAdmissionControlEndpoint {
  public:
    explicit RootControllerEndpoint(RootSeatAdmissionController &controller, RootPolicy policy)
        : controller_{controller}, policy_{std::move(policy)} {}

    [[nodiscard]] auto handle(const SeatAdmissionWireRequestMessage &request)
        -> SeatAdmissionWireResponse override {
        return controller_.handle(request);
    }
    auto tick() -> void override { controller_.tick(); }

    [[nodiscard]] auto start(const SeatAdmissionWireRequestMessage &request)
        -> std::unique_ptr<detail::SeatAdmissionResponseTask> override {
        const auto *const approval = std::get_if<SeatAdmissionApprovalWireRequest>(&request);
        if (approval != nullptr) {
            const auto active = SeatActivationGate::verify();
            if (!active.has_value()) {
                return std::make_unique<CompletedResponse>(SeatAdmissionWireRefusal{
                    .operation = SeatAdmissionOperation::approval,
                    .error = active.error(),
                });
            }
            if (signer_ == nullptr) {
                signer_ = std::make_unique<RootSeatHardwareSigner>(policy_);
            }
            return std::make_unique<HardwareResponse>(controller_, *signer_, approval->request_id);
        }
        return SeatAdmissionControlEndpoint::start(request);
    }

  private:
    RootSeatAdmissionController &controller_;
    RootPolicy policy_;
    std::unique_ptr<RootSeatHardwareSigner> signer_;
};

} // namespace

class SeatAdmissionSocket::Impl final {
  public:
    struct PendingPeer final {
        Descriptor descriptor;
        ProcessIdentity identity;
        std::chrono::steady_clock::time_point deadline;
        std::optional<Bytes> response;
        std::unique_ptr<detail::SeatAdmissionResponseTask> task;
        bool approval{};

        PendingPeer(Descriptor accepted, ProcessIdentity peer,
                    std::chrono::steady_clock::time_point expires_at) noexcept
            : descriptor{std::move(accepted)}, identity{peer}, deadline{expires_at} {}
    };

    Impl(Descriptor listener, const UserId expected_uid,
         detail::SeatAdmissionControlEndpoint &endpoint, const ProcessId creator_pid,
         const ProcessStartIdentity creator_start, const bool root_owned) noexcept
        : listener_{std::move(listener)}, expected_uid_{expected_uid}, endpoint_{endpoint},
          creator_pid_{creator_pid}, creator_start_{creator_start}, root_owned_{root_owned} {}

    Descriptor listener_;
    std::unique_ptr<BoundSocketPath> path_;
    UserId expected_uid_{};
    detail::SeatAdmissionControlEndpoint &endpoint_;
    ProcessId creator_pid_{};
    ProcessStartIdentity creator_start_{};
    bool root_owned_{};
    std::unique_ptr<RootControllerEndpoint> production_endpoint_;
    std::vector<PendingPeer> pending_;

    [[nodiscard]] auto accept_pending(int listener) -> Result<void>;
    [[nodiscard]] auto advance(PendingPeer &pending) -> bool;
    auto advance_pending() -> void;
};

auto SeatAdmissionSocket::Impl::accept_pending(const int listener) -> Result<void> {
    for (std::size_t accepted_count{}; accepted_count < maximum_accepts_per_progress;
         ++accepted_count) {
        if (pending_.size() >= maximum_pending_clients) {
            return {};
        }
        Descriptor accepted{::accept4(listener, nullptr, nullptr, SOCK_CLOEXEC | SOCK_NONBLOCK)};
        if (!accepted.valid()) {
            return (errno == EAGAIN || errno == EWOULDBLOCK)
                       ? Result<void>{}
                       : Result<void>{std::unexpected{Error::unavailable}};
        }
        const auto identity = peer_identity(accepted.get(), expected_uid_);
        if (identity.has_value() && pending_.size() < maximum_pending_clients) {
            pending_.emplace_back(std::move(accepted), *identity,
                                  std::chrono::steady_clock::now() +
                                      std::chrono::milliseconds{packet_wait_milliseconds});
            log_socket_event("peer_accepted");
        } else {
            log_socket_event("peer_refused");
        }
    }
    return {};
}

auto SeatAdmissionSocket::Impl::advance(PendingPeer &pending) -> bool {
    if (std::chrono::steady_clock::now() >= pending.deadline) {
        log_socket_event("peer_deadline", pending.approval);
        return false;
    }
    pollfd peer_state{.fd = pending.descriptor.get(), .events = POLLRDHUP, .revents = 0};
    if (peer_is_unavailable(peer_state, pending.approval)) {
        return false;
    }
    if (!pending.response.has_value() && !pending.task) {
        const auto packet = try_receive_packet(pending.descriptor.get());
        const auto after = peer_identity(pending.descriptor.get(), expected_uid_);
        if (!packet.has_value() || !after.has_value() || after->pid != pending.identity.pid ||
            after->start_identity != pending.identity.start_identity) {
            log_socket_event("peer_identity_or_receive_failed", pending.approval);
            return false;
        }
        if (packet->has_value()) {
            const SeatAdmissionPacketMetadata metadata{};
            const auto request = decode_seat_admission_wire_request(**packet, metadata);
            if (!request.has_value()) {
                log_socket_event("request_refused");
                return false;
            }
            if (std::holds_alternative<SeatAdmissionApprovalWireRequest>(*request)) {
                pending.approval = true;
                pending.deadline =
                    std::chrono::steady_clock::now() + Limits::maximum_approval_duration;
                log_socket_event("approval_request_started", true);
            } else {
                log_socket_event("request_started", false);
            }
            pending.task = endpoint_.start(*request);
        }
    }
    if (!pending.response.has_value() && pending.task) {
        const auto value = pending.task->poll();
        if (value.has_value()) {
            auto response = encode_seat_admission_wire_response(*value);
            if (!response.has_value()) {
                log_socket_event("response_encoding_failed", pending.approval);
                return false;
            }
            pending.response = std::move(*response);
            log_socket_event("response_ready", pending.approval);
        }
    }
    if (!pending.response.has_value()) {
        return true;
    }
    return send_response_pending(pending.descriptor.get(), *pending.response, pending.approval);
}

auto SeatAdmissionSocket::Impl::advance_pending() -> void {
    for (auto pending = pending_.begin(); pending != pending_.end();) {
        if (advance(*pending)) {
            ++pending;
        } else {
            endpoint_.tick();
            pending = pending_.erase(pending);
        }
    }
}

namespace detail {

auto SeatAdmissionControlEndpoint::start(const SeatAdmissionWireRequestMessage &request)
    -> std::unique_ptr<SeatAdmissionResponseTask> {
    return std::make_unique<CompletedResponse>(handle(request));
}

auto serve_seat_admission_connection_for_test(const int descriptor, const UserId expected_uid,
                                              SeatAdmissionControlEndpoint &endpoint)
    -> Result<void> {
    if (descriptor < 0 || expected_uid == root_uid) {
        return std::unexpected{Error::denied};
    }
    endpoint.tick();
    const auto before = peer_identity(descriptor, expected_uid);
    if (!before.has_value()) {
        return std::unexpected{before.error()};
    }
    const auto packet = receive_packet(descriptor);
    const auto after = peer_identity(descriptor, expected_uid);
    if (!packet.has_value() || !after.has_value() || before->pid != after->pid ||
        before->start_identity != after->start_identity) {
        return std::unexpected{Error::denied};
    }
    const SeatAdmissionPacketMetadata metadata{};
    const auto request = decode_seat_admission_wire_request(*packet, metadata);
    if (!request.has_value()) {
        return std::unexpected{request.error()};
    }
    const SeatAdmissionWireResponse response = endpoint.handle(*request);
    const auto encoded = encode_seat_admission_wire_response(response);
    endpoint.tick();
    if (!encoded.has_value()) {
        return std::unexpected{encoded.error()};
    }
    return send_packet(descriptor, *encoded);
}

} // namespace detail

SeatAdmissionSocket::SeatAdmissionSocket(const int listener, const UserId expected_uid,
                                         detail::SeatAdmissionControlEndpoint &endpoint,
                                         const ProcessId creator_pid,
                                         const ProcessStartIdentity creator_start,
                                         const bool root_owned, ConstructionToken) noexcept {
    impl_ = std::make_unique<Impl>(Descriptor{listener}, expected_uid, endpoint, creator_pid,
                                   creator_start, root_owned);
}

SeatAdmissionSocket::~SeatAdmissionSocket() = default;

auto SeatAdmissionSocket::create(const UserId expected_uid, RootSeatAdmissionController &controller,
                                 RootPolicy policy)
    -> Result<std::unique_ptr<SeatAdmissionSocket>> {
    if (::geteuid() != root_uid || expected_uid == root_uid) {
        return std::unexpected{Error::denied};
    }
    const auto kernel_pid = ::getpid();
    if (kernel_pid <= 0 || std::cmp_greater(kernel_pid, std::numeric_limits<ProcessId>::max())) {
        return std::unexpected{Error::unavailable};
    }
    const auto creator_pid = static_cast<ProcessId>(kernel_pid);
    const auto creator_start = process_start_identity(creator_pid);
    if (!creator_start.has_value()) {
        return std::unexpected{Error::unavailable};
    }
    auto bound = bind_listener(std::filesystem::path{socket_path}, true);
    if (!bound.has_value()) {
        return std::unexpected{bound.error()};
    }
    auto endpoint = std::make_unique<RootControllerEndpoint>(controller, std::move(policy));
    auto socket = std::make_unique<SeatAdmissionSocket>(bound->first.release(), expected_uid,
                                                        *endpoint, creator_pid, *creator_start,
                                                        true, ConstructionToken{});
    socket->impl_->production_endpoint_ = std::move(endpoint);
    socket->impl_->path_ = std::make_unique<BoundSocketPath>(std::move(bound->second));
    return socket;
}

auto SeatAdmissionSocket::create_for_testing(const std::filesystem::path &path,
                                             const UserId expected_uid,
                                             detail::SeatAdmissionControlEndpoint &endpoint)
    -> Result<std::unique_ptr<SeatAdmissionSocket>> {
    if (expected_uid == root_uid || path.empty()) {
        return std::unexpected{Error::denied};
    }
    auto bound = bind_listener(path, false);
    if (!bound.has_value()) {
        return std::unexpected{bound.error()};
    }
    auto socket = std::make_unique<SeatAdmissionSocket>(
        bound->first.release(), expected_uid, endpoint, 0, 0U, false, ConstructionToken{});
    socket->impl_->path_ = std::make_unique<BoundSocketPath>(std::move(bound->second));
    return socket;
}

auto SeatAdmissionSocket::serve_once() -> Result<void> { return progress(); }

auto SeatAdmissionSocket::listener_fd() const -> Result<int> {
    if (impl_ == nullptr || impl_->expected_uid_ == root_uid ||
        (impl_->root_owned_ &&
         (::geteuid() != root_uid ||
          !is_creating_root_process(impl_->creator_pid_, impl_->creator_start_)))) {
        return std::unexpected{Error::denied};
    }
    return impl_->listener_.valid() ? Result<int>{impl_->listener_.get()}
                                    : Result<int>{std::unexpected{Error::unavailable}};
}

auto SeatAdmissionSocket::progress() -> Result<void> {
    const auto listener = listener_fd();
    if (!listener.has_value()) {
        return std::unexpected{listener.error()};
    }

    impl_->advance_pending();
    const auto accepted = impl_->accept_pending(*listener);
    if (!accepted.has_value()) {
        return std::unexpected{accepted.error()};
    }
    impl_->advance_pending();
    return {};
}

} // namespace omarchy::privilege
