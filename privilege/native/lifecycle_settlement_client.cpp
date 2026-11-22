#include "lifecycle_settlement_client.hpp"

#include "broker.hpp"
#include "broker_server.hpp"
#include "lifecycle_settlement_wire.hpp"
#include "maintenance_wire.hpp"
#include "types.hpp"

#include <array>
#include <asm-generic/socket.h>
#include <bits/types/struct_iovec.h>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <cstddef>
#include <cstring>
#include <expected>
#include <fcntl.h>
#include <filesystem>
#include <iostream>
#include <string>
#include <string_view>
#include <sys/poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/un.h>
#include <system_error>
#include <unistd.h>
#include <utility>
#include <variant>

namespace omarchy::privilege {
namespace {

constexpr std::string_view root_broker_socket_path{"/run/omarchy-privilege-broker/broker.sock"};
constexpr std::string_view root_broker_executable_path{
    "/usr/libexec/omarchy-privilege/privilege-broker"};
constexpr auto response_timeout{std::chrono::milliseconds{250}};
constexpr std::size_t maximum_process_stat_bytes{4'096U};
using Deadline = std::chrono::steady_clock::time_point;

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

  private:
    auto reset(const int replacement = -1) noexcept -> void {
        if (descriptor_ >= 0) {
            (void)::close(descriptor_);
        }
        descriptor_ = replacement;
    }

    int descriptor_;
};

[[nodiscard]] auto process_start_identity(const ProcessId pid) -> Result<ProcessStartIdentity> {
    if (pid <= 0) {
        return std::unexpected{Error::denied};
    }
    const std::filesystem::path path =
        std::filesystem::path{"/proc"} / std::to_string(pid) / "stat";
    const Descriptor file{::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)};
    if (file.get() < 0) {
        return std::unexpected{Error::unavailable};
    }
    std::array<char, maximum_process_stat_bytes + 1U> contents{};
    const ssize_t count = ::read(file.get(), contents.data(), maximum_process_stat_bytes);
    if (count <= 0 || std::cmp_equal(count, maximum_process_stat_bytes)) {
        return std::unexpected{Error::unavailable};
    }
    const std::string_view stat{contents.data(), static_cast<std::size_t>(count)};
    const std::size_t command_end = stat.rfind(')');
    if (command_end == std::string_view::npos || command_end + 2U >= stat.size() ||
        stat[command_end + 1U] != ' ') {
        return std::unexpected{Error::denied};
    }
    std::string_view fields = stat.substr(command_end + 2U);
    for (std::size_t field{}; field < 19U; ++field) {
        const std::size_t separator = fields.find(' ');
        if (separator == std::string_view::npos) {
            return std::unexpected{Error::denied};
        }
        fields.remove_prefix(separator + 1U);
    }
    const std::size_t separator = fields.find(' ');
    const std::string_view value = fields.substr(0U, separator);
    ProcessStartIdentity identity{};
    const auto [end, error] = std::from_chars(value.data(), value.data() + value.size(), identity);
    return error == std::errc{} && end == value.data() + value.size() && identity != 0U
               ? Result<ProcessStartIdentity>{identity}
               : Result<ProcessStartIdentity>{std::unexpected{Error::denied}};
}

[[nodiscard]] auto peer_is_fixed_root_broker(const ProcessIdentity &peer, const int pidfd) -> bool {
    if (peer.uid != 0U || peer.pid <= 0 || peer.start_identity == 0U || pidfd < 0) {
        return false;
    }
    struct stat expected{};
    struct stat observed{};
    const std::filesystem::path executable{root_broker_executable_path};
    if (::lstat(executable.c_str(), &expected) != 0 || !S_ISREG(expected.st_mode) ||
        expected.st_uid != 0U || (expected.st_mode & 0022U) != 0U ||
        ::stat((std::filesystem::path{"/proc"} / std::to_string(peer.pid) / "exe").c_str(),
               &observed) != 0 ||
        expected.st_dev != observed.st_dev || expected.st_ino != observed.st_ino) {
        return false;
    }
    pollfd pending{.fd = pidfd, .events = POLLIN, .revents = 0};
    return ::poll(&pending, 1U, 0) == 0;
}

[[nodiscard]] auto wait_for(const int descriptor, const short events, const Deadline deadline)
    -> bool {
    while (std::chrono::steady_clock::now() < deadline) {
        const auto remaining = deadline - std::chrono::steady_clock::now();
        const auto milliseconds = std::chrono::duration_cast<std::chrono::milliseconds>(remaining);
        if (milliseconds.count() <= 0) {
            return false;
        }
        pollfd pending{.fd = descriptor, .events = events, .revents = 0};
        const int ready = ::poll(&pending, 1U, static_cast<int>(milliseconds.count()));
        if (ready == 1) {
            const auto received = static_cast<unsigned int>(pending.revents);
            const auto fatal = static_cast<unsigned int>(POLLERR | POLLNVAL);
            return (received & fatal) == 0U && (received & static_cast<unsigned int>(events)) != 0U;
        }
        if (ready == 0 || errno != EINTR) {
            return false;
        }
    }
    return false;
}

[[nodiscard]] auto connect_before_deadline(const int socket, const sockaddr_un &address,
                                           const Deadline deadline) -> bool {
    while (std::chrono::steady_clock::now() < deadline) {
        if (::connect(socket,
                      // INVARIANT: sockaddr_un begins with sa_family_t and address is initialized.
                      reinterpret_cast<const sockaddr *>(&address), sizeof(address)) == 0) {
            return true;
        }
        if (errno == EINTR) {
            continue;
        }
        if (errno != EINPROGRESS || !wait_for(socket, POLLOUT, deadline)) {
            return false;
        }
        int error{};
        socklen_t size{sizeof(error)};
        return ::getsockopt(socket, SOL_SOCKET, SO_ERROR, &error, &size) == 0 &&
               size == sizeof(error) && error == 0;
    }
    return false;
}

[[nodiscard]] auto closes_received_descriptors(msghdr &message) -> bool {
    if (message.msg_controllen == 0U) {
        return true;
    }
    for (cmsghdr *header = CMSG_FIRSTHDR(&message); header != nullptr;
         header = CMSG_NXTHDR(&message, header)) {
        if (header->cmsg_level != SOL_SOCKET || header->cmsg_type != SCM_RIGHTS ||
            header->cmsg_len < CMSG_LEN(0U)) {
            return false;
        }
        const std::size_t bytes = header->cmsg_len - CMSG_LEN(0U);
        if (bytes == 0U || bytes % sizeof(int) != 0U) {
            return false;
        }
        const std::size_t count = bytes / sizeof(int);
        const auto *const descriptors = CMSG_DATA(header);
        for (std::size_t index{}; index < count; ++index) {
            int descriptor{};
            // INVARIANT: the checked cmsg payload contains count complete int descriptors.
            std::memcpy(&descriptor, descriptors + index * sizeof(descriptor), sizeof(descriptor));
            (void)::close(descriptor);
        }
    }
    return false;
}

[[nodiscard]] auto exchange_with_root_broker(const ByteView request)
    -> Result<std::pair<ProcessIdentity, Bytes>> {
    if (::getuid() != 0U || ::geteuid() != 0U) {
        return std::unexpected{Error::denied};
    }
    const Descriptor socket{::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0)};
    if (socket.get() < 0) {
        return std::unexpected{Error::unavailable};
    }
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    if (root_broker_socket_path.size() >= sizeof(address.sun_path)) {
        return std::unexpected{Error::denied};
    }
    // INVARIANT: the fixed socket path fits sun_path and address is zero initialized.
    std::memcpy(address.sun_path, root_broker_socket_path.data(), root_broker_socket_path.size());
    const Deadline deadline = std::chrono::steady_clock::now() + response_timeout;
    if (!connect_before_deadline(socket.get(), address, deadline)) {
        return std::unexpected{Error::unavailable};
    }
    ucred credentials{};
    socklen_t size{sizeof(credentials)};
    if (::getsockopt(socket.get(), SOL_SOCKET, SO_PEERCRED, &credentials, &size) != 0 ||
        size != sizeof(credentials) || credentials.uid != 0U || credentials.pid <= 0) {
        return std::unexpected{Error::denied};
    }
    const auto peer_pid = static_cast<ProcessId>(credentials.pid);
    const Descriptor pidfd{static_cast<int>(::syscall(SYS_pidfd_open, credentials.pid, 0U))};
    const auto start = process_start_identity(peer_pid);
    const ProcessIdentity peer{
        .uid = static_cast<UserId>(credentials.uid),
        .pid = peer_pid,
        .start_identity = start.has_value() ? *start : 0U,
    };
    if (!start.has_value() || !peer_is_fixed_root_broker(peer, pidfd.get()) ||
        !wait_for(socket.get(), POLLOUT, deadline) ||
        ::send(socket.get(), request.data(), request.size(), MSG_NOSIGNAL) !=
            static_cast<ssize_t>(request.size()) ||
        !wait_for(socket.get(), POLLIN, deadline)) {
        return std::unexpected{Error::denied};
    }
    std::array<std::byte, 64U> response{};
    alignas(cmsghdr) std::array<std::byte, CMSG_SPACE(sizeof(int))> control{};
    iovec payload{.iov_base = response.data(), .iov_len = response.size()};
    msghdr message{};
    message.msg_iov = &payload;
    message.msg_iovlen = 1U;
    message.msg_control = control.data();
    message.msg_controllen = control.size();
    const ssize_t count = ::recvmsg(socket.get(), &message, MSG_CMSG_CLOEXEC | MSG_DONTWAIT);
    const auto flags = static_cast<unsigned int>(message.msg_flags);
    if (count <= 0 || (flags & static_cast<unsigned int>(MSG_TRUNC | MSG_CTRUNC)) != 0U ||
        !closes_received_descriptors(message)) {
        return std::unexpected{Error::denied};
    }
    if (!peer_is_fixed_root_broker(peer, pidfd.get())) {
        return std::unexpected{Error::denied};
    }
    return std::pair{peer, Bytes{response.begin(), response.begin() + count}};
}

[[nodiscard]] auto settlement_failure(const std::string_view stage, const Error error)
    -> std::unexpected<Error> {
    std::cerr << "OMARCHY_LIFECYCLE_SETTLEMENT stage=" << stage
              << " error=" << static_cast<int>(error) << '\n';
    return std::unexpected{error};
}

} // namespace

auto request_lifecycle_settlement(const LifecycleSettlementOperation operation)
    -> Result<LifecycleSettlementStatus> {
    const auto request = encode_lifecycle_settlement_wire_request(operation);
    if (!request.has_value()) {
        return settlement_failure("encode", request.error());
    }
    const auto exchanged = exchange_with_root_broker(*request);
    if (!exchanged.has_value()) {
        return settlement_failure("exchange", exchanged.error());
    }
    const auto reply = decode_lifecycle_settlement_wire_response(exchanged->second, {});
    if (!reply.has_value()) {
        return settlement_failure("reply-decode", reply.error());
    }
    const auto *const success = std::get_if<LifecycleSettlementWireSuccess>(&*reply);
    if (success == nullptr || success->operation != operation) {
        const auto *const refusal = std::get_if<LifecycleSettlementWireRefusal>(&*reply);
        return refusal != nullptr && refusal->operation == operation
                   ? settlement_failure("broker-refused", refusal->error)
                   : settlement_failure("reply-operation", Error::denied);
    }
    return LifecycleSettlementStatus{
        .boot = success->status.boot,
        .profile_epoch = success->status.profile_epoch,
        .policy_generation = success->status.policy_generation,
        .active_committed_jobs = success->status.active_committed_jobs,
        .broker = exchanged->first,
    };
}

auto request_root_maintenance_status()
    -> Result<std::pair<ProcessIdentity, BrokerMaintenanceStatus>> {
    const auto request = encode_maintenance_wire_request();
    if (!request.has_value()) {
        return std::unexpected{request.error()};
    }
    const auto exchanged = exchange_with_root_broker(*request);
    if (!exchanged.has_value()) {
        return std::unexpected{exchanged.error()};
    }
    const auto reply = decode_maintenance_wire_response(exchanged->second, {});
    if (!reply.has_value()) {
        return std::unexpected{reply.error()};
    }
    const auto *const status = std::get_if<BrokerMaintenanceStatus>(&*reply);
    if (status == nullptr || !status->admission_closed || !status->scopes_closed) {
        return std::unexpected{Error::denied};
    }
    return std::pair{exchanged->first, *status};
}

} // namespace omarchy::privilege
