#include "closed_status_client.hpp"

#include "closed_status_wire.hpp"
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

constexpr std::string_view root_broker_socket_path{
    "/run/omarchy-privilege-broker/broker.sock",
};
constexpr std::string_view root_broker_executable_path{
    "/usr/libexec/omarchy-privilege/privilege-broker",
};
constexpr auto response_timeout{std::chrono::milliseconds{250}};
constexpr std::size_t maximum_process_stat_bytes{4'096U};
using SteadyClock = std::chrono::steady_clock;
using Deadline = SteadyClock::time_point;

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

[[nodiscard]] auto parse_start_identity(const std::string_view stat_contents)
    -> Result<ProcessStartIdentity> {
    const std::size_t command_end = stat_contents.rfind(')');
    if (command_end == std::string_view::npos || command_end + 2U >= stat_contents.size() ||
        stat_contents[command_end + 1U] != ' ') {
        return std::unexpected{Error::denied};
    }
    std::string_view fields = stat_contents.substr(command_end + 2U);
    for (std::size_t field{}; field < 19U; ++field) {
        const std::size_t separator = fields.find(' ');
        if (separator == std::string_view::npos) {
            return std::unexpected{Error::denied};
        }
        fields.remove_prefix(separator + 1U);
    }
    const std::size_t separator = fields.find(' ');
    const std::string_view start = fields.substr(0U, separator);
    ProcessStartIdentity identity{};
    const auto [end, error] = std::from_chars(start.data(), start.data() + start.size(), identity);
    if (error != std::errc{} || end != start.data() + start.size() || identity == 0U) {
        return std::unexpected{Error::denied};
    }
    return identity;
}

[[nodiscard]] auto process_start_identity(const ProcessId pid) -> Result<ProcessStartIdentity> {
    if (pid <= 0) {
        return std::unexpected{Error::denied};
    }
    const std::filesystem::path stat_path =
        std::filesystem::path{"/proc"} / std::to_string(pid) / "stat";
    const Descriptor file{
        ::open(stat_path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)};
    if (file.get() < 0) {
        return std::unexpected{Error::unavailable};
    }
    std::array<char, maximum_process_stat_bytes + 1U> contents{};
    const ssize_t count = ::read(file.get(), contents.data(), maximum_process_stat_bytes);
    if (count <= 0 || std::cmp_equal(count, maximum_process_stat_bytes)) {
        return std::unexpected{Error::unavailable};
    }
    return parse_start_identity(std::string_view{contents.data(), static_cast<std::size_t>(count)});
}

[[nodiscard]] auto peer_is_fixed_root_broker(const ProcessIdentity &peer, const int pidfd,
                                             const std::filesystem::path &executable) -> bool {
    if (peer.uid != 0U || peer.pid <= 0 || peer.start_identity == 0U || pidfd < 0) {
        return false;
    }
    struct stat expected{};
    struct stat observed{};
    if (::lstat(executable.c_str(), &expected) != 0 || !S_ISREG(expected.st_mode) ||
        expected.st_uid != 0 || (expected.st_mode & 0022U) != 0U ||
        ::stat((std::filesystem::path{"/proc"} / std::to_string(peer.pid) / "exe").c_str(),
               &observed) != 0 ||
        expected.st_dev != observed.st_dev || expected.st_ino != observed.st_ino) {
        return false;
    }
    pollfd pending{.fd = pidfd, .events = POLLIN, .revents = 0};
    const int ready = ::poll(&pending, 1U, 0);
    return ready == 0;
}

[[nodiscard]] auto waits_for_socket_event(const int socket, const short event,
                                          const Deadline deadline) -> bool {
    for (;;) {
        const auto remaining = deadline - SteadyClock::now();
        if (remaining <= SteadyClock::duration::zero()) {
            return false;
        }
        const auto milliseconds = std::chrono::duration_cast<std::chrono::milliseconds>(remaining);
        if (milliseconds.count() <= 0) {
            return false;
        }
        pollfd pending{.fd = socket, .events = event, .revents = 0};
        const int ready = ::poll(&pending, 1U, static_cast<int>(milliseconds.count()));
        if (ready == 1) {
            const auto received = static_cast<unsigned int>(pending.revents);
            const auto fatal = static_cast<unsigned int>(POLLERR | POLLNVAL);
            if ((received & fatal) != 0U || (received & static_cast<unsigned int>(event)) == 0U) {
                return false;
            }
            // A fair broker closes a noninteractive connection after queuing its reply. POLLIN
            // still requires recvmsg to validate that queued packet; HUP alone never suffices.
            return event == POLLIN || (received & static_cast<unsigned int>(POLLHUP)) == 0U;
        }
        if (ready == 0 || errno != EINTR) {
            return false;
        }
    }
}

[[nodiscard]] auto connects_before_deadline(const int socket, const sockaddr_un &address,
                                            const Deadline deadline) -> bool {
    for (;;) {
        if (SteadyClock::now() >= deadline) {
            return false;
        }
        if (::connect(socket,
                      // INVARIANT: sockaddr_un begins with sa_family_t and address is initialized.
                      reinterpret_cast<const sockaddr *>(&address), sizeof(address)) == 0) {
            return true;
        }
        if (errno == EINTR) {
            continue;
        }
        // EAGAIN on a nonblocking AF_UNIX socket means a full listener backlog. Do not treat a
        // later SO_ERROR of zero as proof that this particular connection completed.
        if (errno != EINPROGRESS || !waits_for_socket_event(socket, POLLOUT, deadline)) {
            return false;
        }
        int connection_error{};
        socklen_t error_size{sizeof(connection_error)};
        return ::getsockopt(socket, SOL_SOCKET, SO_ERROR, &connection_error, &error_size) == 0 &&
               error_size == sizeof(connection_error) && connection_error == 0;
    }
}

[[nodiscard]] auto sends_request_before_deadline(const int socket, const ByteView request,
                                                 const Deadline deadline) -> bool {
    for (;;) {
        if (SteadyClock::now() >= deadline) {
            return false;
        }
        const ssize_t sent = ::send(socket, request.data(), request.size(), MSG_NOSIGNAL);
        if (std::cmp_equal(sent, request.size())) {
            return true;
        }
        if (sent < 0 && errno == EINTR) {
            continue;
        }
        return false;
    }
}

#ifdef OMARCHY_PRIVILEGE_CLOSED_STATUS_CLIENT_TEST_HARNESS
[[nodiscard]] auto synchronizes_test_peer_close(const int ready_to_poll_descriptor,
                                                const int peer_closed_descriptor,
                                                const Deadline deadline) -> bool {
    constexpr std::array<char, 1U> ready_to_poll{'P'};
    for (;;) {
        if (SteadyClock::now() >= deadline) {
            return false;
        }
        const ssize_t written =
            ::write(ready_to_poll_descriptor, ready_to_poll.data(), ready_to_poll.size());
        if (std::cmp_equal(written, ready_to_poll.size())) {
            break;
        }
        if (written < 0 && errno == EINTR) {
            continue;
        }
        return false;
    }
    if (!waits_for_socket_event(peer_closed_descriptor, POLLIN, deadline)) {
        return false;
    }
    std::array<char, 1U> peer_closed{};
    return ::read(peer_closed_descriptor, peer_closed.data(), peer_closed.size()) ==
               static_cast<ssize_t>(peer_closed.size()) &&
           peer_closed.front() == 'C';
}
#endif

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
        const auto *const descriptors = CMSG_DATA(header);
        const std::size_t count = bytes / sizeof(int);
        for (std::size_t index{}; index < count; ++index) {
            int descriptor{};
            // INVARIANT: the checked cmsg payload contains count complete int descriptors.
            std::memcpy(&descriptor, descriptors + index * sizeof(descriptor), sizeof(descriptor));
            (void)::close(descriptor);
        }
    }
    return false;
}

[[nodiscard]] auto prove_closed_broker(const std::filesystem::path &endpoint,
                                       const std::filesystem::path &executable
#ifdef OMARCHY_PRIVILEGE_CLOSED_STATUS_CLIENT_TEST_HARNESS
                                       ,
                                       const int ready_to_poll_descriptor = -1,
                                       const int peer_closed_descriptor = -1
#endif
                                       ) -> Result<void> {
    if (::getuid() != 0 || ::geteuid() != 0 || !endpoint.is_absolute() ||
        endpoint.string().size() >= sizeof(sockaddr_un::sun_path)) {
        return std::unexpected{Error::denied};
    }
    const Descriptor socket{::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0)};
    if (socket.get() < 0) {
        return std::unexpected{Error::unavailable};
    }
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    const std::string endpoint_text = endpoint.string();
    // INVARIANT: endpoint_text fits sun_path and address is zero initialized.
    std::memcpy(address.sun_path, endpoint_text.data(), endpoint_text.size());
    const Deadline deadline = SteadyClock::now() + response_timeout;
    if (!connects_before_deadline(socket.get(), address, deadline)) {
        return std::unexpected{Error::unavailable};
    }
    struct ucred credentials{};
    socklen_t credential_size{sizeof(credentials)};
    if (::getsockopt(socket.get(), SOL_SOCKET, SO_PEERCRED, &credentials, &credential_size) != 0 ||
        credential_size != sizeof(credentials) || credentials.uid != 0U || credentials.pid <= 0) {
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
    if (!start.has_value() || !peer_is_fixed_root_broker(peer, pidfd.get(), executable)) {
        return std::unexpected{Error::denied};
    }
    const auto request = encode_closed_status_wire_request();
    if (!request.has_value() || !sends_request_before_deadline(socket.get(), *request, deadline)
#ifdef OMARCHY_PRIVILEGE_CLOSED_STATUS_CLIENT_TEST_HARNESS
        || ((ready_to_poll_descriptor >= 0 || peer_closed_descriptor >= 0) &&
            (ready_to_poll_descriptor < 0 || peer_closed_descriptor < 0 ||
             !synchronizes_test_peer_close(ready_to_poll_descriptor, peer_closed_descriptor,
                                           deadline)))
#endif
        || !waits_for_socket_event(socket.get(), POLLIN, deadline)) {
        return std::unexpected{Error::unavailable};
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
    const auto message_flags = static_cast<unsigned int>(message.msg_flags);
    const auto truncated = static_cast<unsigned int>(MSG_TRUNC | MSG_CTRUNC);
    const bool no_descriptors = closes_received_descriptors(message);
    if (count <= 0 || (message_flags & truncated) != 0U || !no_descriptors) {
        return std::unexpected{Error::denied};
    }
    const ClosedStatusPacketMetadata metadata{};
    const auto decoded = decode_closed_status_wire_response(
        ByteView{response.data(), static_cast<std::size_t>(count)}, metadata);
    return decoded.has_value() && std::holds_alternative<ClosedStatusWireProof>(*decoded)
               ? Result<void>{}
               : Result<void>{std::unexpected{Error::denied}};
}

} // namespace

auto prove_fixed_closed_broker_for_activation() -> Result<void> {
    return prove_closed_broker(std::filesystem::path{root_broker_socket_path},
                               std::filesystem::path{root_broker_executable_path});
}

#ifdef OMARCHY_PRIVILEGE_CLOSED_STATUS_CLIENT_TEST_HARNESS
auto ClosedStatusClientTestAccess::prove_closed_broker(const std::filesystem::path &endpoint,
                                                       const std::filesystem::path &executable)
    -> Result<void> {
    return ::omarchy::privilege::prove_closed_broker(endpoint, executable);
}

auto ClosedStatusClientTestAccess::prove_closed_broker_after_peer_closes(
    const std::filesystem::path &endpoint, const std::filesystem::path &executable,
    const int ready_to_poll_descriptor, const int peer_closed_descriptor) -> Result<void> {
    return ::omarchy::privilege::prove_closed_broker(endpoint, executable, ready_to_poll_descriptor,
                                                     peer_closed_descriptor);
}
#endif

} // namespace omarchy::privilege
