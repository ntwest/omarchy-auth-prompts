#include "panel_ipc.hpp"

#include <array>
#include <asm-generic/socket.h>
#include <bits/types/struct_iovec.h>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <expected>
#include <fcntl.h>
#include <linux/prctl.h>
#include <span>
#include <sys/poll.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <utility>
#include <vector>

namespace omarchy::panel_ipc {
namespace {
constexpr std::size_t maximum_frame{16'417U};
constexpr std::uint64_t maximum_pending_ns{120'000'000'000U};
constexpr std::array<std::byte, 6> ack_header{
    std::byte{'P'}, std::byte{'I'}, std::byte{'P'}, std::byte{'C'}, std::byte{1}, std::byte{4},
};

class Descriptor final {
  public:
    explicit Descriptor(const int value = -1) noexcept : value_{value} {}
    Descriptor(const Descriptor &) = delete;
    auto operator=(const Descriptor &) -> Descriptor & = delete;
    Descriptor(Descriptor &&other) noexcept : value_{std::exchange(other.value_, -1)} {}
    auto operator=(Descriptor &&other) noexcept -> Descriptor & {
        if (this != &other) {
            reset();
            value_ = std::exchange(other.value_, -1);
        }
        return *this;
    }
    ~Descriptor() { reset(); }
    [[nodiscard]] auto get() const noexcept -> int { return value_; }
    [[nodiscard]] auto valid() const noexcept -> bool { return value_ >= 0; }
    auto reset() noexcept -> void {
        if (value_ >= 0) {
            (void)::close(value_);
            value_ = -1;
        }
    }

  private:
    int value_;
};

[[nodiscard]] auto is_seqpacket(const int socket) -> bool {
    int kind{};
    socklen_t length{sizeof(kind)};
    return ::getsockopt(socket, SOL_SOCKET, SO_TYPE, &kind, &length) == 0 &&
           length == sizeof(kind) && kind == SOCK_SEQPACKET;
}

[[nodiscard]] auto capture_enabled(const int socket) -> bool {
    int credentials{};
    int pidfds{};
    socklen_t length{sizeof(int)};
    if (::getsockopt(socket, SOL_SOCKET, SO_PASSCRED, &credentials, &length) != 0 ||
        length != sizeof(int)) {
        return false;
    }
    length = sizeof(int);
    return ::getsockopt(socket, SOL_SOCKET, SO_PASSPIDFD, &pidfds, &length) == 0 &&
           length == sizeof(int) && credentials == 1 && pidfds == 1;
}

[[nodiscard]] auto live_pidfd(const int descriptor) -> bool {
    pollfd ready{.fd = descriptor, .events = POLLIN, .revents = 0};
    return descriptor >= 0 && ::poll(&ready, 1, 0) == 0;
}

[[nodiscard]] auto same_pidfd(const int first, const int second) -> bool {
    struct stat first_metadata{};
    struct stat second_metadata{};
    return ::fstat(first, &first_metadata) == 0 && ::fstat(second, &second_metadata) == 0 &&
           first_metadata.st_dev == second_metadata.st_dev &&
           first_metadata.st_ino == second_metadata.st_ino && live_pidfd(first) &&
           live_pidfd(second);
}

[[nodiscard]] auto credentials_match(msghdr &message, const PinnedPeer &expected) -> bool {
    bool valid{true};
    bool have_credentials{};
    bool have_pidfd{};
    ucred credentials{};
    Descriptor received_pidfd;
    for (auto *entry = CMSG_FIRSTHDR(&message); entry != nullptr;
         entry = CMSG_NXTHDR(&message, entry)) {
        if (entry->cmsg_level != SOL_SOCKET || entry->cmsg_len < CMSG_LEN(0U)) {
            valid = false;
            continue;
        }
        if (entry->cmsg_type == SCM_CREDENTIALS && entry->cmsg_len == CMSG_LEN(sizeof(ucred))) {
            if (have_credentials) {
                valid = false;
            }
            // INVARIANT: cmsg_len is the exact ucred size checked above.
            std::memcpy(&credentials, CMSG_DATA(entry), sizeof(credentials));
            have_credentials = true;
        } else if (entry->cmsg_type == SCM_PIDFD && entry->cmsg_len == CMSG_LEN(sizeof(int))) {
            int descriptor{-1};
            // INVARIANT: cmsg_len is the exact int size checked above.
            std::memcpy(&descriptor, CMSG_DATA(entry), sizeof(descriptor));
            if (have_pidfd) {
                (void)::close(descriptor);
                valid = false;
            } else {
                received_pidfd = Descriptor{descriptor};
                have_pidfd = true;
            }
        } else if (entry->cmsg_type == SCM_RIGHTS) {
            const auto count = (entry->cmsg_len - CMSG_LEN(0U)) / sizeof(int);
            for (std::size_t index{}; index < count; ++index) {
                int descriptor{-1};
                // INVARIANT: the kernel supplies integral descriptor bytes in SCM_RIGHTS.
                std::memcpy(&descriptor, CMSG_DATA(entry) + index * sizeof(int),
                            sizeof(descriptor));
                (void)::close(descriptor);
            }
            valid = false;
        } else {
            valid = false;
        }
    }
    return valid && have_credentials && have_pidfd && credentials.pid == expected.pid() &&
           credentials.uid == expected.uid() && received_pidfd.valid() &&
           same_pidfd(received_pidfd.get(), expected.pidfd());
}

[[nodiscard]] auto valid_deadline(const std::uint64_t deadline) -> bool {
    const auto now = monotonic_ns();
    return now.has_value() && deadline > *now && deadline - *now <= maximum_pending_ns;
}

[[nodiscard]] auto ack_for(const RequestId &id) -> Bytes {
    Bytes output{ack_header.begin(), ack_header.end()};
    output.insert(output.end(), id.begin(), id.end());
    return output;
}

[[nodiscard]] auto child_exited_once(const PinnedPeer &child, const int timeout_ms) -> bool {
    pollfd ready{.fd = child.pidfd(), .events = POLLIN, .revents = 0};
    if (::poll(&ready, 1, timeout_ms) != 1 ||
        (static_cast<unsigned int>(ready.revents) & static_cast<unsigned int>(POLLIN)) == 0U) {
        return false;
    }
    int status{};
    return ::waitpid(child.pid(), &status, 0) == child.pid() && status == 0;
}

[[nodiscard]] auto no_more_packets(const int socket) -> bool {
    std::byte extra{};
    const auto count = ::recv(socket, &extra, 1U, MSG_PEEK | MSG_DONTWAIT);
    return count == 0;
}
} // namespace

PinnedPeer::PinnedPeer(const pid_t pid, const uid_t uid, const int pidfd) noexcept
    : pid_{pid}, uid_{uid}, pidfd_{pidfd} {}

PinnedPeer::PinnedPeer(PinnedPeer &&other) noexcept
    : pid_{other.pid_}, uid_{other.uid_}, pidfd_{std::exchange(other.pidfd_, -1)} {}

auto PinnedPeer::operator=(PinnedPeer &&other) noexcept -> PinnedPeer & {
    if (this != &other) {
        if (pidfd_ >= 0) {
            (void)::close(pidfd_);
        }
        pid_ = other.pid_;
        uid_ = other.uid_;
        pidfd_ = std::exchange(other.pidfd_, -1);
    }
    return *this;
}

PinnedPeer::~PinnedPeer() {
    if (pidfd_ >= 0) {
        (void)::close(pidfd_);
    }
}

auto PinnedPeer::pid() const noexcept -> pid_t { return pid_; }
auto PinnedPeer::uid() const noexcept -> uid_t { return uid_; }
auto PinnedPeer::pidfd() const noexcept -> int { return pidfd_; }

auto lock_down_process() -> Result<void> {
    return ::prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) == 0 ? Result<void>{}
                                                     : Result<void>{std::unexpected{Error::denied}};
}

auto pin_peer(const pid_t pid, const uid_t uid) -> Result<PinnedPeer> {
    if (pid <= 1 || std::cmp_equal(uid, static_cast<uid_t>(-1))) {
        return std::unexpected{Error::invalid};
    }
    const int descriptor = static_cast<int>(::syscall(SYS_pidfd_open, pid, 0U));
    if (!live_pidfd(descriptor)) {
        if (descriptor >= 0) {
            (void)::close(descriptor);
        }
        return std::unexpected{Error::denied};
    }
    return PinnedPeer{pid, uid, descriptor};
}

auto enable_peer_capture(const int socket) -> Result<void> {
    const int enabled{1};
    if (!is_seqpacket(socket) ||
        ::setsockopt(socket, SOL_SOCKET, SO_PASSCRED, &enabled, sizeof(enabled)) != 0 ||
        ::setsockopt(socket, SOL_SOCKET, SO_PASSPIDFD, &enabled, sizeof(enabled)) != 0) {
        return std::unexpected{Error::unavailable};
    }
    return {};
}

auto monotonic_ns() -> Result<std::uint64_t> {
    const auto now = std::chrono::duration_cast<std::chrono::nanoseconds>(
                         std::chrono::steady_clock::now().time_since_epoch())
                         .count();
    if (now < 0) {
        return std::unexpected{Error::unavailable};
    }
    return static_cast<std::uint64_t>(now);
}

auto send_frame(const int socket, const std::span<const std::byte> frame) -> Result<void> {
    if (!is_seqpacket(socket) || frame.empty() || frame.size() > maximum_frame) {
        return std::unexpected{Error::invalid};
    }
    const auto sent = ::send(socket, frame.data(), frame.size(), MSG_NOSIGNAL | MSG_DONTWAIT);
    return sent > 0 && std::cmp_equal(sent, frame.size())
               ? Result<void>{}
               : Result<void>{std::unexpected{Error::unavailable}};
}

auto receive_authenticated(const int socket, const PinnedPeer &peer, const std::size_t maximum,
                           const int timeout_ms) -> Result<Bytes> {
    if (!is_seqpacket(socket) || !capture_enabled(socket) || maximum == 0U ||
        maximum > maximum_frame || timeout_ms < 0 || timeout_ms > 10'000 ||
        !live_pidfd(peer.pidfd())) {
        return std::unexpected{Error::denied};
    }
    pollfd ready{.fd = socket, .events = POLLIN, .revents = 0};
    if (::poll(&ready, 1, timeout_ms) != 1 ||
        (static_cast<unsigned int>(ready.revents) & static_cast<unsigned int>(POLLIN)) == 0U) {
        return std::unexpected{Error::unavailable};
    }
    Bytes payload(maximum + 1U);
    alignas(cmsghdr) std::array<char, CMSG_SPACE(sizeof(ucred)) + CMSG_SPACE(sizeof(int)) +
                                          CMSG_SPACE(4U * sizeof(int))>
        control{};
    iovec vector{.iov_base = payload.data(), .iov_len = payload.size()};
    msghdr message{};
    message.msg_iov = &vector;
    message.msg_iovlen = 1U;
    message.msg_control = control.data();
    message.msg_controllen = control.size();
    const auto count = ::recvmsg(socket, &message, MSG_CMSG_CLOEXEC | MSG_DONTWAIT);
    const bool peer_matches = count >= 0 && credentials_match(message, peer);
    if (count <= 0 || std::cmp_greater(count, maximum) ||
        (static_cast<unsigned int>(message.msg_flags) &
         (static_cast<unsigned int>(MSG_TRUNC) | static_cast<unsigned int>(MSG_CTRUNC))) != 0U ||
        !peer_matches) {
        return std::unexpected{Error::denied};
    }
    payload.resize(static_cast<std::size_t>(count));
    return payload;
}

auto send_request(const int socket, const Request &request) -> Result<void> {
    if (!valid_deadline(request.deadline_ns)) {
        return std::unexpected{Error::expired};
    }
    auto frame = encode_request(request);
    return frame.has_value() ? send_frame(socket, *frame)
                             : Result<void>{std::unexpected{frame.error()}};
}

auto receive_request(const int socket, const PinnedPeer &parent, const int timeout_ms)
    -> Result<Request> {
    auto frame = receive_authenticated(socket, parent, maximum_frame, timeout_ms);
    if (!frame.has_value()) {
        return std::unexpected{frame.error()};
    }
    auto request = decode_request(*frame);
    if (!request.has_value() || !valid_deadline(request->deadline_ns)) {
        return std::unexpected{Error::denied};
    }
    return request;
}

auto send_reply(const int socket, const PinnedPeer &parent, const Reply &reply,
                const int timeout_ms) -> Result<void> {
    auto encoded = encode_reply(reply);
    if (!encoded.has_value()) {
        return std::unexpected{encoded.error()};
    }
    if (auto sent = send_frame(socket, *encoded); !sent.has_value()) {
        return sent;
    }
    auto acknowledgment =
        receive_authenticated(socket, parent, ack_header.size() + 16U, timeout_ms);
    return acknowledgment.has_value() && *acknowledgment == ack_for(reply.request_id)
               ? Result<void>{}
               : Result<void>{std::unexpected{Error::denied}};
}

auto receive_reply(const int socket, const PinnedPeer &child, const Request &request,
                   const int timeout_ms) -> Result<Reply> {
    if (!valid_deadline(request.deadline_ns)) {
        return std::unexpected{Error::expired};
    }
    auto frame = receive_authenticated(socket, child, 6U + 16U + 2U + 1'024U, timeout_ms);
    if (!frame.has_value()) {
        return std::unexpected{frame.error()};
    }
    auto reply = decode_reply(*frame);
    if (!reply.has_value() || reply->request_id != request.request_id ||
        !valid_deadline(request.deadline_ns)) {
        return std::unexpected{Error::denied};
    }
    const auto acknowledgment = ack_for(request.request_id);
    if (!send_frame(socket, acknowledgment).has_value() || !child_exited_once(child, timeout_ms) ||
        !no_more_packets(socket)) {
        return std::unexpected{Error::denied};
    }
    if (!valid_deadline(request.deadline_ns)) {
        return std::unexpected{Error::expired};
    }
    return reply;
}

} // namespace omarchy::panel_ipc
