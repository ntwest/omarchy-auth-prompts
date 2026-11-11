#include "seat_signing_socket.hpp"

#include "root_seat_signing_controller.hpp"
#include "seat_signing_wire.hpp"
#include "types.hpp"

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
#include <functional>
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
#include <vector>

namespace omarchy::privilege {
namespace {

constexpr UserId root_uid{0U};
constexpr char socket_directory[]{"/run/omarchy-privilege-seat"};
constexpr char socket_path[]{"/run/omarchy-privilege-seat/signing.sock"};
constexpr mode_t directory_mode{0711U};
constexpr mode_t socket_mode{0666U};
constexpr auto peer_packet_lifetime = std::chrono::seconds{1};
constexpr std::size_t maximum_pending_peers{16U};
constexpr std::size_t maximum_accepts_per_progress{8U};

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

    [[nodiscard]] auto valid() const noexcept -> bool { return descriptor_ >= 0; }
    [[nodiscard]] auto get() const noexcept -> int { return descriptor_; }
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
    BoundSocketPath(std::filesystem::path path, const struct stat &metadata) noexcept
        : path_{std::move(path)}, device_{metadata.st_dev}, inode_{metadata.st_ino} {}
    BoundSocketPath(const BoundSocketPath &) = delete;
    auto operator=(const BoundSocketPath &) -> BoundSocketPath & = delete;
    BoundSocketPath(BoundSocketPath &&other) noexcept
        : path_{std::move(other.path_)}, device_{other.device_}, inode_{other.inode_},
          active_{std::exchange(other.active_, false)} {}
    auto operator=(BoundSocketPath &&) -> BoundSocketPath & = delete;
    ~BoundSocketPath() {
        if (!active_) {
            return;
        }
        struct stat current{};
        if (::lstat(path_.c_str(), &current) == 0 && S_ISSOCK(current.st_mode) &&
            current.st_dev == device_ && current.st_ino == inode_) {
            static_cast<void>(::unlink(path_.c_str()));
        }
    }

  private:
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
    const Descriptor source{::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW)};
    std::array<char, 4096U> contents{};
    const ssize_t count =
        source.valid() ? ::read(source.get(), contents.data(), contents.size()) : -1;
    if (count <= 0 || std::cmp_equal(count, contents.size())) {
        return std::nullopt;
    }
    const std::string_view line{contents.data(), static_cast<std::size_t>(count)};
    const std::size_t close = line.rfind(')');
    if (close == std::string_view::npos || close + 2U >= line.size()) {
        return std::nullopt;
    }
    std::string_view fields = line.substr(close + 2U);
    for (std::size_t index{}; index < 19U; ++index) {
        const std::size_t separator = fields.find(' ');
        if (separator == std::string_view::npos || separator + 1U >= fields.size()) {
            return std::nullopt;
        }
        fields.remove_prefix(separator + 1U);
    }
    const std::size_t separator = fields.find(' ');
    const std::string_view digits = fields.substr(0U, separator);
    ProcessStartIdentity result{};
    for (const char character : digits) {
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

[[nodiscard]] auto current_root_creator(const ProcessId creator, const ProcessStartIdentity start)
    -> bool {
    const auto process = ::getpid();
    return creator > 0 && start != 0U && process == creator &&
           process_start_identity(process) == std::optional{start};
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
    return start.has_value() ? Result<ProcessIdentity>{ProcessIdentity{
                                   .uid = expected_uid,
                                   .pid = pid,
                                   .start_identity = *start,
                               }}
                             : Result<ProcessIdentity>{std::unexpected{Error::denied}};
}

auto close_received_descriptors(msghdr &message) noexcept -> void {
    for (cmsghdr *header = CMSG_FIRSTHDR(&message); header != nullptr;
         header = CMSG_NXTHDR(&message, header)) {
        if (header->cmsg_level != SOL_SOCKET || header->cmsg_type != SCM_RIGHTS ||
            header->cmsg_len < CMSG_LEN(0U)) {
            continue;
        }
        const std::size_t count = (header->cmsg_len - CMSG_LEN(0U)) / sizeof(int);
        for (std::size_t index{}; index < count; ++index) {
            int received{};
            // INVARIANT: SCM_RIGHTS payload is an aligned sequence of complete int descriptors.
            std::memcpy(&received, CMSG_DATA(header) + index * sizeof(int), sizeof(received));
            static_cast<void>(::close(received));
        }
    }
}

[[nodiscard]] auto receive_packet(const int descriptor, const int flags)
    -> Result<std::optional<Bytes>> {
    std::array<std::byte, Limits::maximum_frame_bytes + 1U> packet{};
    std::array<std::byte, CMSG_SPACE(sizeof(int) * 4U)> control{};
    iovec payload{.iov_base = packet.data(), .iov_len = packet.size()};
    msghdr message{};
    message.msg_iov = &payload;
    message.msg_iovlen = 1U;
    message.msg_control = control.data();
    message.msg_controllen = control.size();
    const ssize_t count =
        ::recvmsg(descriptor, &message, std::bit_or<int>{}(flags, MSG_CMSG_CLOEXEC));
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
    return std::optional<Bytes>{
        Bytes(packet.begin(), packet.begin() + static_cast<std::ptrdiff_t>(count))};
}

[[nodiscard]] auto send_packet(const int descriptor, const ByteView packet) -> Result<void> {
    if (packet.empty() || packet.size() > Limits::maximum_frame_bytes) {
        return std::unexpected{Error::invalid_input};
    }
    const ssize_t sent =
        ::send(descriptor, packet.data(), packet.size(), MSG_NOSIGNAL | MSG_DONTWAIT);
    if (std::cmp_equal(sent, packet.size())) {
        return {};
    }
    return std::unexpected{(sent < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
                               ? Error::unavailable
                               : Error::denied};
}

[[nodiscard]] auto secure_root_directory() -> bool {
    if (::mkdir(socket_directory, directory_mode) != 0 && errno != EEXIST) {
        return false;
    }
    struct stat metadata{};
    return ::lstat(socket_directory, &metadata) == 0 && S_ISDIR(metadata.st_mode) &&
           metadata.st_uid == root_uid && metadata.st_gid == root_uid &&
           (metadata.st_mode & 0777U) == directory_mode;
}

[[nodiscard]] auto socket_address(const std::filesystem::path &path) -> std::optional<sockaddr_un> {
    const std::string native = path.string();
    if (native.empty() || native.size() >= sizeof(sockaddr_un::sun_path)) {
        return std::nullopt;
    }
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    // INVARIANT: native size is checked against the zero-initialized sun_path capacity.
    std::memcpy(address.sun_path, native.data(), native.size());
    return address;
}

[[nodiscard]] auto bind_listener(const std::filesystem::path &path, const bool root_owned)
    -> Result<std::pair<Descriptor, BoundSocketPath>> {
    if (path.empty() || (root_owned && !secure_root_directory())) {
        return std::unexpected{Error::denied};
    }
    const auto address = socket_address(path);
    struct stat existing{};
    if (!address.has_value() || ::lstat(path.c_str(), &existing) == 0 || errno != ENOENT) {
        return std::unexpected{Error::denied};
    }
    Descriptor listener{::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0)};
    if (!listener.valid() ||
        // INVARIANT: sockaddr_un is fully initialized and begins with sa_family_t.
        ::bind(listener.get(), reinterpret_cast<const sockaddr *>(&*address), sizeof(*address)) !=
            0) {
        return std::unexpected{Error::unavailable};
    }
    struct stat bound{};
    if (::lstat(path.c_str(), &bound) != 0 || !S_ISSOCK(bound.st_mode)) {
        return std::unexpected{Error::unavailable};
    }
    BoundSocketPath cleanup{path, bound};
    if ((root_owned && (::chown(path.c_str(), root_uid, root_uid) != 0 ||
                        ::chmod(path.c_str(), socket_mode) != 0)) ||
        ::listen(listener.get(), static_cast<int>(maximum_pending_peers)) != 0) {
        return std::unexpected{Error::denied};
    }
    return std::pair{std::move(listener), std::move(cleanup)};
}

class RootControllerEndpoint final : public detail::SeatSigningControlEndpoint {
  public:
    explicit RootControllerEndpoint(RootSeatSigningController &controller) noexcept
        : controller_{controller} {}

    [[nodiscard]] auto handle(const SeatSigningWireRequest &request)
        -> SeatSigningWireResponse override {
        return controller_.handle(request);
    }
    auto tick() -> void override { controller_.tick(); }

  private:
    RootSeatSigningController &controller_;
};

} // namespace

class SeatSigningSocket::Impl final {
  public:
    struct PendingPeer final {
        Descriptor descriptor;
        ProcessIdentity peer;
        std::chrono::steady_clock::time_point deadline;
        std::optional<Bytes> response;
    };

    Impl(Descriptor listener, const UserId uid, detail::SeatSigningControlEndpoint &endpoint,
         const ProcessId creator, const ProcessStartIdentity start, const bool root_owned) noexcept
        : listener_{std::move(listener)}, expected_uid_{uid}, endpoint_{endpoint},
          creator_{creator}, creator_start_{start}, root_owned_{root_owned} {}

    [[nodiscard]] auto accept() -> Result<void>;
    auto progress_peers() -> void;
    [[nodiscard]] auto advance(PendingPeer &pending) -> bool;

    Descriptor listener_;
    std::unique_ptr<BoundSocketPath> path_;
    UserId expected_uid_{};
    detail::SeatSigningControlEndpoint &endpoint_;
    ProcessId creator_{};
    ProcessStartIdentity creator_start_{};
    bool root_owned_{};
    std::unique_ptr<RootControllerEndpoint> production_endpoint_;
    std::vector<PendingPeer> pending_;
};

auto SeatSigningSocket::Impl::accept() -> Result<void> {
    for (std::size_t count{};
         count < maximum_accepts_per_progress && pending_.size() < maximum_pending_peers; ++count) {
        Descriptor accepted{
            ::accept4(listener_.get(), nullptr, nullptr, SOCK_CLOEXEC | SOCK_NONBLOCK)};
        if (!accepted.valid()) {
            return (errno == EAGAIN || errno == EWOULDBLOCK)
                       ? Result<void>{}
                       : Result<void>{std::unexpected{Error::unavailable}};
        }
        const auto peer = peer_identity(accepted.get(), expected_uid_);
        if (peer.has_value()) {
            pending_.push_back({
                .descriptor = std::move(accepted),
                .peer = *peer,
                .deadline = std::chrono::steady_clock::now() + peer_packet_lifetime,
                .response = {},
            });
        }
    }
    return {};
}

auto SeatSigningSocket::Impl::advance(PendingPeer &pending) -> bool {
    if (std::chrono::steady_clock::now() >= pending.deadline) {
        return false;
    }
    if (!pending.response.has_value()) {
        const auto packet = receive_packet(pending.descriptor.get(), MSG_DONTWAIT);
        const auto after = peer_identity(pending.descriptor.get(), expected_uid_);
        if (!packet.has_value() || !after.has_value() || after->pid != pending.peer.pid ||
            after->start_identity != pending.peer.start_identity) {
            return false;
        }
        if (!packet->has_value()) {
            return true;
        }
        const auto request = decode_seat_signing_wire_request(**packet, {});
        if (!request.has_value()) {
            return false;
        }
        const auto response = encode_seat_signing_wire_response(endpoint_.handle(*request));
        if (!response.has_value()) {
            return false;
        }
        pending.response = *response;
    }
    const auto sent = send_packet(pending.descriptor.get(), *pending.response);
    return !sent.has_value() && sent.error() == Error::unavailable && errno == EAGAIN;
}

auto SeatSigningSocket::Impl::progress_peers() -> void {
    for (auto peer = pending_.begin(); peer != pending_.end();) {
        if (advance(*peer)) {
            ++peer;
        } else {
            endpoint_.tick();
            peer = pending_.erase(peer);
        }
    }
}

namespace detail {

auto serve_seat_signing_connection_for_test(const int descriptor, const UserId expected_uid,
                                            SeatSigningControlEndpoint &endpoint) -> Result<void> {
    if (descriptor < 0 || expected_uid == root_uid) {
        return std::unexpected{Error::denied};
    }
    endpoint.tick();
    const auto before = peer_identity(descriptor, expected_uid);
    pollfd ready{.fd = descriptor, .events = POLLIN, .revents = 0};
    const int polled = before.has_value() ? ::poll(&ready, 1U, 1000) : -1;
    const auto packet = polled > 0 ? receive_packet(descriptor, 0)
                                   : Result<std::optional<Bytes>>{std::unexpected{Error::expired}};
    const auto after = peer_identity(descriptor, expected_uid);
    if (!before.has_value() || !packet.has_value() || !packet->has_value() || !after.has_value() ||
        before->pid != after->pid || before->start_identity != after->start_identity) {
        return std::unexpected{Error::denied};
    }
    const auto request = decode_seat_signing_wire_request(**packet, {});
    if (!request.has_value()) {
        return std::unexpected{request.error()};
    }
    const auto response = encode_seat_signing_wire_response(endpoint.handle(*request));
    endpoint.tick();
    return response.has_value() ? send_packet(descriptor, *response)
                                : Result<void>{std::unexpected{response.error()}};
}

} // namespace detail

SeatSigningSocket::SeatSigningSocket(const int listener, const UserId expected_uid,
                                     detail::SeatSigningControlEndpoint &endpoint,
                                     const ProcessId creator_pid,
                                     const ProcessStartIdentity creator_start,
                                     const bool root_owned, ConstructionToken) noexcept
    : impl_(std::make_unique<Impl>(Descriptor{listener}, expected_uid, endpoint, creator_pid,
                                   creator_start, root_owned)) {}

SeatSigningSocket::~SeatSigningSocket() = default;

auto SeatSigningSocket::create(const UserId expected_uid, RootSeatSigningController &controller)
    -> Result<std::unique_ptr<SeatSigningSocket>> {
    const auto start = process_start_identity(::getpid());
    if (::geteuid() != root_uid || expected_uid == root_uid || !start.has_value()) {
        return std::unexpected{Error::denied};
    }
    auto bound = bind_listener(std::filesystem::path{socket_path}, true);
    if (!bound.has_value()) {
        return std::unexpected{bound.error()};
    }
    auto endpoint = std::make_unique<RootControllerEndpoint>(controller);
    auto result =
        std::make_unique<SeatSigningSocket>(bound->first.release(), expected_uid, *endpoint,
                                            ::getpid(), *start, true, ConstructionToken{});
    result->impl_->production_endpoint_ = std::move(endpoint);
    result->impl_->path_ = std::make_unique<BoundSocketPath>(std::move(bound->second));
    return result;
}

auto SeatSigningSocket::create_for_testing(const std::filesystem::path &path,
                                           const UserId expected_uid,
                                           detail::SeatSigningControlEndpoint &endpoint)
    -> Result<std::unique_ptr<SeatSigningSocket>> {
    if (expected_uid == root_uid || path.empty()) {
        return std::unexpected{Error::denied};
    }
    auto bound = bind_listener(path, false);
    if (!bound.has_value()) {
        return std::unexpected{bound.error()};
    }
    auto result = std::make_unique<SeatSigningSocket>(bound->first.release(), expected_uid,
                                                      endpoint, 0, 0U, false, ConstructionToken{});
    result->impl_->path_ = std::make_unique<BoundSocketPath>(std::move(bound->second));
    return result;
}

auto SeatSigningSocket::listener_fd() const -> Result<int> {
    if (impl_ == nullptr || impl_->expected_uid_ == root_uid ||
        (impl_->root_owned_ && (::geteuid() != root_uid ||
                                !current_root_creator(impl_->creator_, impl_->creator_start_)))) {
        return std::unexpected{Error::denied};
    }
    return impl_->listener_.valid() ? Result<int>{impl_->listener_.get()}
                                    : Result<int>{std::unexpected{Error::unavailable}};
}

auto SeatSigningSocket::progress() -> Result<void> {
    const auto listener = listener_fd();
    if (!listener.has_value()) {
        return std::unexpected{listener.error()};
    }
    impl_->progress_peers();
    const auto accepted = impl_->accept();
    if (!accepted.has_value()) {
        return std::unexpected{accepted.error()};
    }
    impl_->progress_peers();
    return {};
}

auto SeatSigningSocket::serve_once() -> Result<void> { return progress(); }

} // namespace omarchy::privilege
