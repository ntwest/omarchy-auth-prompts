#include "seat_inbox_management_socket.hpp"

#include "seat_inbox_management_wire.hpp"
#include "seat_inbox_runtime.hpp"
#include "seat_inbox_supervisor.hpp"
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

namespace omarchy::privilege::detail {
namespace {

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

  private:
    auto reset() noexcept -> void {
        if (value_ >= 0) {
            static_cast<void>(::close(value_));
            value_ = -1;
        }
    }

    int value_;
};

[[nodiscard]] auto process_start_identity(const ProcessId pid)
    -> std::optional<ProcessStartIdentity> {
    if (pid <= 0) {
        return std::nullopt;
    }
    const std::string path = "/proc/" + std::to_string(pid) + "/stat";
    const Descriptor file{::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW)};
    if (file.get() < 0) {
        return std::nullopt;
    }
    std::array<char, 4'096U> contents{};
    const ssize_t count = ::read(file.get(), contents.data(), contents.size());
    if (count <= 0 || static_cast<std::size_t>(count) == contents.size()) {
        return std::nullopt;
    }
    const std::string_view record{contents.data(), static_cast<std::size_t>(count)};
    const std::size_t closing = record.rfind(')');
    if (closing == std::string_view::npos || closing + 2U >= record.size()) {
        return std::nullopt;
    }
    std::string_view fields = record.substr(closing + 2U);
    for (std::size_t field{}; field < 19U; ++field) {
        const std::size_t separator = fields.find(' ');
        if (separator == std::string_view::npos || separator + 1U >= fields.size()) {
            return std::nullopt;
        }
        fields.remove_prefix(separator + 1U);
    }
    const std::size_t separator = fields.find(' ');
    const std::string_view value = fields.substr(0U, separator);
    ProcessStartIdentity start{};
    if (value.empty()) {
        return std::nullopt;
    }
    for (const char character : value) {
        if (character < '0' || character > '9') {
            return std::nullopt;
        }
        const auto digit = static_cast<ProcessStartIdentity>(character - '0');
        if (start > (std::numeric_limits<ProcessStartIdentity>::max() - digit) / 10U) {
            return std::nullopt;
        }
        start = start * 10U + digit;
    }
    return start == 0U ? std::nullopt : std::optional{start};
}

[[nodiscard]] auto peer(const int descriptor, const UserId expected) -> Result<ProcessIdentity> {
    ucred credentials{};
    socklen_t size = sizeof(credentials);
    if (::getsockopt(descriptor, SOL_SOCKET, SO_PEERCRED, &credentials, &size) != 0 ||
        size != sizeof(credentials) || credentials.pid <= 0 ||
        static_cast<UserId>(credentials.uid) != expected ||
        credentials.pid > std::numeric_limits<ProcessId>::max()) {
        return std::unexpected{Error::denied};
    }
    const auto start = process_start_identity(static_cast<ProcessId>(credentials.pid));
    if (!start.has_value()) {
        return std::unexpected{Error::denied};
    }
    return ProcessIdentity{
        .uid = expected,
        .pid = static_cast<ProcessId>(credentials.pid),
        .start_identity = *start,
    };
}

auto close_received_descriptors(msghdr &message) noexcept -> void {
    for (cmsghdr *header = CMSG_FIRSTHDR(&message); header != nullptr;
         header = CMSG_NXTHDR(&message, header)) {
        if (header->cmsg_level != SOL_SOCKET || header->cmsg_type != SCM_RIGHTS ||
            header->cmsg_len < CMSG_LEN(0U)) {
            continue;
        }
        const std::size_t payload = header->cmsg_len - CMSG_LEN(0U);
        for (std::size_t index{}; index < payload / sizeof(int); ++index) {
            int received{};
            // INVARIANT: SCM_RIGHTS payload is a contiguous sequence of complete int descriptors.
            std::memcpy(&received, CMSG_DATA(header) + index * sizeof(int), sizeof(received));
            static_cast<void>(::close(received));
        }
    }
}

[[nodiscard]] auto send_response(const int descriptor, const ByteView response) -> Result<void> {
    return !response.empty() && response.size() <= Limits::maximum_frame_bytes &&
                   ::send(descriptor, response.data(), response.size(), MSG_NOSIGNAL) ==
                       static_cast<ssize_t>(response.size())
               ? Result<void>{}
               : Result<void>{std::unexpected{Error::unavailable}};
}

} // namespace

auto serve_seat_inbox_management_connection_for_test(const int descriptor,
                                                     const UserId expected_uid,
                                                     SeatInboxManagementEndpoint &endpoint)
    -> Result<void> {
    const auto before = peer(descriptor, expected_uid);
    if (!before.has_value()) {
        return std::unexpected{before.error()};
    }
    std::array<std::byte, Limits::maximum_frame_bytes + 1U> payload{};
    alignas(cmsghdr) std::array<std::byte, CMSG_SPACE(sizeof(int) * 4U)> control{};
    iovec body{.iov_base = payload.data(), .iov_len = payload.size()};
    msghdr message{};
    message.msg_iov = &body;
    message.msg_iovlen = 1U;
    message.msg_control = control.data();
    message.msg_controllen = control.size();
    const ssize_t count = ::recvmsg(descriptor, &message, MSG_CMSG_CLOEXEC);
    constexpr unsigned int rejected_flags{MSG_TRUNC | MSG_CTRUNC};
    // INVARIANT: unsigned conversion preserves the kernel flag bits before masking.
    const auto flags = static_cast<unsigned int>(message.msg_flags);
    const bool unsafe = count <= 0 || (flags & rejected_flags) != 0U ||
                        CMSG_FIRSTHDR(&message) != nullptr ||
                        std::cmp_greater(count, Limits::maximum_frame_bytes);
    close_received_descriptors(message);
    if (unsafe) {
        return std::unexpected{Error::denied};
    }
    const auto request = decode_seat_inbox_management_request(
        ByteView{payload.data(), static_cast<std::size_t>(count)}, {});
    const auto after = peer(descriptor, expected_uid);
    if (!request.has_value() || !after.has_value() || after->pid != before->pid ||
        after->start_identity != before->start_identity) {
        return std::unexpected{Error::denied};
    }
    const auto response = endpoint.handle(*request);
    const auto encoded = encode_seat_inbox_management_response(response);
    if (!encoded.has_value()) {
        return std::unexpected{encoded.error()};
    }
    return send_response(descriptor, *encoded);
}

} // namespace omarchy::privilege::detail

namespace omarchy::privilege {
namespace {

constexpr UserId root_uid{0U};
constexpr char socket_directory[]{"/run/omarchy-privilege-seat"};
constexpr char socket_path[]{"/run/omarchy-privilege-seat/inbox-management.sock"};
constexpr mode_t directory_mode{0711U};
constexpr mode_t socket_mode{0666U};
constexpr auto peer_packet_lifetime = std::chrono::seconds{1};
constexpr std::size_t maximum_pending_peers{16U};
constexpr std::size_t maximum_accepts_per_progress{8U};

class ManagedDescriptor final {
  public:
    explicit ManagedDescriptor(const int value = -1) noexcept : value_{value} {}
    ManagedDescriptor(const ManagedDescriptor &) = delete;
    auto operator=(const ManagedDescriptor &) -> ManagedDescriptor & = delete;
    ManagedDescriptor(ManagedDescriptor &&other) noexcept
        : value_{std::exchange(other.value_, -1)} {}
    auto operator=(ManagedDescriptor &&other) noexcept -> ManagedDescriptor & {
        if (this != &other) {
            reset(std::exchange(other.value_, -1));
        }
        return *this;
    }
    ~ManagedDescriptor() { reset(); }

    [[nodiscard]] auto valid() const noexcept -> bool { return value_ >= 0; }
    [[nodiscard]] auto get() const noexcept -> int { return value_; }
    [[nodiscard]] auto release() noexcept -> int { return std::exchange(value_, -1); }

  private:
    auto reset(const int replacement = -1) noexcept -> void {
        if (value_ >= 0) {
            static_cast<void>(::close(value_));
        }
        value_ = replacement;
    }

    int value_;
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

[[nodiscard]] auto management_process_start_identity(const ProcessId pid)
    -> std::optional<ProcessStartIdentity> {
    if (pid <= 0) {
        return std::nullopt;
    }
    const std::string path = "/proc/" + std::to_string(pid) + "/stat";
    const ManagedDescriptor source{::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW)};
    std::array<char, 4'096U> contents{};
    const ssize_t count =
        source.valid() ? ::read(source.get(), contents.data(), contents.size()) : -1;
    if (count <= 0 || static_cast<std::size_t>(count) == contents.size()) {
        return std::nullopt;
    }
    const std::string_view record{contents.data(), static_cast<std::size_t>(count)};
    const std::size_t closing = record.rfind(')');
    if (closing == std::string_view::npos || closing + 2U >= record.size()) {
        return std::nullopt;
    }
    std::string_view fields = record.substr(closing + 2U);
    for (std::size_t field{}; field < 19U; ++field) {
        const std::size_t separator = fields.find(' ');
        if (separator == std::string_view::npos || separator + 1U >= fields.size()) {
            return std::nullopt;
        }
        fields.remove_prefix(separator + 1U);
    }
    const std::size_t separator = fields.find(' ');
    const std::string_view digits = fields.substr(0U, separator);
    if (digits.empty()) {
        return std::nullopt;
    }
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
    const ProcessId current = ::getpid();
    return creator > 0 && start != 0U && current == creator &&
           management_process_start_identity(current) == std::optional{start};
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

[[nodiscard]] auto management_socket_address(const std::filesystem::path &path)
    -> std::optional<sockaddr_un> {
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

} // namespace

namespace {

[[nodiscard]] auto bind_management_listener(const std::filesystem::path &path,
                                            const bool root_owned)
    -> Result<std::pair<ManagedDescriptor, BoundSocketPath>> {
    if (path.empty() || (root_owned && !secure_root_directory())) {
        return std::unexpected{Error::denied};
    }
    const auto address = management_socket_address(path);
    struct stat existing{};
    if (!address.has_value() || ::lstat(path.c_str(), &existing) == 0 || errno != ENOENT) {
        return std::unexpected{Error::denied};
    }
    ManagedDescriptor listener{::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0)};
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

class RootSupervisorEndpoint final : public detail::SeatInboxManagementEndpoint {
  public:
    explicit RootSupervisorEndpoint(SeatInboxSupervisor &supervisor) noexcept
        : supervisor_{supervisor} {}
    [[nodiscard]] auto handle(const SeatInboxManagementRequest &request)
        -> SeatInboxManagementWireResponse override {
        return supervisor_.handle(request);
    }

  private:
    SeatInboxSupervisor &supervisor_;
};

} // namespace

class SeatInboxManagementSocket::Impl final {
  public:
    struct PendingPeer final {
        ManagedDescriptor descriptor;
        std::chrono::steady_clock::time_point deadline;
    };

    Impl(ManagedDescriptor listener, const UserId expected_uid,
         detail::SeatInboxManagementEndpoint &endpoint, const ProcessId creator,
         const ProcessStartIdentity creator_start, const bool root_owned) noexcept
        : listener_{std::move(listener)}, expected_uid_{expected_uid}, endpoint_{endpoint},
          creator_{creator}, creator_start_{creator_start}, root_owned_{root_owned} {}

    [[nodiscard]] auto accept() -> Result<void>;
    auto progress_peers() -> void;

    ManagedDescriptor listener_;
    std::unique_ptr<BoundSocketPath> path_;
    UserId expected_uid_{};
    detail::SeatInboxManagementEndpoint &endpoint_;
    ProcessId creator_{};
    ProcessStartIdentity creator_start_{};
    bool root_owned_{};
    std::unique_ptr<RootSupervisorEndpoint> production_endpoint_;
    std::vector<PendingPeer> pending_;
};

auto SeatInboxManagementSocket::Impl::accept() -> Result<void> {
    for (std::size_t count{};
         count < maximum_accepts_per_progress && pending_.size() < maximum_pending_peers; ++count) {
        ManagedDescriptor accepted{
            ::accept4(listener_.get(), nullptr, nullptr, SOCK_CLOEXEC | SOCK_NONBLOCK)};
        if (!accepted.valid()) {
            return (errno == EAGAIN || errno == EWOULDBLOCK)
                       ? Result<void>{}
                       : Result<void>{std::unexpected{Error::unavailable}};
        }
        pending_.push_back({
            .descriptor = std::move(accepted),
            .deadline = std::chrono::steady_clock::now() + peer_packet_lifetime,
        });
    }
    return {};
}

auto SeatInboxManagementSocket::Impl::progress_peers() -> void {
    for (auto peer = pending_.begin(); peer != pending_.end();) {
        pollfd ready{.fd = peer->descriptor.get(), .events = POLLIN, .revents = 0};
        const int polled = ::poll(&ready, 1U, 0);
        const bool expired = std::chrono::steady_clock::now() >= peer->deadline;
        const bool unusable = polled < 0 || inbox_runtime::events_contain(
                                                ready.revents, POLLERR | POLLHUP | POLLNVAL);
        if (expired || unusable) {
            peer = pending_.erase(peer);
            continue;
        }
        if (polled > 0 && inbox_runtime::events_contain(ready.revents, POLLIN)) {
            const auto served = detail::serve_seat_inbox_management_connection_for_test(
                peer->descriptor.get(), expected_uid_, endpoint_);
            if (!served) {
                pending_.erase(peer);
                return;
            }
            peer = pending_.erase(peer);
            continue;
        }
        ++peer;
    }
}

SeatInboxManagementSocket::SeatInboxManagementSocket(const int listener, const UserId expected_uid,
                                                     detail::SeatInboxManagementEndpoint &endpoint,
                                                     const ProcessId creator_pid,
                                                     const ProcessStartIdentity creator_start,
                                                     const bool root_owned,
                                                     ConstructionToken) noexcept
    : impl_(std::make_unique<Impl>(ManagedDescriptor{listener}, expected_uid, endpoint, creator_pid,
                                   creator_start, root_owned)) {}

SeatInboxManagementSocket::~SeatInboxManagementSocket() = default;

auto SeatInboxManagementSocket::create(const UserId expected_uid, SeatInboxSupervisor &supervisor)
    -> Result<std::unique_ptr<SeatInboxManagementSocket>> {
    const auto start = management_process_start_identity(::getpid());
    if (::geteuid() != root_uid || expected_uid == root_uid || !start.has_value()) {
        return std::unexpected{Error::denied};
    }
    auto bound = bind_management_listener(std::filesystem::path{socket_path}, true);
    if (!bound.has_value()) {
        return std::unexpected{bound.error()};
    }
    auto endpoint = std::make_unique<RootSupervisorEndpoint>(supervisor);
    auto result =
        std::make_unique<SeatInboxManagementSocket>(bound->first.release(), expected_uid, *endpoint,
                                                    ::getpid(), *start, true, ConstructionToken{});
    result->impl_->production_endpoint_ = std::move(endpoint);
    result->impl_->path_ = std::make_unique<BoundSocketPath>(std::move(bound->second));
    return result;
}

auto SeatInboxManagementSocket::create_for_testing(const std::filesystem::path &path,
                                                   const UserId expected_uid,
                                                   detail::SeatInboxManagementEndpoint &endpoint)
    -> Result<std::unique_ptr<SeatInboxManagementSocket>> {
    if (expected_uid == root_uid || path.empty()) {
        return std::unexpected{Error::denied};
    }
    auto bound = bind_management_listener(path, false);
    if (!bound.has_value()) {
        return std::unexpected{bound.error()};
    }
    auto result = std::make_unique<SeatInboxManagementSocket>(
        bound->first.release(), expected_uid, endpoint, 0, 0U, false, ConstructionToken{});
    result->impl_->path_ = std::make_unique<BoundSocketPath>(std::move(bound->second));
    return result;
}

auto SeatInboxManagementSocket::listener_fd() const -> Result<int> {
    if (impl_ == nullptr || impl_->expected_uid_ == root_uid ||
        (impl_->root_owned_ && (::geteuid() != root_uid ||
                                !current_root_creator(impl_->creator_, impl_->creator_start_)))) {
        return std::unexpected{Error::denied};
    }
    return impl_->listener_.valid() ? Result<int>{impl_->listener_.get()}
                                    : Result<int>{std::unexpected{Error::unavailable}};
}

auto SeatInboxManagementSocket::progress() -> Result<void> {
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

auto SeatInboxManagementSocket::serve_once() -> Result<void> { return progress(); }

} // namespace omarchy::privilege
