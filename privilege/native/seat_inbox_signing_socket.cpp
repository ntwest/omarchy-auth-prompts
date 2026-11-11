#include "seat_inbox_signing_socket.hpp"
#include "seat_inbox_issuer.hpp"
#include "seat_inbox_runtime.hpp"
#include "seat_inbox_signing_wire.hpp"
#include "types.hpp"

#include <algorithm>
#include <asm-generic/socket.h>
#include <cerrno>
#include <chrono>
#include <expected>
#include <filesystem>
#include <memory>
#include <poll.h>
#include <string>
#include <sys/poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
#include <utility>
#include <variant>
#include <vector>

namespace omarchy::privilege {
namespace {
namespace runtime = inbox_runtime;
constexpr char directory[]{"/run/omarchy-privilege-seat"};
constexpr char production_path[]{"/run/omarchy-privilege-seat/inbox-signing.sock"};
[[nodiscard]] auto peer_identity(const int fd, const UserId uid) -> Result<ProcessIdentity> {
    ucred credential{};
    socklen_t size = sizeof(credential);
    if (::getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &credential, &size) != 0 ||
        size != sizeof(credential) || credential.uid != uid || credential.pid <= 0) {
        return std::unexpected{Error::denied};
    }
    const auto start = runtime::start_identity(credential.pid);
    if (!start || !runtime::same_process(credential.pid, uid, *start)) {
        return std::unexpected{Error::denied};
    }
    return ProcessIdentity{.uid = uid, .pid = credential.pid, .start_identity = *start};
}
auto serve_peer(const int descriptor, const UserId uid, RootSeatInboxIssuer &issuer) -> void {
    const auto before = peer_identity(descriptor, uid);
    const auto input = runtime::receive_packet(descriptor);
    const auto after = peer_identity(descriptor, uid);
    if (before && after && input && before->pid == after->pid &&
        before->start_identity == after->start_identity) {
        const auto request = decode_seat_inbox_sign_request(*input, {});
        const auto result =
            request ? issuer.issue_from_peer(*request, *before)
                    : Result<SeatInboxSignSuccess>{std::unexpected{Error::invalid_input}};
        const auto output = encode_seat_inbox_sign_response(
            result ? std::variant<SeatInboxSignSuccess, SeatInboxSignRefusal>{*result}
                   : std::variant<SeatInboxSignSuccess, SeatInboxSignRefusal>{
                         SeatInboxSignRefusal{.error = result.error()}});
        if (output) {
            static_cast<void>(
                ::send(descriptor, output->data(), output->size(), MSG_NOSIGNAL | MSG_DONTWAIT));
        }
    }
}
} // namespace
class SeatInboxSigningSocket::Impl final {
  public:
    Impl(runtime::Descriptor descriptor, const UserId uid, RootSeatInboxIssuer &issuer,
         std::filesystem::path path, const struct stat &bound)
        : descriptor_{std::move(descriptor)}, uid_{uid}, issuer_{issuer}, path_{std::move(path)},
          bound_{bound}, creator_{::getpid()} {}
    ~Impl() {
        struct stat current{};
        if (::getpid() == creator_ && ::lstat(path_.c_str(), &current) == 0 &&
            current.st_dev == bound_.st_dev && current.st_ino == bound_.st_ino &&
            S_ISSOCK(current.st_mode)) {
            static_cast<void>(::unlink(path_.c_str()));
        }
    }
    Impl(const Impl &) = delete;
    auto operator=(const Impl &) -> Impl & = delete;
    Impl(Impl &&) = delete;
    auto operator=(Impl &&) -> Impl & = delete;
    struct Pending final {
        runtime::Descriptor socket;
        std::chrono::steady_clock::time_point deadline;
    };
    runtime::Descriptor descriptor_;
    UserId uid_{};
    RootSeatInboxIssuer &issuer_;
    std::filesystem::path path_;
    struct stat bound_{};
    ProcessId creator_{};
    std::vector<Pending> pending_;
};
SeatInboxSigningSocket::SeatInboxSigningSocket(std::unique_ptr<Impl> impl) noexcept
    : impl_{std::move(impl)} {}
SeatInboxSigningSocket::~SeatInboxSigningSocket() = default;
auto SeatInboxSigningSocket::create_for_testing(const std::filesystem::path &path, const UserId uid,
                                                RootSeatInboxIssuer &issuer)
    -> Result<std::unique_ptr<SeatInboxSigningSocket>> {
    const std::string text = path.string();
    if (uid == 0U || !path.is_absolute() || text.size() >= sizeof(sockaddr_un::sun_path)) {
        return std::unexpected{Error::invalid_input};
    }
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    std::ranges::copy(text, address.sun_path);
    runtime::Descriptor descriptor{
        ::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0)};
    if (descriptor.get() < 0 ||
        // INVARIANT: sockaddr_un begins with the initialized sockaddr family prefix.
        ::bind(descriptor.get(), reinterpret_cast<const sockaddr *>(&address), sizeof(address)) !=
            0) {
        return std::unexpected{Error::unavailable};
    }
    struct stat bound{};
    if (::lstat(path.c_str(), &bound) != 0) {
        return std::unexpected{Error::unavailable};
    }
    auto implementation = std::make_unique<Impl>(std::move(descriptor), uid, issuer, path, bound);
    if (::listen(implementation->descriptor_.get(), 16) != 0) {
        return std::unexpected{Error::unavailable};
    }
    return std::make_unique<SeatInboxSigningSocket>(std::move(implementation));
}
auto SeatInboxSigningSocket::create(const UserId uid, RootSeatInboxIssuer &issuer)
    -> Result<std::unique_ptr<SeatInboxSigningSocket>> {
    if (::geteuid() != 0U || uid != 1000U) {
        return std::unexpected{Error::denied};
    }
    if (::mkdir(directory, 0711U) != 0 && errno != EEXIST) {
        return std::unexpected{Error::unavailable};
    }
    struct stat metadata{};
    if (::lstat(directory, &metadata) != 0 || !S_ISDIR(metadata.st_mode) || metadata.st_uid != 0U ||
        metadata.st_gid != 0U || (metadata.st_mode & 0777U) != 0711U) {
        return std::unexpected{Error::denied};
    }
    auto listener = create_for_testing(production_path, uid, issuer);
    if (!listener || ::chmod(production_path, 0666U) != 0) {
        return std::unexpected{Error::unavailable};
    }
    return listener;
}
auto SeatInboxSigningSocket::listener_fd() const -> Result<int> {
    if (!impl_ || impl_->creator_ != ::getpid() || impl_->descriptor_.get() < 0) {
        return std::unexpected{Error::unavailable};
    }
    return impl_->descriptor_.get();
}
auto SeatInboxSigningSocket::progress() -> Result<void> {
    const auto listener = listener_fd();
    if (!listener) {
        return std::unexpected{listener.error()};
    }
    for (unsigned int index{}; index < 8U && impl_->pending_.size() < 16U; ++index) {
        runtime::Descriptor peer{
            ::accept4(*listener, nullptr, nullptr, SOCK_CLOEXEC | SOCK_NONBLOCK)};
        if (peer.get() < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                break;
            }
            return std::unexpected{Error::unavailable};
        }
        impl_->pending_.push_back({
            .socket = std::move(peer),
            .deadline = std::chrono::steady_clock::now() + std::chrono::seconds{1},
        });
    }
    for (auto peer = impl_->pending_.begin(); peer != impl_->pending_.end();) {
        pollfd state{.fd = peer->socket.get(), .events = POLLIN, .revents = 0};
        const int ready = ::poll(&state, 1U, 0);
        if (ready == 0 && std::chrono::steady_clock::now() < peer->deadline) {
            ++peer;
            continue;
        }
        if (ready > 0 && runtime::events_contain(state.revents, POLLIN)) {
            serve_peer(peer->socket.get(), impl_->uid_, impl_->issuer_);
        }
        peer = impl_->pending_.erase(peer);
    }
    return {};
}
} // namespace omarchy::privilege
