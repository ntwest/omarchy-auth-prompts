#include "queued_command.hpp"

#include "requester_origin_proof.hpp"
#include "scope.hpp"
#include "types.hpp"

#include <algorithm>
#include <asm-generic/socket.h>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <fcntl.h>
#include <limits>
#include <memory>
#include <mutex>
#include <sys/poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#include <utility>

namespace omarchy::privilege {

struct DirectQueuedPrecommitWatch::Context final {
    std::shared_ptr<QueuedOriginalOwnerGuard> guard;
    OriginPreflightNotice notice;

    Context(std::shared_ptr<QueuedOriginalOwnerGuard> value, OriginPreflightNotice captured)
        : guard{std::move(value)}, notice{std::move(captured)} {}
};

namespace {
[[nodiscard]] auto pidfd_is_live(const int pidfd) noexcept -> bool {
    if (pidfd < 0) {
        return false;
    }
    pollfd pending{.fd = pidfd, .events = POLLIN, .revents = 0};
    return ::poll(&pending, 1U, 0) == 0;
}

[[nodiscard]] auto parked_socket_is_live(const int socket) noexcept -> bool {
    int type{};
    socklen_t type_size{sizeof(type)};
    if (socket < 0 || ::getsockopt(socket, SOL_SOCKET, SO_TYPE, &type, &type_size) != 0 ||
        type_size != sizeof(type) || type != SOCK_SEQPACKET) {
        return false;
    }
    pollfd pending{.fd = socket, .events = POLLRDHUP, .revents = 0};
    const int ready = ::poll(&pending, 1U, 0);
    const unsigned int closed_events =
        static_cast<unsigned int>(POLLERR) | static_cast<unsigned int>(POLLHUP) |
        static_cast<unsigned int>(POLLNVAL) | static_cast<unsigned int>(POLLRDHUP);
    if (ready < 0 || (static_cast<unsigned int>(pending.revents) & closed_events) != 0U) {
        return false;
    }
    std::byte byte{};
    const ssize_t peeked = ::recv(socket, &byte, sizeof(byte), MSG_PEEK | MSG_DONTWAIT);
    return peeked > 0 || (peeked < 0 && (errno == EAGAIN || errno == EWOULDBLOCK));
}

[[nodiscard]] auto same_process_identity(const ProcessIdentity &left,
                                         const ProcessIdentity &right) noexcept -> bool {
    return left.uid == right.uid && left.pid == right.pid &&
           left.start_identity == right.start_identity;
}
} // namespace

DirectQueuedRoleWitness::DirectQueuedRoleWitness(const ConstructionToken,
                                                 const std::uint64_t generation) noexcept
    : generation_{generation} {}

auto DirectQueuedRoleWitness::create() -> Result<std::shared_ptr<DirectQueuedRoleWitness>> {
    static std::atomic<std::uint64_t> next_generation{1U};
    std::uint64_t generation = next_generation.load();
    while (generation != std::numeric_limits<std::uint64_t>::max()) {
        if (next_generation.compare_exchange_weak(generation, generation + 1U)) {
            return std::make_shared<DirectQueuedRoleWitness>(ConstructionToken{}, generation);
        }
    }
    return std::unexpected{Error::unavailable};
}

auto DirectQueuedRoleWitness::is_live() const noexcept -> bool {
    const std::scoped_lock guard{mutex_};
    return !revoked_ && generation_ != 0U;
}

auto DirectQueuedRoleWitness::revoke() noexcept -> void {
    const std::scoped_lock guard{mutex_};
    revoked_ = true;
}

RootSelectedDirectQueuedRole::RootSelectedDirectQueuedRole(
    const ConstructionToken, const RouteId route_id, const RequestId scope_id,
    const ProcessIdentity frontend, const CgroupIdentity frontend_cgroup, ReceivedFd frontend_pidfd,
    ReceivedFd parked_socket, std::shared_ptr<DirectQueuedRoleWitness> witness) noexcept
    : route_id_{route_id}, scope_id_{scope_id}, frontend_{frontend},
      frontend_cgroup_{frontend_cgroup}, frontend_pidfd_{std::move(frontend_pidfd)},
      parked_socket_{std::move(parked_socket)}, witness_{std::move(witness)} {}

auto RootSelectedDirectQueuedRole::verify_live() const -> Result<void> {
    if (witness_ == nullptr || !witness_->is_live() || !pidfd_is_live(frontend_pidfd_.get()) ||
        !parked_socket_is_live(parked_socket_.get())) {
        return std::unexpected{Error::denied};
    }
    return {};
}

DirectQueuedRoleBinding::DirectQueuedRoleBinding(
    const ConstructionToken, const RouteId route_id, const RequestId scope_id,
    const ProcessIdentity frontend, const CgroupIdentity frontend_cgroup,
    std::shared_ptr<DirectQueuedRoleWitness> witness) noexcept
    : route_id_{route_id}, scope_id_{scope_id}, frontend_{frontend},
      frontend_cgroup_{frontend_cgroup}, witness_{std::move(witness)} {}

auto DirectQueuedRoleBinding::is_live() const -> Result<void> {
    if (witness_ == nullptr || !witness_->is_live()) {
        return std::unexpected{Error::denied};
    }
    return {};
}

auto DirectQueuedRoleBinding::matches_peer(const KernelPeer &peer) const -> Result<void> {
    const auto live = is_live();
    if (!live.has_value() || peer.pidfd() < 0 || !pidfd_is_live(peer.pidfd()) ||
        !same_process_identity(frontend_, peer.process()) ||
        frontend_cgroup_ != peer.cgroup_identity()) {
        return std::unexpected{Error::denied};
    }
    return {};
}

auto DirectQueuedRoleBinding::matches_role(const RootSelectedDirectQueuedRole &role) const
    -> Result<void> {
    const auto binding_live = is_live();
    const auto role_live = role.verify_live();
    if (!binding_live.has_value() || !role_live.has_value() ||
        route_id_.value != role.route_id_.value || scope_id_.value != role.scope_id_.value ||
        !same_process_identity(frontend_, role.frontend_) ||
        frontend_cgroup_ != role.frontend_cgroup_ || witness_ != role.witness_) {
        return std::unexpected{Error::denied};
    }
    return {};
}

auto RootSelectedDirectQueuedRole::verify_current_frontend(const KernelPeer &peer) const
    -> Result<void> {
    const auto live = verify_live();
    if (!live.has_value() || peer.pidfd() < 0 || !pidfd_is_live(peer.pidfd()) ||
        !same_process_identity(frontend_, peer.process()) ||
        frontend_cgroup_ != peer.cgroup_identity()) {
        return std::unexpected{Error::denied};
    }
    return {};
}

QueuedOriginalOwnerGuard::QueuedOriginalOwnerGuard(
    ConstructionToken, const RequestId request_id, const RouteId route_id, QueueTicket ticket,
    Scope scope, KernelPeer controller_peer, KernelPeer owner_peer, const InvocationDigest digest,
    Invocation invocation, HardwareKeyFingerprint selected_key, ProfileId profile,
    const PolicyGeneration policy_generation, MachineIdentity requester_broker,
    MachineIdentity target_broker, std::shared_ptr<const RootPolicy> policy_snapshot,
    const std::chrono::steady_clock::time_point deadline) noexcept
    : request_id_{request_id}, route_id_{route_id}, ticket_{ticket}, scope_{scope},
      controller_peer_{std::move(controller_peer)}, owner_peer_{std::move(owner_peer)},
      digest_{digest}, invocation_{std::move(invocation)}, selected_key_{std::move(selected_key)},
      profile_{std::move(profile)}, policy_generation_{policy_generation},
      requester_broker_{std::move(requester_broker)}, target_broker_{std::move(target_broker)},
      policy_snapshot_{std::move(policy_snapshot)}, deadline_{deadline} {}

auto QueuedOriginalOwnerGuard::capture_notice(const OriginPreflightNotice &notice) -> Result<void> {
    const std::scoped_lock guard{mutex_};
    if (revoked_ || claimed_ || request_id_.value != notice.request_id.value ||
        route_id_.value != notice.route_id.value ||
        !std::ranges::equal(digest_.value, notice.invocation_digest.value)) {
        return std::unexpected{Error::denied};
    }
    target_nonce_ = notice.target_nonce;
    target_boot_identity_ = notice.target_boot_identity;
    target_policy_generation_ = notice.target_policy_generation;
    notice_digest_ = notice.invocation_digest;
    claimed_ = true;
    return {};
}

auto QueuedOriginalOwnerGuard::is_current_locked(const OriginPreflightNotice &notice) const
    -> Result<void> {
    const auto current = std::chrono::steady_clock::now();
    if (revoked_ || !claimed_ || current >= deadline_ || scope_.state != ScopeState::active ||
        current >= std::chrono::steady_clock::time_point{scope_.deadline} ||
        request_id_.value != notice.request_id.value || route_id_.value != notice.route_id.value ||
        !target_nonce_.has_value() || !target_boot_identity_.has_value() ||
        !target_policy_generation_.has_value() || !notice_digest_.has_value() ||
        target_nonce_->value != notice.target_nonce.value ||
        target_boot_identity_->value != notice.target_boot_identity.value ||
        *target_policy_generation_ != notice.target_policy_generation ||
        notice_digest_->value != notice.invocation_digest.value) {
        return std::unexpected{Error::denied};
    }
    const auto owner = classify_caller(owner_peer_);
    const auto controller = classify_caller(controller_peer_);
    // classify_caller rechecks each retained peer's pidfd, PID/start identity, and cgroup before
    // this disposition pair admits the original S2 owner and the unscoped PIRO controller.
    if (!owner.has_value() || !controller.has_value() ||
        !classifications_are_current(*owner, *controller, route_id_)) {
        return std::unexpected{Error::denied};
    }
    return {};
}

auto QueuedOriginalOwnerGuard::classifications_are_current(const ScopeClassification &owner,
                                                           const ScopeClassification &controller,
                                                           const RouteId &route_id) noexcept
    -> bool {
    return owner.disposition == ScopeDisposition::remote && owner.route_id.has_value() &&
           owner.route_id->value == route_id.value &&
           controller.disposition == ScopeDisposition::local && !controller.route_id.has_value();
}

auto QueuedOriginalOwnerGuard::is_current(const OriginPreflightNotice &notice) const
    -> Result<void> {
    const std::scoped_lock guard{mutex_};
    return is_current_locked(notice);
}

auto QueuedOriginalOwnerGuard::verify_original_owner_sender(
    const KernelPeer &peer, const OriginPreflightNotice &notice) const -> Result<void> {
    const std::scoped_lock guard{mutex_};
    const auto current = is_current_locked(notice);
    const auto classification = classify_caller(peer);
    if (!current.has_value() || !classification.has_value() || peer.pidfd() < 0 ||
        !pidfd_is_live(peer.pidfd()) ||
        !same_process_identity(owner_peer_.process(), peer.process()) ||
        owner_peer_.cgroup_identity() != peer.cgroup_identity() ||
        classification->disposition != ScopeDisposition::remote ||
        !classification->route_id.has_value() ||
        classification->route_id->value != route_id_.value) {
        return std::unexpected{Error::denied};
    }
    return {};
}

auto QueuedOriginalOwnerGuard::finalize(const OriginPreflightNotice &notice) -> Result<void> {
    const std::scoped_lock guard{mutex_};
    if (por_finalized_) {
        return std::unexpected{Error::denied};
    }
    const auto current = is_current_locked(notice);
    if (!current.has_value()) {
        return std::unexpected{current.error()};
    }
    por_finalized_ = true;
    return {};
}

auto QueuedOriginalOwnerGuard::revoke() noexcept -> void {
    const std::scoped_lock guard{mutex_};
    revoked_ = true;
}

auto DirectQueuedPrecommitWatch::capture(const RootSelectedDirectQueuedRole &role,
                                         std::shared_ptr<QueuedOriginalOwnerGuard> guard,
                                         OriginPreflightNotice notice) noexcept
    -> Result<DirectQueuedPrecommitWatch> {
    if (guard == nullptr || role.witness_ == nullptr || !role.witness_->is_live()) {
        return std::unexpected{Error::denied};
    }
    const int duplicated = ::fcntl(role.parked_socket_.get(), F_DUPFD_CLOEXEC, 3);
    if (duplicated < 0) {
        return std::unexpected{Error::unavailable};
    }
    try {
        auto context = std::make_shared<const Context>(std::move(guard), std::move(notice));
        return DirectQueuedPrecommitWatch{ConstructionToken{}, ReceivedFd{duplicated},
                                          role.witness_, std::move(context)};
    } catch (...) {
        (void)::close(duplicated);
        return std::unexpected{Error::unavailable};
    }
}

auto DirectQueuedPrecommitWatch::live() const noexcept -> bool {
    try {
        return context_ != nullptr && context_->guard != nullptr && witness_ != nullptr &&
               witness_->is_live() && parked_socket_is_live(parked_socket_.get()) &&
               context_->guard->is_current(context_->notice).has_value();
    } catch (...) {
        return false;
    }
}

auto DirectQueuedPrecommitWatch::duplicate() const noexcept -> Result<DirectQueuedPrecommitWatch> {
    if (!live()) {
        return std::unexpected{Error::denied};
    }
    const int duplicated = ::fcntl(parked_socket_.get(), F_DUPFD_CLOEXEC, 3);
    if (duplicated < 0) {
        return std::unexpected{Error::unavailable};
    }
    return DirectQueuedPrecommitWatch{ConstructionToken{}, ReceivedFd{duplicated}, witness_,
                                      context_};
}

OutputWriterPair::OutputWriterPair(ReceivedFd stdout_writer, ReceivedFd stderr_writer) noexcept
    : stdout_{std::move(stdout_writer)}, stderr_{std::move(stderr_writer)} {}

OutputWriterPair::OutputWriterPair(ReceivedFd stdout_writer, ReceivedFd stderr_writer,
                                   const Identity stdout_identity,
                                   const Identity stderr_identity) noexcept
    : stdout_{std::move(stdout_writer)}, stderr_{std::move(stderr_writer)},
      stdout_identity_{stdout_identity}, stderr_identity_{stderr_identity} {}

auto OutputWriterPair::capture(OutputWriterPair writers) -> Result<OutputWriterPair> {
    if (writers.stdout_.get() == writers.stderr_.get()) {
        return std::unexpected{Error::denied};
    }
    const auto stdout_identity = writable_identity(writers.stdout_.get());
    const auto stderr_identity = writable_identity(writers.stderr_.get());
    if (!stdout_identity || !stderr_identity) {
        return std::unexpected{Error::denied};
    }
    return OutputWriterPair{std::move(writers.stdout_), std::move(writers.stderr_),
                            *stdout_identity, *stderr_identity};
}

auto OutputWriterPair::verify_live() const -> Result<void> {
    if (stdout_.get() == stderr_.get()) {
        return std::unexpected{Error::denied};
    }
    const auto stdout_identity = writable_identity(stdout_.get());
    const auto stderr_identity = writable_identity(stderr_.get());
    if (!stdout_identity || !stderr_identity ||
        stdout_identity->device != stdout_identity_.device ||
        stdout_identity->inode != stdout_identity_.inode ||
        stderr_identity->device != stderr_identity_.device ||
        stderr_identity->inode != stderr_identity_.inode) {
        return std::unexpected{Error::denied};
    }
    return {};
}

auto OutputWriterPair::duplicate_for_binding() const -> Result<OutputWriterPair> {
    const auto verified = verify_live();
    if (!verified.has_value()) {
        return std::unexpected{verified.error()};
    }
    ReceivedFd stdout_writer{::fcntl(stdout_.get(), F_DUPFD_CLOEXEC, 11)};
    ReceivedFd stderr_writer{::fcntl(stderr_.get(), F_DUPFD_CLOEXEC, 11)};
    if (stdout_writer.get() < 0 || stderr_writer.get() < 0) {
        return std::unexpected{Error::unavailable};
    }
    return OutputWriterPair{std::move(stdout_writer), std::move(stderr_writer), stdout_identity_,
                            stderr_identity_};
}

auto OutputWriterPair::writable_identity(const int descriptor) -> Result<Identity> {
    struct stat metadata{};
    if (descriptor < 0 || ::fstat(descriptor, &metadata) != 0) {
        return std::unexpected{Error::invalid_input};
    }
    const int raw_flags = ::fcntl(descriptor, F_GETFL);
    if (raw_flags < 0) {
        return std::unexpected{Error::unavailable};
    }
    const auto flags = static_cast<unsigned int>(raw_flags);
    const unsigned int access = flags & static_cast<unsigned int>(O_ACCMODE);
    if (access != static_cast<unsigned int>(O_WRONLY) &&
        access != static_cast<unsigned int>(O_RDWR)) {
        return std::unexpected{Error::denied};
    }
    if (S_ISREG(metadata.st_mode) || S_ISFIFO(metadata.st_mode) || S_ISCHR(metadata.st_mode)) {
        return Identity{
            .device = metadata.st_dev,
            .inode = metadata.st_ino,
        };
    }
    if (!S_ISSOCK(metadata.st_mode)) {
        return std::unexpected{Error::denied};
    }
    int socket_type{};
    socklen_t socket_type_size = sizeof(socket_type);
    if (::getsockopt(descriptor, SOL_SOCKET, SO_TYPE, &socket_type, &socket_type_size) != 0 ||
        socket_type_size != sizeof(socket_type) || socket_type != SOCK_STREAM) {
        return std::unexpected{Error::denied};
    }
    sockaddr_storage peer{};
    socklen_t peer_size = sizeof(peer);
    // INVARIANT: sockaddr_storage is zero-initialized and has sockaddr-compatible alignment.
    if (::getpeername(descriptor, reinterpret_cast<sockaddr *>(&peer), &peer_size) != 0) {
        return std::unexpected{Error::denied};
    }
    return Identity{
        .device = metadata.st_dev,
        .inode = metadata.st_ino,
    };
}
} // namespace omarchy::privilege
