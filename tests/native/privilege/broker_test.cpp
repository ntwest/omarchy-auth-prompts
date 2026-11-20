#include "broker.hpp"

#include "approval_verification.hpp"
#include "launcher.hpp"
#include "origin_preflight.hpp"
#include "protocol.hpp"
#include "queued_command.hpp"
#include "requester_origin_proof.hpp"
#include "requester_submissions.hpp"
#include "scope.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <csignal>
#include <cstdarg>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <expected>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <iterator>
#include <memory>
#include <mutex>
#include <optional>
#include <pwd.h>
#include <span>
#include <string>
#include <string_view>
#include <sys/mount.h>
#include <sys/poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <system_error>
#include <type_traits>
#include <utility>
#include <variant>
#include <vector>

#include <sched.h>
#include <unistd.h>

namespace privilege = omarchy::privilege;

static_assert(!std::is_default_constructible_v<privilege::VerifiedDirectQueuedPrepare>);
static_assert(!std::is_copy_constructible_v<privilege::VerifiedDirectQueuedPrepare>);
static_assert(!std::is_aggregate_v<privilege::VerifiedDirectQueuedPrepare>);
static_assert(!std::is_default_constructible_v<privilege::DirectQueuedNativeAssociation>);
static_assert(!std::is_default_constructible_v<privilege::DirectQueuedOutcomePublisher>);
static_assert(!std::is_copy_constructible_v<privilege::DirectQueuedOutcomePublisher>);
static_assert(
    !std::is_default_constructible_v<privilege::RootValidatedDirectQueuedControllerCapability>);
static_assert(
    !std::is_copy_constructible_v<privilege::RootValidatedDirectQueuedControllerCapability>);
static_assert(std::is_nothrow_move_constructible_v<
              std::optional<privilege::RootValidatedDirectQueuedControllerCapability>>);
static_assert(std::is_nothrow_move_assignable_v<
              std::optional<privilege::RootValidatedDirectQueuedControllerCapability>>);
static_assert(
    std::is_nothrow_move_constructible_v<std::unique_ptr<privilege::DirectQueuedOutcomePublisher>>);
static_assert(
    std::is_nothrow_move_assignable_v<std::unique_ptr<privilege::DirectQueuedOutcomePublisher>>);

namespace omarchy::privilege {

class BrokerTestAccess final {
  public:
    // API RED: Task 1 requires this factory to be callable before a target-signed
    // supplement exists. It deliberately names only the earlier authority and the
    // exact held native job.
    template <typename BrokerType>
    [[nodiscard]] static constexpr auto has_direct_native_association_factory() noexcept -> bool {
        return requires(BrokerType &broker, const VerifiedDirectQueuedPrecommitAuthority &authority,
                        const OwnedJob &job) {
            broker.mint_direct_queued_native_association_internal(authority, job);
        };
    }

    // API RED: a late capability cannot be minted unless it adopts the exact
    // already-bound protection. The preparation stays owned by the caller until
    // that move succeeds.
    template <typename BrokerType>
    [[nodiscard]] static constexpr auto has_prebound_direct_capability_factory() noexcept -> bool {
        return requires(BrokerType &broker, VerifiedDirectQueuedPrepare &prepared,
                        RootSelectedDirectQueuedRole role,
                        std::unique_ptr<DirectQueuedPrecommitProtection> &protection) {
            broker.mint_direct_queued_controller_capability_internal(prepared, std::move(role),
                                                                     protection);
        };
    }

    [[nodiscard]] static auto new_direct_queued_role_witness()
        -> Result<std::shared_ptr<DirectQueuedRoleWitness>> {
        return DirectQueuedRoleWitness::create();
    }

    [[nodiscard]] static auto
    make_direct_queued_role_for_test(const KernelPeer &peer, ReceivedFd parked_socket,
                                     std::shared_ptr<DirectQueuedRoleWitness> witness)
        -> Result<RootSelectedDirectQueuedRole> {
        const int duplicated_pidfd = ::fcntl(peer.pidfd(), F_DUPFD_CLOEXEC, STDERR_FILENO + 1);
        if (duplicated_pidfd < 0) {
            return std::unexpected{Error::unavailable};
        }
        const RouteId route_id{};
        const RequestId scope_id{};
        return RootSelectedDirectQueuedRole{RootSelectedDirectQueuedRole::ConstructionToken{},
                                            route_id,
                                            scope_id,
                                            peer.process(),
                                            peer.cgroup_identity(),
                                            ReceivedFd{duplicated_pidfd},
                                            std::move(parked_socket),
                                            std::move(witness)};
    }

    [[nodiscard]] static auto
    verify_direct_queued_role_for_test(const RootSelectedDirectQueuedRole &role,
                                       const KernelPeer &peer) -> Result<void> {
        return role.verify_current_frontend(peer);
    }

    [[nodiscard]] static auto
    make_direct_queued_role_binding_for_test(const KernelPeer &peer,
                                             std::shared_ptr<DirectQueuedRoleWitness> witness)
        -> DirectQueuedRoleBinding {
        const RouteId route_id{};
        const RequestId scope_id{};
        return DirectQueuedRoleBinding{DirectQueuedRoleBinding::ConstructionToken{},
                                       route_id,
                                       scope_id,
                                       peer.process(),
                                       peer.cgroup_identity(),
                                       std::move(witness)};
    }

    [[nodiscard]] static auto
    direct_queued_role_binding_matches_for_test(const DirectQueuedRoleBinding &binding,
                                                const RootSelectedDirectQueuedRole &role)
        -> Result<void> {
        return binding.matches_role(role);
    }

    static auto revoke_direct_queued_role_witness_for_test(DirectQueuedRoleWitness &witness)
        -> void {
        witness.revoke();
    }

    [[nodiscard]] static auto
    release_queue_writers_after_native_bind_for_test(OutputWriterPair writers,
                                                     const QueueTicket ticket) -> QueueTicket {
        const Scope scope{};
        const ProcessIdentity original_owner{};
        const InvocationDigest digest{};
        const ProcessIdentity delivered_to{};
        Broker::QueuedInteractiveCommand queued{
            .scope = scope,
            .original_owner = original_owner,
            .original_cgroup = CgroupIdentity{},
            .original_owner_pidfd = ReceivedFd{},
            .original_owner_peer = std::nullopt,
            .ticket = ticket,
            .invocation_digest = digest,
            .canonical_invocation = {},
            .mode = QueuedCommandMode::direct,
            .writers = std::move(writers),
            .deadline = std::chrono::steady_clock::time_point{},
            .delivered_to = delivered_to,
            .delivered_role = std::nullopt,
            .origin_proof_claimed = false,
            .direct_prepare_claimed = false,
            .origin_proof_guard = nullptr,
            .origin_notice = std::nullopt,
            .state = Broker::QueuedInteractiveCommand::State::prepared,
            .verified_result = std::nullopt,
        };
        Broker::release_queue_owned_writers_after_native_bind(queued);
        return queued.ticket;
    }

    [[nodiscard]] static auto
    direct_publisher_transition_for_test(const std::optional<ExecutionResult> &previous,
                                         const ExecutionResult &next) noexcept -> bool {
        return DirectQueuedOutcomePublisher::allows_projection(previous, next);
    }

    [[nodiscard]] static auto
    bounded_interactive_deadline(const std::chrono::steady_clock::time_point parent_deadline,
                                 const std::chrono::steady_clock::time_point now) noexcept
        -> std::chrono::steady_clock::time_point {
        return Broker::bounded_interactive_deadline(parent_deadline, now);
    }

    static auto install_route_lease(Broker &broker, RouteLease lease) -> void {
        const std::scoped_lock guard{broker.mutex_};
        broker.leases_.insert_or_assign(lease.route.id.value, std::move(lease));
    }

    [[nodiscard]] static auto
    onward_lease_key_for_test(Broker &broker, const RouteEnrollment &enrollment, const UserId uid,
                              const Scope &scope, const std::chrono::steady_clock::time_point now)
        -> Result<OnwardLeaseKey> {
        const std::scoped_lock guard{broker.mutex_};
        return broker.onward_lease_key_locked(enrollment, uid, scope, now);
    }

    static auto remove_route_lease(Broker &broker, const RouteId &route_id) -> void {
        const std::scoped_lock guard{broker.mutex_};
        broker.leases_.erase(route_id.value);
    }

    [[nodiscard]] static auto mutex_is_available(Broker &broker) -> bool {
        const std::unique_lock guard{broker.mutex_, std::try_to_lock};
        return guard.owns_lock();
    }

    static auto close_queued_parent(Broker &broker, KernelPeer &owner, const RouteId &route_id)
        -> Result<Response> {
        {
            const std::scoped_lock guard{broker.mutex_};
            const auto lease = broker.leases_.find(route_id.value);
            if (lease == broker.leases_.end()) {
                return std::unexpected{Error::denied};
            }
            std::optional<Scope> &scope = lease->second.scope;
            if (!scope.has_value()) {
                return std::unexpected{Error::denied};
            }
            Scope &active_scope = *scope;
            active_scope.state = ScopeState::closed;
        }
        return broker.close(owner, CloseRequest{.route_id = route_id});
    }

    static auto expire_route_lease(Broker &broker, const RouteId &route_id) -> void {
        const std::scoped_lock guard{broker.mutex_};
        const auto lease = broker.leases_.find(route_id.value);
        if (lease != broker.leases_.end()) {
            lease->second.deadline = std::chrono::steady_clock::now();
        }
    }

    static auto expire_active_scope(Broker &broker, const RouteId &route_id) -> void {
        const std::scoped_lock guard{broker.mutex_};
        const auto lease = broker.leases_.find(route_id.value);
        if (lease == broker.leases_.end()) {
            return;
        }
        std::optional<Scope> &scope = lease->second.scope;
        if (!scope.has_value()) {
            return;
        }
        scope->deadline = std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::steady_clock::now().time_since_epoch());
        for (auto &[unused, queued] : broker.queued_commands_) {
            (void)unused;
            if (queued.scope.request_id.value == scope->request_id.value &&
                queued.origin_proof_guard != nullptr) {
                queued.origin_proof_guard->revoke();
            }
        }
    }

    static auto close_scope_fixture_for_maintenance(Broker &broker, const RouteId &route_id)
        -> void {
        const std::scoped_lock guard{broker.mutex_};
        const auto lease = broker.leases_.find(route_id.value);
        if (lease == broker.leases_.end()) {
            return;
        }
        std::optional<Scope> &scope = lease->second.scope;
        if (scope.has_value()) {
            scope->state = ScopeState::closed;
        }
    }

    static auto mark_queued_command_prepared(Broker &broker, const RequestId &request_id) -> void {
        const std::scoped_lock guard{broker.mutex_};
        const auto queued = broker.queued_commands_.find(request_id.value);
        if (queued != broker.queued_commands_.end()) {
            queued->second.state = Broker::QueuedInteractiveCommand::State::prepared;
        }
    }

    static auto mark_queued_command_committed(Broker &broker, const RequestId &request_id) -> void {
        const std::scoped_lock guard{broker.mutex_};
        const auto queued = broker.queued_commands_.find(request_id.value);
        if (queued != broker.queued_commands_.end()) {
            queued->second.state = Broker::QueuedInteractiveCommand::State::committed;
        }
    }

    static auto mark_queued_command_terminal(Broker &broker, const RequestId &request_id) -> void {
        const std::scoped_lock guard{broker.mutex_};
        const auto queued = broker.queued_commands_.find(request_id.value);
        if (queued != broker.queued_commands_.end()) {
            queued->second.state = Broker::QueuedInteractiveCommand::State::terminal;
        }
    }

    static auto mark_queued_command_unknown(Broker &broker, const RequestId &request_id) -> void {
        const std::scoped_lock guard{broker.mutex_};
        const auto queued = broker.queued_commands_.find(request_id.value);
        if (queued != broker.queued_commands_.end()) {
            queued->second.state = Broker::QueuedInteractiveCommand::State::unknown;
        }
    }

    [[nodiscard]] static auto
    set_queued_verified_result_for_test(Broker &broker, const RequestId &request_id,
                                        const RouteId &route_id, const ExecutionResult &result)
        -> Result<void> {
        if (result.request_id.value != request_id.value) {
            return std::unexpected{Error::invalid_input};
        }
        const std::scoped_lock guard{broker.mutex_};
        const auto queued = broker.queued_commands_.find(request_id.value);
        if (queued == broker.queued_commands_.end() ||
            queued->second.scope.route_id.value != route_id.value) {
            return std::unexpected{Error::denied};
        }
        const ExecutionOutcome &outcome = result.outcome;
        if (std::holds_alternative<Committed>(outcome)) {
            queued->second.state = Broker::QueuedInteractiveCommand::State::committed;
        } else if (std::holds_alternative<Unknown>(outcome)) {
            queued->second.state = Broker::QueuedInteractiveCommand::State::unknown;
        } else if (std::holds_alternative<Finished>(outcome) ||
                   std::holds_alternative<NotStarted>(outcome)) {
            queued->second.state = Broker::QueuedInteractiveCommand::State::terminal;
        } else {
            return std::unexpected{Error::invalid_input};
        }
        queued->second.verified_result = result;
        return {};
    }

    static auto expire_queued_command(Broker &broker, const RequestId &request_id) -> void {
        const std::scoped_lock guard{broker.mutex_};
        const auto queued = broker.queued_commands_.find(request_id.value);
        if (queued != broker.queued_commands_.end()) {
            queued->second.deadline = std::chrono::steady_clock::now();
        }
    }

    static auto queued_owner_is_at_capacity(Broker &broker, const UserId owner) -> bool {
        const std::scoped_lock guard{broker.mutex_};
        return broker.queued_owner_is_at_capacity(owner);
    }

    static auto invalidate_queued_owner_pidfd(Broker &broker, const RequestId &request_id) -> void {
        const std::scoped_lock guard{broker.mutex_};
        const auto queued = broker.queued_commands_.find(request_id.value);
        if (queued != broker.queued_commands_.end()) {
            const int owner_pidfd = queued->second.original_owner_pidfd.release();
            if (owner_pidfd >= 0) {
                (void)::close(owner_pidfd);
            }
        }
    }

    [[nodiscard]] static auto
    queued_origin_guard_is_revoked(const QueuedOriginalOwnerDelegate &delegate) -> bool {
        return delegate.guard_ != nullptr && delegate.guard_->revoked_;
    }

    [[nodiscard]] static auto queued_origin_guard_is_attached(Broker &broker,
                                                              const RequestId &request_id) -> bool {
        const std::scoped_lock guard{broker.mutex_};
        const auto queued = broker.queued_commands_.find(request_id.value);
        return queued != broker.queued_commands_.end() &&
               queued->second.origin_proof_guard != nullptr &&
               queued->second.state == Broker::QueuedInteractiveCommand::State::prepared;
    }

    [[nodiscard]] static auto queued_command_is_absent(Broker &broker, const RequestId &request_id)
        -> bool {
        const std::scoped_lock guard{broker.mutex_};
        return !broker.queued_commands_.contains(request_id.value);
    }

    [[nodiscard]] static auto finalize_queued_origin_guard(QueuedOriginalOwnerDelegate &delegate,
                                                           const OriginPreflightNotice &notice)
        -> Result<void> {
        if (delegate.guard_ == nullptr) {
            return std::unexpected{Error::denied};
        }
        return delegate.guard_->finalize(notice);
    }

    [[nodiscard]] static auto
    queued_guard_classifications_are_current(const ScopeClassification &owner,
                                             const ScopeClassification &controller,
                                             const RouteId &route_id) noexcept -> bool {
        return QueuedOriginalOwnerGuard::classifications_are_current(owner, controller, route_id);
    }

    static auto
    install_queued_read_fixture(Broker &broker, RouteLease lease, const KernelPeer &controller,
                                const KernelPeer &original_owner, const RequestId &queued_request,
                                const QueueTicket &ticket, const InvocationDigest &digest,
                                Bytes canonical_invocation) -> Result<void> {
        if (!lease.scope.has_value()) {
            return std::unexpected{Error::invalid_input};
        }
        const int owner_pidfd = ::fcntl(original_owner.pidfd(), F_DUPFD_CLOEXEC, STDERR_FILENO + 1);
        if (owner_pidfd < 0) {
            return std::unexpected{Error::unavailable};
        }
        ReceivedFd retained_owner_pidfd{owner_pidfd};
        auto retained_owner_peer = original_owner.retain_without_descriptors();
        if (!retained_owner_peer.has_value()) {
            return std::unexpected{retained_owner_peer.error()};
        }
        const Scope scope = *lease.scope;
        auto witness = DirectQueuedRoleWitness::create();
        if (!witness.has_value()) {
            return std::unexpected{witness.error()};
        }
        DirectQueuedRoleBinding delivered_role{DirectQueuedRoleBinding::ConstructionToken{},
                                               scope.route_id,
                                               scope.request_id,
                                               controller.process(),
                                               controller.cgroup_identity(),
                                               std::move(*witness)};
        const std::scoped_lock guard{broker.mutex_};
        auto controller_entry = broker.interactive_controllers_.find(scope.request_id.value);
        bool controller_inserted{};
        if (controller_entry == broker.interactive_controllers_.end()) {
            const int controller_pidfd =
                ::fcntl(controller.pidfd(), F_DUPFD_CLOEXEC, STDERR_FILENO + 1);
            if (controller_pidfd < 0) {
                return std::unexpected{Error::unavailable};
            }
            const auto inserted = broker.interactive_controllers_.emplace(
                scope.request_id.value, Broker::InteractiveControllerBinding{
                                            .route_id = scope.route_id,
                                            .scope_id = scope.request_id,
                                            .peer = controller.process(),
                                            .peer_pidfd = ReceivedFd{controller_pidfd},
                                        });
            controller_entry = inserted.first;
            controller_inserted = inserted.second;
        }
        if (!controller_inserted &&
            (controller_entry->second.route_id.value != scope.route_id.value ||
             controller_entry->second.scope_id.value != scope.request_id.value ||
             controller_entry->second.peer.uid != controller.process().uid ||
             controller_entry->second.peer.pid != controller.process().pid ||
             controller_entry->second.peer.start_identity != controller.process().start_identity)) {
            return std::unexpected{Error::denied};
        }
        const auto [queued_entry, queued_inserted] = broker.queued_commands_.emplace(
            queued_request.value, Broker::QueuedInteractiveCommand{
                                      .scope = scope,
                                      .original_owner = original_owner.process(),
                                      .original_cgroup = original_owner.cgroup_identity(),
                                      .original_owner_pidfd = std::move(retained_owner_pidfd),
                                      .original_owner_peer = std::move(*retained_owner_peer),
                                      .ticket = ticket,
                                      .invocation_digest = digest,
                                      .canonical_invocation = std::move(canonical_invocation),
                                      .mode = QueuedCommandMode::direct,
                                      .writers = OutputWriterPair{ReceivedFd{}, ReceivedFd{}},
                                      .deadline = lease.deadline,
                                      .delivered_to = {.uid = 0U, .pid = 0, .start_identity = 0U},
                                      .delivered_role = std::move(delivered_role),
                                      .origin_proof_guard = nullptr,
                                      .origin_notice = std::nullopt,
                                      .state = Broker::QueuedInteractiveCommand::State::queued,
                                      .verified_result = std::nullopt,
                                  });
        (void)queued_entry;
        if (!queued_inserted) {
            if (controller_inserted) {
                broker.interactive_controllers_.erase(scope.request_id.value);
            }
            return std::unexpected{Error::denied};
        }
        broker.leases_.insert_or_assign(lease.route.id.value, std::move(lease));
        return {};
    }
};

} // namespace omarchy::privilege

using InternalPrepare = privilege::Result<privilege::OwnedJob> (privilege::Broker::*)(
    privilege::KernelPeer &, const privilege::PrepareRequest &,
    const privilege::AuthorityInstance &, std::span<const privilege::BrokerLauncherBinding>);
static_assert(std::is_same_v<decltype(&privilege::Broker::prepare_internal), InternalPrepare>);

using ActivateOriginRoute = privilege::Result<privilege::OriginPreflightLease> (
    privilege::Broker::*)(privilege::KernelPeer &, const privilege::RouteId &);
static_assert(std::is_same_v<decltype(&privilege::Broker::activate_origin_route_internal),
                             ActivateOriginRoute>);

using CloseOriginRoute = privilege::Result<void> (privilege::Broker::*)(
    const privilege::RouteId &, std::span<const privilege::BrokerLauncherBinding>);
static_assert(
    std::is_same_v<decltype(&privilege::Broker::close_origin_route_internal), CloseOriginRoute>);

using SignTargetChallengeV2 = privilege::Result<privilege::SignedChallengeV2> (*)(
    const privilege::RootPolicy &, const privilege::TargetChallengeV2SigningRequest &);
static_assert(
    std::is_same_v<decltype(&privilege::sign_target_challenge_v2), SignTargetChallengeV2>);

using PrepareAndSignOnward = privilege::Result<privilege::PreparedOnwardChallenge> (
    privilege::Broker::*)(privilege::KernelPeer &, const privilege::OnwardPrepareAndSignRequest &,
                          const privilege::AuthorityInstance &,
                          std::span<const privilege::BrokerLauncherBinding>,
                          const privilege::VerifiedRuntimeEligibility *,
                          privilege::OnwardPrecommitBinder &);
static_assert(std::is_same_v<decltype(static_cast<PrepareAndSignOnward>(
                                 &privilege::Broker::prepare_and_sign_onward_internal)),
                             PrepareAndSignOnward>);
static_assert(!std::is_default_constructible_v<privilege::RootValidatedRelayCapability>);
static_assert(!std::is_copy_constructible_v<privilege::RootValidatedRelayCapability>);

namespace {
class QueuedOriginProofSigner final : public privilege::OriginProofSigner {
  public:
    explicit QueuedOriginProofSigner(const bool fail_sign = false,
                                     std::function<void()> before_sign = {}) noexcept
        : fail_sign_{fail_sign}, before_sign_{std::move(before_sign)} {}

    [[nodiscard]] auto sign_origin(const privilege::PolicyGeneration policy_generation,
                                   const privilege::OriginAttestation &attestation) const
        -> privilege::Result<privilege::Bytes> override {
        ++sign_calls_;
        if (before_sign_) {
            before_sign_();
        }
        if (fail_sign_ || policy_generation != 1U || !attestation.signature.empty()) {
            return std::unexpected{privilege::Error::denied};
        }
        return signature();
    }

    [[nodiscard]] auto verify_origin(const privilege::PolicyGeneration policy_generation,
                                     const privilege::MachineIdentity &,
                                     const privilege::ByteView record,
                                     const privilege::ByteView provided) const
        -> privilege::Result<void> override {
        ++verify_calls_;
        if (policy_generation != 1U || record.empty() ||
            !std::ranges::equal(provided, signature())) {
            return std::unexpected{privilege::Error::denied};
        }
        return {};
    }

    [[nodiscard]] static auto signature() -> privilege::Bytes {
        return {std::byte{'q'}, std::byte{'p'}, std::byte{'o'}};
    }
    [[nodiscard]] auto sign_calls() const noexcept -> unsigned int { return sign_calls_; }

  private:
    bool fail_sign_{};
    std::function<void()> before_sign_;
    mutable unsigned int sign_calls_{};
    mutable unsigned int verify_calls_{};
};

class QueuedOriginProofPolicySource final : public privilege::OriginProofPolicySource {
  public:
    explicit QueuedOriginProofPolicySource(privilege::RootPolicy policy) noexcept
        : policy_{std::move(policy)} {}

    [[nodiscard]] auto load_current() const -> privilege::Result<privilege::RootPolicy> override {
        return policy_;
    }

  private:
    privilege::RootPolicy policy_;
};

[[nodiscard]] auto fail_child_pidfd_acquisition() -> bool & {
    static bool enabled{};
    return enabled;
}

extern "C" long real_syscall(long number, ...) asm("__real_syscall");
extern "C" long wrapped_syscall(long number, ...) asm("__wrap_syscall");
extern "C" long wrapped_syscall(long number, ...) {
    va_list arguments;
    va_start(arguments, number);
    const bool fail_pidfd = fail_child_pidfd_acquisition();
    if (number == SYS_pidfd_open) {
        const int pid = va_arg(arguments, int);
        const unsigned int flags = va_arg(arguments, unsigned int);
        va_end(arguments);
        if (fail_pidfd && pid != ::getpid()) {
            errno = EMFILE;
            return -1;
        }
        return real_syscall(number, pid, flags);
    }
    if (number == SYS_clone3) {
        const void *const settings = va_arg(arguments, void *);
        const std::size_t size = va_arg(arguments, std::size_t);
        va_end(arguments);
        if (fail_pidfd) {
            errno = EMFILE;
            return -1;
        }
        return real_syscall(number, settings, size);
    }
    if (number == SYS_pidfd_send_signal) {
        const int descriptor = va_arg(arguments, int);
        const int signal = va_arg(arguments, int);
        const void *const info = va_arg(arguments, void *);
        const unsigned int flags = va_arg(arguments, unsigned int);
        va_end(arguments);
        return real_syscall(number, descriptor, signal, info, flags);
    }
    if (number == SYS_close_range) {
        const unsigned int first = va_arg(arguments, unsigned int);
        const unsigned int last = va_arg(arguments, unsigned int);
        const unsigned int flags = va_arg(arguments, unsigned int);
        va_end(arguments);
        return real_syscall(number, first, last, flags);
    }
    va_end(arguments);
    std::abort();
}

[[nodiscard]] auto bytes(const char *text) -> privilege::Bytes {
    privilege::Bytes result;
    while (*text != '\0') {
        result.push_back(static_cast<std::byte>(*text));
        ++text;
    }
    return result;
}

[[nodiscard]] auto route_id(const std::byte value) -> privilege::RouteId {
    privilege::RouteId result;
    result.value.front() = value;
    return result;
}

[[nodiscard]] auto synthetic_hardware_public_key(const unsigned char first) -> privilege::Bytes {
    privilege::Bytes result;
    const auto append = [&result](const privilege::ByteView field) {
        const auto length = static_cast<std::uint32_t>(field.size());
        result.push_back(static_cast<std::byte>(length >> 24U));
        result.push_back(static_cast<std::byte>(length >> 16U));
        result.push_back(static_cast<std::byte>(length >> 8U));
        result.push_back(static_cast<std::byte>(length));
        result.insert(result.end(), field.begin(), field.end());
    };
    append(bytes("sk-ssh-ed25519@openssh.com"));
    privilege::Bytes key_bytes;
    for (unsigned char offset{}; offset < 32U; ++offset) {
        key_bytes.push_back(static_cast<std::byte>(first + offset));
    }
    append(key_bytes);
    append(bytes("ssh:ntw"));
    return result;
}

[[nodiscard]] auto key(const char *value) -> privilege::HardwareKeyFingerprint {
    if (const std::string_view label{value}; label == "SHA256:fixture-0406") {
        const auto blob = synthetic_hardware_public_key(1U);
        return privilege::fingerprint_public_key_blob(blob).value_or(
            privilege::HardwareKeyFingerprint{});
    }
    if (const std::string_view label{value}; label == "SHA256:fixture-0407") {
        const auto blob = synthetic_hardware_public_key(33U);
        return privilege::fingerprint_public_key_blob(blob).value_or(
            privilege::HardwareKeyFingerprint{});
    }
    if (const std::string_view label{value}; label == "SHA256:fixture-0408") {
        const auto blob = synthetic_hardware_public_key(65U);
        return privilege::fingerprint_public_key_blob(blob).value_or(
            privilege::HardwareKeyFingerprint{});
    }
    return {.value = bytes(value)};
}

[[nodiscard]] auto identity(const char *value) -> privilege::MachineIdentity {
    return {.pinned_key = bytes(value)};
}

[[nodiscard]] auto broker_identity(const std::uint8_t first_byte = 1U)
    -> privilege::MachineIdentity {
    privilege::MachineIdentity result;
    constexpr std::array<unsigned char, 19> header{
        0U, 0U, 0U, 11U, 's', 's', 'h', '-', 'e', 'd', '2', '5', '5', '1', '9', 0U, 0U, 0U, 32U,
    };
    result.pinned_key.reserve(header.size() + 32U);
    for (const unsigned char byte : header) {
        result.pinned_key.push_back(static_cast<std::byte>(byte));
    }
    for (std::uint8_t offset{}; offset < 32U; ++offset) {
        result.pinned_key.push_back(static_cast<std::byte>(first_byte + offset));
    }
    return result;
}

[[nodiscard]] auto enrollment(const std::byte identifier) -> privilege::RouteEnrollment {
    const auto selected_key = key("SHA256:fixture-0406");
    return {
        .route =
            {
                .id = route_id(identifier),
                .profile = {.value = bytes("profile-v1")},
                .requester = identity("requester-host"),
                .target = identity("target-host"),
                .seat = identity("seat-host"),
                .selected_key = selected_key,
                .policy_generation = 1U,
                .remaining_lifetime = std::chrono::seconds{600},
            },
        .requester_broker = broker_identity(1U),
        .target_broker = broker_identity(33U),
        .seat_broker = broker_identity(65U),
        .allowed_keys = {selected_key, key("SHA256:fixture-0407"), key("SHA256:fixture-0408")},
        .caller_uids = {1'000U},
        .administrator_uids = {1'000U},
    };
}

[[nodiscard]] auto configuration() -> privilege::RootPolicyConfiguration {
    privilege::RootPolicyConfiguration result;
    result.boot_identity = {.value = bytes("boot-identity")};
    result.profile = {.value = bytes("profile-v1")};
    result.policy_generation = 1U;
    result.routes = {
        enrollment(std::byte{0x01}),
        enrollment(std::byte{0x02}),
        enrollment(std::byte{0x03}),
        enrollment(std::byte{0x04}),
    };
    result.displayed_keys = {
        {
            .label = bytes("0406"),
            .fingerprint = key("SHA256:fixture-0406"),
            .public_key = synthetic_hardware_public_key(1U),
        },
        {
            .label = bytes("0407"),
            .fingerprint = key("SHA256:fixture-0407"),
            .public_key = synthetic_hardware_public_key(33U),
        },
        {
            .label = bytes("0408"),
            .fingerprint = key("SHA256:fixture-0408"),
            .public_key = synthetic_hardware_public_key(65U),
        },
    };
    return result;
}

[[nodiscard]] auto v2_configuration() -> privilege::RootPolicyConfiguration {
    auto result = configuration();
    result.boot_identity.value.reserve(32U);
    result.boot_identity.value.clear();
    for (unsigned char value{}; value < 32U; ++value) {
        result.boot_identity.value.push_back(static_cast<std::byte>(value));
    }
    return result;
}

[[nodiscard]] auto check(bool condition, std::string_view name) -> bool;

[[nodiscard]] auto root_policy_semantics_reject_same_generation_changes() -> bool {
    const auto baseline_configuration = configuration();
    const auto baseline = privilege::RootPolicy::create(baseline_configuration);
    const auto differs_from_baseline = [&baseline](privilege::RootPolicyConfiguration changed) {
        const auto policy = privilege::RootPolicy::create(std::move(changed));
        return baseline.has_value() && policy.has_value() &&
               !privilege::root_policies_equal(*baseline, *policy);
    };

    auto changed_limits = configuration();
    --changed_limits.limits.maximum_active_routes_per_uid;
    auto changed_route = configuration();
    changed_route.routes.front().route.remaining_lifetime -= std::chrono::seconds{1};
    auto changed_caller = configuration();
    changed_caller.routes.front().caller_uids.push_back(1000U);
    auto changed_administrator = configuration();
    changed_administrator.routes.front().administrator_uids.push_back(1001U);
    auto changed_displayed = configuration();
    std::swap(changed_displayed.displayed_keys.front(), changed_displayed.displayed_keys.back());
    auto changed_allowed_key = configuration();
    std::swap(changed_allowed_key.routes.front().allowed_keys.front(),
              changed_allowed_key.routes.front().allowed_keys.back());
    auto changed_pin = configuration();
    changed_pin.routes.front().requester_broker = broker_identity(2U);
    auto changed_profile = configuration();
    changed_profile.profile.value = bytes("profile-v2");
    for (privilege::RouteEnrollment &route : changed_profile.routes) {
        route.route.profile = changed_profile.profile;
    }
    auto changed_boot = configuration();
    changed_boot.boot_identity.value.push_back(std::byte{0x01});

    return check(differs_from_baseline(std::move(changed_limits)),
                 "policy limits remain part of the authority binding") &&
           check(differs_from_baseline(std::move(changed_route)),
                 "policy route lifetime remains part of the authority binding") &&
           check(differs_from_baseline(std::move(changed_caller)),
                 "policy caller UIDs remain part of the authority binding") &&
           check(differs_from_baseline(std::move(changed_administrator)),
                 "policy administrator UIDs remain part of the authority "
                 "binding") &&
           check(differs_from_baseline(std::move(changed_displayed)),
                 "displayed key enrollment remains part of the authority "
                 "binding") &&
           check(differs_from_baseline(std::move(changed_allowed_key)),
                 "allowed keys remain part of the authority binding") &&
           check(differs_from_baseline(std::move(changed_pin)),
                 "broker pins remain part of the authority binding") &&
           check(differs_from_baseline(std::move(changed_profile)),
                 "profile remains part of the authority binding") &&
           check(differs_from_baseline(std::move(changed_boot)),
                 "boot identity remains part of the authority binding");
}

[[nodiscard]] auto queued_original_owner_guard_classification_pairs() -> bool {
    const privilege::RouteId enrolled_route = route_id(std::byte{0x01});
    const privilege::ScopeClassification remote_owner{
        .disposition = privilege::ScopeDisposition::remote,
        .route_id = enrolled_route,
    };
    const privilege::ScopeClassification local_controller{
        .disposition = privilege::ScopeDisposition::local,
        .route_id = std::nullopt,
    };
    const privilege::ScopeClassification remote_controller{
        .disposition = privilege::ScopeDisposition::remote,
        .route_id = enrolled_route,
    };
    const privilege::ScopeClassification scoped_local_controller{
        .disposition = privilege::ScopeDisposition::local,
        .route_id = enrolled_route,
    };
    const privilege::ScopeClassification refused_controller{
        .disposition = privilege::ScopeDisposition::refuse,
        .route_id = std::nullopt,
    };
    return check(privilege::BrokerTestAccess::queued_guard_classifications_are_current(
                     remote_owner, local_controller, enrolled_route),
                 "queued POR accepts the local PIRO controller and remote "
                 "original owner") &&
           check(!privilege::BrokerTestAccess::queued_guard_classifications_are_current(
                     remote_owner, remote_controller, enrolled_route),
                 "queued POR refuses a controller moved into the remote scope") &&
           check(!privilege::BrokerTestAccess::queued_guard_classifications_are_current(
                     remote_owner, scoped_local_controller, enrolled_route),
                 "queued POR refuses a scoped controller classification") &&
           check(!privilege::BrokerTestAccess::queued_guard_classifications_are_current(
                     remote_owner, refused_controller, enrolled_route),
                 "queued POR refuses a copied or replaced controller identity");
}

[[nodiscard]] auto challenge_for(const privilege::RouteEnrollment &enrollment)
    -> privilege::Challenge {
    privilege::Challenge challenge{
        .protocol_version = 1U,
        .purpose = privilege::SignedPurpose::challenge,
        .request_id = {.value = {std::byte{1}}},
        .nonce = {.value = {std::byte{2}}},
        .broker_boot_identity = {.value = bytes("boot-identity")},
        .policy_generation = 1U,
        .route_id = enrollment.route.id,
        .approval_deadline = std::chrono::seconds{120},
        .requester = enrollment.route.requester,
        .target = enrollment.route.target,
        .seat = enrollment.route.seat,
        .caller = {.uid = 1'000U, .pid = 42, .start_identity = 1U},
        .execution_uid = 0U,
        .selected_key = enrollment.route.selected_key,
        .administrator_policy = {.digest = bytes("administrator-policy")},
        .invocation =
            {
                .argv = {bytes("/usr/bin/id"), bytes("-u")},
                .executable =
                    {
                        .path = bytes("/usr/bin/id"),
                        .file_identity = bytes("device:inode:mode"),
                    },
                .working_directory = bytes("/"),
                .environment_policy = {.digest = bytes("stock-pkexec-v1")},
                .stdin_policy = privilege::StdinPolicy::closed,
                .output_recipient =
                    {
                        .machine = enrollment.route.requester,
                        .uid = 1'000U,
                    },
            },
    };
    for (std::size_t index{}; index < challenge.request_id.value.size(); ++index) {
        challenge.request_id.value[index] = static_cast<std::byte>(index + 1U);
    }
    for (std::size_t index{}; index < challenge.nonce.value.size(); ++index) {
        challenge.nonce.value[index] = static_cast<std::byte>(index + 2U);
    }
    return challenge;
}

[[nodiscard]] auto check(const bool condition, const std::string_view name) -> bool {
    if (!condition) {
        std::cerr << "failed: " << name << '\n';
    }
    return condition;
}

[[nodiscard]] auto projection_result(const std::byte request,
                                     const privilege::ExecutionOutcome outcome)
    -> privilege::ExecutionResult {
    privilege::RequestId id{};
    id.value.front() = request;
    return {.request_id = id, .outcome = outcome};
}

[[nodiscard]] auto direct_publisher_rejects_conflicting_native_results() -> bool {
    const auto committed = projection_result(std::byte{0x41}, privilege::Committed{});
    const auto exited =
        projection_result(std::byte{0x41}, privilege::Finished{privilege::Exited{.status = 17}});
    const auto different_exit =
        projection_result(std::byte{0x41}, privilege::Finished{privilege::Exited{.status = 18}});
    const auto wrong_request =
        projection_result(std::byte{0x42}, privilege::Finished{privilege::Exited{.status = 17}});
    const auto not_started = projection_result(std::byte{0x41}, privilege::NotStarted{});
    const auto unknown = projection_result(std::byte{0x41}, privilege::Unknown{});
    return check(
        privilege::BrokerTestAccess::direct_publisher_transition_for_test(std::nullopt,
                                                                          committed) &&
            privilege::BrokerTestAccess::direct_publisher_transition_for_test(committed, exited) &&
            privilege::BrokerTestAccess::direct_publisher_transition_for_test(exited, exited) &&
            privilege::BrokerTestAccess::direct_publisher_transition_for_test(committed, unknown) &&
            !privilege::BrokerTestAccess::direct_publisher_transition_for_test(exited,
                                                                               different_exit) &&
            !privilege::BrokerTestAccess::direct_publisher_transition_for_test(exited,
                                                                               wrong_request) &&
            !privilege::BrokerTestAccess::direct_publisher_transition_for_test(committed,
                                                                               not_started),
        "direct publisher accepts only monotonic matching native results");
}

[[nodiscard]] auto pre_sign_settlement_never_relabels_a_committed_job() -> bool {
    const auto committed = projection_result(std::byte{0x52}, privilege::Committed{});
    const auto not_started = projection_result(std::byte{0x52}, privilege::NotStarted{});
    const auto unknown = projection_result(std::byte{0x52}, privilege::Unknown{});
    return check(
        !privilege::BrokerTestAccess::direct_publisher_transition_for_test(committed,
                                                                           not_started) &&
            privilege::BrokerTestAccess::direct_publisher_transition_for_test(committed, unknown),
        "pre-sign settlement keeps a possible native commit monotonic");
}

[[nodiscard]] auto direct_native_association_precedes_signed_supplement() -> bool {
    return check(
        privilege::BrokerTestAccess::has_direct_native_association_factory<privilege::Broker>(),
        "RED: direct native association factory accepts earlier authority and "
        "exact job without "
        "a signed supplement");
}

[[nodiscard]] auto direct_capability_requires_prebound_protection() -> bool {
    return check(
        privilege::BrokerTestAccess::has_prebound_direct_capability_factory<privilege::Broker>(),
        "RED: late direct capability adopts the exact prebound protection");
}

[[nodiscard]] auto hex_nibble(const char value) -> std::optional<unsigned int> {
    if (value >= '0' && value <= '9') {
        return static_cast<unsigned int>(value - '0');
    }
    if (value >= 'a' && value <= 'f') {
        return static_cast<unsigned int>(value - 'a' + 10);
    }
    if (value >= 'A' && value <= 'F') {
        return static_cast<unsigned int>(value - 'A' + 10);
    }
    return std::nullopt;
}

[[nodiscard]] auto decode_hex(const std::string_view value) -> std::optional<privilege::Bytes> {
    if (value.empty() || value.size() % 2U != 0U) {
        return std::nullopt;
    }
    privilege::Bytes result;
    result.reserve(value.size() / 2U);
    for (std::size_t index{}; index < value.size(); index += 2U) {
        const auto high = hex_nibble(value[index]);
        const auto low = hex_nibble(value[index + 1U]);
        if (!high.has_value() || !low.has_value()) {
            return std::nullopt;
        }
        const auto byte = static_cast<unsigned char>((*high << 4U) | *low);
        result.push_back(static_cast<std::byte>(byte));
    }
    return result;
}

[[nodiscard]] auto protocol_origin_golden_vector() -> std::optional<privilege::Bytes> {
    const std::filesystem::path test_source{__FILE__};
    const auto repository =
        test_source.parent_path().parent_path().parent_path().parent_path().lexically_normal();
    std::ifstream input{repository / "privilege/protocol-v1.json"};
    if (!input) {
        return std::nullopt;
    }
    const std::string document{std::istreambuf_iterator<char>{input},
                               std::istreambuf_iterator<char>{}};
    constexpr std::string_view origin_marker{"\"origin_record\""};
    constexpr std::string_view vector_marker{R"("golden_vector_hex": ")"};
    const auto origin = document.find(origin_marker);
    const auto origin_end = document.find('}', origin);
    const auto vector = document.find(vector_marker, origin);
    if (origin == std::string::npos || origin_end == std::string::npos ||
        vector == std::string::npos || vector > origin_end) {
        return std::nullopt;
    }
    const auto vector_begin = vector + vector_marker.size();
    const auto vector_end = document.find('"', vector_begin);
    if (vector_end == std::string::npos || vector_end > origin_end) {
        return std::nullopt;
    }
    return decode_hex(std::string_view{document}.substr(vector_begin, vector_end - vector_begin));
}

[[nodiscard]] auto policy_accepts_enrolled_routes() -> bool {
    auto policy = privilege::RootPolicy::create(configuration());
    if (!policy.has_value()) {
        return check(false, "valid root policy accepted");
    }
    const auto *first = policy->find_route(route_id(std::byte{0x01}));
    const auto *missing = policy->find_route(route_id(std::byte{0x0F}));
    const auto key_0406 = policy->resolve_displayed_key(bytes("0406"));
    const auto key_0407 = policy->resolve_displayed_key(bytes("0407"));
    const auto key_0408 = policy->resolve_displayed_key(bytes("0408"));
    const auto unknown_key = policy->resolve_displayed_key(bytes("0409"));
    const auto label_0406 = policy->label_for_displayed_key(key("SHA256:fixture-0406"));
    const auto label_0407 = policy->label_for_displayed_key(key("SHA256:fixture-0407"));
    const auto label_0408 = policy->label_for_displayed_key(key("SHA256:fixture-0408"));
    const auto unknown_label = policy->label_for_displayed_key(key("SHA256:untrusted"));
    const auto public_0406 = policy->public_key_for_selected(key("SHA256:fixture-0406"));
    const auto public_0407 = policy->public_key_for_selected(key("SHA256:fixture-0407"));
    const auto public_0408 = policy->public_key_for_selected(key("SHA256:fixture-0408"));
    const auto unknown_public = policy->public_key_for_selected(key("SHA256:untrusted"));
    return check(first != nullptr, "route lookup") &&
           check(missing == nullptr, "unknown route refused") &&
           check(privilege::route_enrollment_allows(*first, 1'000U, key("SHA256:fixture-0406")),
                 "enrolled 0406 admitted") &&
           check(privilege::route_enrollment_allows(*first, 1'000U, key("SHA256:fixture-0407")),
                 "enrolled 0407 admitted") &&
           check(privilege::route_enrollment_allows(*first, 1'000U, key("SHA256:fixture-0408")),
                 "enrolled 0408 admitted") &&
           check(!privilege::route_enrollment_allows(*first, 1'001U, key("SHA256:fixture-0406")),
                 "caller UID cannot be supplied") &&
           check(!privilege::route_enrollment_allows(*first, 1'000U, key("SHA256:untrusted")),
                 "key cannot be substituted") &&
           check(key_0406.has_value() && key_0406->value == key("SHA256:fixture-0406").value,
                 "root policy resolves 0406") &&
           check(key_0407.has_value() && key_0407->value == key("SHA256:fixture-0407").value,
                 "root policy resolves 0407") &&
           check(key_0408.has_value() && key_0408->value == key("SHA256:fixture-0408").value,
                 "root policy resolves 0408") &&
           check(!unknown_key.has_value(), "unknown displayed key is refused") &&
           check(label_0406.has_value() && *label_0406 == bytes("0406"),
                 "root policy reverses 0406") &&
           check(label_0407.has_value() && *label_0407 == bytes("0407"),
                 "root policy reverses 0407") &&
           check(label_0408.has_value() && *label_0408 == bytes("0408"),
                 "root policy reverses 0408") &&
           check(!unknown_label.has_value(), "unknown fingerprint has no display label") &&
           check(public_0406.has_value() && *public_0406 == synthetic_hardware_public_key(1U),
                 "0406 resolves to its root-enrolled public wire blob") &&
           check(public_0407.has_value() && *public_0407 == synthetic_hardware_public_key(33U),
                 "0407 resolves to its root-enrolled public wire blob") &&
           check(public_0408.has_value() && *public_0408 == synthetic_hardware_public_key(65U),
                 "0408 resolves to its root-enrolled public wire blob") &&
           check(!unknown_public.has_value(), "unrecognized key has no public wire blob");
}

[[nodiscard]] auto policy_refuses_invalid_enrollment() -> bool {
    auto duplicate = configuration();
    duplicate.routes[1].route.id = duplicate.routes[0].route.id;
    auto excess_route_lifetime = configuration();
    excess_route_lifetime.routes[0].route.remaining_lifetime = std::chrono::hours{25};
    auto missing_key = configuration();
    missing_key.routes[0].allowed_keys.clear();
    auto mismatched_profile = configuration();
    mismatched_profile.routes[0].route.profile.value = bytes("another-profile");
    auto excessive_pending = configuration();
    excessive_pending.limits.maximum_pending_jobs_per_uid =
        privilege::Limits::maximum_pending_jobs_per_uid + 1U;
    auto unsupported_route_caller = configuration();
    unsupported_route_caller.routes[0].caller_uids = {1'000U, 1'001U};
    auto duplicate_display_label = configuration();
    duplicate_display_label.displayed_keys[1].label = bytes("0406");
    auto duplicate_display_fingerprint = configuration();
    duplicate_display_fingerprint.displayed_keys[1].fingerprint = key("SHA256:fixture-0406");
    auto unsupported_display_label = configuration();
    unsupported_display_label.displayed_keys[0].label = bytes("0409 ");
    auto route_mismatched_display_key = configuration();
    route_mismatched_display_key.displayed_keys[0].fingerprint = key("SHA256:untrusted");
    auto route_missing_displayed_key = configuration();
    route_missing_displayed_key.routes[0].allowed_keys = {key("SHA256:fixture-0406")};
    auto mismatched_public_key = configuration();
    mismatched_public_key.displayed_keys[0].public_key = synthetic_hardware_public_key(33U);
    return check(!privilege::RootPolicy::create(std::move(duplicate)).has_value(),
                 "duplicate route IDs refused") &&
           check(!privilege::RootPolicy::create(std::move(excess_route_lifetime)).has_value(),
                 "route lifetime cap enforced") &&
           check(!privilege::RootPolicy::create(std::move(missing_key)).has_value(),
                 "route without enrolled keys refused") &&
           check(!privilege::RootPolicy::create(std::move(mismatched_profile)).has_value(),
                 "route profile replacement refused") &&
           check(!privilege::RootPolicy::create(std::move(excessive_pending)).has_value(),
                 "pending cap enforced") &&
           check(!privilege::RootPolicy::create(std::move(unsupported_route_caller)).has_value(),
                 "version one route policy rejects non-ntw caller") &&
           check(!privilege::RootPolicy::create(std::move(duplicate_display_label)).has_value(),
                 "duplicate displayed key label refused") &&
           check(
               !privilege::RootPolicy::create(std::move(duplicate_display_fingerprint)).has_value(),
               "one fingerprint cannot name two displayed keys") &&
           check(!privilege::RootPolicy::create(std::move(unsupported_display_label)).has_value(),
                 "unrecognized displayed key label refused") &&
           check(
               !privilege::RootPolicy::create(std::move(route_mismatched_display_key)).has_value(),
               "displayed key must be enrolled for a route") &&
           check(!privilege::RootPolicy::create(std::move(route_missing_displayed_key)).has_value(),
                 "every route must admit both displayed keys") &&
           check(!privilege::RootPolicy::create(std::move(mismatched_public_key)).has_value(),
                 "mismatched hardware public key refused");
}

[[nodiscard]] auto request_operation_is_closed() -> bool {
    const privilege::Request matching{
        .operation = privilege::BrokerOperation::open,
        .payload =
            privilege::OpenRequest{
                .route_id = route_id(std::byte{0x01}),
                .requested_lifetime = std::chrono::seconds{600},
                .selected_key = key("SHA256:fixture-0406"),
            },
    };
    const privilege::Request mismatched{
        .operation = privilege::BrokerOperation::approve,
        .payload =
            privilege::OpenRequest{
                .route_id = route_id(std::byte{0x01}),
                .requested_lifetime = std::chrono::seconds{600},
                .selected_key = key("SHA256:fixture-0406"),
            },
    };
    return check(privilege::request_payload_matches_operation(matching),
                 "matching typed operation accepted") &&
           check(!privilege::request_payload_matches_operation(mismatched),
                 "arbitrary operation/payload pairing refused");
}

[[nodiscard]] auto policy_text() -> privilege::Bytes {
    return bytes(
        R"json({"version":1,"boot_identity":"boot","profile":"profile-v1","policy_generation":1,"limits":{"maximum_route_seconds":600,"maximum_approval_seconds":120,"maximum_pending_jobs_per_uid":16,"maximum_active_routes_per_uid":8},"routes":[{"id":"01000000000000000000000000000000","requester":"requester-host","target":"target-host","seat":"seat-host","requester_broker":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g","target_broker":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g","seat_broker":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g","selected_key":"SHA256:NSsP0D2efcQ6gimZM7mZa71eiN8u76JkBjZZLFRZtm0","allowed_keys":["SHA256:NSsP0D2efcQ6gimZM7mZa71eiN8u76JkBjZZLFRZtm0","SHA256:GBmoDzK3NO7B87jSZsG6+XwJCo9E3SsrNkl6vsQ95WY"],"caller_uids":[1000],"administrator_uids":[1000],"route_seconds":600}],"displayed_keys":[{"label":"0406","fingerprint":"SHA256:NSsP0D2efcQ6gimZM7mZa71eiN8u76JkBjZZLFRZtm0","public_key":"sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gAAAAB3NzaDpudHc="},{"label":"0407","fingerprint":"SHA256:GBmoDzK3NO7B87jSZsG6+XwJCo9E3SsrNkl6vsQ95WY","public_key":"sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj9AAAAAB3NzaDpudHc="}]})json");
}

[[nodiscard]] auto binary_identity_policy_text() -> privilege::Bytes {
    const auto source = policy_text();
    std::string document;
    document.reserve(source.size() + 200U);
    for (const std::byte value : source) {
        document.push_back(static_cast<char>(std::to_integer<unsigned char>(value)));
    }
    const auto replace_field = [&document](const std::string_view old_value,
                                           const std::string &new_value) {
        const auto position = document.find(old_value);
        if (position != std::string::npos) {
            document.replace(position, old_value.size(), new_value);
        }
    };
    replace_field(R"("boot_identity":"boot")",
                  R"("boot_identity":")" + std::string(64U, '1') + '"');
    replace_field(R"("profile":"profile-v1")", R"("profile":")" + std::string(128U, '2') + '"');
    privilege::Bytes result;
    result.reserve(document.size());
    for (const char character : document) {
        result.push_back(static_cast<std::byte>(character));
    }
    return result;
}

[[nodiscard]] auto binary_identity_policy_string() -> std::string {
    const auto policy_bytes = binary_identity_policy_text();
    std::string result;
    result.reserve(policy_bytes.size());
    for (const std::byte value : policy_bytes) {
        result.push_back(static_cast<char>(std::to_integer<unsigned char>(value)));
    }
    return result;
}

[[nodiscard]] auto binary_policy_ids_require_canonical_hex() -> bool {
    const auto canonical = binary_identity_policy_text();
    const auto parsed = privilege::parse_root_policy_document(canonical);
    auto uppercase = canonical;
    const auto first_hex = std::ranges::search(uppercase, bytes("11111111"));
    if (first_hex.begin() != uppercase.end()) {
        *first_hex.begin() = std::byte{'A'};
    }
    auto truncated = canonical;
    const auto truncated_hex = std::ranges::search(truncated, bytes("11111111"));
    if (truncated_hex.begin() != truncated.end()) {
        truncated.erase(truncated_hex.begin());
    }
    return check(parsed.has_value() && parsed->boot_identity().value.size() == 32U &&
                     parsed->profile().value.size() == 64U &&
                     parsed->boot_identity().value.front() == std::byte{0x11} &&
                     parsed->profile().value.front() == std::byte{0x22},
                 "binary authority IDs parse canonical lowercase hex") &&
           check(!privilege::parse_root_policy_document(uppercase).has_value(),
                 "uppercase authority ID rejected") &&
           check(!privilege::parse_root_policy_document(truncated).has_value(),
                 "short authority ID rejected") &&
           check(!privilege::parse_root_policy_document(policy_text()).has_value(),
                 "legacy text authority ID rejected");
}

[[nodiscard]] auto write_text_file(const std::filesystem::path &path,
                                   const std::string_view contents) -> bool {
    std::ofstream output{path};
    output << contents;
    return output.good();
}

[[nodiscard]] auto write_namespace_mapping(const char *const path, const unsigned long identifier)
    -> bool {
    return write_text_file(path, "0 " + std::to_string(identifier) + " 1\n");
}

[[nodiscard]] auto enter_isolated_root(const std::filesystem::path &root) -> bool {
    const unsigned long uid = ::getuid();
    const unsigned long gid = ::getgid();
    if (::unshare(CLONE_NEWUSER) != 0 || !write_text_file("/proc/self/setgroups", "deny\n") ||
        !write_namespace_mapping("/proc/self/uid_map", uid) ||
        !write_namespace_mapping("/proc/self/gid_map", gid) || ::unshare(CLONE_NEWNS) != 0 ||
        ::mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr) != 0 ||
        ::mount("tmpfs", root.c_str(), "tmpfs", MS_NOSUID | MS_NODEV, "mode=0755") != 0) {
        return false;
    }
    const std::filesystem::path bin = root / "bin";
    const std::filesystem::path dev = root / "dev";
    const std::filesystem::path null_device = dev / "null";
    const std::filesystem::path lib64 = root / "lib64";
    const std::filesystem::path usr = root / "usr";
    const std::filesystem::path usr_lib = usr / "lib";
    const std::filesystem::path helper_directory = usr / "libexec/omarchy-privilege";
    std::error_code error;
    std::filesystem::create_directories(helper_directory, error);
    std::filesystem::create_directory(dev, error);
    const bool setup_failed =
        error || !std::filesystem::create_directory(bin, error) || error ||
        !std::filesystem::create_directory(usr_lib, error) || error ||
        !write_text_file(null_device, "") || ::symlink("usr/lib", lib64.c_str()) != 0 ||
        ::mount("/usr/bin", bin.c_str(), nullptr, MS_BIND, nullptr) != 0 ||
        ::mount("/usr/lib", usr_lib.c_str(), nullptr, MS_BIND, nullptr) != 0 ||
        ::mount("/dev/null", null_device.c_str(), nullptr, MS_BIND, nullptr) != 0 ||
        ::chroot(root.c_str()) != 0 || ::chdir("/") != 0;
    return !setup_failed;
}

[[nodiscard]] auto mount_observation_view(const std::filesystem::path &source,
                                          const std::filesystem::path &target) -> bool {
    return ::mount(source.c_str(), target.c_str(), nullptr, MS_BIND | MS_REC, nullptr) == 0;
}

[[nodiscard]] auto enter_isolated_disabled_runtime(const std::filesystem::path &root) -> bool {
    if (::geteuid() != 0 || ::unshare(CLONE_NEWNS) != 0 ||
        ::mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr) != 0 ||
        ::mount("tmpfs", root.c_str(), "tmpfs", MS_NOSUID | MS_NODEV, "mode=0755") != 0) {
        return false;
    }
    const std::filesystem::path bin = root / "bin";
    const std::filesystem::path dev = root / "dev";
    const std::filesystem::path etc = root / "etc";
    const std::filesystem::path proc = root / "proc";
    const std::filesystem::path sys = root / "sys";
    const std::filesystem::path usr = root / "usr";
    const std::filesystem::path usr_lib = usr / "lib";
    const std::filesystem::path var = root / "var/lib/omarchy-privilege";
    const std::filesystem::path null_device = dev / "null";
    std::error_code error;
    const bool directories =
        std::filesystem::create_directories(var, error) && !error &&
        std::filesystem::create_directories(etc / "omarchy-privilege", error) && !error &&
        std::filesystem::create_directories(usr_lib, error) && !error &&
        std::filesystem::create_directory(bin, error) && !error &&
        std::filesystem::create_directory(dev, error) && !error &&
        std::filesystem::create_directory(proc, error) && !error &&
        std::filesystem::create_directory(sys, error) && !error;
    const bool mounted = directories && write_text_file(null_device, "") &&
                         ::symlink("usr/lib", (root / "lib64").c_str()) == 0 &&
                         ::mount("/usr/bin", bin.c_str(), nullptr, MS_BIND, nullptr) == 0 &&
                         ::mount("/usr/lib", usr_lib.c_str(), nullptr, MS_BIND, nullptr) == 0 &&
                         mount_observation_view("/proc", proc) &&
                         mount_observation_view("/sys", sys) &&
                         ::mount("/dev/null", null_device.c_str(), nullptr, MS_BIND, nullptr) == 0;
    if (!mounted || ::chroot(root.c_str()) != 0 || ::chdir("/") != 0) {
        return false;
    }
    return write_text_file("/etc/omarchy-privilege/installed", "installed\n") &&
           ::chmod("/etc/omarchy-privilege/installed", 0644) == 0 &&
           write_text_file("/var/lib/omarchy-privilege/mode", "disabled\n") &&
           ::chmod("/var/lib/omarchy-privilege/mode", 0644) == 0;
}

[[nodiscard]] auto subordinate_identifier(const std::filesystem::path &path,
                                          const std::string_view account)
    -> std::optional<unsigned long> {
    std::ifstream input{path};
    std::string line;
    while (std::getline(input, line)) {
        const std::size_t first = line.find(':');
        const std::size_t second =
            first == std::string::npos ? std::string::npos : line.find(':', first + 1U);
        if (first == std::string::npos || second == std::string::npos ||
            std::string_view{line}.substr(0U, first) != account) {
            continue;
        }
        unsigned long identifier{};
        const std::string_view number{line.data() + first + 1U, second - first - 1U};
        const auto parsed =
            std::from_chars(number.data(), number.data() + number.size(), identifier);
        if (parsed.ec == std::errc{} && parsed.ptr == number.data() + number.size()) {
            return identifier;
        }
    }
    return std::nullopt;
}

[[nodiscard]] auto map_namespace_ids(const char *const mapper, const int target,
                                     const unsigned long subordinate, const unsigned long current)
    -> bool {
    std::array<std::string, 8> arguments{
        mapper, std::to_string(target),  "0", std::to_string(subordinate), "1",
        "1000", std::to_string(current), "1",
    };
    const int child = ::fork();
    if (child < 0) {
        return false;
    }
    if (child == 0) {
        std::array<char *, arguments.size() + 1U> argv{};
        for (std::size_t index{}; index < arguments.size(); ++index) {
            argv[index] = arguments[index].data();
        }
        ::execv(mapper, argv.data());
        _exit(127);
    }
    int status{};
    auto waited = ::waitpid(child, &status, 0);
    while (waited < 0 && errno == EINTR) {
        waited = ::waitpid(child, &status, 0);
    }
    return waited == child && status == 0;
}

[[nodiscard]] auto map_isolated_namespace(const int target) -> bool {
    const passwd *const account = ::getpwuid(::getuid());
    if (account == nullptr || account->pw_name == nullptr) {
        return false;
    }
    const std::string_view name{account->pw_name};
    const auto subuid = subordinate_identifier("/etc/subuid", name);
    const auto subgid = subordinate_identifier("/etc/subgid", name);
    return subuid.has_value() && subgid.has_value() &&
           map_namespace_ids("/usr/bin/newuidmap", target, *subuid, ::getuid()) &&
           map_namespace_ids("/usr/bin/newgidmap", target, *subgid, ::getgid());
}

[[nodiscard]] auto verifier_spawn_failures_refused(const privilege::OriginAttestation &attestation,
                                                   const privilege::RouteEnrollment &route,
                                                   const privilege::Nonce &nonce,
                                                   const privilege::ChallengeDigest &digest)
    -> bool {
    constexpr std::string_view acquisition_helper = "#!/bin/sh\n: > /failed-pidfd-marker\n";
    if (!write_text_file("/usr/libexec/omarchy-privilege/privilege-verify", acquisition_helper) ||
        ::chmod("/usr/libexec/omarchy-privilege/privilege-verify", 0755) != 0) {
        return false;
    }
    fail_child_pidfd_acquisition() = true;
    const auto acquisition_failure =
        privilege::verify_origin_attestation(attestation, route, nonce, digest);
    fail_child_pidfd_acquisition() = false;
    for (int attempt = 0; attempt < 50 && !std::filesystem::exists("/failed-pidfd-marker");
         ++attempt) {
        ::usleep(10'000);
    }
    const bool no_orphaned_verifier =
        !acquisition_failure.has_value() && !std::filesystem::exists("/failed-pidfd-marker");
    if (::unlink("/usr/libexec/omarchy-privilege/privilege-verify") != 0) {
        return false;
    }
    const auto missing_helper =
        privilege::verify_origin_attestation(attestation, route, nonce, digest);
    return no_orphaned_verifier && !missing_helper.has_value();
}

[[nodiscard]] auto isolated_file_and_verifier_fixture() -> bool {
    const std::filesystem::path root =
        std::filesystem::current_path() / ("broker-isolated-fixture-" + std::to_string(::getpid()));
    std::error_code create_error;
    if (!std::filesystem::create_directory(root, create_error)) {
        return false;
    }
    const bool no_backup = write_text_file(root / ".nobackup", "");
    const int child = no_backup ? ::fork() : -1;
    if (child == 0) {
        if (!enter_isolated_root(root)) {
            _exit(1);
        }
        const std::string valid_policy = binary_identity_policy_string();
        const bool fixture_files = write_text_file("/policy.json", valid_policy) &&
                                   ::chmod("/policy.json", 0644) == 0 &&
                                   write_text_file("/writable.json", valid_policy) &&
                                   ::chmod("/writable.json", 0666) == 0 &&
                                   ::symlink("/policy.json", "/leaf-link.json") == 0 &&
                                   ::mkdir("/policy-directory", 0700) == 0 &&
                                   write_text_file("/policy-directory/policy.json", valid_policy) &&
                                   ::symlink("/policy-directory", "/directory-link") == 0;
        const bool policy_safe =
            fixture_files && privilege::RootPolicy::load_root_owned("/policy.json").has_value() &&
            !privilege::RootPolicy::load_root_owned("/writable.json").has_value() &&
            !privilege::RootPolicy::load_root_owned("/leaf-link.json").has_value() &&
            !privilege::RootPolicy::load_root_owned("/directory-link/policy.json").has_value();
        constexpr std::string_view helper =
            "#!/bin/sh\n/bin/cat >/dev/null\ni=0\nwhile [ \"$i\" -lt 8 ]; do\n"
            "  /bin/sleep 1\n  printf x\n  i=$((i + 1))\ndone\n";
        const bool helper_ready =
            write_text_file("/usr/libexec/omarchy-privilege/privilege-verify", helper) &&
            ::chmod("/usr/libexec/omarchy-privilege/privilege-verify", 0755) == 0;
        const auto policy = privilege::RootPolicy::create(configuration());
        const privilege::RouteEnrollment *const route =
            policy.has_value() ? policy->find_route(route_id(std::byte{0x01})) : nullptr;
        privilege::OriginAttestation attestation;
        attestation.route_id = route_id(std::byte{0x01});
        attestation.requester_caller = {.uid = 1'000U, .pid = 1, .start_identity = 1U};
        attestation.invocation_digest = {.value = bytes("digest")};
        attestation.requester_broker = broker_identity(1U);
        attestation.signature = bytes("signature");
        const privilege::Nonce nonce;
        const privilege::ChallengeDigest digest{.value = bytes("digest")};
        const auto started = std::chrono::steady_clock::now();
        const auto verified =
            helper_ready && route != nullptr
                ? privilege::verify_origin_attestation(attestation, *route, nonce, digest)
                : privilege::Result<void>{std::unexpected{privilege::Error::unavailable}};
        const auto elapsed = std::chrono::steady_clock::now() - started;
        const bool deadline_bounded = !verified.has_value() && elapsed < std::chrono::seconds{6};
        constexpr std::string_view completed_helper =
            "#!/bin/python3\n"
            "import sys\n"
            "open('/helper-marker', 'wb').close()\n"
            "request = sys.stdin.buffer.read()\n"
            "offset = 6\n"
            "def field():\n"
            "    global offset\n"
            "    size = int.from_bytes(request[offset:offset + 4], 'big')\n"
            "    offset += 4\n"
            "    value = request[offset:offset + size]\n"
            "    offset += size\n"
            "    return value\n"
            "key = field()\n"
            "record = field()\n"
            "response = b'PVFY\\x01\\x02'\n"
            "response += len(key).to_bytes(4, 'big') + key\n"
            "response += len(record).to_bytes(4, 'big') + record\n"
            "sys.stdout.buffer.write(response)\n";
        const bool completed_ready =
            write_text_file("/usr/libexec/omarchy-privilege/privilege-verify", completed_helper) &&
            ::chmod("/usr/libexec/omarchy-privilege/privilege-verify", 0755) == 0;
        constexpr int child_exit_signal = 17; // Linux SIGCHLD ABI value.
        const bool auto_reaped = std::signal(child_exit_signal, SIG_IGN) != SIG_ERR;
        const auto reaped_verification =
            completed_ready && auto_reaped && route != nullptr
                ? privilege::verify_origin_attestation(attestation, *route, nonce, digest)
                : privilege::Result<void>{std::unexpected{privilege::Error::unavailable}};
        const bool reaped_child_refused =
            std::filesystem::exists("/helper-marker") && !reaped_verification.has_value();
        const bool spawn_failures_refused =
            route != nullptr && verifier_spawn_failures_refused(attestation, *route, nonce, digest);
        _exit(policy_safe && deadline_bounded && reaped_child_refused && spawn_failures_refused
                  ? 0
                  : 1);
    }
    int status{};
    const bool waited = child > 0 && ::waitpid(child, &status, 0) == child;
    std::error_code remove_error;
    std::filesystem::remove_all(root, remove_error);
    return waited && status == 0 && !remove_error;
}

[[nodiscard]] auto policy_parser_and_secure_file_admission() -> bool {
    const auto parsed = privilege::parse_root_policy_document(binary_identity_policy_text());
    auto malformed_broker_key = binary_identity_policy_text();
    const privilege::Bytes encoded_broker_key =
        bytes("AAAAC3NzaC1lZDI1NTE5AAAAIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g");
    const auto broker_key_position = std::ranges::search(malformed_broker_key, encoded_broker_key);
    if (broker_key_position.begin() != malformed_broker_key.end()) {
        *broker_key_position.begin() = std::byte{'!'};
    }
    const auto malformed_broker = privilege::parse_root_policy_document(malformed_broker_key);
    auto malformed_displayed_fingerprint = binary_identity_policy_text();
    const privilege::Bytes first_displayed_fingerprint =
        bytes("SHA256:NSsP0D2efcQ6gimZM7mZa71eiN8u76JkBjZZLFRZtm0");
    const auto displayed_fingerprint_position =
        std::ranges::search(malformed_displayed_fingerprint, first_displayed_fingerprint);
    if (displayed_fingerprint_position.begin() != malformed_displayed_fingerprint.end()) {
        *displayed_fingerprint_position.begin() = std::byte{'X'};
    }
    const auto malformed_displayed_key =
        privilege::parse_root_policy_document(malformed_displayed_fingerprint);
    auto malformed_hardware_public_key = binary_identity_policy_text();
    const privilege::Bytes first_public_key =
        bytes("AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIAECAwQFBgcICQoLDA0ODx"
              "AREhMUFRYXGBkaGxwd"
              "Hh8gAAAAB3NzaDpudHc=");
    const auto public_key_position =
        std::ranges::search(malformed_hardware_public_key, first_public_key);
    if (public_key_position.begin() != malformed_hardware_public_key.end()) {
        *public_key_position.begin() = std::byte{'!'};
    }
    const auto malformed_public_key =
        privilege::parse_root_policy_document(malformed_hardware_public_key);
    const privilege::Bytes second_public_key =
        bytes("AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAICEiIyQlJicoKSorLC0uLz"
              "AxMjM0NTY3ODk6Ozw9"
              "Pj9AAAAAB3NzaDpudHc=");
    auto mismatched_hardware_public_key = binary_identity_policy_text();
    const auto mismatch_position =
        std::ranges::search(mismatched_hardware_public_key, first_public_key);
    if (mismatch_position.begin() != mismatched_hardware_public_key.end()) {
        std::ranges::copy(second_public_key, mismatch_position.begin());
    }
    const auto mismatched_public_key =
        privilege::parse_root_policy_document(mismatched_hardware_public_key);
    auto missing_hardware_public_key = binary_identity_policy_text();
    const privilege::Bytes first_public_field = bytes(
        R"(,"public_key":"sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gAAAAB3NzaDpudHc=")");
    const auto missing_field_position =
        std::ranges::search(missing_hardware_public_key, first_public_field);
    const bool found_missing_field =
        missing_field_position.begin() != missing_hardware_public_key.end();
    if (found_missing_field) {
        missing_hardware_public_key.erase(missing_field_position.begin(),
                                          missing_field_position.end());
    }
    const auto missing_public_key =
        privilege::parse_root_policy_document(missing_hardware_public_key);
    auto duplicate_displayed_label = binary_identity_policy_text();
    const privilege::Bytes second_label = bytes(R"("label":"0407")");
    const auto second_label_position = std::ranges::search(duplicate_displayed_label, second_label);
    if (second_label_position.begin() != duplicate_displayed_label.end()) {
        *(second_label_position.begin() + 12) = std::byte{'6'};
    }
    const auto duplicate_displayed =
        privilege::parse_root_policy_document(duplicate_displayed_label);
    auto unmapped_route_key = binary_identity_policy_text();
    const privilege::Bytes second_route_key =
        bytes("SHA256:GBmoDzK3NO7B87jSZsG6+XwJCo9E3SsrNkl6vsQ95WY");
    const auto second_route_key_position =
        std::ranges::search(unmapped_route_key, second_route_key);
    if (second_route_key_position.begin() != unmapped_route_key.end()) {
        *(second_route_key_position.begin() + 7) = std::byte{'C'};
    }
    const auto unmapped_route = privilege::parse_root_policy_document(unmapped_route_key);
    const auto duplicate = privilege::parse_root_policy_document(
        bytes(R"json({"version":1,"version":1,"boot_identity":"boot"})json"));
    const auto template_policy =
        privilege::parse_root_policy_document(bytes(R"json({"version":1,"note":"template"})json"));
    const auto unknown_field =
        privilege::parse_root_policy_document(bytes(R"json({"version":1,"unexpected":1})json"));
    const auto excessive_duration = privilege::parse_root_policy_document(bytes(
        R"json({"version":1,"boot_identity":"boot","profile":"profile-v1","policy_generation":1,"limits":{"maximum_route_seconds":999999999999999999999,"maximum_approval_seconds":120,"maximum_pending_jobs_per_uid":16,"maximum_active_routes_per_uid":8},"routes":[]})json"));
    const std::filesystem::path fixture = "/tmp/omarchy-privilege-policy-untrusted.json";
    {
        std::ofstream output{fixture};
        output << R"json({"version":1})json";
    }
    const auto untrusted = privilege::RootPolicy::load_root_owned(fixture);
    std::error_code remove_error;
    std::filesystem::remove(fixture, remove_error);
    const privilege::RouteEnrollment *const parsed_route =
        parsed.has_value() ? parsed->find_route(route_id(std::byte{0x01})) : nullptr;
    return check(public_key_position.begin() != malformed_hardware_public_key.end() &&
                     mismatch_position.begin() != mismatched_hardware_public_key.end() &&
                     found_missing_field,
                 "hardware public key mutation fixtures locate their fields") &&
           check(parsed.has_value(), "explicit enrolled policy parses") &&
           check(parsed_route != nullptr &&
                     parsed_route->target_broker.pinned_key == broker_identity(1U).pinned_key,
                 "broker public key is decoded to the helper wire blob") &&
           check(!malformed_broker.has_value(), "broker label or malformed base64 is refused") &&
           check(!malformed_displayed_key.has_value(),
                 "displayed key fingerprint grammar is enforced") &&
           check(!malformed_public_key.has_value(), "malformed hardware public key is refused") &&
           check(!mismatched_public_key.has_value(),
                 "hardware public key must match enrolled fingerprint") &&
           check(!missing_public_key.has_value(), "hardware public key must be enrolled") &&
           check(!duplicate_displayed.has_value(), "duplicate displayed key label is refused") &&
           check(!unmapped_route.has_value(), "every route key has a displayed-key enrollment") &&
           check(!duplicate.has_value(), "duplicate policy field refused") &&
           check(!template_policy.has_value(), "template policy refused") &&
           check(!unknown_field.has_value(), "unknown policy field refused") &&
           check(!excessive_duration.has_value(), "raw duration cap enforced before conversion") &&
           check(!untrusted.has_value(), "non-root policy file refused") &&
           check(isolated_file_and_verifier_fixture(),
                 "root-owned writable and symlink policy paths and verifier "
                 "trickle refused");
}

[[nodiscard]] auto policy_with_route_field(const std::string_view tail) -> privilege::Bytes {
    auto document = binary_identity_policy_text();
    const privilege::Bytes anchor = bytes(R"("route_seconds":600})");
    const auto found = std::ranges::search(document, anchor);
    if (found.begin() == document.end()) {
        std::cerr << "policy_with_route_field: anchor not found\n";
        std::exit(1);
    }
    const privilege::Bytes replacement =
        bytes((std::string{R"("route_seconds":600)"} + std::string{tail} + "}").c_str());
    const auto offset = found.begin() - document.begin();
    document.erase(found.begin(), found.end());
    document.insert(document.begin() + offset, replacement.begin(), replacement.end());
    return document;
}

[[nodiscard]] auto seat_key_choice_of(const privilege::Bytes &document) -> std::optional<bool> {
    const auto parsed = privilege::parse_root_policy_document(document);
    const privilege::RouteEnrollment *const route =
        parsed.has_value() ? parsed->find_route(route_id(std::byte{0x01})) : nullptr;
    if (route == nullptr) {
        return std::nullopt;
    }
    return route->seat_key_choice;
}

[[nodiscard]] auto policy_accepts_seat_key_choice_true_and_false() -> bool {
    return check(seat_key_choice_of(binary_identity_policy_text()) == std::optional{false},
                 "an absent seat_key_choice defaults to false") &&
           check(seat_key_choice_of(policy_with_route_field(R"(,"seat_key_choice":true)")) ==
                     std::optional{true},
                 "seat_key_choice true parses") &&
           check(seat_key_choice_of(policy_with_route_field(R"(,"seat_key_choice":false)")) ==
                     std::optional{false},
                 "seat_key_choice false parses");
}

[[nodiscard]] auto policy_rejects_non_boolean_seat_key_choice() -> bool {
    const auto refused = [](const std::string_view tail) {
        const auto parsed = privilege::parse_root_policy_document(policy_with_route_field(tail));
        return !parsed.has_value() && parsed.error() == privilege::Error::invalid_input;
    };
    return check(refused(R"(,"seat_key_choice":"true")"), "string seat_key_choice refused") &&
           check(refused(R"(,"seat_key_choice":1)"), "numeric seat_key_choice refused") &&
           check(refused(R"(,"seat_key_choice":null)"), "null seat_key_choice refused") &&
           check(refused(R"(,"seat_key_choice":tru)"), "truncated literal refused") &&
           check(refused(R"(,"seat_key_choice":True)"), "capitalised literal refused") &&
           check(refused(R"(,"seat_key_choice":truex)"), "literal with trailing text refused");
}

[[nodiscard]] auto policy_still_rejects_unknown_route_fields() -> bool {
    const auto parsed = privilege::parse_root_policy_document(
        policy_with_route_field(R"(,"seat_key_choice_v2":true)"));
    return check(!parsed.has_value() && parsed.error() == privilege::Error::invalid_input,
                 "an unknown route field is still refused");
}

[[nodiscard]] auto policies_differing_only_in_seat_key_choice_are_not_equal() -> bool {
    const auto off = privilege::parse_root_policy_document(binary_identity_policy_text());
    const auto off_again = privilege::parse_root_policy_document(binary_identity_policy_text());
    const auto on = privilege::parse_root_policy_document(
        policy_with_route_field(R"(,"seat_key_choice":true)"));
    return check(off.has_value() && off_again.has_value() && on.has_value(),
                 "equality fixtures parse") &&
           check(privilege::root_policies_equal(*off, *off_again),
                 "identical policies are equal") &&
           check(!privilege::root_policies_equal(*off, *on),
                 "policies differing only in seat_key_choice are not equal");
}

[[nodiscard]] auto boolean_literals_are_refused_where_a_string_is_required() -> bool {
    auto document = binary_identity_policy_text();
    const privilege::Bytes anchor =
        bytes(R"("selected_key":"SHA256:NSsP0D2efcQ6gimZM7mZa71eiN8u76JkBjZZLFRZtm0")");
    const auto found = std::ranges::search(document, anchor);
    const bool located = found.begin() != document.end();
    if (located) {
        const privilege::Bytes replacement = bytes(R"("selected_key":true)");
        const auto offset = found.begin() - document.begin();
        document.erase(found.begin(), found.end());
        document.insert(document.begin() + offset, replacement.begin(), replacement.end());
    }
    const auto parsed = privilege::parse_root_policy_document(document);
    return check(located, "selected_key fixture is located") &&
           check(!parsed.has_value() && parsed.error() == privilege::Error::invalid_input,
                 "a boolean is refused where a string is required");
}

[[nodiscard]] auto origin_record_matches_protocol_vector() -> bool {
    privilege::OriginAttestation attestation;
    for (std::size_t index{}; index < attestation.route_id.value.size(); ++index) {
        attestation.route_id.value[index] =
            static_cast<std::byte>(static_cast<unsigned char>(index));
        attestation.request_id.value[index] =
            static_cast<std::byte>(static_cast<unsigned char>(index + 16U));
    }
    for (std::size_t index{}; index < attestation.target_nonce.value.size(); ++index) {
        attestation.target_nonce.value[index] =
            static_cast<std::byte>(static_cast<unsigned char>(index));
    }
    attestation.requester_caller = {.uid = 1'000U, .pid = 4'242, .start_identity = 1U};
    attestation.invocation_digest = {.value = bytes("sha256:digest")};
    attestation.requester_broker = identity("broker-key");
    const auto encoded = privilege::encode_origin_attestation_record(attestation);
    const auto golden_vector = protocol_origin_golden_vector();
    if (!encoded.has_value()) {
        return check(false, "origin record fixture encodes");
    }
    if (!golden_vector.has_value()) {
        return check(false, "protocol origin golden vector parses");
    }
    return check(*encoded == *golden_vector, "origin record matches protocol golden vector");
}

[[nodiscard]] auto origin_record_decoder_is_canonical() -> bool {
    privilege::OriginAttestation attestation;
    attestation.route_id.value.front() = std::byte{1};
    attestation.request_id.value.front() = std::byte{2};
    attestation.target_nonce.value.front() = std::byte{3};
    attestation.requester_caller = {.uid = 1'000U, .pid = 4'242, .start_identity = 77U};
    attestation.invocation_digest = {.value = privilege::Bytes(32U, std::byte{0xA5})};
    attestation.requester_broker = identity("unverified-record-identity");
    const privilege::Bytes detached_signature{std::byte{0}, std::byte{0xD3}, std::byte{0x7F}};
    const auto encoded = privilege::encode_origin_attestation_record(attestation);
    if (!encoded.has_value()) {
        return check(false, "canonical POR fixture encodes");
    }
    const auto decoded = privilege::decode_origin_attestation_record(*encoded, detached_signature);
    if (!decoded.has_value()) {
        return check(false, "canonical POR record decodes");
    }
    auto zero_route = *encoded;
    std::ranges::fill(zero_route.begin() + 4, zero_route.begin() + 20, std::byte{});
    auto trailing = *encoded;
    trailing.push_back(std::byte{});
    auto short_digest = *encoded;
    short_digest.erase(short_digest.begin() + 108);
    return check(decoded->route_id.value == attestation.route_id.value &&
                     decoded->request_id.value == attestation.request_id.value &&
                     decoded->target_nonce.value == attestation.target_nonce.value &&
                     decoded->requester_caller.uid == attestation.requester_caller.uid &&
                     decoded->requester_caller.pid == attestation.requester_caller.pid &&
                     decoded->requester_caller.start_identity ==
                         attestation.requester_caller.start_identity &&
                     decoded->invocation_digest.value == attestation.invocation_digest.value &&
                     decoded->requester_broker.pinned_key ==
                         attestation.requester_broker.pinned_key &&
                     decoded->signature == detached_signature,
                 "POR decoder preserves unverified record fields and detached "
                 "signature") &&
           check(!privilege::decode_origin_attestation_record(*encoded, {}).has_value(),
                 "POR decoder refuses a missing detached signature") &&
           check(!privilege::decode_origin_attestation_record(zero_route, detached_signature)
                      .has_value(),
                 "POR decoder refuses a zero route identifier") &&
           check(!privilege::decode_origin_attestation_record(trailing, detached_signature)
                      .has_value(),
                 "POR decoder refuses trailing bytes") &&
           check(!privilege::decode_origin_attestation_record(short_digest, detached_signature)
                      .has_value(),
                 "POR decoder requires a 32-byte invocation digest");
}

[[nodiscard]] auto origin_and_commit_ordering() -> bool {
    const auto policy = privilege::RootPolicy::create(configuration());
    if (!policy.has_value()) {
        return check(false, "policy for origin test");
    }
    const auto *route = policy->find_route(route_id(std::byte{0x01}));
    if (route == nullptr) {
        return check(false, "route for origin test");
    }
    privilege::OriginAttestation forged;
    forged.route_id = route->route.id;
    forged.requester_caller = {.uid = 1'000U, .pid = 1, .start_identity = 1U};
    forged.invocation_digest = {.value = bytes("digest")};
    forged.requester_broker = identity("untrusted-broker");
    forged.signature = bytes("forged");
    privilege::CommitmentSequencer sequencer;
    const privilege::RequestId cancelled{};
    auto committed_id = cancelled;
    committed_id.value.front() = std::byte{1};
    const auto prepared_cancelled = sequencer.prepare(cancelled);
    const auto cancelled_result = sequencer.observe(cancelled, privilege::TargetEvent::seat_locked);
    const auto cancelled_commit = sequencer.commit(cancelled);
    const auto prepared_committed = sequencer.prepare(committed_id);
    const auto committed_result = sequencer.commit(committed_id);
    const auto late_cancel =
        sequencer.observe(committed_id, privilege::TargetEvent::transport_lost);
    const privilege::Nonce nonce;
    const privilege::ChallengeDigest digest{.value = bytes("digest")};
    auto unauthorized = forged;
    unauthorized.requester_broker = route->requester_broker;
    unauthorized.requester_caller.uid = 1'001U;
    return check(!privilege::verify_origin_attestation(forged, *route, nonce, digest).has_value(),
                 "untrusted origin broker refused before signature helper") &&
           check(!privilege::verify_origin_attestation(unauthorized, *route, nonce, digest)
                      .has_value(),
                 "signed but unauthorized caller refused before helper") &&
           check(prepared_cancelled.has_value(), "pending request created") &&
           check(cancelled_result.has_value() &&
                     std::holds_alternative<privilege::NotStarted>(cancelled_result->outcome),
                 "target-observed precommit event records not-started") &&
           check(cancelled_commit.has_value() &&
                     std::holds_alternative<privilege::NotStarted>(cancelled_commit->outcome),
                 "processed event wins over later commit") &&
           check(prepared_committed.has_value() && committed_result.has_value() &&
                     std::holds_alternative<privilege::Committed>(committed_result->outcome),
                 "commit records possible execution") &&
           check(late_cancel.has_value() &&
                     std::holds_alternative<privilege::Committed>(late_cancel->outcome),
                 "postcommit event never promises nonexecution");
}

[[nodiscard]] auto local_kernel_peer() -> privilege::Result<privilege::KernelPeer> {
    std::array<int, 2> sockets{};
    if (::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sockets.data()) != 0) {
        return std::unexpected{privilege::Error::unavailable};
    }
    if (!privilege::KernelPeer::enable_capture(sockets[1]).has_value()) {
        (void)::close(sockets[0]);
        (void)::close(sockets[1]);
        return std::unexpected{privilege::Error::unavailable};
    }
    const char marker{'B'};
    std::array<std::byte, 1> payload{};
    const bool sent = ::send(sockets[0], &marker, 1U, MSG_NOSIGNAL) == 1;
    auto received = sent ? privilege::KernelPeer::receive(sockets[1], payload)
                         : privilege::Result<std::pair<privilege::KernelPeer, std::size_t>>{
                               std::unexpected{privilege::Error::unavailable}};
    (void)::close(sockets[0]);
    (void)::close(sockets[1]);
    if (!received.has_value() || received->second != 1U || payload.front() != std::byte{'B'}) {
        return std::unexpected{privilege::Error::denied};
    }
    return std::move(received->first);
}

class V2FixtureClock final : public privilege::OriginPreflightClock {
  public:
    [[nodiscard]] auto now() const noexcept -> std::chrono::steady_clock::time_point override {
        return {};
    }
};

class V2FixtureOriginVerifier final : public privilege::OriginAttestationVerifier {
  public:
    [[nodiscard]] auto verify(const privilege::OriginAttestation &attestation,
                              const privilege::RouteEnrollment &route,
                              const privilege::Nonce &target_nonce,
                              const privilege::ChallengeDigest &invocation_digest) const
        -> privilege::Result<void> override {
        return attestation.route_id.value == route.route.id.value &&
                       attestation.target_nonce.value == target_nonce.value &&
                       attestation.invocation_digest.value == invocation_digest.value &&
                       attestation.requester_broker.pinned_key ==
                           route.requester_broker.pinned_key &&
                       !attestation.signature.empty()
                   ? privilege::Result<void>{}
                   : privilege::Result<void>{std::unexpected{privilege::Error::denied}};
    }
};

class V2FixturePeerClassifier final : public privilege::OriginPreflightPeerClassifier {
  public:
    explicit V2FixturePeerClassifier(const privilege::RouteId &route) : route_{route} {}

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

[[nodiscard]] auto administrator_policy_for(const privilege::RouteEnrollment &route)
    -> privilege::Bytes {
    privilege::Bytes result;
    result.reserve(route.administrator_uids.size() * 11U);
    for (const privilege::UserId uid : route.administrator_uids) {
        if (!result.empty()) {
            result.push_back(std::byte{','});
        }
        for (const char digit : std::to_string(uid)) {
            result.push_back(static_cast<std::byte>(static_cast<unsigned char>(digit)));
        }
    }
    return result;
}

struct V2ClaimFixture final {
    explicit V2ClaimFixture(const privilege::RouteId &route) : classifier{route} {}

    V2FixtureClock clock;
    V2FixtureOriginVerifier verifier;
    V2FixturePeerClassifier classifier;
    std::unique_ptr<privilege::OriginPreflightState> state;
    std::unique_ptr<privilege::VerifiedOriginPreflight> claim;
};

[[nodiscard]] auto
claim_for_v2_challenge(const privilege::RootPolicy &policy, const privilege::RouteEnrollment &route,
                       const privilege::KernelPeer &peer, const privilege::Challenge &source)
    -> privilege::Result<std::unique_ptr<V2ClaimFixture>> {
    const auto digest = privilege::invocation_digest(source.invocation);
    if (!digest.has_value()) {
        return std::unexpected{digest.error()};
    }
    auto fixture = std::make_unique<V2ClaimFixture>(route.route.id);
    auto state = privilege::OriginPreflightState::create(
        {
            .target_boot_identity = policy.boot_identity(),
            .policy_generation = policy.policy_generation(),
            .lifetime = std::chrono::seconds{120},
            .maximum_pending = 1U,
        },
        fixture->clock, fixture->verifier, fixture->classifier);
    if (!state.has_value()) {
        return std::unexpected{state.error()};
    }
    const auto lease = (*state)->activate_route(peer, policy, route.route.id);
    if (!lease.has_value()) {
        return std::unexpected{lease.error()};
    }
    const auto preflight = (*state)->issue(peer, policy, source.request_id, *lease, *digest);
    if (!preflight.has_value()) {
        return std::unexpected{preflight.error()};
    }
    auto claim = (*state)->claim(peer, policy,
                                 {
                                     .route_id = route.route.id,
                                     .request_id = source.request_id,
                                     .target_nonce = preflight->target_nonce,
                                     .requester_caller = source.caller,
                                     .invocation_digest = *digest,
                                     .requester_broker = route.requester_broker,
                                     .signature = bytes("fixture-origin-signature"),
                                 });
    if (!claim.has_value()) {
        return std::unexpected{claim.error()};
    }
    fixture->state = std::move(*state);
    fixture->claim = std::make_unique<privilege::VerifiedOriginPreflight>(std::move(*claim));
    return fixture;
}

[[nodiscard]] auto v2_challenge_for(const privilege::RootPolicy &policy,
                                    const privilege::RouteEnrollment &route,
                                    const privilege::VerifiedOriginPreflight &claim,
                                    const privilege::Challenge &source)
    -> privilege::Result<privilege::ChallengeV2> {
    const auto wire_boot = privilege::canonical_wire_boot_identity(policy.boot_identity());
    if (!wire_boot.has_value()) {
        return std::unexpected{wire_boot.error()};
    }
    return privilege::ChallengeV2{
        .protocol_version = 2U,
        .purpose = privilege::SignedPurpose::challenge_v2,
        .request_id = claim.preflight().request_id,
        .target_nonce = claim.preflight().target_nonce,
        .broker_boot_identity = *wire_boot,
        .policy_generation = policy.policy_generation(),
        .route_id = route.route.id,
        .approval_deadline = std::chrono::seconds{120},
        .requester = route.route.requester,
        .target = route.route.target,
        .seat = route.route.seat,
        .attested_original_caller = claim.original_caller(),
        .execution_uid = 0U,
        .selected_key = route.route.selected_key,
        .allowed_keys = {},
        .hint_key = {.value = {}},
        .administrator_policy = {.digest = administrator_policy_for(route)},
        .origin_proof_binding = claim.origin_proof_binding(),
        .invocation = source.invocation,
    };
}

class ChildKernelPeer final {
  public:
    ChildKernelPeer(privilege::KernelPeer peer, privilege::ReceivedFd release, const int child)
        : peer_{std::move(peer)}, release_{std::move(release)}, child_{child} {}

    ChildKernelPeer(const ChildKernelPeer &) = delete;
    auto operator=(const ChildKernelPeer &) -> ChildKernelPeer & = delete;
    ChildKernelPeer(ChildKernelPeer &&other) noexcept
        : peer_{std::move(other.peer_)}, release_{std::move(other.release_)},
          child_{std::exchange(other.child_, -1)} {}
    auto operator=(ChildKernelPeer &&) -> ChildKernelPeer & = delete;

    ~ChildKernelPeer() {
        const int release = release_.release();
        if (release >= 0) {
            (void)::close(release);
        }
        int status{};
        while (child_ >= 0 && ::waitpid(child_, &status, 0) < 0 && errno == EINTR) {
        }
    }

    [[nodiscard]] auto peer() -> privilege::KernelPeer & { return peer_; }

  private:
    privilege::KernelPeer peer_;
    privilege::ReceivedFd release_;
    int child_;
};

auto close_descriptors(std::array<int, 2> &descriptors) -> void {
    for (int &descriptor : descriptors) {
        if (descriptor >= 0) {
            (void)::close(descriptor);
            descriptor = -1;
        }
    }
}

auto wait_for_child(const int child) -> void {
    int status{};
    while (::waitpid(child, &status, 0) < 0 && errno == EINTR) {
    }
}

[[nodiscard]] auto child_kernel_peer(const privilege::UserId peer_uid = 1000U)
    -> privilege::Result<ChildKernelPeer> {
    std::array<int, 2> sockets{-1, -1};
    std::array<int, 2> release{-1, -1};
    if (::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sockets.data()) != 0) {
        return std::unexpected{privilege::Error::unavailable};
    }
    if (::pipe(release.data()) != 0 ||
        !privilege::KernelPeer::enable_capture(sockets[1]).has_value()) {
        close_descriptors(sockets);
        close_descriptors(release);
        return std::unexpected{privilege::Error::unavailable};
    }
    const auto child = ::fork();
    if (child < 0) {
        close_descriptors(sockets);
        close_descriptors(release);
        return std::unexpected{privilege::Error::unavailable};
    }
    if (child == 0) {
        (void)::close(sockets[1]);
        (void)::close(release[1]);
        if (::setresgid(peer_uid, peer_uid, peer_uid) != 0 ||
            ::setresuid(peer_uid, peer_uid, peer_uid) != 0) {
            _exit(1);
        }
        const char marker{'C'};
        char ignored{};
        const bool sent = ::send(sockets[0], &marker, 1U, MSG_NOSIGNAL) == 1;
        const bool released = ::read(release[0], &ignored, 1U) == 0;
        (void)::close(sockets[0]);
        (void)::close(release[0]);
        if (!sent || !released) {
            _exit(1);
        }
        _exit(0);
    }
    (void)::close(sockets[0]);
    (void)::close(release[0]);
    std::array<std::byte, 1> payload{};
    auto received = privilege::KernelPeer::receive(sockets[1], payload);
    (void)::close(sockets[1]);
    if (!received.has_value() || received->second != 1U || payload.front() != std::byte{'C'}) {
        (void)::close(release[1]);
        wait_for_child(child);
        return std::unexpected{privilege::Error::denied};
    }
    return ChildKernelPeer{std::move(received->first), privilege::ReceivedFd{release[1]}, child};
}

[[nodiscard]] auto direct_role_witness_revocation_seals_old_same_pid_role() -> bool {
    auto frontend = local_kernel_peer();
    auto foreign = child_kernel_peer(1000U);
    std::array<int, 2> old_parked{-1, -1};
    std::array<int, 2> new_parked{-1, -1};
    const bool sockets_created =
        ::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, old_parked.data()) == 0 &&
        ::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, new_parked.data()) == 0;
    if (!frontend.has_value() || !foreign.has_value() || !sockets_created) {
        close_descriptors(old_parked);
        close_descriptors(new_parked);
        return check(false, "direct-role witness fixture creates");
    }

    auto old_witness = privilege::BrokerTestAccess::new_direct_queued_role_witness();
    auto new_witness = privilege::BrokerTestAccess::new_direct_queued_role_witness();
    if (!old_witness.has_value() || !new_witness.has_value()) {
        close_descriptors(old_parked);
        close_descriptors(new_parked);
        return check(false, "direct-role witness fixture mints");
    }
    auto old_role = privilege::BrokerTestAccess::make_direct_queued_role_for_test(
        *frontend, privilege::ReceivedFd{old_parked[0]}, *old_witness);
    old_parked[0] = -1;
    auto new_role = privilege::BrokerTestAccess::make_direct_queued_role_for_test(
        *frontend, privilege::ReceivedFd{new_parked[0]}, *new_witness);
    new_parked[0] = -1;
    const auto old_before_revoke =
        old_role.has_value()
            ? privilege::BrokerTestAccess::verify_direct_queued_role_for_test(*old_role, *frontend)
            : privilege::Result<void>{std::unexpected{privilege::Error::denied}};
    const auto delivered_binding =
        privilege::BrokerTestAccess::make_direct_queued_role_binding_for_test(*frontend,
                                                                              *old_witness);
    const auto original_witness_pair =
        old_role.has_value()
            ? privilege::BrokerTestAccess::direct_queued_role_binding_matches_for_test(
                  delivered_binding, *old_role)
            : privilege::Result<void>{std::unexpected{privilege::Error::denied}};
    const auto fresh_witness_pair =
        new_role.has_value()
            ? privilege::BrokerTestAccess::direct_queued_role_binding_matches_for_test(
                  delivered_binding, *new_role)
            : privilege::Result<void>{std::unexpected{privilege::Error::denied}};
    const auto foreign_current =
        old_role.has_value() ? privilege::BrokerTestAccess::verify_direct_queued_role_for_test(
                                   *old_role, foreign->peer())
                             : privilege::Result<void>{std::unexpected{privilege::Error::denied}};
    privilege::BrokerTestAccess::revoke_direct_queued_role_witness_for_test(**old_witness);
    const auto stale_old_role =
        old_role.has_value()
            ? privilege::BrokerTestAccess::verify_direct_queued_role_for_test(*old_role, *frontend)
            : privilege::Result<void>{std::unexpected{privilege::Error::denied}};
    const auto same_pid_new_role =
        new_role.has_value()
            ? privilege::BrokerTestAccess::verify_direct_queued_role_for_test(*new_role, *frontend)
            : privilege::Result<void>{std::unexpected{privilege::Error::denied}};
    close_descriptors(old_parked);
    close_descriptors(new_parked);
    return check(old_before_revoke.has_value(), "fresh role accepts its current frontend") &&
           check(original_witness_pair.has_value(),
                 "queued binding accepts only its original role witness") &&
           check(!fresh_witness_pair.has_value() &&
                     fresh_witness_pair.error() == privilege::Error::denied,
                 "same-PID fresh witness cannot replace a delivered role") &&
           check(!foreign_current.has_value() &&
                     foreign_current.error() == privilege::Error::denied,
                 "foreign current peer is refused while retained frontend "
                 "remains live") &&
           check(!stale_old_role.has_value() && stale_old_role.error() == privilege::Error::denied,
                 "revoked witness seals the old role before descriptor closure") &&
           check(same_pid_new_role.has_value(),
                 "same-PID role with a fresh witness remains independently valid");
}

[[nodiscard]] auto contains_one_route_lease(const privilege::Result<privilege::Response> &response)
    -> bool {
    const auto *const routes =
        response.has_value() ? std::get_if<privilege::RouteList>(&*response) : nullptr;
    return routes != nullptr && routes->leases.size() == 1U;
}

[[nodiscard]] auto contains_no_route_leases(const privilege::Result<privilege::Response> &response)
    -> bool {
    const auto *const routes =
        response.has_value() ? std::get_if<privilege::RouteList>(&*response) : nullptr;
    return routes != nullptr && routes->leases.empty();
}

[[nodiscard]] auto broker_route_lifecycle_allows_later_enrolled_process() -> bool {
    const auto policy = privilege::RootPolicy::create(configuration());
    auto broker = policy.has_value() ? privilege::Broker::create(*policy)
                                     : privilege::Result<std::unique_ptr<privilege::Broker>>{
                                           std::unexpected{privilege::Error::denied}};
    if (!broker.has_value()) {
        return check(false, "broker for later enrolled process lifecycle");
    }
    const privilege::Request open{
        .operation = privilege::BrokerOperation::open,
        .payload =
            privilege::OpenRequest{
                .route_id = route_id(std::byte{0x01}),
                .requested_lifetime = std::chrono::seconds{60},
                .selected_key = key("SHA256:fixture-0406"),
            },
    };
    const privilege::Request second_open{
        .operation = privilege::BrokerOperation::open,
        .payload =
            privilege::OpenRequest{
                .route_id = route_id(std::byte{0x02}),
                .requested_lifetime = std::chrono::seconds{60},
                .selected_key = key("SHA256:fixture-0406"),
            },
    };
    {
        auto opener = child_kernel_peer(1000U);
        if (!opener.has_value()) {
            return check(false, "opener kernel peer created");
        }
        const auto opened = (*broker)->handle(opener->peer(), open);
        const auto second_opened = (*broker)->handle(opener->peer(), second_open);
        if (!opened.has_value() || !second_opened.has_value() ||
            !std::holds_alternative<privilege::RouteLease>(*opened) ||
            !std::holds_alternative<privilege::RouteLease>(*second_opened)) {
            return check(false, "opener creates route lease");
        }
    }
    auto later = child_kernel_peer(1000U);
    if (!later.has_value()) {
        return check(false, "later kernel peer created");
    }
    const privilege::Request list{
        .operation = privilege::BrokerOperation::list,
        .payload = privilege::ListRequest{},
    };
    const privilege::Request close{
        .operation = privilege::BrokerOperation::close,
        .payload = privilege::CloseRequest{.route_id = route_id(std::byte{0x01})},
    };
    const privilege::CloseRequest second_close{.route_id = route_id(std::byte{0x02})};
    const auto listed = (*broker)->handle(later->peer(), list);
    const auto closed = (*broker)->handle(later->peer(), close);
    const std::span<const privilege::BrokerLauncherBinding> no_launchers;
    const privilege::BrokerRouteCloseCleanup no_controller_cleanup =
        [](const privilege::RouteId &) -> privilege::Result<void> { return {}; };
    const auto internally_closed =
        (*broker)->close_internal(later->peer(), second_close, no_launchers, no_controller_cleanup);
    const auto *const routes =
        listed.has_value() ? std::get_if<privilege::RouteList>(&*listed) : nullptr;
    return check(routes != nullptr && routes->leases.size() == 2U,
                 "later enrolled UID process lists opener route") &&
           check(closed.has_value() && std::holds_alternative<privilege::RouteLease>(*closed),
                 "later enrolled UID process closes opener route") &&
           check(internally_closed.has_value() &&
                     std::holds_alternative<privilege::RouteLease>(*internally_closed),
                 "later enrolled UID process closes opener route through root "
                 "lifecycle");
}

[[nodiscard]] auto lease_records_key_scope() -> bool {
    const auto policy = privilege::RootPolicy::create(configuration());
    auto broker = policy.has_value() ? privilege::Broker::create(*policy)
                                     : privilege::Result<std::unique_ptr<privilege::Broker>>{
                                           std::unexpected{privilege::Error::denied}};
    auto peer = child_kernel_peer(1000U);
    if (!broker.has_value() || !peer.has_value()) {
        return check(false, "broker and peer for key scope lease");
    }
    const auto open_with = [&](const std::byte route, const privilege::LeaseKeyScope scope) {
        return (*broker)->handle(peer->peer(),
                                 privilege::Request{
                                     .operation = privilege::BrokerOperation::open,
                                     .payload =
                                         privilege::OpenRequest{
                                             .route_id = route_id(route),
                                             .requested_lifetime = std::chrono::seconds{60},
                                             .selected_key = key("SHA256:fixture-0406"),
                                             .key_scope = scope,
                                         },
                                 });
    };
    const auto plain = open_with(std::byte{0x01}, privilege::LeaseKeyScope::route_set);
    const auto narrowed = open_with(std::byte{0x02}, privilege::LeaseKeyScope::selected_only);
    const auto *const plain_lease =
        plain.has_value() ? std::get_if<privilege::RouteLease>(&*plain) : nullptr;
    const auto *const narrowed_lease =
        narrowed.has_value() ? std::get_if<privilege::RouteLease>(&*narrowed) : nullptr;
    if (plain_lease == nullptr || narrowed_lease == nullptr) {
        return check(false, "both key scope leases open");
    }
    const auto listed =
        (*broker)->handle(peer->peer(), privilege::Request{
                                            .operation = privilege::BrokerOperation::list,
                                            .payload = privilege::ListRequest{},
                                        });
    const auto *const routes =
        listed.has_value() ? std::get_if<privilege::RouteList>(&*listed) : nullptr;
    const auto listed_scope = [routes](const std::byte route) {
        std::optional<privilege::LeaseKeyScope> found;
        if (routes != nullptr) {
            for (const auto &lease : routes->leases) {
                if (lease.route.id.value == route_id(route).value) {
                    found = lease.key_scope;
                }
            }
        }
        return found;
    };
    return check(plain_lease->key_scope == privilege::LeaseKeyScope::route_set,
                 "default lease keeps route_set") &&
           check(narrowed_lease->key_scope == privilege::LeaseKeyScope::selected_only,
                 "opened lease records selected_only") &&
           check(listed_scope(std::byte{0x01}) == privilege::LeaseKeyScope::route_set &&
                     listed_scope(std::byte{0x02}) == privilege::LeaseKeyScope::selected_only,
                 "stored leases keep their key scope");
}

[[nodiscard]] auto broker_internal_close_authenticates_before_controller_cleanup() -> bool {
    const auto policy = privilege::RootPolicy::create(configuration());
    auto broker = policy.has_value() ? privilege::Broker::create(*policy)
                                     : privilege::Result<std::unique_ptr<privilege::Broker>>{
                                           std::unexpected{privilege::Error::denied}};
    auto peer = child_kernel_peer(1000U);
    if (!broker.has_value() || !peer.has_value()) {
        return check(false, "broker and peer for authenticated internal close");
    }
    const privilege::RouteId managed_route = route_id(std::byte{0x01});
    const privilege::Request open{
        .operation = privilege::BrokerOperation::open,
        .payload =
            privilege::OpenRequest{
                .route_id = managed_route,
                .requested_lifetime = std::chrono::seconds{60},
                .selected_key = key("SHA256:fixture-0406"),
            },
    };
    const auto opened = (*broker)->handle(peer->peer(), open);
    const std::span<const privilege::BrokerLauncherBinding> no_launchers;
    bool cleanup_called{};
    bool cleanup_can_reenter{};
    const privilege::BrokerRouteCloseCleanup cleanup =
        [&cleanup_called, &cleanup_can_reenter,
         &broker](const privilege::RouteId &) -> privilege::Result<void> {
        cleanup_called = true;
        cleanup_can_reenter = privilege::BrokerTestAccess::mutex_is_available(**broker);
        return {};
    };
    const privilege::CloseRequest unmanaged_close{.route_id = route_id(std::byte{0x02})};
    const auto unmanaged =
        (*broker)->close_internal(peer->peer(), unmanaged_close, no_launchers, cleanup);
    const bool cleanup_called_for_unmanaged = cleanup_called;
    const privilege::BrokerRouteCloseCleanup refusing_cleanup =
        [](const privilege::RouteId &) -> privilege::Result<void> {
        return std::unexpected{privilege::Error::unavailable};
    };
    const privilege::CloseRequest managed_close{.route_id = managed_route};
    const auto refused_cleanup =
        (*broker)->close_internal(peer->peer(), managed_close, no_launchers, refusing_cleanup);
    const privilege::BrokerRouteCloseCleanup replacing_cleanup =
        [&broker, &peer, &open](const privilege::RouteId &route) -> privilege::Result<void> {
        if (!privilege::BrokerTestAccess::mutex_is_available(**broker)) {
            return std::unexpected{privilege::Error::unavailable};
        }
        privilege::BrokerTestAccess::remove_route_lease(**broker, route);
        auto replacement = std::get<privilege::OpenRequest>(open.payload);
        replacement.selected_key = key("SHA256:fixture-0407");
        const auto reopened = (*broker)->handle(
            peer->peer(), {.operation = privilege::BrokerOperation::open, .payload = replacement});
        return reopened.has_value() ? privilege::Result<void>{}
                                    : privilege::Result<void>{std::unexpected{reopened.error()}};
    };
    const auto replaced_cleanup =
        (*broker)->close_internal(peer->peer(), managed_close, no_launchers, replacing_cleanup);
    const auto closed =
        (*broker)->close_internal(peer->peer(), managed_close, no_launchers, cleanup);
    return check(opened.has_value(), "managed route opens before internal close") &&
           check(cleanup_can_reenter, "controller cleanup can publish without the broker mutex") &&
           check(!replaced_cleanup.has_value() &&
                     replaced_cleanup.error() == privilege::Error::denied,
                 "cleanup cannot remove a replacement lease") &&
           check(!unmanaged.has_value() && unmanaged.error() == privilege::Error::denied &&
                     !cleanup_called_for_unmanaged,
                 "unmanaged internal close never reaches controller cleanup") &&
           check(!refused_cleanup.has_value() &&
                     refused_cleanup.error() == privilege::Error::unavailable,
                 "controller cleanup failure refuses before lease removal") &&
           check(closed.has_value() && cleanup_called,
                 "authenticated internal close runs controller cleanup then "
                 "closes route");
}

[[nodiscard]] auto broker_route_lifecycle_is_fail_closed() -> bool {
    const auto policy = privilege::RootPolicy::create(configuration());
    if (!policy.has_value()) {
        return check(false, "policy for broker lifecycle");
    }
    auto broker = privilege::Broker::create(*policy);
    auto peer = child_kernel_peer(1000U);
    if (!broker.has_value() || !peer.has_value()) {
        return check(false, "broker and kernel peer created");
    }
    const privilege::Request open{
        .operation = privilege::BrokerOperation::open,
        .payload =
            privilege::OpenRequest{
                .route_id = route_id(std::byte{0x01}),
                .requested_lifetime = std::chrono::seconds{60},
                .selected_key = key("SHA256:fixture-0406"),
            },
    };
    const auto opened = (*broker)->handle(peer->peer(), open);
    const auto duplicate = (*broker)->handle(peer->peer(), open);
    const privilege::Request substituted_key{
        .operation = privilege::BrokerOperation::open,
        .payload =
            privilege::OpenRequest{
                .route_id = route_id(std::byte{0x01}),
                .requested_lifetime = std::chrono::seconds{60},
                .selected_key = key("SHA256:fixture-0407"),
            },
    };
    const auto substituted = (*broker)->handle(peer->peer(), substituted_key);
    const privilege::Request listed{
        .operation = privilege::BrokerOperation::list,
        .payload = privilege::ListRequest{},
    };
    const auto list_before_close = (*broker)->handle(peer->peer(), listed);
    const privilege::Request status{
        .operation = privilege::BrokerOperation::status,
        .payload = privilege::StatusRequest{.request_id = {}},
    };
    const auto unknown_status = (*broker)->handle(peer->peer(), status);
    const privilege::Request launch{
        .operation = privilege::BrokerOperation::launch,
        .payload = privilege::LaunchRequest{.route_id = route_id(std::byte{0x01}), .argv = {}},
    };
    const auto invalid_launch = (*broker)->handle(peer->peer(), launch);
    const privilege::Request closed{
        .operation = privilege::BrokerOperation::close,
        .payload = privilege::CloseRequest{.route_id = route_id(std::byte{0x01})},
    };
    const auto closed_result = (*broker)->handle(peer->peer(), closed);
    const auto list_after_close = (*broker)->handle(peer->peer(), listed);
    return check(opened.has_value() && std::holds_alternative<privilege::RouteLease>(*opened),
                 "enrolled route opens for kernel peer") &&
           check(!duplicate.has_value(), "duplicate route lease refused") &&
           check(!substituted.has_value(), "active route key is immutable") &&
           check(contains_one_route_lease(list_before_close),
                 "list returns only the caller's open route") &&
           check(!unknown_status.has_value() &&
                     unknown_status.error() == privilege::Error::unavailable,
                 "status cannot synthesize an unseen outcome") &&
           check(!invalid_launch.has_value(), "invalid scope launch is refused") &&
           check(closed_result.has_value() &&
                     std::holds_alternative<privilege::RouteLease>(*closed_result),
                 "same kernel peer closes its route") &&
           check(contains_no_route_leases(list_after_close), "closed lease leaves no active route");
}

[[nodiscard]] auto broker_accepts_each_enrolled_key_for_each_route() -> bool {
    const auto policy = privilege::RootPolicy::create(configuration());
    if (!policy.has_value()) {
        return check(false, "policy for enrolled key choices");
    }
    auto broker = privilege::Broker::create(*policy);
    auto peer = child_kernel_peer(1000U);
    if (!broker.has_value() || !peer.has_value()) {
        return check(false, "broker and peer for enrolled key choices");
    }

    constexpr std::array<std::byte, 4> route_identifiers{
        std::byte{0x01},
        std::byte{0x02},
        std::byte{0x03},
        std::byte{0x04},
    };
    const std::array enrolled_keys{key("SHA256:fixture-0406"), key("SHA256:fixture-0407")};
    bool all_choices_opened{true};
    for (const std::byte identifier : route_identifiers) {
        for (const auto &selected_key : enrolled_keys) {
            const privilege::Request open{
                .operation = privilege::BrokerOperation::open,
                .payload =
                    privilege::OpenRequest{
                        .route_id = route_id(identifier),
                        .requested_lifetime = std::chrono::seconds{60},
                        .selected_key = selected_key,
                    },
            };
            const auto opened = (*broker)->handle(peer->peer(), open);
            const auto *const lease =
                opened.has_value() ? std::get_if<privilege::RouteLease>(&*opened) : nullptr;
            all_choices_opened = all_choices_opened && lease != nullptr &&
                                 lease->route.selected_key.value == selected_key.value;
            const privilege::Request close{
                .operation = privilege::BrokerOperation::close,
                .payload = privilege::CloseRequest{.route_id = route_id(identifier)},
            };
            const auto closed = (*broker)->handle(peer->peer(), close);
            all_choices_opened = all_choices_opened && closed.has_value();
        }
    }
    const privilege::Request unknown_key{
        .operation = privilege::BrokerOperation::open,
        .payload =
            privilege::OpenRequest{
                .route_id = route_id(std::byte{0x01}),
                .requested_lifetime = std::chrono::seconds{60},
                .selected_key = key("SHA256:untrusted"),
            },
    };
    const auto refused = (*broker)->handle(peer->peer(), unknown_key);
    return check(all_choices_opened, "each enrolled key opens and is recorded for every route") &&
           check(!refused.has_value() && refused.error() == privilege::Error::denied,
                 "unenrolled route key is refused");
}

[[nodiscard]] auto broker_reclaims_routes_and_refuses_privileged_operations() -> bool {
    auto limited_configuration = configuration();
    limited_configuration.limits.maximum_active_routes_per_uid = 1U;
    const auto policy = privilege::RootPolicy::create(std::move(limited_configuration));
    if (!policy.has_value()) {
        return check(false, "policy for broker reclamation");
    }
    auto broker = privilege::Broker::create(*policy);
    auto local = child_kernel_peer(1000U);
    auto foreign = child_kernel_peer(1000U);
    if (!broker.has_value() || !local.has_value() || !foreign.has_value()) {
        return check(false, "broker and independent kernel peers created");
    }
    const privilege::Request first_open{
        .operation = privilege::BrokerOperation::open,
        .payload =
            privilege::OpenRequest{
                .route_id = route_id(std::byte{0x01}),
                .requested_lifetime = std::chrono::seconds{60},
                .selected_key = key("SHA256:fixture-0406"),
            },
    };
    const privilege::Request second_open{
        .operation = privilege::BrokerOperation::open,
        .payload =
            privilege::OpenRequest{
                .route_id = route_id(std::byte{0x02}),
                .requested_lifetime = std::chrono::seconds{60},
                .selected_key = key("SHA256:fixture-0406"),
            },
    };
    const privilege::Request listed{
        .operation = privilege::BrokerOperation::list,
        .payload = privilege::ListRequest{},
    };
    const privilege::Request close_first{
        .operation = privilege::BrokerOperation::close,
        .payload = privilege::CloseRequest{.route_id = route_id(std::byte{0x01})},
    };
    const auto opened = (*broker)->handle(local->peer(), first_open);
    const auto foreign_list = (*broker)->handle(foreign->peer(), listed);
    const auto saturated = (*broker)->handle(local->peer(), second_open);
    const auto closed = (*broker)->handle(local->peer(), close_first);
    const privilege::Request short_open{
        .operation = privilege::BrokerOperation::open,
        .payload =
            privilege::OpenRequest{
                .route_id = route_id(std::byte{0x01}),
                .requested_lifetime = std::chrono::nanoseconds{1},
                .selected_key = key("SHA256:fixture-0406"),
            },
    };
    const auto short_lived = (*broker)->handle(local->peer(), short_open);
    const auto reclaimed = (*broker)->handle(local->peer(), first_open);
    const privilege::PrepareRequest preparation{};
    const privilege::Request prepare{
        .operation = privilege::BrokerOperation::prepare,
        .payload = preparation,
    };
    const privilege::Request approve{
        .operation = privilege::BrokerOperation::approve,
        .payload = privilege::ApproveRequest{.approval = {}},
    };
    const privilege::Request cancel{
        .operation = privilege::BrokerOperation::cancel,
        .payload = privilege::CancelRequest{.request_id = {}},
    };
    const auto unavailable_prepare = (*broker)->handle(local->peer(), prepare);
    const auto unavailable_approve = (*broker)->handle(local->peer(), approve);
    const auto unavailable_cancel = (*broker)->handle(local->peer(), cancel);
    return check(opened.has_value(), "local peer opens first route") &&
           check(contains_one_route_lease(foreign_list),
                 "later process with the enrolled UID lists route") &&
           check(!saturated.has_value() && saturated.error() == privilege::Error::denied,
                 "per-UID active-route limit enforced") &&
           check(closed.has_value(), "owner closes route before expiry test") &&
           check(short_lived.has_value(), "short route lease opens") &&
           check(reclaimed.has_value(), "expired lease is reclaimed before replacement") &&
           check(!unavailable_prepare.has_value() &&
                     unavailable_prepare.error() == privilege::Error::unavailable,
                 "prepare is unavailable without trusted bindings") &&
           check(!unavailable_approve.has_value() &&
                     unavailable_approve.error() == privilege::Error::unavailable,
                 "approve is unavailable without receipt verification") &&
           check(!unavailable_cancel.has_value() &&
                     unavailable_cancel.error() == privilege::Error::unavailable,
                 "cancel is unavailable without durable request state");
}

[[nodiscard]] auto broker_scope_launch_refuses_without_root_scope_environment() -> bool {
    const auto policy = privilege::RootPolicy::create(configuration());
    if (!policy.has_value()) {
        return check(false, "policy for scope launch refusal");
    }
    auto broker = privilege::Broker::create(*policy);
    auto peer = child_kernel_peer(1000U);
    auto sibling = child_kernel_peer(1000U);
    if (!broker.has_value() || !peer.has_value() || !sibling.has_value()) {
        return check(false, "broker and peers for scope launch refusal");
    }
    const privilege::Request open{
        .operation = privilege::BrokerOperation::open,
        .payload =
            privilege::OpenRequest{
                .route_id = route_id(std::byte{0x01}),
                .requested_lifetime = std::chrono::seconds{60},
                .selected_key = key("SHA256:fixture-0406"),
            },
    };
    const privilege::Request launch{
        .operation = privilege::BrokerOperation::launch,
        .payload =
            privilege::LaunchRequest{
                .route_id = route_id(std::byte{0x01}),
                .argv = {bytes("/usr/bin/true")},
            },
    };
    const privilege::Request close{
        .operation = privilege::BrokerOperation::close,
        .payload = privilege::CloseRequest{.route_id = route_id(std::byte{0x01})},
    };
    const auto opened = (*broker)->handle(peer->peer(), open);
    const auto sibling_launch = (*broker)->handle(sibling->peer(), launch);
    const auto launched = (*broker)->handle(peer->peer(), launch);
    const auto *const scope =
        launched.has_value() ? std::get_if<privilege::Scope>(&*launched) : nullptr;
    const auto closed = (*broker)->handle(peer->peer(), close);
    return check(opened.has_value() && std::holds_alternative<privilege::RouteLease>(*opened),
                 "route lease opens before scope launch") &&
           check(scope == nullptr, "unconfigured host never reports a launched scope") &&
           check(!sibling_launch.has_value() && sibling_launch.error() == privilege::Error::denied,
                 "same-UID sibling cannot launch an owned route") &&
           check(!launched.has_value(), "scope launch fails closed without root environment") &&
           check(closed.has_value(), "lease remains explicitly closable after failed launch");
}

[[nodiscard]] auto interactive_scope_currentness_refuses_reopened_route_key() -> bool {
    const auto policy = privilege::RootPolicy::create(configuration());
    auto broker = policy.has_value() ? privilege::Broker::create(*policy)
                                     : privilege::Result<std::unique_ptr<privilege::Broker>>{
                                           std::unexpected{privilege::Error::denied}};
    auto peer = child_kernel_peer(1000U);
    if (!broker.has_value() || !peer.has_value()) {
        return check(false, "broker and peer for interactive scope currentness");
    }

    const privilege::RouteId route = route_id(std::byte{0x01});
    const privilege::ProcessIdentity launcher{
        .uid = 1000U,
        .pid = 4'242,
        .start_identity = 99U,
    };
    const privilege::Scope held_scope{
        .route_id = route,
        .request_id = {.value = {std::byte{0x91}}},
        .launcher = launcher,
        .deadline = std::chrono::duration_cast<std::chrono::nanoseconds>(
            (std::chrono::steady_clock::now() + std::chrono::seconds{60}).time_since_epoch()),
    };
    privilege::BrokerTestAccess::install_route_lease(
        **broker, {
                      .route =
                          {
                              .id = route,
                              .profile = {.value = bytes("profile-v1")},
                              .requester = identity("requester-host"),
                              .target = identity("target-host"),
                              .seat = identity("seat-host"),
                              .selected_key = key("SHA256:fixture-0406"),
                              .policy_generation = 1U,
                              .remaining_lifetime = std::chrono::seconds{60},
                          },
                      .owner = peer->peer().process(),
                      .deadline = std::chrono::steady_clock::now() + std::chrono::seconds{60},
                      .scope = held_scope,
                  });
    const auto original_current =
        (*broker)->interactive_scope_is_current_internal(route, held_scope.request_id, launcher);

    // Root closes the held scope before removing its lease. This fixture models
    // that completed root-only teardown, then uses the ordinary broker open path
    // for the replacement lease.
    privilege::BrokerTestAccess::remove_route_lease(**broker, route);
    const privilege::Request reopen{
        .operation = privilege::BrokerOperation::open,
        .payload =
            privilege::OpenRequest{
                .route_id = route,
                .requested_lifetime = std::chrono::seconds{60},
                .selected_key = key("SHA256:fixture-0407"),
            },
    };
    const auto reopened = (*broker)->handle(peer->peer(), reopen);
    const auto current_after_reopen =
        (*broker)->interactive_scope_is_current_internal(route, held_scope.request_id, launcher);
    const auto *const replacement =
        reopened.has_value() ? std::get_if<privilege::RouteLease>(&*reopened) : nullptr;
    return check(original_current.has_value(), "held interactive scope starts as current") &&
           check(replacement != nullptr &&
                     replacement->route.selected_key.value == key("SHA256:fixture-0407").value,
                 "ordinary reopen records the replacement selected key") &&
           check(!current_after_reopen.has_value() &&
                     current_after_reopen.error() == privilege::Error::denied,
                 "held interactive acknowledgement refuses the reopened route "
                 "scope");
}

[[nodiscard]] auto interactive_scope_selected_key_follows_the_lease() -> bool {
    const auto policy = privilege::RootPolicy::create(configuration());
    auto broker = policy.has_value() ? privilege::Broker::create(*policy)
                                     : privilege::Result<std::unique_ptr<privilege::Broker>>{
                                           std::unexpected{privilege::Error::denied}};
    auto peer = child_kernel_peer(1000U);
    if (!broker.has_value() || !peer.has_value()) {
        return check(false, "broker and peer for interactive scope key");
    }

    const privilege::RouteId route = route_id(std::byte{0x01});
    const privilege::ProcessIdentity launcher{
        .uid = 1000U,
        .pid = 4'242,
        .start_identity = 99U,
    };
    const privilege::Scope held_scope{
        .route_id = route,
        .request_id = {.value = {std::byte{0x91}}},
        .launcher = launcher,
        .deadline = std::chrono::duration_cast<std::chrono::nanoseconds>(
            (std::chrono::steady_clock::now() + std::chrono::seconds{60}).time_since_epoch()),
    };
    const auto install_lease = [&](const char *const selected) {
        privilege::BrokerTestAccess::install_route_lease(
            **broker, {
                          .route =
                              {
                                  .id = route,
                                  .profile = {.value = bytes("profile-v1")},
                                  .requester = identity("requester-host"),
                                  .target = identity("target-host"),
                                  .seat = identity("seat-host"),
                                  .selected_key = key(selected),
                                  .policy_generation = 1U,
                                  .remaining_lifetime = std::chrono::seconds{60},
                              },
                          .owner = peer->peer().process(),
                          .deadline = std::chrono::steady_clock::now() + std::chrono::seconds{60},
                          .scope = held_scope,
                      });
    };
    const privilege::ProcessIdentity other_launcher{
        .uid = 1000U,
        .pid = 4'243,
        .start_identity = 99U,
    };
    const privilege::RequestId other_scope{.value = {std::byte{0x92}}};

    // The enrolled default key of this fixture route is 0406. The lease below was opened with the
    // other allowed key, and the method must report the lease key rather than the default.
    install_lease("SHA256:fixture-0407");
    const auto non_default =
        (*broker)->interactive_scope_selected_key_internal(route, held_scope.request_id, launcher);
    const auto wrong_scope =
        (*broker)->interactive_scope_selected_key_internal(route, other_scope, launcher);
    const auto wrong_launcher = (*broker)->interactive_scope_selected_key_internal(
        route, held_scope.request_id, other_launcher);
    const auto current_still_ok =
        (*broker)->interactive_scope_is_current_internal(route, held_scope.request_id, launcher);

    privilege::BrokerTestAccess::remove_route_lease(**broker, route);
    const auto after_removal =
        (*broker)->interactive_scope_selected_key_internal(route, held_scope.request_id, launcher);
    const privilege::Request reopen{
        .operation = privilege::BrokerOperation::open,
        .payload =
            privilege::OpenRequest{
                .route_id = route,
                .requested_lifetime = std::chrono::seconds{60},
                .selected_key = key("SHA256:fixture-0406"),
            },
    };
    const auto reopened = (*broker)->handle(peer->peer(), reopen);
    const auto after_reopen =
        (*broker)->interactive_scope_selected_key_internal(route, held_scope.request_id, launcher);

    privilege::BrokerTestAccess::remove_route_lease(**broker, route);
    install_lease("SHA256:fixture-0406");
    const auto default_key =
        (*broker)->interactive_scope_selected_key_internal(route, held_scope.request_id, launcher);
    return check(non_default.has_value() &&
                     non_default->value == key("SHA256:fixture-0407").value &&
                     non_default->value != key("SHA256:fixture-0406").value,
                 "scope key is the lease key rather than the enrolled default") &&
           check(!wrong_scope.has_value() && wrong_scope.error() == privilege::Error::denied,
                 "scope key refuses another scope id") &&
           check(!wrong_launcher.has_value() && wrong_launcher.error() == privilege::Error::denied,
                 "scope key refuses another launcher") &&
           check(current_still_ok.has_value(), "currentness check still accepts the lease") &&
           check(!after_removal.has_value() && after_removal.error() == privilege::Error::denied,
                 "scope key refuses a removed lease") &&
           check(reopened.has_value() && !after_reopen.has_value() &&
                     after_reopen.error() == privilege::Error::denied,
                 "scope key refuses a reopened route without the held scope") &&
           check(default_key.has_value() && default_key->value == key("SHA256:fixture-0406").value,
                 "default key lease still reports the default key");
}

[[nodiscard]] auto onward_lease_key_follows_the_lease_and_refuses_stale_leases() -> bool {
    const auto policy = privilege::RootPolicy::create(configuration());
    auto broker = policy.has_value() ? privilege::Broker::create(*policy)
                                     : privilege::Result<std::unique_ptr<privilege::Broker>>{
                                           std::unexpected{privilege::Error::denied}};
    auto peer = child_kernel_peer(1000U);
    const privilege::RouteId route = route_id(std::byte{0x01});
    const privilege::RouteEnrollment *const enrollment =
        policy.has_value() ? policy->find_route(route) : nullptr;
    if (!broker.has_value() || !peer.has_value() || enrollment == nullptr) {
        return check(false, "broker, peer and enrollment for onward lease key");
    }
    const auto now = std::chrono::steady_clock::now();
    const privilege::Scope scope{
        .route_id = route,
        .request_id = {.value = {std::byte{0x91}}},
        .launcher = {.uid = 1000U, .pid = 4'242, .start_identity = 99U},
        .deadline = std::chrono::duration_cast<std::chrono::nanoseconds>(
            (now + std::chrono::seconds{60}).time_since_epoch()),
    };
    const auto install =
        [&](const char *const selected, const std::chrono::steady_clock::time_point deadline,
            const bool with_scope,
            const privilege::LeaseKeyScope key_scope = privilege::LeaseKeyScope::route_set) {
            privilege::BrokerTestAccess::remove_route_lease(**broker, route);
            privilege::BrokerTestAccess::install_route_lease(
                **broker, {
                              .route =
                                  {
                                      .id = route,
                                      .profile = {.value = bytes("profile-v1")},
                                      .requester = identity("requester-host"),
                                      .target = identity("target-host"),
                                      .seat = identity("seat-host"),
                                      .selected_key = key(selected),
                                      .policy_generation = 1U,
                                      .remaining_lifetime = std::chrono::seconds{60},
                                  },
                              .owner = peer->peer().process(),
                              .deadline = deadline,
                              .scope = with_scope ? std::optional<privilege::Scope>{scope}
                                                  : std::optional<privilege::Scope>{},
                              .key_scope = key_scope,
                          });
        };
    const auto lookup = [&](const privilege::UserId uid, const privilege::Scope &requested) {
        return privilege::BrokerTestAccess::onward_lease_key_for_test(**broker, *enrollment, uid,
                                                                      requested, now);
    };

    const auto none = lookup(1000U, scope);
    install("SHA256:fixture-0407", now + std::chrono::seconds{60}, true);
    const auto non_default = lookup(1000U, scope);
    auto stale_scope = scope;
    stale_scope.request_id.value[0] = std::byte{0x92};
    const auto stale = lookup(1000U, stale_scope);
    const auto other_uid = lookup(1001U, scope);
    install("SHA256:fixture-0407", now - std::chrono::seconds{1}, true);
    const auto expired = lookup(1000U, scope);
    install("SHA256:fixture-0407", now + std::chrono::seconds{60}, false);
    const auto unscoped = lookup(1000U, scope);
    install("SHA256:fixture-0406", now + std::chrono::seconds{60}, true);
    const auto default_key = lookup(1000U, scope);
    install("SHA256:fixture-0407", now + std::chrono::seconds{60}, true,
            privilege::LeaseKeyScope::selected_only);
    const auto narrowed = lookup(1000U, scope);
    const auto denied = [](const privilege::Result<privilege::OnwardLeaseKey> &result) {
        return !result.has_value() && result.error() == privilege::Error::denied;
    };
    return check(denied(none), "onward lease lookup refuses a route without a lease") &&
           check(non_default.has_value() &&
                     non_default->key.value == key("SHA256:fixture-0407").value &&
                     non_default->key.value != enrollment->route.selected_key.value &&
                     non_default->scope == privilege::LeaseKeyScope::route_set,
                 "onward lease lookup returns the non-default lease key") &&
           check(denied(stale), "onward lease lookup refuses a stale scope id") &&
           check(denied(other_uid), "onward lease lookup refuses a uid the route does not allow") &&
           check(denied(expired), "onward lease lookup refuses an expired lease") &&
           check(denied(unscoped), "onward lease lookup refuses a lease without a scope") &&
           check(default_key.has_value() &&
                     default_key->key.value == key("SHA256:fixture-0406").value &&
                     default_key->scope == privilege::LeaseKeyScope::route_set,
                 "onward lease lookup still returns the default key for a default lease") &&
           check(narrowed.has_value() && narrowed->key.value == key("SHA256:fixture-0407").value &&
                     narrowed->scope == privilege::LeaseKeyScope::selected_only,
                 "onward lease lookup returns a narrowed lease's key scope");
}

[[nodiscard]] auto interactive_child_deadline_is_bounded_by_parent_and_six_hundred_seconds()
    -> bool {
    const auto now = std::chrono::steady_clock::now();
    const auto long_parent = now + std::chrono::hours{1};
    const auto short_parent = now + std::chrono::seconds{30};
    return check(privilege::BrokerTestAccess::bounded_interactive_deadline(long_parent, now) ==
                     now + privilege::Limits::default_route_duration,
                 "long borrowed parent keeps its hour while child scope is "
                 "bounded to 600 seconds") &&
           check(privilege::BrokerTestAccess::bounded_interactive_deadline(short_parent, now) ==
                     short_parent,
                 "short borrowed parent bounds the child scope without extending "
                 "it");
}

struct QueuedCommandDeliveryEvidence final {
    bool installed{};
    bool second_installed{};
    bool expired_scope_installed{};
    bool dead_terminal_records_installed{};
    bool capacity_before_dead_terminal_reap{};
    bool capacity_after_dead_terminal_reap{};
    const privilege::Result<privilege::QueuedInteractiveCommandTerminal> &dead_terminal_reaped;
    const privilege::Result<privilege::QueuedInteractiveCommandDispatch> &read;
    const privilege::Result<privilege::QueuedInteractiveCommandDispatch> &second_read;
    const privilege::Result<privilege::QueuedOriginalOwnerDelegate> &queued_claim;
    const privilege::Result<privilege::QueuedOriginalOwnerDelegate> &replayed_claim;
    const privilege::Result<privilege::QueuedOriginalOwnerDelegate> &sibling_claim;
    bool origin_service{};
    const privilege::Result<privilege::OriginAttestation> &issued_origin;
    unsigned int origin_sign_calls{};
    const privilege::Result<std::optional<privilege::RequesterSubmission>> &stored_origin;
    bool second_claim{};
    bool scope_expiring_service{};
    const privilege::Result<privilege::OriginAttestation> &invalidated_origin;
    const privilege::Result<privilege::OriginAttestation> &invalidated_replay;
    unsigned int scope_expiring_sign_calls{};
    const privilege::Result<void> &reservation_after_failure;
    const privilege::Result<privilege::QueuedInteractiveCommandDispatch> &sibling_read;
    const privilege::Result<privilege::QueuedInteractiveCommandDispatch> &expired_read;
    const privilege::Result<privilege::QueuedInteractiveCommandDispatch> &reopened_read;
    const privilege::RequestId &queued_request;
    const privilege::QueueTicket &ticket;
    const privilege::RequestId &second_request;
    const privilege::QueueTicket &second_ticket;
    const privilege::RouteId &route;
    const privilege::Bytes &canonical;
    const privilege::ChallengeDigest &digest;
    const privilege::RouteEnrollment &enrolled;
};

[[nodiscard]] auto queued_command_delivery_assertions(const QueuedCommandDeliveryEvidence &evidence)
    -> bool {
    return check(evidence.installed && evidence.second_installed &&
                     evidence.expired_scope_installed && evidence.dead_terminal_records_installed,
                 "queued command read fixtures install") &&
           check(evidence.capacity_before_dead_terminal_reap &&
                     evidence.dead_terminal_reaped.has_value() &&
                     evidence.dead_terminal_reaped->status ==
                         privilege::QueuedCommandStatus::pending &&
                     !evidence.capacity_after_dead_terminal_reap,
                 "dead terminal records release later queued-command admission "
                 "capacity") &&
           check(evidence.read.has_value() &&
                     evidence.read->request_id.value == evidence.queued_request.value &&
                     evidence.read->ticket.value == evidence.ticket.value &&
                     evidence.read->route_id.value == evidence.route.value &&
                     evidence.read->canonical_invocation == evidence.canonical &&
                     std::ranges::equal(evidence.read->invocation_digest.value,
                                        evidence.digest.value) &&
                     evidence.read->target_broker.pinned_key ==
                         evidence.enrolled.target_broker.pinned_key &&
                     evidence.read->recipient_broker.pinned_key ==
                         evidence.enrolled.requester_broker.pinned_key &&
                     evidence.read->mode == privilege::QueuedCommandMode::direct &&
                     evidence.read->remaining_lifetime > std::chrono::nanoseconds::zero(),
                 "saved controller reads only immutable queued metadata") &&
           check(evidence.second_read.has_value() &&
                     evidence.second_read->request_id.value == evidence.second_request.value &&
                     evidence.second_read->ticket.value == evidence.second_ticket.value,
                 "same controller reads each queued command only once") &&
           check(evidence.queued_claim.has_value() && !evidence.replayed_claim.has_value() &&
                     !evidence.sibling_claim.has_value(),
                 "only the delivered controller claims one queued original-owner "
                 "delegate") &&
           check(evidence.origin_service && !evidence.issued_origin.has_value() &&
                     evidence.origin_sign_calls == 0U && evidence.stored_origin.has_value() &&
                     !evidence.stored_origin->has_value(),
                 "queued POR refuses a fixture without a live scoped owner") &&
           check(evidence.second_claim && evidence.scope_expiring_service &&
                     !evidence.invalidated_origin.has_value() &&
                     !evidence.invalidated_replay.has_value() &&
                     evidence.scope_expiring_sign_calls == 0U &&
                     !evidence.reservation_after_failure.has_value(),
                 "queued POR rejects an expired fixture before reserving a "
                 "proof") &&
           check(!evidence.sibling_read.has_value() &&
                     evidence.sibling_read.error() == privilege::Error::denied,
                 "same-UID sibling cannot read a queued command") &&
           check(!evidence.expired_read.has_value() &&
                     evidence.expired_read.error() == privilege::Error::denied,
                 "expired scope cannot read a queued command") &&
           check(!evidence.reopened_read.has_value() &&
                     evidence.reopened_read.error() == privilege::Error::denied,
                 "reopened route cannot reuse a saved controller binding");
}

struct QueuedCommandRevocationEvidence final {
    bool maintenance_root{};
    bool maintenance_guard_attached{};
    bool maintenance_removed_command{};
    bool maintenance_revoked_guard{};
    const privilege::Result<void> &maintenance_revocation;
    const privilege::Result<void> &revoked_finalization;
    const std::error_code &submission_cleanup_error;
    const privilege::Result<void> &expired_scope_current;
    const privilege::Result<privilege::QueuedInteractiveCommandDispatch> &child_expired_read;
};

[[nodiscard]] auto
queued_command_revocation_assertions(const QueuedCommandRevocationEvidence &evidence) -> bool {
    return check(evidence.maintenance_root, "maintenance fixture runs as namespace root") &&
           check(evidence.maintenance_guard_attached,
                 "maintenance fixture attaches a prepared queued original-owner "
                 "guard") &&
           check(evidence.maintenance_removed_command,
                 "maintenance removes the prepared queued command record") &&
           check(evidence.maintenance_revoked_guard,
                 "maintenance marks a queued original-owner guard revoked") &&
           check(evidence.maintenance_revocation.has_value(),
                 "maintenance closes the live fixture scope") &&
           check(!evidence.revoked_finalization.has_value() &&
                     evidence.revoked_finalization.error() == privilege::Error::denied,
                 "queued POR finalization refuses after maintenance revocation") &&
           check(!evidence.submission_cleanup_error,
                 "queued POR submission fixture cleanup succeeds") &&
           check(!evidence.expired_scope_current.has_value() &&
                     evidence.expired_scope_current.error() == privilege::Error::denied,
                 "expired active child scope refuses acknowledgement "
                 "currentness") &&
           check(!evidence.child_expired_read.has_value() &&
                     evidence.child_expired_read.error() == privilege::Error::denied,
                 "expired active child scope refuses queued dispatch");
}

[[nodiscard]] auto read_queued_command_or_denied(privilege::Broker &broker, const bool installed,
                                                 privilege::KernelPeer &peer,
                                                 const privilege::RouteId &route)
    -> privilege::Result<privilege::QueuedInteractiveCommandDispatch> {
    if (!installed) {
        return std::unexpected{privilege::Error::denied};
    }
    return broker.read_queued_interactive_command_internal(peer, route);
}

[[nodiscard]] auto install_dead_terminal_queue_records(
    privilege::Broker &broker, const bool fixture_ready, const privilege::RouteEnrollment &enrolled,
    const privilege::ProcessIdentity &owner, const std::chrono::steady_clock::time_point deadline,
    const privilege::Scope &scope, const privilege::KernelPeer &controller,
    const privilege::KernelPeer &sibling, const privilege::InvocationDigest &digest,
    const privilege::Bytes &canonical) -> bool {
    std::array<privilege::RequestId, privilege::Limits::maximum_pending_jobs_per_uid> requests{};
    for (std::size_t index{}; fixture_ready && index < requests.size(); ++index) {
        const auto marker = static_cast<unsigned char>(0x80U + index);
        requests[index].value.front() = std::byte{marker};
        privilege::QueueTicket ticket;
        ticket.value.front() = std::byte{marker};
        const auto installed = privilege::BrokerTestAccess::install_queued_read_fixture(
            broker,
            {
                .route = enrolled.route,
                .owner = owner,
                .deadline = deadline,
                .scope = scope,
            },
            controller, sibling, requests[index], ticket, digest, canonical);
        if (!installed.has_value()) {
            return false;
        }
        privilege::BrokerTestAccess::mark_queued_command_terminal(broker, requests[index]);
        privilege::BrokerTestAccess::invalidate_queued_owner_pidfd(broker, requests[index]);
    }
    return fixture_ready;
}

[[nodiscard]] auto dispatched_command_waits_for_target_preparation(
    privilege::Broker &broker, privilege::KernelPeer &owner, const privilege::RequestId &request,
    const privilege::QueueTicket &ticket, const privilege::RouteId &route) -> bool {
    const auto readiness =
        broker.query_queued_interactive_readiness_internal(owner, request, ticket, route, false);
    const auto prepared =
        broker.query_queued_interactive_readiness_internal(owner, request, ticket, route, true);
    return check(readiness.has_value() &&
                     readiness->phase == privilege::QueuedInteractiveReadinessPhase::waiting,
                 "dispatch alone does not tell the original caller to attach its turn") &&
           check(prepared.has_value() &&
                     prepared->phase == privilege::QueuedInteractiveReadinessPhase::prepared,
                 "a retained target controller permits original-owner turn attachment");
}

[[nodiscard]] auto queued_command_read_requires_the_saved_live_controller() -> bool {
    const auto policy = privilege::RootPolicy::create(configuration());
    auto broker = policy.has_value() ? privilege::Broker::create(*policy)
                                     : privilege::Result<std::unique_ptr<privilege::Broker>>{
                                           std::unexpected{privilege::Error::denied}};
    auto controller = child_kernel_peer(1000U);
    auto sibling = child_kernel_peer(1000U);
    const privilege::RouteId route = route_id(std::byte{0x01});
    const privilege::RouteEnrollment *const enrolled =
        policy.has_value() ? policy->find_route(route) : nullptr;
    if (!broker.has_value() || !controller.has_value() || !sibling.has_value() ||
        enrolled == nullptr) {
        return check(false, "queued command read fixture creates");
    }
    const privilege::Challenge challenge = challenge_for(*enrolled);
    const auto canonical = privilege::encode_invocation_record(challenge.invocation);
    const auto digest = privilege::invocation_digest(challenge.invocation);
    privilege::InvocationDigest queued_digest;
    if (digest.has_value() && digest->value.size() == queued_digest.value.size()) {
        std::ranges::copy(digest->value, queued_digest.value.begin());
    }
    privilege::RequestId scope_id;
    scope_id.value.front() = std::byte{0x51};
    privilege::RequestId queued_request;
    queued_request.value.front() = std::byte{0x52};
    privilege::QueueTicket ticket;
    ticket.value.front() = std::byte{0x53};
    privilege::RequestId second_request;
    second_request.value.front() = std::byte{0x54};
    privilege::QueueTicket second_ticket;
    second_ticket.value.front() = std::byte{0x55};
    privilege::RequestId expired_scope_request;
    expired_scope_request.value.front() = std::byte{0x56};
    privilege::QueueTicket expired_scope_ticket;
    expired_scope_ticket.value.front() = std::byte{0x57};
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{60};
    const privilege::Scope scope{
        .route_id = route,
        .request_id = scope_id,
        .launcher = controller->peer().process(),
        .deadline =
            std::chrono::duration_cast<std::chrono::nanoseconds>(deadline.time_since_epoch()),
    };
    const auto installed = canonical.has_value() && digest.has_value()
                               ? privilege::BrokerTestAccess::install_queued_read_fixture(
                                     **broker,
                                     {
                                         .route = enrolled->route,
                                         .owner = sibling->peer().process(),
                                         .deadline = deadline,
                                         .scope = scope,
                                     },
                                     controller->peer(), sibling->peer(), queued_request, ticket,
                                     queued_digest, *canonical)
                               : privilege::Result<void>{std::unexpected{privilege::Error::denied}};
    const auto second_installed =
        installed.has_value() ? privilege::BrokerTestAccess::install_queued_read_fixture(
                                    **broker,
                                    {
                                        .route = enrolled->route,
                                        .owner = sibling->peer().process(),
                                        .deadline = deadline,
                                        .scope = scope,
                                    },
                                    controller->peer(), sibling->peer(), second_request,
                                    second_ticket, queued_digest, *canonical)
                              : privilege::Result<void>{std::unexpected{privilege::Error::denied}};
    const auto expired_scope_installed =
        second_installed.has_value()
            ? privilege::BrokerTestAccess::install_queued_read_fixture(
                  **broker,
                  {
                      .route = enrolled->route,
                      .owner = sibling->peer().process(),
                      .deadline = deadline,
                      .scope = scope,
                  },
                  controller->peer(), sibling->peer(), expired_scope_request, expired_scope_ticket,
                  queued_digest, *canonical)
            : privilege::Result<void>{std::unexpected{privilege::Error::denied}};
    const bool dead_terminal_records_installed = install_dead_terminal_queue_records(
        **broker, second_installed.has_value(), *enrolled, sibling->peer().process(), deadline,
        scope, controller->peer(), sibling->peer(), queued_digest, *canonical);
    const bool capacity_before_dead_terminal_reap =
        privilege::BrokerTestAccess::queued_owner_is_at_capacity(**broker, 1000U);
    const auto dead_terminal_reaped = (*broker)->query_queued_interactive_terminal_internal(
        sibling->peer(), queued_request, ticket, route);
    const bool capacity_after_dead_terminal_reap =
        privilege::BrokerTestAccess::queued_owner_is_at_capacity(**broker, 1000U);
    const auto read =
        read_queued_command_or_denied(**broker, installed.has_value(), controller->peer(), route);
    const auto sibling_read =
        read_queued_command_or_denied(**broker, installed.has_value(), sibling->peer(), route);
    const auto second_read = read_queued_command_or_denied(**broker, second_installed.has_value(),
                                                           controller->peer(), route);
    const bool readiness_waited = dispatched_command_waits_for_target_preparation(
        **broker, sibling->peer(), queued_request, ticket, route);
    const privilege::OriginPreflightNotice origin_notice{
        .request_id = queued_request,
        .route_id = route,
        .target_nonce =
            {
                .value =
                    [] {
                        std::array<std::byte, 32> value{};
                        value.front() = std::byte{1};
                        return value;
                    }(),
            },
        .target_boot_identity = {.value = privilege::Bytes(32U, std::byte{2})},
        .target_policy_generation = policy->policy_generation(),
        .invocation_digest =
            {
                .value = privilege::Bytes(queued_digest.value.begin(), queued_digest.value.end()),
            },
    };
    const std::filesystem::path submission_directory =
        "/var/lib/omarchy-privilege/queued-origin-proof-" + std::to_string(::getpid());
    const bool submission_directory_ready = ::mkdir(submission_directory.c_str(), 0700) == 0;
    const auto submissions =
        submission_directory_ready
            ? privilege::RequesterSubmissionStore::open(submission_directory)
            : privilege::Result<std::unique_ptr<privilege::RequesterSubmissionStore>>{
                  std::unexpected{privilege::Error::unavailable}};
    QueuedOriginProofPolicySource origin_policy_source{*policy};
    QueuedOriginProofSigner origin_signer;
    const auto origin_service =
        submissions.has_value()
            ? privilege::RequesterOriginProofService::create(**submissions, origin_policy_source,
                                                             origin_signer)
            : privilege::Result<std::unique_ptr<privilege::RequesterOriginProofService>>{
                  std::unexpected{privilege::Error::unavailable}};
    auto queued_claim = (*broker)->claim_queued_original_owner_internal(
        controller->peer(), queued_request, ticket, route, origin_notice);
    const auto replayed_claim = (*broker)->claim_queued_original_owner_internal(
        controller->peer(), queued_request, ticket, route, origin_notice);
    const auto sibling_claim = (*broker)->claim_queued_original_owner_internal(
        sibling->peer(), second_request, second_ticket, route,
        privilege::OriginPreflightNotice{
            .request_id = second_request,
            .route_id = route,
            .target_nonce = origin_notice.target_nonce,
            .target_boot_identity = origin_notice.target_boot_identity,
            .target_policy_generation = origin_notice.target_policy_generation,
            .invocation_digest = origin_notice.invocation_digest,
        });
    const auto issued_origin =
        origin_service.has_value() && queued_claim.has_value()
            ? (*origin_service)->issue_for_queued_owner(*queued_claim, origin_notice)
            : privilege::Result<privilege::OriginAttestation>{
                  std::unexpected{privilege::Error::denied}};
    const auto stored_origin =
        submissions.has_value() ? (*submissions)->lookup(queued_request)
                                : privilege::Result<std::optional<privilege::RequesterSubmission>>{
                                      std::unexpected{privilege::Error::denied}};
    auto second_claim = (*broker)->claim_queued_original_owner_internal(
        controller->peer(), second_request, second_ticket, route,
        privilege::OriginPreflightNotice{
            .request_id = second_request,
            .route_id = route,
            .target_nonce = origin_notice.target_nonce,
            .target_boot_identity = origin_notice.target_boot_identity,
            .target_policy_generation = origin_notice.target_policy_generation,
            .invocation_digest = origin_notice.invocation_digest,
        });
    QueuedOriginProofSigner scope_expiring_signer{
        false,
        [&broker, &route] { privilege::BrokerTestAccess::expire_active_scope(**broker, route); }};
    const auto scope_expiring_service =
        submissions.has_value()
            ? privilege::RequesterOriginProofService::create(**submissions, origin_policy_source,
                                                             scope_expiring_signer)
            : privilege::Result<std::unique_ptr<privilege::RequesterOriginProofService>>{
                  std::unexpected{privilege::Error::denied}};
    const privilege::OriginPreflightNotice second_notice{
        .request_id = second_request,
        .route_id = route,
        .target_nonce = origin_notice.target_nonce,
        .target_boot_identity = origin_notice.target_boot_identity,
        .target_policy_generation = origin_notice.target_policy_generation,
        .invocation_digest = origin_notice.invocation_digest,
    };
    const bool maintenance_root = ::geteuid() == 0;
    const bool maintenance_guard_attached =
        privilege::BrokerTestAccess::queued_origin_guard_is_attached(**broker, second_request);
    privilege::BrokerTestAccess::close_scope_fixture_for_maintenance(**broker, route);
    const auto maintenance_revocation = (*broker)->enter_maintenance_internal();
    const bool maintenance_removed_command =
        privilege::BrokerTestAccess::queued_command_is_absent(**broker, second_request);
    const bool maintenance_revoked_guard =
        second_claim.has_value() &&
        privilege::BrokerTestAccess::queued_origin_guard_is_revoked(*second_claim);
    const auto revoked_finalization =
        second_claim.has_value()
            ? privilege::BrokerTestAccess::finalize_queued_origin_guard(*second_claim,
                                                                        second_notice)
            : privilege::Result<void>{std::unexpected{privilege::Error::denied}};
    const auto invalidated_origin =
        scope_expiring_service.has_value() && second_claim.has_value()
            ? (*scope_expiring_service)->issue_for_queued_owner(*second_claim, second_notice)
            : privilege::Result<privilege::OriginAttestation>{
                  std::unexpected{privilege::Error::denied}};
    const auto invalidated_replay =
        scope_expiring_service.has_value() && second_claim.has_value()
            ? (*scope_expiring_service)->issue_for_queued_owner(*second_claim, second_notice)
            : privilege::Result<privilege::OriginAttestation>{
                  std::unexpected{privilege::Error::denied}};
    const auto reservation_after_failure =
        submissions.has_value()
            ? (*submissions)->reserve_origin_proof(second_request)
            : privilege::Result<void>{std::unexpected{privilege::Error::denied}};
    privilege::BrokerTestAccess::expire_active_scope(**broker, route);
    const auto expired_scope_current = (*broker)->interactive_scope_is_current_internal(
        route, scope_id, controller->peer().process());
    const auto child_expired_read =
        (*broker)->read_queued_interactive_command_internal(controller->peer(), route);
    privilege::BrokerTestAccess::expire_route_lease(**broker, route);
    const auto expired_read =
        (*broker)->read_queued_interactive_command_internal(controller->peer(), route);
    privilege::BrokerTestAccess::remove_route_lease(**broker, route);
    const auto reopened_read =
        (*broker)->read_queued_interactive_command_internal(controller->peer(), route);
    std::error_code submission_cleanup_error;
    std::filesystem::remove_all(submission_directory, submission_cleanup_error);
    const QueuedCommandDeliveryEvidence delivery{
        .installed = installed.has_value(),
        .second_installed = second_installed.has_value(),
        .expired_scope_installed = expired_scope_installed.has_value(),
        .dead_terminal_records_installed = dead_terminal_records_installed,
        .capacity_before_dead_terminal_reap = capacity_before_dead_terminal_reap,
        .capacity_after_dead_terminal_reap = capacity_after_dead_terminal_reap,
        .dead_terminal_reaped = dead_terminal_reaped,
        .read = read,
        .second_read = second_read,
        .queued_claim = queued_claim,
        .replayed_claim = replayed_claim,
        .sibling_claim = sibling_claim,
        .origin_service = origin_service.has_value(),
        .issued_origin = issued_origin,
        .origin_sign_calls = origin_signer.sign_calls(),
        .stored_origin = stored_origin,
        .second_claim = second_claim.has_value(),
        .scope_expiring_service = scope_expiring_service.has_value(),
        .invalidated_origin = invalidated_origin,
        .invalidated_replay = invalidated_replay,
        .scope_expiring_sign_calls = scope_expiring_signer.sign_calls(),
        .reservation_after_failure = reservation_after_failure,
        .sibling_read = sibling_read,
        .expired_read = expired_read,
        .reopened_read = reopened_read,
        .queued_request = queued_request,
        .ticket = ticket,
        .second_request = second_request,
        .second_ticket = second_ticket,
        .route = route,
        .canonical = *canonical,
        .digest = *digest,
        .enrolled = *enrolled,
    };
    const QueuedCommandRevocationEvidence revocation{
        .maintenance_root = maintenance_root,
        .maintenance_guard_attached = maintenance_guard_attached,
        .maintenance_removed_command = maintenance_removed_command,
        .maintenance_revoked_guard = maintenance_revoked_guard,
        .maintenance_revocation = maintenance_revocation,
        .revoked_finalization = revoked_finalization,
        .submission_cleanup_error = submission_cleanup_error,
        .expired_scope_current = expired_scope_current,
        .child_expired_read = child_expired_read,
    };
    return readiness_waited && queued_command_delivery_assertions(delivery) &&
           queued_command_revocation_assertions(revocation);
}

[[nodiscard]] auto empty_queue_polling_requires_saved_controller(privilege::Broker &broker,
                                                                 privilege::KernelPeer &controller,
                                                                 privilege::KernelPeer &sibling,
                                                                 const privilege::RouteId &route)
    -> bool {
    const auto empty_read = broker.read_queued_interactive_command_internal(controller, route);
    const auto foreign_empty_read = broker.read_queued_interactive_command_internal(sibling, route);
    return check(!empty_read && empty_read.error() == privilege::Error::unavailable,
                 "authorized empty queue remains available for polling") &&
           check(!foreign_empty_read && foreign_empty_read.error() == privilege::Error::denied,
                 "empty queue still denies a foreign controller");
}

[[nodiscard]] auto queued_command_cancel_requires_the_delivered_live_controller() -> bool {
    const auto policy = privilege::RootPolicy::create(configuration());
    auto broker = policy.has_value() ? privilege::Broker::create(*policy)
                                     : privilege::Result<std::unique_ptr<privilege::Broker>>{
                                           std::unexpected{privilege::Error::denied}};
    auto controller = child_kernel_peer(1000U);
    auto sibling = child_kernel_peer(1000U);
    const privilege::RouteId route = route_id(std::byte{0x01});
    const privilege::RouteEnrollment *const enrolled =
        policy.has_value() ? policy->find_route(route) : nullptr;
    if (!broker.has_value() || !controller.has_value() || !sibling.has_value() ||
        enrolled == nullptr) {
        return check(false, "queued command cancellation fixture creates");
    }
    const privilege::Challenge challenge = challenge_for(*enrolled);
    const auto canonical = privilege::encode_invocation_record(challenge.invocation);
    const auto digest = privilege::invocation_digest(challenge.invocation);
    privilege::InvocationDigest queued_digest;
    if (digest.has_value() && digest->value.size() == queued_digest.value.size()) {
        std::ranges::copy(digest->value, queued_digest.value.begin());
    }
    privilege::RequestId scope_id;
    scope_id.value.front() = std::byte{0x61};
    privilege::RequestId request_id;
    request_id.value.front() = std::byte{0x62};
    privilege::QueueTicket ticket;
    ticket.value.front() = std::byte{0x63};
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{60};
    const privilege::Scope scope{
        .route_id = route,
        .request_id = scope_id,
        .launcher = controller->peer().process(),
        .deadline =
            std::chrono::duration_cast<std::chrono::nanoseconds>(deadline.time_since_epoch()),
    };
    const auto installed = canonical.has_value() && digest.has_value()
                               ? privilege::BrokerTestAccess::install_queued_read_fixture(
                                     **broker,
                                     {
                                         .route = enrolled->route,
                                         .owner = sibling->peer().process(),
                                         .deadline = deadline,
                                         .scope = scope,
                                     },
                                     controller->peer(), sibling->peer(), request_id, ticket,
                                     queued_digest, *canonical)
                               : privilege::Result<void>{std::unexpected{privilege::Error::denied}};
    const auto before_delivery =
        installed.has_value() ? (*broker)->cancel_queued_interactive_command_internal(
                                    controller->peer(), request_id, ticket, route)
                              : privilege::Result<void>{std::unexpected{privilege::Error::denied}};
    const auto dispatch =
        installed.has_value()
            ? (*broker)->read_queued_interactive_command_internal(controller->peer(), route)
            : privilege::Result<privilege::QueuedInteractiveCommandDispatch>{
                  std::unexpected{privilege::Error::denied}};
    privilege::QueueTicket copied_ticket = ticket;
    copied_ticket.value[1] = std::byte{0x64};
    privilege::RouteId wrong_route = route;
    wrong_route.value[1] = std::byte{0x65};
    const auto copied_ticket_cancel = (*broker)->cancel_queued_interactive_command_internal(
        controller->peer(), request_id, copied_ticket, route);
    const auto wrong_scope_cancel = (*broker)->cancel_queued_interactive_command_internal(
        controller->peer(), request_id, ticket, wrong_route);
    const auto sibling_cancel = (*broker)->cancel_queued_interactive_command_internal(
        sibling->peer(), request_id, ticket, route);
    privilege::BrokerTestAccess::mark_queued_command_prepared(**broker, request_id);
    const auto prepared_cancel = (*broker)->cancel_queued_interactive_command_internal(
        controller->peer(), request_id, ticket, route);
    const auto replay_cancel = (*broker)->cancel_queued_interactive_command_internal(
        controller->peer(), request_id, ticket, route);
    if (!empty_queue_polling_requires_saved_controller(**broker, controller->peer(),
                                                       sibling->peer(), route)) {
        return false;
    }

    privilege::RequestId committed_request;
    committed_request.value.front() = std::byte{0x66};
    privilege::QueueTicket committed_ticket;
    committed_ticket.value.front() = std::byte{0x67};
    const auto committed_installed =
        canonical.has_value() ? privilege::BrokerTestAccess::install_queued_read_fixture(
                                    **broker,
                                    {
                                        .route = enrolled->route,
                                        .owner = sibling->peer().process(),
                                        .deadline = deadline,
                                        .scope = scope,
                                    },
                                    controller->peer(), sibling->peer(), committed_request,
                                    committed_ticket, queued_digest, *canonical)
                              : privilege::Result<void>{std::unexpected{privilege::Error::denied}};
    const auto committed_dispatch =
        committed_installed.has_value()
            ? (*broker)->read_queued_interactive_command_internal(controller->peer(), route)
            : privilege::Result<privilege::QueuedInteractiveCommandDispatch>{
                  std::unexpected{privilege::Error::denied}};
    privilege::BrokerTestAccess::mark_queued_command_committed(**broker, committed_request);
    const auto committed_cancel = (*broker)->cancel_queued_interactive_command_internal(
        controller->peer(), committed_request, committed_ticket, route);
    privilege::BrokerTestAccess::mark_queued_command_terminal(**broker, committed_request);
    const auto terminal_cancel = (*broker)->cancel_queued_interactive_command_internal(
        controller->peer(), committed_request, committed_ticket, route);
    privilege::BrokerTestAccess::mark_queued_command_unknown(**broker, committed_request);
    const auto unknown_cancel = (*broker)->cancel_queued_interactive_command_internal(
        controller->peer(), committed_request, committed_ticket, route);
    const auto parent_closed =
        privilege::BrokerTestAccess::close_queued_parent(**broker, sibling->peer(), route);
    const auto parent_closed_cancel = (*broker)->cancel_queued_interactive_command_internal(
        controller->peer(), committed_request, committed_ticket, route);

    return check(installed.has_value(), "queued command cancellation fixture installs") &&
           check(!before_delivery.has_value() &&
                     before_delivery.error() == privilege::Error::denied,
                 "queued command cancellation requires PIRD delivery") &&
           check(dispatch.has_value(), "controller receives queued command before cancellation") &&
           check(!copied_ticket_cancel.has_value() &&
                     copied_ticket_cancel.error() == privilege::Error::denied,
                 "copied ticket cannot cancel queued command") &&
           check(!wrong_scope_cancel.has_value() &&
                     wrong_scope_cancel.error() == privilege::Error::denied,
                 "wrong route scope cannot cancel queued command") &&
           check(!sibling_cancel.has_value() && sibling_cancel.error() == privilege::Error::denied,
                 "same-UID sibling cannot cancel queued command") &&
           check(prepared_cancel.has_value(),
                 "prepared uncommitted command cancellation succeeds") &&
           check(!replay_cancel.has_value() && replay_cancel.error() == privilege::Error::denied,
                 "queued command cancellation cannot replay") &&
           check(committed_installed.has_value() && committed_dispatch.has_value(),
                 "committed cancellation fixture receives PIRD delivery") &&
           check(!committed_cancel.has_value() &&
                     committed_cancel.error() == privilege::Error::denied,
                 "committed command cannot be relabeled not-started") &&
           check(!terminal_cancel.has_value() &&
                     terminal_cancel.error() == privilege::Error::denied,
                 "terminal command cannot be relabeled not-started") &&
           check(!unknown_cancel.has_value() && unknown_cancel.error() == privilege::Error::denied,
                 "unknown command cannot be relabeled not-started") &&
           check(parent_closed.has_value(), "parent close discards its queued command records") &&
           check(!parent_closed_cancel.has_value() &&
                     parent_closed_cancel.error() == privilege::Error::denied,
                 "parent-close cancellation refuses");
}

[[nodiscard]] auto queued_command_query_requires_the_original_live_wrapper() -> bool {
    const auto policy = privilege::RootPolicy::create(configuration());
    auto broker = policy.has_value() ? privilege::Broker::create(*policy)
                                     : privilege::Result<std::unique_ptr<privilege::Broker>>{
                                           std::unexpected{privilege::Error::denied}};
    auto controller = child_kernel_peer(1000U);
    auto owner = child_kernel_peer(1000U);
    auto sibling = child_kernel_peer(1000U);
    const privilege::RouteId route = route_id(std::byte{0x01});
    const privilege::RouteEnrollment *const enrolled =
        policy.has_value() ? policy->find_route(route) : nullptr;
    if (!broker.has_value() || !controller.has_value() || !owner.has_value() ||
        !sibling.has_value() || enrolled == nullptr) {
        return check(false, "queued command query fixture creates");
    }
    const auto canonical = privilege::encode_invocation_record(challenge_for(*enrolled).invocation);
    const auto digest = privilege::invocation_digest(challenge_for(*enrolled).invocation);
    privilege::InvocationDigest queued_digest;
    if (digest.has_value()) {
        std::ranges::copy(digest->value, queued_digest.value.begin());
    }
    privilege::RequestId scope_id;
    scope_id.value.front() = std::byte{0x71};
    privilege::RequestId request_id;
    request_id.value.front() = std::byte{0x72};
    privilege::QueueTicket ticket;
    ticket.value.front() = std::byte{0x73};
    privilege::RequestId signaled_request_id;
    signaled_request_id.value.front() = std::byte{0x74};
    privilege::QueueTicket signaled_ticket;
    signaled_ticket.value.front() = std::byte{0x75};
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{60};
    const privilege::Scope scope{
        .route_id = route,
        .request_id = scope_id,
        .launcher = controller->peer().process(),
        .deadline =
            std::chrono::duration_cast<std::chrono::nanoseconds>(deadline.time_since_epoch()),
    };
    const privilege::RouteLease lease{
        .route = enrolled->route,
        .owner = owner->peer().process(),
        .deadline = deadline,
        .scope = scope,
    };
    const auto installed = canonical.has_value() && digest.has_value()
                               ? privilege::BrokerTestAccess::install_queued_read_fixture(
                                     **broker, lease, controller->peer(), owner->peer(), request_id,
                                     ticket, queued_digest, *canonical)
                               : privilege::Result<void>{std::unexpected{privilege::Error::denied}};
    const auto pending = (*broker)->query_queued_interactive_terminal_internal(
        owner->peer(), request_id, ticket, route);
    const auto signaled_installed =
        installed.has_value() ? privilege::BrokerTestAccess::install_queued_read_fixture(
                                    **broker, lease, controller->peer(), owner->peer(),
                                    signaled_request_id, signaled_ticket, queued_digest, *canonical)
                              : privilege::Result<void>{std::unexpected{privilege::Error::denied}};
    const auto proxy = (*broker)->query_queued_interactive_terminal_internal(
        controller->peer(), request_id, ticket, route);
    const auto sibling_query = (*broker)->query_queued_interactive_terminal_internal(
        sibling->peer(), request_id, ticket, route);
    privilege::QueueTicket copied_ticket = ticket;
    copied_ticket.value[1] = std::byte{0x74};
    const auto copied_ticket_query = (*broker)->query_queued_interactive_terminal_internal(
        owner->peer(), request_id, copied_ticket, route);
    privilege::RouteId wrong_route = route;
    wrong_route.value[1] = std::byte{0x75};
    const auto wrong_route_query = (*broker)->query_queued_interactive_terminal_internal(
        owner->peer(), request_id, ticket, wrong_route);
    privilege::RequestId missing_request_id;
    missing_request_id.value.front() = std::byte{0x76};
    const auto missing_query = (*broker)->query_queued_interactive_terminal_internal(
        owner->peer(), missing_request_id, ticket, route);
    const auto committed = privilege::BrokerTestAccess::set_queued_verified_result_for_test(
        **broker, request_id, route, {.request_id = request_id, .outcome = privilege::Committed{}});
    const auto committed_query = (*broker)->query_queued_interactive_terminal_internal(
        owner->peer(), request_id, ticket, route);
    const auto exited = privilege::BrokerTestAccess::set_queued_verified_result_for_test(
        **broker, request_id, route,
        {
            .request_id = request_id,
            .outcome = privilege::Finished{privilege::Exited{.status = 42}},
        });
    const auto signaled = privilege::BrokerTestAccess::set_queued_verified_result_for_test(
        **broker, signaled_request_id, route,
        {
            .request_id = signaled_request_id,
            .outcome = privilege::Finished{privilege::Signaled{.signal = 15}},
        });
    const auto signaled_query = (*broker)->query_queued_interactive_terminal_internal(
        owner->peer(), signaled_request_id, signaled_ticket, route);
    privilege::BrokerTestAccess::expire_queued_command(**broker, request_id);
    const auto expired = (*broker)->query_queued_interactive_terminal_internal(
        owner->peer(), request_id, ticket, route);
    const auto parent_closed =
        privilege::BrokerTestAccess::close_queued_parent(**broker, owner->peer(), route);
    const auto closed = (*broker)->query_queued_interactive_terminal_internal(
        owner->peer(), request_id, ticket, route);
    const auto maintenance = (*broker)->enter_maintenance_internal();
    const auto maintained = (*broker)->query_queued_interactive_terminal_internal(
        owner->peer(), request_id, ticket, route);
    privilege::BrokerTestAccess::invalidate_queued_owner_pidfd(**broker, request_id);
    const auto stale = (*broker)->query_queued_interactive_terminal_internal(
        owner->peer(), request_id, ticket, route);
    return check(installed.has_value() && signaled_installed.has_value() && pending.has_value() &&
                     pending->status == privilege::QueuedCommandStatus::pending,
                 "original wrapper reads pending native queue state") &&
           check(!proxy.has_value() && proxy.error() == privilege::Error::denied,
                 "controller proxy cannot query original wrapper command") &&
           check(!sibling_query.has_value() && sibling_query.error() == privilege::Error::denied,
                 "same-UID sibling cannot query original wrapper command") &&
           check(!copied_ticket_query.has_value() &&
                     copied_ticket_query.error() == privilege::Error::denied &&
                     !wrong_route_query.has_value() &&
                     wrong_route_query.error() == privilege::Error::denied &&
                     !missing_query.has_value() &&
                     missing_query.error() == privilege::Error::denied,
                 "copied ticket, wrong route, and missing record cannot query "
                 "queued command") &&
           check(committed.has_value() && committed_query.has_value() &&
                     committed_query->status == privilege::QueuedCommandStatus::committed,
                 "verified native commit projects as committed") &&
           check(exited.has_value() && signaled.has_value() && expired.has_value() &&
                     expired->status == privilege::QueuedCommandStatus::exited &&
                     expired->code == std::optional<std::uint8_t>{42U} &&
                     signaled_query.has_value() &&
                     signaled_query->status == privilege::QueuedCommandStatus::signaled &&
                     signaled_query->code == std::optional<std::uint8_t>{15U},
                 "verified native terminal results project exactly") &&
           check(parent_closed.has_value() && closed.has_value() &&
                     closed->status == privilege::QueuedCommandStatus::exited,
                 "parent close retains known terminal result") &&
           check(maintenance.has_value() && maintained.has_value() &&
                     maintained->status == privilege::QueuedCommandStatus::exited,
                 "maintenance retains native known terminal result") &&
           check(!stale.has_value() && stale.error() == privilege::Error::denied,
                 "stale or reused wrapper identity cannot query retained result");
}

[[nodiscard]] auto already_closed_scope_revocation_preserves_a_replacement() -> bool {
    const auto policy = privilege::RootPolicy::create(configuration());
    auto broker = policy.has_value() ? privilege::Broker::create(*policy)
                                     : privilege::Result<std::unique_ptr<privilege::Broker>>{
                                           std::unexpected{privilege::Error::denied}};
    std::ifstream boot_file{"/proc/sys/kernel/random/boot_id"};
    std::string boot;
    std::getline(boot_file, boot);
    const std::filesystem::path directory{"/var/lib/omarchy-privilege/scopes"};
    std::error_code error;
    std::filesystem::create_directories(directory, error);
    privilege::RequestId old_scope;
    old_scope.value.fill(std::byte{0x71});
    const auto route = route_id(std::byte{1});
    const std::string scope_hex = "71717171717171717171717171717171";
    const auto file = directory / ("s-" + scope_hex);
    const std::string record = "OAPR-S1\n" + scope_hex + "\n01" + std::string(30U, '0') +
                               "\n1\n0\n1\n1\n1\n" + boot + "\n" + std::string(32U, 'a') +
                               "\n1000\n1\n1\n2\n";
    if (!broker.has_value() || error || boot.size() != 36U || !write_text_file(file, record) ||
        ::chmod(file.c_str(), 0600U) != 0) {
        return check(false, "closed-scope revocation fixture creates");
    }
    const auto repeated = (*broker)->revoke_interactive_internal(route, old_scope);
    const auto wrong_route =
        (*broker)->revoke_interactive_internal(route_id(std::byte{2}), old_scope);
    privilege::RequestId new_scope;
    new_scope.value.fill(std::byte{0x72});
    const privilege::ProcessIdentity launcher{.uid = 1000U, .pid = 42, .start_identity = 43U};
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{60};
    privilege::RouteLease replacement{
        .route = policy->routes().front().route,
        .owner = launcher,
        .deadline = deadline,
        .scope =
            privilege::Scope{
                .route_id = route,
                .request_id = new_scope,
                .launcher = launcher,
                .deadline = std::chrono::duration_cast<std::chrono::nanoseconds>(
                    deadline.time_since_epoch()),
            },
    };
    privilege::BrokerTestAccess::install_route_lease(**broker, std::move(replacement));
    const auto old_disconnect = (*broker)->revoke_interactive_internal(route, old_scope);
    const auto current =
        (*broker)->interactive_scope_is_current_internal(route, new_scope, launcher);
    std::filesystem::remove(file, error);
    return check(repeated.has_value(), "already closed scope revocation is idempotent") &&
           check(!wrong_route.has_value(),
                 "scope revocation remains bound to its recorded route") &&
           check(old_disconnect.has_value() && current.has_value(),
                 "old frontend disconnect cannot revoke the replacement scope");
}

[[nodiscard]] auto broker_operations_in_disabled_runtime() -> bool {
    return lease_records_key_scope() && broker_route_lifecycle_allows_later_enrolled_process() &&
           broker_internal_close_authenticates_before_controller_cleanup() &&
           already_closed_scope_revocation_preserves_a_replacement() &&
           broker_route_lifecycle_is_fail_closed() &&
           broker_accepts_each_enrolled_key_for_each_route() &&
           broker_reclaims_routes_and_refuses_privileged_operations() &&
           broker_scope_launch_refuses_without_root_scope_environment() &&
           interactive_scope_currentness_refuses_reopened_route_key() &&
           interactive_scope_selected_key_follows_the_lease() &&
           onward_lease_key_follows_the_lease_and_refuses_stale_leases() &&
           interactive_child_deadline_is_bounded_by_parent_and_six_hundred_seconds() &&
           queued_command_read_requires_the_saved_live_controller() &&
           queued_command_cancel_requires_the_delivered_live_controller() &&
           queued_command_query_requires_the_original_live_wrapper();
}

[[nodiscard]] auto isolated_disabled_runtime_broker_operations() -> bool {
    const std::filesystem::path root =
        std::filesystem::current_path() / ("broker-disabled-runtime-" + std::to_string(::getpid()));
    std::error_code error;
    if (!std::filesystem::create_directory(root, error) || error ||
        !write_text_file(root / ".nobackup", "")) {
        return check(false, "isolated broker runtime root created");
    }
    std::array<int, 2> ready{-1, -1};
    std::array<int, 2> mapped{-1, -1};
    if (::pipe2(ready.data(), O_CLOEXEC) != 0 || ::pipe2(mapped.data(), O_CLOEXEC) != 0) {
        close_descriptors(ready);
        close_descriptors(mapped);
        std::filesystem::remove_all(root, error);
        return check(false, "isolated broker runtime pipes created");
    }
    const int child = ::fork();
    if (child < 0) {
        close_descriptors(ready);
        close_descriptors(mapped);
        std::filesystem::remove_all(root, error);
        return check(false, "isolated broker runtime child created");
    }
    if (child == 0) {
        (void)::close(ready[0]);
        (void)::close(mapped[1]);
        const char ready_signal{'R'};
        char mapped_signal{};
        const bool prepared = ::unshare(CLONE_NEWUSER) == 0 &&
                              write_text_file("/proc/self/setgroups", "deny\n") &&
                              ::write(ready[1], &ready_signal, 1U) == 1 &&
                              ::read(mapped[0], &mapped_signal, 1U) == 1 && mapped_signal == 'M';
        (void)::close(ready[1]);
        (void)::close(mapped[0]);
        const bool namespace_root =
            prepared && ::setresgid(0U, 0U, 0U) == 0 && ::setresuid(0U, 0U, 0U) == 0;
        _exit(namespace_root && enter_isolated_disabled_runtime(root) &&
                      broker_operations_in_disabled_runtime()
                  ? 0
                  : 1);
    }
    (void)::close(ready[1]);
    (void)::close(mapped[0]);
    char ready_signal{};
    const bool prepared = ::read(ready[0], &ready_signal, 1U) == 1 && ready_signal == 'R';
    const bool mapped_ids = prepared && map_isolated_namespace(child);
    const char mapped_signal{'M'};
    const bool released = mapped_ids && ::write(mapped[1], &mapped_signal, 1U) == 1;
    (void)::close(ready[0]);
    (void)::close(mapped[1]);
    int status{};
    auto waited = ::waitpid(child, &status, 0);
    while (waited < 0 && errno == EINTR) {
        waited = ::waitpid(child, &status, 0);
    }
    std::filesystem::remove_all(root, error);
    return check(released && waited == child && status == 0 && !error,
                 "isolated disabled runtime broker operations");
}

[[nodiscard]] auto target_challenge_signing_is_policy_bound() -> bool {
    const auto policy = privilege::RootPolicy::create(configuration());
    if (!policy.has_value()) {
        return check(false, "policy for target challenge signing");
    }
    const privilege::RouteEnrollment *const route = policy->find_route(route_id(std::byte{0x01}));
    if (route == nullptr) {
        return check(false, "route for target challenge signing");
    }
    const privilege::TargetChallengeSigningRequest request{
        .challenge = challenge_for(*route),
        .private_key = "/var/lib/omarchy-privilege/target-broker",
    };
    auto wrong_purpose = request;
    wrong_purpose.challenge.purpose = privilege::SignedPurpose::origin;
    auto wrong_target = request;
    wrong_target.challenge.target = identity("different-target");
    auto wrong_requester = request;
    wrong_requester.challenge.requester = identity("different-requester");
    auto wrong_seat = request;
    wrong_seat.challenge.seat = identity("different-seat");
    auto wrong_route = request;
    wrong_route.challenge.route_id = route_id(std::byte{0x7f});
    auto wrong_caller = request;
    wrong_caller.challenge.caller.uid = 1'001U;
    auto wrong_policy = request;
    ++wrong_policy.challenge.policy_generation;
    auto zero_nonce = request;
    zero_nonce.challenge.nonce.value = {};
    auto wrong_key = request;
    wrong_key.challenge.selected_key = key("SHA256:untrusted");
    return check(!privilege::sign_target_challenge(*policy, wrong_purpose).has_value(),
                 "nonchallenge purpose refused before signer") &&
           check(!privilege::sign_target_challenge(*policy, wrong_target).has_value(),
                 "target outside enrolled route refused before signer") &&
           check(!privilege::sign_target_challenge(*policy, wrong_requester).has_value(),
                 "requester outside enrolled route refused before signer") &&
           check(!privilege::sign_target_challenge(*policy, wrong_seat).has_value(),
                 "seat outside enrolled route refused before signer") &&
           check(!privilege::sign_target_challenge(*policy, wrong_route).has_value(),
                 "route outside enrollment refused before signer") &&
           check(!privilege::sign_target_challenge(*policy, wrong_caller).has_value(),
                 "caller outside enrollment refused before signer") &&
           check(!privilege::sign_target_challenge(*policy, wrong_policy).has_value(),
                 "stale policy generation refused before signer") &&
           check(!privilege::sign_target_challenge(*policy, zero_nonce).has_value(),
                 "empty nonce refused before signer") &&
           check(!privilege::sign_target_challenge(*policy, wrong_key).has_value(),
                 "selected key outside enrollment refused before signer");
}

[[nodiscard]] auto origin_attestation_signing_is_policy_bound() -> bool {
    const auto policy = privilege::RootPolicy::create(configuration());
    if (!policy.has_value()) {
        return check(false, "policy for origin attestation signing");
    }
    const privilege::RouteEnrollment *const route = policy->find_route(route_id(std::byte{0x01}));
    if (route == nullptr) {
        return check(false, "route for origin attestation signing");
    }
    const auto challenge = challenge_for(*route);
    const auto digest = privilege::invocation_digest(challenge.invocation);
    if (!digest.has_value()) {
        return check(false, "origin invocation digest");
    }
    const privilege::OriginAttestationSigningRequest request{
        .attestation =
            {
                .route_id = route->route.id,
                .request_id = challenge.request_id,
                .target_nonce = challenge.nonce,
                .requester_caller = challenge.caller,
                .invocation_digest = *digest,
                .requester_broker = route->requester_broker,
                .signature = {},
            },
        .private_key = "/var/lib/omarchy-privilege/requester-broker",
    };
    auto wrong_route = request;
    wrong_route.attestation.route_id = route_id(std::byte{0x7f});
    auto zero_request = request;
    zero_request.attestation.request_id.value = {};
    auto zero_nonce = request;
    zero_nonce.attestation.target_nonce.value = {};
    auto wrong_digest = request;
    wrong_digest.attestation.invocation_digest.value.pop_back();
    auto wrong_caller = request;
    wrong_caller.attestation.requester_caller.uid = 1'001U;
    auto wrong_key = request;
    wrong_key.attestation.requester_broker = identity("untrusted-broker");
    return check(!privilege::sign_origin_attestation(*policy, wrong_route).has_value(),
                 "origin route outside enrollment refused before signer") &&
           check(!privilege::sign_origin_attestation(*policy, zero_request).has_value(),
                 "origin zero request ID refused before signer") &&
           check(!privilege::sign_origin_attestation(*policy, zero_nonce).has_value(),
                 "origin zero target nonce refused before signer") &&
           check(!privilege::sign_origin_attestation(*policy, wrong_digest).has_value(),
                 "origin malformed invocation digest refused before signer") &&
           check(!privilege::sign_origin_attestation(*policy, wrong_caller).has_value(),
                 "origin caller outside enrollment refused before signer") &&
           check(!privilege::sign_origin_attestation(*policy, wrong_key).has_value(),
                 "origin requester broker outside enrollment refused before "
                 "signer");
}

[[nodiscard]] auto
matches_signed_challenge(const privilege::Result<privilege::SignedChallenge> &signed_challenge,
                         const privilege::Result<privilege::Bytes> &expected,
                         const privilege::Bytes &prefix, const privilege::MachineIdentity &signer)
    -> bool {
    if (!signed_challenge.has_value() || !expected.has_value()) {
        return false;
    }
    const privilege::ByteView signature{signed_challenge->signature};
    return signed_challenge->frame == *expected &&
           signature.size() == prefix.size() + expected->size() &&
           std::ranges::equal(signature.first(prefix.size()), prefix) &&
           std::ranges::equal(signature.subspan(prefix.size()), *expected) &&
           signed_challenge->signer.pinned_key == signer.pinned_key;
}

[[nodiscard]] auto
origin_signer_matches_fixture(const privilege::Result<privilege::RootPolicy> &policy,
                              const privilege::RouteEnrollment *route) -> bool {
    if (!policy.has_value() || route == nullptr) {
        return false;
    }
    const auto challenge = challenge_for(*route);
    const auto digest = privilege::invocation_digest(challenge.invocation);
    if (!digest.has_value()) {
        return false;
    }
    const privilege::OriginAttestation origin{
        .route_id = route->route.id,
        .request_id = challenge.request_id,
        .target_nonce = challenge.nonce,
        .requester_caller = challenge.caller,
        .invocation_digest = *digest,
        .requester_broker = route->requester_broker,
        .signature = {},
    };
    const auto signed_origin = privilege::sign_origin_attestation(
        *policy, privilege::OriginAttestationSigningRequest{
                     .attestation = origin,
                     .private_key = "/var/lib/omarchy-privilege/target-broker",
                 });
    const auto record = privilege::encode_origin_attestation_record(origin);
    const privilege::Bytes prefix = bytes("fixture-origin-signature:");
    if (!signed_origin.has_value() || !record.has_value() ||
        signed_origin->signature.size() != prefix.size() + record->size()) {
        return false;
    }
    return std::ranges::equal(std::span{signed_origin->signature}.first(prefix.size()), prefix) &&
           std::ranges::equal(std::span{signed_origin->signature}.subspan(prefix.size()),
                              *record) &&
           privilege::verify_origin_attestation(*signed_origin, *route, origin.target_nonce,
                                                *digest)
               .has_value();
}

[[nodiscard]] auto target_challenge_signer_isolated_fixture() -> bool {
    const std::filesystem::path root =
        std::filesystem::current_path() / ("broker-signer-fixture-" + std::to_string(::getpid()));
    std::error_code create_error;
    if (!std::filesystem::create_directory(root, create_error)) {
        return false;
    }
    const bool no_backup = write_text_file(root / ".nobackup", "");
    const int child = no_backup ? ::fork() : -1;
    if (child == 0) {
        if (!enter_isolated_root(root)) {
            _exit(1);
        }
        std::error_code error;
        const bool directories =
            std::filesystem::create_directories("/var/lib/omarchy-privilege", error) && !error;
        constexpr std::string_view helper =
            "#!/bin/sh\n"
            "[ \"$1\" = --purpose ] && [ \"$3\" = --key ] || exit 64\n"
            "[ \"$4\" = /var/lib/omarchy-privilege/target-broker ] || exit 64\n"
            "case \"$2\" in challenge|origin) ;; *) exit 64 ;; esac\n"
            "printf fixture-$2-signature:; /bin/cat\n";
        constexpr std::string_view verifier =
            "#!/bin/python3\n"
            "import sys\n"
            "request = sys.stdin.buffer.read()\n"
            "if not request.startswith(b'PVRQ\\x01') or request[5] not in (1, 2):\n"
            "    sys.exit(64)\n"
            "purpose = b'challenge' if request[5] == 1 else b'origin'\n"
            "expected_key = bytes.fromhex(\n"
            "    "
            "'0000000b7373682d65643235353139000000202122232425262728292a2b2c2d2e2f3"
            "0313233343536373"
            "8393a3b3c3d3e3f40' if request[5] == 1 else\n"
            "    "
            "'0000000b7373682d65643235353139000000200102030405060708090a0b0c0d0e0f1"
            "0111213141516171"
            "8191a"
            "1b1c1d1e1f20')\n"
            "offset = 6\n"
            "def field():\n"
            "    global offset\n"
            "    if offset + 4 > len(request):\n"
            "        sys.exit(64)\n"
            "    size = int.from_bytes(request[offset:offset + 4], 'big')\n"
            "    offset += 4\n"
            "    if offset + size > len(request):\n"
            "        sys.exit(64)\n"
            "    value = request[offset:offset + size]\n"
            "    offset += size\n"
            "    return value\n"
            "key = field()\n"
            "record = field()\n"
            "signature = field()\n"
            "if offset != len(request) or key != expected_key or "
            "signature != b'fixture-' + purpose + b'-signature:' + record:\n"
            "    sys.exit(64)\n"
            "sys.stdout.buffer.write(b'PVFY\\x01' + bytes([request[5]]) + "
            "len(key).to_bytes(4, "
            "'big') + key + "
            "len(record).to_bytes(4, 'big') + record)\n";
        const bool files =
            directories && write_text_file("/var/lib/omarchy-privilege/target-broker", "fixture") &&
            ::chmod("/var/lib/omarchy-privilege/target-broker", 0600) == 0 &&
            write_text_file("/usr/libexec/omarchy-privilege/privilege-broker-sign", helper) &&
            ::chmod("/usr/libexec/omarchy-privilege/privilege-broker-sign", 0755) == 0 &&
            write_text_file("/usr/libexec/omarchy-privilege/privilege-verify", verifier) &&
            ::chmod("/usr/libexec/omarchy-privilege/privilege-verify", 0755) == 0;
        const auto policy = privilege::RootPolicy::create(configuration());
        const privilege::RouteEnrollment *const route =
            policy.has_value() ? policy->find_route(route_id(std::byte{0x01})) : nullptr;
        const auto signed_challenge =
            route != nullptr ? privilege::sign_target_challenge(
                                   *policy,
                                   privilege::TargetChallengeSigningRequest{
                                       .challenge = challenge_for(*route),
                                       .private_key = "/var/lib/omarchy-privilege/target-broker",
                                   })
                             : privilege::Result<privilege::SignedChallenge>{
                                   std::unexpected{privilege::Error::unavailable}};
        const auto expected = route != nullptr
                                  ? privilege::encode_challenge(challenge_for(*route))
                                  : privilege::Result<privilege::Bytes>{
                                        std::unexpected{privilege::Error::unavailable}};
        const bool exact_frame =
            route != nullptr &&
            matches_signed_challenge(signed_challenge, expected,
                                     bytes("fixture-challenge-signature:"), route->target_broker);
        const bool exact_origin = origin_signer_matches_fixture(policy, route);
        bool boot_identity_refused{};
        if (route != nullptr) {
            auto stale_boot = challenge_for(*route);
            stale_boot.broker_boot_identity = {.value = bytes("different-boot")};
            const auto rejected = privilege::sign_target_challenge(
                *policy, privilege::TargetChallengeSigningRequest{
                             .challenge = std::move(stale_boot),
                             .private_key = "/var/lib/omarchy-privilege/target-broker",
                         });
            boot_identity_refused = !rejected.has_value();
        }
        auto wrong_configuration = configuration();
        wrong_configuration.routes.front().target_broker = broker_identity(97U);
        const auto wrong_policy = privilege::RootPolicy::create(wrong_configuration);
        const privilege::RouteEnrollment *const wrong_route =
            wrong_policy.has_value() ? wrong_policy->find_route(route_id(std::byte{0x01}))
                                     : nullptr;
        const auto wrong_signer =
            wrong_route != nullptr
                ? privilege::sign_target_challenge(
                      *wrong_policy,
                      privilege::TargetChallengeSigningRequest{
                          .challenge = challenge_for(*wrong_route),
                          .private_key = "/var/lib/omarchy-privilege/target-broker",
                      })
                : privilege::Result<privilege::SignedChallenge>{
                      std::unexpected{privilege::Error::unavailable}};
        _exit(files && exact_frame && exact_origin && boot_identity_refused &&
                      !wrong_signer.has_value()
                  ? 0
                  : 1);
    }
    int status{};
    const bool waited = child > 0 && ::waitpid(child, &status, 0) == child;
    std::error_code remove_error;
    std::filesystem::remove_all(root, remove_error);
    return waited && status == 0 && !remove_error;
}

[[nodiscard]] auto write_v2_signer_fixture_files() -> bool {
    std::error_code error;
    constexpr std::string_view signer =
        "#!/bin/sh\n"
        "[ \"$1\" = --purpose ] && [ \"$3\" = --key ] || exit 64\n"
        "[ \"$4\" = /var/lib/omarchy-privilege/target-broker ] || exit 64\n"
        "case \"$2\" in challenge|origin|challenge-v2|challenge-v4) ;; *) exit 64 ;; esac\n"
        "printf fixture-$2-signature:; /bin/cat\n";
    constexpr std::string_view verifier =
        "#!/bin/python3\n"
        "import sys\n"
        "request = sys.stdin.buffer.read()\n"
        "if not request.startswith(b'PVRQ\\x01') or request[5] not in (1, 2, "
        "6, 8):\n"
        "    sys.exit(64)\n"
        "purposes = {1: b'challenge', 2: b'origin', 6: b'challenge-v2', 8: b'challenge-v4'}\n"
        "purpose = purposes[request[5]]\n"
        "expected_key = bytes.fromhex(\n"
        "    "
        "'0000000b7373682d65643235353139000000202122232425262728292a2b2c2d2e2f3"
        "0313233343536373"
        "8393a3b3c3d3e3f40' if request[5] in (1, 6, 8) else\n"
        "    "
        "'0000000b7373682d65643235353139000000200102030405060708090a0b0c0d0e0f1"
        "0111213141516171"
        "8191a"
        "1b1c1d1e1f20')\n"
        "offset = 6\n"
        "def field():\n"
        "    global offset\n"
        "    if offset + 4 > len(request):\n"
        "        sys.exit(64)\n"
        "    size = int.from_bytes(request[offset:offset + 4], 'big')\n"
        "    offset += 4\n"
        "    if offset + size > len(request):\n"
        "        sys.exit(64)\n"
        "    value = request[offset:offset + size]\n"
        "    offset += size\n"
        "    return value\n"
        "key = field()\n"
        "record = field()\n"
        "signature = field()\n"
        "if offset != len(request) or key != expected_key or "
        "signature != b'fixture-' + purpose + b'-signature:' + record:\n"
        "    sys.exit(64)\n"
        "sys.stdout.buffer.write(b'PVFY\\x01' + bytes([request[5]]) + "
        "len(key).to_bytes(4, 'big') + key + "
        "len(record).to_bytes(4, 'big') + record)\n";
    return std::filesystem::create_directories("/var/lib/omarchy-privilege", error) && !error &&
           write_text_file("/var/lib/omarchy-privilege/target-broker", "fixture") &&
           ::chmod("/var/lib/omarchy-privilege/target-broker", 0600) == 0 &&
           write_text_file("/usr/libexec/omarchy-privilege/privilege-broker-sign", signer) &&
           ::chmod("/usr/libexec/omarchy-privilege/privilege-broker-sign", 0755) == 0 &&
           write_text_file("/usr/libexec/omarchy-privilege/privilege-verify", verifier) &&
           ::chmod("/usr/libexec/omarchy-privilege/privilege-verify", 0755) == 0;
}

[[nodiscard]] auto sign_v2_fixture(const privilege::RootPolicy &policy,
                                   const privilege::ChallengeV2 &challenge, V2ClaimFixture &fixture,
                                   const std::filesystem::path &private_key)
    -> privilege::Result<privilege::SignedChallengeV2> {
    if (fixture.state == nullptr || fixture.claim == nullptr) {
        return std::unexpected{privilege::Error::denied};
    }
    return privilege::sign_target_challenge_v2(policy, {
                                                           .challenge = challenge,
                                                           .origin_preflight = *fixture.claim,
                                                           .origin_state = *fixture.state,
                                                           .private_key = private_key,
                                                       });
}

[[nodiscard]] auto signed_v2_fixture_is_exact(const privilege::SignedChallengeV2 &signed_challenge,
                                              const privilege::ChallengeV2 &challenge,
                                              const V2ClaimFixture &fixture) -> bool {
    if (fixture.claim == nullptr) {
        return false;
    }
    const auto expected = privilege::encode_challenge_v2(challenge);
    const privilege::Bytes prefix = bytes("fixture-challenge-v2-signature:");
    const privilege::ByteView signature{signed_challenge.signature};
    return expected.has_value() && signed_challenge.frame == *expected &&
           signature.size() == prefix.size() + expected->size() &&
           std::ranges::equal(signature.first(prefix.size()), prefix) &&
           std::ranges::equal(signature.subspan(prefix.size()), *expected) &&
           signed_challenge.origin_record == fixture.claim->origin_record() &&
           signed_challenge.origin_signature == fixture.claim->attestation().signature &&
           signed_challenge.origin_signer.pinned_key ==
               fixture.claim->requester_broker().pinned_key;
}

template <typename Mutator>
[[nodiscard]] auto v2_mutation_refused(const privilege::RootPolicy &policy,
                                       const privilege::RouteEnrollment &route,
                                       const privilege::KernelPeer &peer,
                                       const privilege::Challenge &source, Mutator mutate) -> bool {
    auto claimed = claim_for_v2_challenge(policy, route, peer, source);
    if (!claimed.has_value() || *claimed == nullptr || (*claimed)->claim == nullptr) {
        return false;
    }
    V2ClaimFixture &fixture = **claimed;
    auto candidate = v2_challenge_for(policy, route, *fixture.claim, source);
    if (!candidate.has_value()) {
        return false;
    }
    mutate(*candidate);
    return !sign_v2_fixture(policy, *candidate, fixture, "/var/lib/omarchy-privilege/target-broker")
                .has_value();
}

[[nodiscard]] auto target_challenge_v2_child(const privilege::KernelPeer &peer) -> bool {
    if (!write_v2_signer_fixture_files()) {
        return false;
    }
    const auto policy = privilege::RootPolicy::create(v2_configuration());
    if (!policy.has_value()) {
        return false;
    }
    const privilege::RouteEnrollment *const route = policy->find_route(route_id(std::byte{0x01}));
    if (route == nullptr) {
        return false;
    }
    const auto source = challenge_for(*route);
    auto claim = claim_for_v2_challenge(*policy, *route, peer, source);
    if (!claim.has_value() || *claim == nullptr || (*claim)->claim == nullptr) {
        return false;
    }
    V2ClaimFixture &fixture = **claim;
    const auto challenge = v2_challenge_for(*policy, *route, *fixture.claim, source);
    if (!challenge.has_value()) {
        return false;
    }
    const auto signed_challenge =
        sign_v2_fixture(*policy, *challenge, fixture, "/var/lib/omarchy-privilege/target-broker");
    if (!signed_challenge.has_value() ||
        !signed_v2_fixture_is_exact(*signed_challenge, *challenge, fixture)) {
        return false;
    }
    const privilege::VerifiedOriginPreflight copied_claim{*fixture.claim};
    const auto claim_replay = privilege::sign_target_challenge_v2(
        *policy, {
                     .challenge = *challenge,
                     .origin_preflight = copied_claim,
                     .origin_state = *fixture.state,
                     .private_key = "/var/lib/omarchy-privilege/target-broker",
                 });
    auto helper_failure_claim = claim_for_v2_challenge(*policy, *route, peer, source);
    if (!helper_failure_claim.has_value() || *helper_failure_claim == nullptr ||
        (*helper_failure_claim)->claim == nullptr) {
        return false;
    }
    V2ClaimFixture &helper_fixture = **helper_failure_claim;
    const auto helper_challenge = v2_challenge_for(*policy, *route, *helper_fixture.claim, source);
    if (!helper_challenge.has_value()) {
        return false;
    }
    const auto helper_failure = sign_v2_fixture(*policy, *helper_challenge, helper_fixture,
                                                "/var/lib/omarchy-privilege/not-a-broker-key");
    const auto helper_failure_replay = sign_v2_fixture(*policy, *helper_challenge, helper_fixture,
                                                       "/var/lib/omarchy-privilege/target-broker");
    return challenge->broker_boot_identity.value == policy->boot_identity().value &&
           !claim_replay.has_value() && !helper_failure.has_value() &&
           !helper_failure_replay.has_value() &&
           v2_mutation_refused(
               *policy, *route, peer, source,
               [](auto &candidate) { candidate.purpose = privilege::SignedPurpose::challenge; }) &&
           v2_mutation_refused(
               *policy, *route, peer, source,
               [](auto &candidate) { candidate.target_nonce.value.front() ^= std::byte{1}; }) &&
           v2_mutation_refused(*policy, *route, peer, source,
                               [](auto &candidate) { ++candidate.attested_original_caller.uid; }) &&
           v2_mutation_refused(
               *policy, *route, peer, source,
               [](auto &candidate) { candidate.administrator_policy.digest = bytes("1001"); }) &&
           v2_mutation_refused(*policy, *route, peer, source, [](auto &candidate) {
               candidate.origin_proof_binding.value.front() ^= std::byte{1};
           });
}

[[nodiscard]] auto two_key_v2_configuration() -> privilege::RootPolicyConfiguration {
    auto result = v2_configuration();
    const auto third_key = key("SHA256:fixture-0408");
    for (privilege::RouteEnrollment &route : result.routes) {
        std::erase_if(route.allowed_keys,
                      [&third_key](const privilege::HardwareKeyFingerprint &candidate) {
                          return candidate.value == third_key.value;
                      });
    }
    std::erase_if(result.displayed_keys,
                  [&third_key](const privilege::DisplayedHardwareKeyEnrollment &candidate) {
                      return candidate.fingerprint.value == third_key.value;
                  });
    return result;
}

// A target v4 challenge for the route's whole set with the enrolled default key as hint, then
// changed by mutate, signed under a fresh claim.
template <typename Mutator>
[[nodiscard]] auto sign_v4_fixture(const privilege::RootPolicy &policy,
                                   const privilege::RouteEnrollment &route,
                                   const privilege::KernelPeer &peer,
                                   const privilege::Challenge &source, Mutator mutate)
    -> privilege::Result<privilege::SignedChallengeV2> {
    auto claimed = claim_for_v2_challenge(policy, route, peer, source);
    if (!claimed.has_value() || *claimed == nullptr || (*claimed)->claim == nullptr) {
        return std::unexpected{privilege::Error::unavailable};
    }
    V2ClaimFixture &fixture = **claimed;
    auto challenge = v2_challenge_for(policy, route, *fixture.claim, source);
    // Built from the route set directly, not through onward_key_choice, so that an unflagged
    // route still receives a v4 challenge to refuse.
    privilege::OnwardKeyChoice keys{
        .hint = route.route.selected_key,
        .allowed = route.allowed_keys,
    };
    std::ranges::sort(keys.allowed, std::ranges::less{}, &privilege::HardwareKeyFingerprint::value);
    if (!challenge.has_value() ||
        !privilege::set_onward_challenge_keys(*challenge, keys).has_value()) {
        return std::unexpected{privilege::Error::unavailable};
    }
    mutate(*challenge);
    auto signed_challenge =
        sign_v2_fixture(policy, *challenge, fixture, "/var/lib/omarchy-privilege/target-broker");
    if (signed_challenge.has_value()) {
        const auto expected = privilege::encode_challenge_v2(*challenge);
        const privilege::Bytes prefix = bytes("fixture-challenge-v4-signature:");
        const privilege::ByteView signature{signed_challenge->signature};
        // The fixture signer prefixes the purpose it was given, and the fixture verifier accepts
        // only a signature whose prefix names the purpose it was asked to verify under.
        if (!expected.has_value() || signed_challenge->frame != *expected ||
            signature.size() != prefix.size() + expected->size() ||
            !std::ranges::equal(signature.first(prefix.size()), prefix) ||
            !std::ranges::equal(signature.subspan(prefix.size()), *expected)) {
            return std::unexpected{privilege::Error::invalid_input};
        }
    }
    return signed_challenge;
}

[[nodiscard]] auto v4_refused(const privilege::Result<privilege::SignedChallengeV2> &result)
    -> bool {
    return !result.has_value() && result.error() == privilege::Error::denied;
}

[[nodiscard]] auto target_challenge_v4_child(const privilege::KernelPeer &peer) -> bool {
    auto flagged_configuration = two_key_v2_configuration();
    flagged_configuration.routes.front().seat_key_choice = true;
    const auto flagged = privilege::RootPolicy::create(flagged_configuration);
    const auto unflagged = privilege::RootPolicy::create(two_key_v2_configuration());
    auto three_key_configuration = flagged_configuration;
    const auto outsider = key("SHA256:fixture-0408");
    for (privilege::RouteEnrollment &route : three_key_configuration.routes) {
        route.allowed_keys.push_back(outsider);
    }
    three_key_configuration.displayed_keys.push_back({
        .label = bytes("0408"),
        .fingerprint = outsider,
        .public_key = synthetic_hardware_public_key(65U),
    });
    const auto three_keys = privilege::RootPolicy::create(three_key_configuration);
    const privilege::RouteEnrollment *const route =
        flagged.has_value() ? flagged->find_route(route_id(std::byte{0x01})) : nullptr;
    const privilege::RouteEnrollment *const unflagged_route =
        unflagged.has_value() ? unflagged->find_route(route_id(std::byte{0x01})) : nullptr;
    const privilege::RouteEnrollment *const three_key_route =
        three_keys.has_value() ? three_keys->find_route(route_id(std::byte{0x01})) : nullptr;
    // The v2 child runs first in the same isolated root and installs the fixture helpers.
    const bool helpers =
        std::filesystem::exists("/usr/libexec/omarchy-privilege/privilege-verify") ||
        write_v2_signer_fixture_files();
    if (!helpers || route == nullptr || unflagged_route == nullptr || three_key_route == nullptr) {
        return check(false, "v4 signing fixture policies load");
    }
    const auto source = challenge_for(*route);
    const auto unchanged = [](privilege::ChallengeV2 &) {};
    const auto signed_v4 = sign_v4_fixture(*flagged, *route, peer, source, unchanged);
    const bool signed_under_v4 =
        signed_v4.has_value() && privilege::is_challenge_v4(signed_v4->challenge) &&
        signed_v4->challenge.allowed_keys.size() == 2U &&
        signed_v4->challenge.hint_key.value == route->route.selected_key.value;
    const auto single = sign_v4_fixture(*flagged, *route, peer, source, [route](auto &candidate) {
        candidate.allowed_keys = {route->route.selected_key};
    });

    const auto outside_alone =
        sign_v4_fixture(*flagged, *route, peer, source, [&outsider](auto &candidate) {
            candidate.allowed_keys = {outsider};
            candidate.hint_key = outsider;
        });
    const auto outside_added =
        sign_v4_fixture(*flagged, *route, peer, source, [&outsider](auto &candidate) {
            candidate.allowed_keys.push_back(outsider);
            std::ranges::sort(candidate.allowed_keys, std::ranges::less{},
                              &privilege::HardwareKeyFingerprint::value);
        });
    const auto two_of_three = sign_v4_fixture(
        *three_keys, *three_key_route, peer, source, [three_key_route](auto &candidate) {
            auto sorted = three_key_route->allowed_keys;
            std::ranges::sort(sorted, std::ranges::less{},
                              &privilege::HardwareKeyFingerprint::value);
            sorted.pop_back();
            if (std::ranges::none_of(sorted, [&candidate](const auto &listed) {
                    return listed.value == candidate.hint_key.value;
                })) {
                candidate.hint_key = sorted.front();
            }
            candidate.allowed_keys = std::move(sorted);
        });
    const auto three_whole =
        sign_v4_fixture(*three_keys, *three_key_route, peer, source, [](auto &) {});
    const auto wrong_purpose = sign_v4_fixture(*flagged, *route, peer, source, [](auto &candidate) {
        candidate.purpose = privilege::SignedPurpose::challenge_v2;
    });
    const auto wrong_version = sign_v4_fixture(
        *flagged, *route, peer, source, [](auto &candidate) { candidate.protocol_version = 3U; });
    const auto with_selected =
        sign_v4_fixture(*flagged, *route, peer, source, [route](auto &candidate) {
            candidate.selected_key = route->route.selected_key;
        });

    // claim_match_still_accepts_v2_unchanged, on both a flagged and an unflagged route.
    const auto v2_signed = [&peer, &source](const privilege::RootPolicy &policy,
                                            const privilege::RouteEnrollment &enrolled) {
        auto claimed = claim_for_v2_challenge(policy, enrolled, peer, source);
        if (!claimed.has_value() || *claimed == nullptr || (*claimed)->claim == nullptr) {
            return false;
        }
        const auto challenge = v2_challenge_for(policy, enrolled, *(*claimed)->claim, source);
        const auto signed_challenge =
            challenge.has_value() ? sign_v2_fixture(policy, *challenge, **claimed,
                                                    "/var/lib/omarchy-privilege/target-broker")
                                  : privilege::Result<privilege::SignedChallengeV2>{
                                        std::unexpected{privilege::Error::unavailable}};
        return signed_challenge.has_value() &&
               signed_v2_fixture_is_exact(*signed_challenge, *challenge, **claimed);
    };

    return check(signed_under_v4, "broker signs v4 challenge under challenge_v4") &&
           check(signed_v4.has_value(), "claim match accepts v4 on flagged route") &&
           check(single.has_value(), "claim match accepts a single-member v4 list") &&
           check(three_whole.has_value(), "claim match accepts a three-key route's whole set") &&
           check(v4_refused(sign_v4_fixture(*unflagged, *unflagged_route, peer, source, unchanged)),
                 "claim match refuses v4 on unflagged route") &&
           check(v4_refused(outside_alone), "claim match refuses v4 with key outside route set") &&
           check(v4_refused(outside_added),
                 "claim match refuses v4 with the route set plus an outside key") &&
           check(v4_refused(two_of_three), "claim match refuses v4 with two of three keys") &&
           check(v4_refused(wrong_purpose), "claim match refuses v4 under the v2 purpose") &&
           check(v4_refused(wrong_version), "claim match refuses an unknown challenge version") &&
           check(v4_refused(with_selected), "claim match refuses v4 with a selected key") &&
           check(v2_signed(*unflagged, *unflagged_route),
                 "claim match still accepts v2 unchanged on an unflagged route") &&
           check(v2_signed(*flagged, *route), "claim match still accepts v2 on a flagged route");
}

[[nodiscard]] auto target_challenge_v2_signer_binds_claimed_origin_fixture() -> bool {
    const std::filesystem::path root = std::filesystem::current_path() /
                                       ("broker-v2-signer-fixture-" + std::to_string(::getpid()));
    std::error_code create_error;
    if (!std::filesystem::create_directory(root, create_error)) {
        return false;
    }
    auto peer = local_kernel_peer();
    const bool no_backup = write_text_file(root / ".nobackup", "");
    const int child = peer.has_value() && no_backup ? ::fork() : -1;
    if (child == 0) {
        _exit(enter_isolated_root(root) && target_challenge_v2_child(*peer) &&
                      target_challenge_v4_child(*peer)
                  ? 0
                  : 1);
    }
    int status{};
    const bool waited = child > 0 && ::waitpid(child, &status, 0) == child;
    std::error_code remove_error;
    std::filesystem::remove_all(root, remove_error);
    return waited && status == 0 && !remove_error;
}

[[nodiscard]] auto internal_prepare_refuses_unverified_local_caller() -> bool {
    const auto policy = privilege::RootPolicy::create(configuration());
    auto broker = policy.has_value() ? privilege::Broker::create(*policy)
                                     : privilege::Result<std::unique_ptr<privilege::Broker>>{
                                           std::unexpected{privilege::Error::denied}};
    auto peer = local_kernel_peer();
    if (!broker.has_value() || !peer.has_value()) {
        return false;
    }
    const privilege::PrepareRequest request{};
    const privilege::AuthorityInstance authority{};
    const std::span<const privilege::BrokerLauncherBinding> no_launchers;
    const auto prepared = (*broker)->prepare_internal(*peer, request, authority, no_launchers);
    return check(!prepared.has_value(), "internal prepare refuses a local peer "
                                        "without a verified scope and authority");
}

[[nodiscard]] auto native_writer_binding_releases_queue_writers_for_eof() -> bool {
    std::array<int, 2> pipe{-1, -1};
    if (::pipe2(pipe.data(), O_CLOEXEC) != 0) {
        return check(false, "direct writer transfer creates a kernel pipe");
    }
    const int second_queue_writer = ::fcntl(pipe[1], F_DUPFD_CLOEXEC, STDERR_FILENO + 1);
    const int native_writer = ::fcntl(pipe[1], F_DUPFD_CLOEXEC, STDERR_FILENO + 1);
    if (second_queue_writer < 0 || native_writer < 0) {
        (void)::close(pipe[0]);
        (void)::close(pipe[1]);
        if (second_queue_writer >= 0) {
            (void)::close(second_queue_writer);
        }
        if (native_writer >= 0) {
            (void)::close(native_writer);
        }
        return check(false, "direct writer transfer duplicates queue and native ownership");
    }
    privilege::OutputWriterPair queue_writers{privilege::ReceivedFd{pipe[1]},
                                              privilege::ReceivedFd{second_queue_writer}};
    pipe[1] = -1;
    privilege::QueueTicket ticket{};
    ticket.value.fill(std::byte{0x51});
    const privilege::QueueTicket retained_ticket =
        privilege::BrokerTestAccess::release_queue_writers_after_native_bind_for_test(
            std::move(queue_writers), ticket);

    pollfd before_native_close{.fd = pipe[0], .events = POLLIN, .revents = 0};
    const int before = ::poll(&before_native_close, 1U, 0);
    (void)::close(native_writer);
    pollfd after_native_close{.fd = pipe[0], .events = POLLIN, .revents = 0};
    const int after = ::poll(&after_native_close, 1U, 0);
    std::byte byte{};
    const ssize_t read_count = after > 0 ? ::read(pipe[0], &byte, sizeof(byte)) : -1;
    (void)::close(pipe[0]);

    return check(before == 0, "native writer keeps the requester reader open "
                              "after queue transfer") &&
           check(after > 0 &&
                     (static_cast<unsigned short>(after_native_close.revents) &
                      static_cast<unsigned short>(POLLHUP)) != 0U &&
                     read_count == 0,
                 "requester reader reaches EOF after native writer closes") &&
           check(retained_ticket.value == ticket.value,
                 "queue ticket metadata remains after writer ownership transfer");
}

[[nodiscard]] auto origin_preflight_refuses_local_peer_before_owner_creation() -> bool {
    const auto policy = privilege::RootPolicy::create(configuration());
    auto broker = policy.has_value() ? privilege::Broker::create(*policy)
                                     : privilege::Result<std::unique_ptr<privilege::Broker>>{
                                           std::unexpected{privilege::Error::denied}};
    auto peer = local_kernel_peer();
    if (!broker.has_value() || !peer.has_value()) {
        return false;
    }
    const auto activated =
        (*broker)->activate_origin_route_internal(*peer, route_id(std::byte{0x01}));
    const std::span<const privilege::BrokerLauncherBinding> no_launchers;
    const auto closed =
        (*broker)->close_origin_route_internal(route_id(std::byte{0x01}), no_launchers);
    const bool target_api_refused =
        ::geteuid() == 0 || (!closed.has_value() && closed.error() == privilege::Error::denied);
    return check(!activated.has_value() && activated.error() == privilege::Error::denied,
                 "origin preflight refuses local peers before creating an owner "
                 "or job") &&
           check(target_api_refused, "origin preflight target lifecycle requires root");
}

class RefusingOnwardPrecommitBinder final : public privilege::OnwardPrecommitBinder {
  public:
    [[nodiscard]] auto bind(const privilege::OwnedJob &) -> privilege::Result<void> override {
        invoked_ = true;
        return std::unexpected{privilege::Error::denied};
    }

    [[nodiscard]] auto invoked() const noexcept -> bool { return invoked_; }

  private:
    bool invoked_{};
};

[[nodiscard]] auto onward_prepare_and_sign_refuses_local_peer() -> bool {
    const auto policy = privilege::RootPolicy::create(configuration());
    auto broker = policy.has_value() ? privilege::Broker::create(*policy)
                                     : privilege::Result<std::unique_ptr<privilege::Broker>>{
                                           std::unexpected{privilege::Error::denied}};
    auto peer = local_kernel_peer();
    if (!broker.has_value() || !peer.has_value()) {
        return false;
    }
    privilege::OnwardPrepareAndSignRequest request{};
    request.private_key = "/var/lib/omarchy-privilege/target-broker";
    const privilege::AuthorityInstance authority{};
    const std::span<const privilege::BrokerLauncherBinding> no_launchers;
    RefusingOnwardPrecommitBinder binder;
    const auto prepared = (*broker)->prepare_and_sign_onward_internal(
        *peer, request, authority, no_launchers, nullptr, binder);
    return check(!prepared.has_value(), "onward admission refuses local peer before binding") &&
           check(!binder.invoked(), "onward admission never binds a local peer") &&
           check(::geteuid() == 0 || prepared.error() == privilege::Error::denied,
                 "onward admission requires target root");
}
[[nodiscard]] auto sorted_keys(std::vector<privilege::HardwareKeyFingerprint> keys)
    -> std::vector<privilege::HardwareKeyFingerprint> {
    std::ranges::sort(keys, std::ranges::less{}, &privilege::HardwareKeyFingerprint::value);
    return keys;
}

[[nodiscard]] auto same_keys(const std::vector<privilege::HardwareKeyFingerprint> &left,
                             const std::vector<privilege::HardwareKeyFingerprint> &right) -> bool {
    return std::ranges::equal(left, right, [](const auto &first, const auto &second) {
        return first.value == second.value;
    });
}

[[nodiscard]] auto onward_key_choice_follows_policy_and_lease() -> bool {
    const auto low = key("SHA256:fixture-a");
    const auto high = key("SHA256:fixture-b");
    const auto key_0406 = key("SHA256:fixture-0406");
    const auto key_0407 = key("SHA256:fixture-0407");
    auto unflagged = enrollment(std::byte{0x01});
    unflagged.allowed_keys = {key_0407, key_0406};
    auto flagged = unflagged;
    flagged.seat_key_choice = true;

    const auto off =
        privilege::onward_key_choice(unflagged, key_0407, privilege::LeaseKeyScope::route_set);
    const auto off_narrowed =
        privilege::onward_key_choice(unflagged, key_0407, privilege::LeaseKeyScope::selected_only);
    // flag_on_prepares_v4_with_sorted_route_set: the policy lists 0407 before 0406.
    const auto whole =
        privilege::onward_key_choice(flagged, key_0406, privilege::LeaseKeyScope::route_set);
    const auto narrowed =
        privilege::onward_key_choice(flagged, key_0407, privilege::LeaseKeyScope::selected_only);
    const auto hint =
        privilege::onward_key_choice(flagged, key_0407, privilege::LeaseKeyScope::route_set);
    auto descending = flagged;
    descending.allowed_keys = {high, low};
    const auto reordered =
        privilege::onward_key_choice(descending, high, privilege::LeaseKeyScope::route_set);
    std::vector<privilege::HardwareKeyFingerprint> challenge_list;
    if (whole.has_value()) {
        auto challenge = privilege::ChallengeV2{};
        challenge.selected_key = key_0406;
        if (privilege::set_onward_challenge_keys(challenge, *whole).has_value()) {
            challenge_list = challenge.allowed_keys;
        }
    }

    auto nine_keys = flagged;
    nine_keys.allowed_keys.clear();
    for (char index = '1'; index <= '9'; ++index) {
        const std::string label = std::string{"SHA256:fixture-"} + index;
        nine_keys.allowed_keys.push_back(key(label.c_str()));
    }
    auto eight_keys = nine_keys;
    eight_keys.allowed_keys.pop_back();
    auto duplicated = flagged;
    duplicated.allowed_keys = {key_0406, key_0406};
    const auto denied = [](const privilege::Result<privilege::OnwardKeyChoice> &result) {
        return !result.has_value() && result.error() == privilege::Error::denied;
    };
    const auto outsider = key("SHA256:fixture-0408");
    const auto eight = privilege::onward_key_choice(eight_keys, eight_keys.allowed_keys.front(),
                                                    privilege::LeaseKeyScope::route_set);

    return check(off.has_value() && off->hint.value == key_0407.value && off->allowed.empty() &&
                     off_narrowed.has_value() && off_narrowed->allowed.empty(),
                 "flag off chooses a v2 challenge for the lease key") &&
           check(whole.has_value() && whole->hint.value == key_0406.value &&
                     same_keys(whole->allowed, sorted_keys({key_0407, key_0406})) &&
                     same_keys(challenge_list, sorted_keys({key_0406, key_0407})),
                 "flag on prepares v4 with sorted route set") &&
           check(reordered.has_value() && same_keys(reordered->allowed, {low, high}),
                 "a descending policy list is sorted ascending") &&
           check(narrowed.has_value() && narrowed->hint.value == key_0407.value &&
                     same_keys(narrowed->allowed, {key_0407}),
                 "flag on selected only prepares single key list") &&
           check(hint.has_value() && hint->hint.value == key_0407.value &&
                     same_keys(hint->allowed, sorted_keys({key_0406, key_0407})),
                 "hint is the lease key") &&
           check(denied(privilege::onward_key_choice(nine_keys, nine_keys.allowed_keys.front(),
                                                     privilege::LeaseKeyScope::route_set)),
                 "nine allowed keys refuse to prepare") &&
           check(denied(privilege::onward_key_choice(nine_keys, nine_keys.allowed_keys.front(),
                                                     privilege::LeaseKeyScope::selected_only)),
                 "nine allowed keys refuse even a narrowed lease") &&
           check(eight.has_value() && eight->allowed.size() == 8U, "eight allowed keys prepare") &&
           check(denied(privilege::onward_key_choice(duplicated, key_0406,
                                                     privilege::LeaseKeyScope::route_set)),
                 "a duplicated route key refuses to prepare") &&
           check(denied(privilege::onward_key_choice(flagged, outsider,
                                                     privilege::LeaseKeyScope::route_set)) &&
                     denied(privilege::onward_key_choice(
                         flagged, outsider, privilege::LeaseKeyScope::selected_only)) &&
                     denied(privilege::onward_key_choice(unflagged, outsider,
                                                         privilege::LeaseKeyScope::route_set)),
                 "a lease key outside the route set refuses to prepare");
}

[[nodiscard]] auto onward_list_matches_route_cases() -> bool {
    const auto key_0406 = key("SHA256:fixture-0406");
    const auto key_0407 = key("SHA256:fixture-0407");
    const auto outsider = key("SHA256:fixture-0408");
    auto route = enrollment(std::byte{0x01});
    route.seat_key_choice = true;
    route.allowed_keys = {key_0407, key_0406};
    const auto sorted = sorted_keys(route.allowed_keys);
    const auto matches = [&route](std::vector<privilege::HardwareKeyFingerprint> listed,
                                  const privilege::HardwareKeyFingerprint &hint) {
        privilege::ChallengeV2 challenge{};
        challenge.allowed_keys = std::move(listed);
        challenge.hint_key = hint;
        return privilege::onward_list_matches_route(route, challenge);
    };
    const std::vector<privilege::HardwareKeyFingerprint> reversed{sorted.rbegin(), sorted.rend()};
    return check(matches(sorted, key_0406) && matches(sorted, key_0407),
                 "the full sorted route set matches") &&
           check(matches({key_0406}, key_0406) && matches({key_0407}, key_0407),
                 "a single member matches") &&
           check(!matches(reversed, key_0406), "the reversed policy order does not match") &&
           check(!matches({outsider}, outsider), "a non-member does not match") &&
           check(!matches(sorted_keys({key_0406, key_0407, outsider}), key_0406),
                 "the route set plus a non-member does not match") &&
           check(!matches({key_0406}, key_0407), "a hint not listed does not match") &&
           check(!matches(sorted, {}), "an empty hint does not match") &&
           check(!matches({}, key_0406), "an empty list does not match") &&
           check(!matches({key_0406, key_0406}, key_0406), "a duplicated list does not match");
}
[[nodiscard]] auto signing_refuses_a_challenge_that_differs_from_the_lease_choice() -> bool {
    const auto key_0406 = key("SHA256:fixture-0406");
    const auto key_0407 = key("SHA256:fixture-0407");
    auto flagged = enrollment(std::byte{0x01});
    flagged.seat_key_choice = true;
    flagged.allowed_keys = {key_0407, key_0406};
    auto unflagged = flagged;
    unflagged.seat_key_choice = false;
    const auto narrowed =
        privilege::onward_key_choice(flagged, key_0407, privilege::LeaseKeyScope::selected_only);
    const auto whole =
        privilege::onward_key_choice(flagged, key_0407, privilege::LeaseKeyScope::route_set);
    const auto v2 =
        privilege::onward_key_choice(unflagged, key_0407, privilege::LeaseKeyScope::route_set);
    if (!narrowed.has_value() || !whole.has_value() || !v2.has_value()) {
        return check(false, "lease key choices for the pre-sign check");
    }
    // The challenge a correct launcher holds for a choice, then one changed by mutate.
    const auto held = [](const privilege::OnwardKeyChoice &keys, auto mutate) {
        privilege::ChallengeV2 challenge{};
        challenge.selected_key = keys.hint;
        if (!privilege::set_onward_challenge_keys(challenge, keys).has_value()) {
            return std::optional<privilege::ChallengeV2>{};
        }
        mutate(challenge);
        return std::optional<privilege::ChallengeV2>{challenge};
    };
    const auto matches = [](const std::optional<privilege::ChallengeV2> &challenge,
                            const privilege::OnwardKeyChoice &keys) {
        return challenge.has_value() &&
               privilege::onward_challenge_matches_key_choice(*challenge, keys);
    };
    const auto unchanged = [](privilege::ChallengeV2 &) {};
    const auto full_set = whole->allowed;
    // Each of these passes onward_list_matches_route, so only the pre-sign check refuses it.
    const auto widened =
        held(*narrowed, [&full_set](auto &candidate) { candidate.allowed_keys = full_set; });
    const auto other_member = held(*narrowed, [&key_0406](auto &candidate) {
        candidate.allowed_keys = {key_0406};
        candidate.hint_key = key_0406;
    });
    const auto wrong_hint =
        held(*whole, [&key_0406](auto &candidate) { candidate.hint_key = key_0406; });
    const auto narrowed_whole =
        held(*whole, [&key_0407](auto &candidate) { candidate.allowed_keys = {key_0407}; });
    const auto v2_other_key =
        held(*v2, [&key_0406](auto &candidate) { candidate.selected_key = key_0406; });
    const auto v4_for_v2 = held(*whole, unchanged);
    const auto v2_for_v4 = held(*v2, unchanged);
    const bool lists_match_route = widened.has_value() && other_member.has_value() &&
                                   wrong_hint.has_value() &&
                                   privilege::onward_list_matches_route(flagged, *widened) &&
                                   privilege::onward_list_matches_route(flagged, *other_member) &&
                                   privilege::onward_list_matches_route(flagged, *wrong_hint);
    return check(matches(held(*narrowed, unchanged), *narrowed) &&
                     matches(held(*whole, unchanged), *whole) && matches(held(*v2, unchanged), *v2),
                 "the pre-sign check accepts the challenge built from the lease choice") &&
           check(lists_match_route, "the mismatched lists all pass the route list check") &&
           check(!matches(widened, *narrowed),
                 "the pre-sign check refuses the full set for a selected-only lease") &&
           check(!matches(other_member, *narrowed),
                 "the pre-sign check refuses a different single member") &&
           check(!matches(wrong_hint, *whole), "the pre-sign check refuses a wrong hint") &&
           check(!matches(narrowed_whole, *whole),
                 "the pre-sign check refuses a single member for a route-set lease") &&
           check(!matches(v2_other_key, *v2), "the pre-sign check refuses another v2 key") &&
           check(!matches(v4_for_v2, *v2) && !matches(v2_for_v4, *whole),
                 "the pre-sign check refuses a version that differs from the choice");
}

[[nodiscard]] auto touch_mode_names_the_route_while_key_choice_stays_off() -> bool {
    const auto key_0406 = key("SHA256:fixture-0406");
    const auto key_0407 = key("SHA256:fixture-0407");
    auto unflagged = enrollment(std::byte{0x01});
    unflagged.seat_key_choice = false;
    unflagged.allowed_keys = {key_0407, key_0406};
    auto flagged = unflagged;
    flagged.seat_key_choice = true;
    const auto expected = sorted_keys({key_0406, key_0407});
    const auto pin =
        privilege::onward_key_choice(unflagged, key_0407, privilege::LeaseKeyScope::route_set,
                                     privilege::ApprovalVerification::pin);
    const auto touch =
        privilege::onward_key_choice(unflagged, key_0407, privilege::LeaseKeyScope::route_set,
                                     privilege::ApprovalVerification::touch);
    const auto flagged_pin =
        privilege::onward_key_choice(flagged, key_0406, privilege::LeaseKeyScope::route_set,
                                     privilege::ApprovalVerification::pin);
    const auto narrowed_touch =
        privilege::onward_key_choice(unflagged, key_0407, privilege::LeaseKeyScope::selected_only,
                                     privilege::ApprovalVerification::touch);
    auto nine = unflagged;
    nine.allowed_keys.clear();
    for (char index = '1'; index <= '9'; ++index) {
        const std::string label = std::string{"SHA256:fixture-"} + index;
        nine.allowed_keys.push_back(key(label.c_str()));
    }
    const auto ninth = privilege::onward_key_choice(nine, nine.allowed_keys.front(),
                                                    privilege::LeaseKeyScope::route_set,
                                                    privilege::ApprovalVerification::touch);
    privilege::ChallengeV2 challenge{};
    const bool applied =
        touch.has_value() && privilege::set_onward_challenge_keys(challenge, *touch).has_value();
    const bool matched =
        applied && privilege::onward_challenge_keys_match_route(
                       unflagged, challenge, privilege::ApprovalVerification::touch);
    return check(pin.has_value() && pin->allowed.empty(),
                 "pin mode with key choice off stays a one-key challenge") &&
           check(touch.has_value() && touch->hint.value == key_0407.value &&
                     same_keys(touch->allowed, expected),
                 "touch mode names the route set while key choice is off") &&
           check(applied && challenge.protocol_version == 4U && matched,
                 "touch mode's v4 challenge matches the route without key choice") &&
           check(flagged_pin.has_value() && same_keys(flagged_pin->allowed, expected),
                 "key choice on and pin mode keeps the v4 list") &&
           check(narrowed_touch.has_value() && same_keys(narrowed_touch->allowed, expected),
                 "touch mode names every enrolled key when the lease is narrowed") &&
           check(!ninth.has_value() && ninth.error() == privilege::Error::denied,
                 "touch mode refuses a ninth key");
}
} // namespace

auto main() -> int {
    return policy_accepts_enrolled_routes() &&
                   root_policy_semantics_reject_same_generation_changes() &&
                   direct_publisher_rejects_conflicting_native_results() &&
                   pre_sign_settlement_never_relabels_a_committed_job() &&
                   direct_native_association_precedes_signed_supplement() &&
                   direct_capability_requires_prebound_protection() &&
                   queued_original_owner_guard_classification_pairs() &&
                   direct_role_witness_revocation_seals_old_same_pid_role() &&
                   policy_refuses_invalid_enrollment() &&
                   binary_policy_ids_require_canonical_hex() && request_operation_is_closed() &&
                   policy_parser_and_secure_file_admission() &&
                   policy_accepts_seat_key_choice_true_and_false() &&
                   policy_rejects_non_boolean_seat_key_choice() &&
                   policy_still_rejects_unknown_route_fields() &&
                   policies_differing_only_in_seat_key_choice_are_not_equal() &&
                   boolean_literals_are_refused_where_a_string_is_required() &&
                   origin_record_matches_protocol_vector() &&
                   origin_record_decoder_is_canonical() && origin_and_commit_ordering() &&
                   isolated_disabled_runtime_broker_operations() &&
                   internal_prepare_refuses_unverified_local_caller() &&
                   native_writer_binding_releases_queue_writers_for_eof() &&
                   origin_preflight_refuses_local_peer_before_owner_creation() &&
                   onward_prepare_and_sign_refuses_local_peer() &&
                   target_challenge_signing_is_policy_bound() &&
                   origin_attestation_signing_is_policy_bound() &&
                   onward_key_choice_follows_policy_and_lease() &&
                   touch_mode_names_the_route_while_key_choice_stays_off() &&
                   onward_list_matches_route_cases() &&
                   signing_refuses_a_challenge_that_differs_from_the_lease_choice() &&
                   target_challenge_signer_isolated_fixture() &&
                   target_challenge_v2_signer_binds_claimed_origin_fixture()
               ? 0
               : 1;
}
