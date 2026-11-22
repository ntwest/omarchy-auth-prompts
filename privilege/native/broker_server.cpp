#include "broker_server.hpp"

#include "protocol.hpp"

#include "activation_transaction.hpp"
#include "admission_handoff_wire.hpp"
#include "approval_verification.hpp"
#include "authentication_settlement.hpp"
#include "authority_instance.hpp"
#include "broker.hpp"
#include "broker_wire.hpp"
#include "closed_status_wire.hpp"
#include "current_policy_witness.hpp"
#include "inbox_freshness_wire.hpp"
#include "interactive_command_wire.hpp"
#include "interactive_launch_wire.hpp"
#include "launcher.hpp"
#include "lifecycle_lock.hpp"
#include "lifecycle_settlement_wire.hpp"
#include "maintenance_wire.hpp"
#include "origin_preflight.hpp"
#include "outcomes.hpp"
#include "policy_image.hpp"
#include "queued_command.hpp"
#include "requester_origin_proof.hpp"
#include "requester_proof_wire.hpp"
#include "requester_status_proof.hpp"
#include "requester_status_proof_wire.hpp"
#include "requester_submissions.hpp"
#include "scope.hpp"
#include "seat_boot_proof.hpp"
#include "seat_inbox_controller.hpp"
#include "seat_observation.hpp"
#include "seat_observation_verifier.hpp"
#include "seat_runtime_sources.hpp"
#include "status_helper_crypto.hpp"
#include "status_protocol.hpp"
#include "status_runtime.hpp"
#include "status_wire.hpp"
#include "target_authentication_turn_wire.hpp"
#include "target_controller.hpp"
#include "target_exchange_wire.hpp"
#include "target_seat_state.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <asm-generic/socket.h>
#include <bits/types/struct_iovec.h>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <exception>
#include <expected>
#include <fcntl.h>
#include <filesystem>
#include <iostream>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <sys/poll.h>
#include <sys/random.h>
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

#ifdef OMARCHY_PRIVILEGE_BROKER_SERVER_TEST_HARNESS
using BrokerStatusRuntime = StatusWireRuntime;
#else
using BrokerStatusRuntime = StatusRuntime;
#endif

constexpr std::string_view root_broker_socket_path{
    "/run/omarchy-privilege-broker/broker.sock",
};
constexpr std::string_view root_policy_path{"/etc/omarchy-privilege/root-policy-v1.json"};
constexpr std::size_t maximum_fair_clients{16U};
constexpr std::size_t maximum_completed_inbox_sessions{16U};

#ifdef OMARCHY_PRIVILEGE_BROKER_SERVER_TEST_HARNESS
[[nodiscard]] auto closed_runtime_test_evidence() -> std::optional<ClosedRuntimeTestEvidence> & {
    static std::optional<ClosedRuntimeTestEvidence> evidence;
    return evidence;
}
#endif
constexpr auto maximum_unregistered_client_idle{std::chrono::seconds{1}};
using FairPollSet = std::array<pollfd, maximum_fair_clients + 1U>;

struct SocketIdentity final {
    dev_t device{};
    ino_t inode{};
};

[[nodiscard]] auto held_pila_requires_acknowledgement(const ByteView input) -> bool {
    return !is_interactive_launch_acknowledgement(input) && !is_inbox_registration_request(input) &&
           !is_inbox_registration_verification(input);
}

[[nodiscard]] auto has_inbox_magic(const ByteView input, const char letter) noexcept -> bool {
    constexpr std::array<std::byte, 3U> prefix{
        std::byte{'P'},
        std::byte{'I'},
        std::byte{'F'},
    };
    return input.size() >= 5U && std::ranges::equal(input.first(prefix.size()), prefix) &&
           input[3U] == static_cast<std::byte>(letter) && input[4U] == std::byte{1};
}

[[nodiscard]] auto same_process_identity(const ProcessIdentity &left,
                                         const ProcessIdentity &right) noexcept -> bool {
    return left.uid == right.uid && left.pid == right.pid &&
           left.start_identity == right.start_identity;
}

[[nodiscard]] auto held_pila_expired(const std::chrono::steady_clock::time_point prepared,
                                     const std::chrono::steady_clock::time_point now) -> bool {
    return now - prepared >= maximum_unregistered_client_idle;
}

class RootOwnedInteractivePolicySnapshotSource final : public InteractivePolicySnapshotSource {
  public:
    RootOwnedInteractivePolicySnapshotSource(AuthorityInstance authority,
                                             std::filesystem::path policy_path) noexcept
        : authority_{std::move(authority)}, policy_path_{std::move(policy_path)} {}

    [[nodiscard]] auto current_snapshot() const -> Result<InteractivePolicySnapshot> override {
        if (!verify_instance(authority_).has_value()) {
            return std::unexpected{Error::denied};
        }
        const auto policy = RootPolicy::load_root_owned(policy_path_);
        const auto epoch = current_profile_epoch();
        if (!policy.has_value() || !epoch.has_value() || *epoch != authority_.policy_generation ||
            policy->profile().value != authority_.profile.value ||
            policy->policy_generation() != authority_.policy_generation ||
            policy->boot_identity().value != authority_.broker_boot_identity.value) {
            return std::unexpected{Error::denied};
        }
        return InteractivePolicySnapshot{
            .profile = authority_.profile,
            .profile_epoch = *epoch,
            .policy_generation = policy->policy_generation(),
        };
    }

  private:
    AuthorityInstance authority_;
    std::filesystem::path policy_path_;
};

[[nodiscard]] auto interactive_nonce() -> Result<Nonce> {
    Nonce nonce{};
    if (::getrandom(nonce.value.data(), nonce.value.size(), 0) !=
        static_cast<ssize_t>(nonce.value.size())) {
        return std::unexpected{Error::unavailable};
    }
    return nonce;
}

auto report_target_approve_stage(const std::string_view stage, const Error error) -> void {
    std::cerr << "broker target-approve stage=" << stage << " error=" << static_cast<int>(error)
              << '\n';
}

auto report_admission_handoff_stage(const std::string_view stage, const Error error) -> void {
    std::cerr << "broker admission-handoff stage=" << stage << " error=" << static_cast<int>(error)
              << '\n';
}

auto report_lifecycle_settlement_stage(const std::string_view stage, const Error error) -> void {
    std::cerr << "broker lifecycle-settlement stage=" << stage
              << " error=" << static_cast<int>(error) << '\n';
}

// This adapter has no transport input. It reloads the root-owned policy for every operation, so
// a policy change between the service's admission check and signature verification refuses.
class BrokerOriginProofSigner final : public OriginProofSigner {
  public:
    BrokerOriginProofSigner(OriginProofPolicySource &policy_source,
                            std::filesystem::path signing_key) noexcept
        : policy_source_{policy_source}, signing_key_{std::move(signing_key)} {}

    [[nodiscard]] auto sign_origin(const PolicyGeneration expected_generation,
                                   const OriginAttestation &attestation) const
        -> Result<Bytes> override {
        const auto canonical = encode_origin_attestation_record(attestation);
        if (!canonical.has_value()) {
            return std::unexpected{canonical.error()};
        }
        const auto policy = policy_source_.load_current();
        if (!policy.has_value()) {
            return std::unexpected{policy.error()};
        }
        if (policy->policy_generation() != expected_generation) {
            return std::unexpected{Error::denied};
        }
        const auto signed_attestation = sign_origin_attestation(
            *policy, {.attestation = attestation, .private_key = signing_key_});
        if (!signed_attestation.has_value()) {
            return std::unexpected{signed_attestation.error()};
        }
        return signed_attestation->signature;
    }

    [[nodiscard]] auto verify_origin(const PolicyGeneration expected_generation,
                                     const MachineIdentity &identity, const ByteView record,
                                     const ByteView signature) const -> Result<void> override {
        const auto attestation = decode_origin_attestation_record(record, signature);
        if (!attestation.has_value()) {
            return std::unexpected{attestation.error()};
        }
        const auto canonical = encode_origin_attestation_record(*attestation);
        if (!canonical.has_value() || canonical->size() != record.size() ||
            !std::ranges::equal(*canonical, record)) {
            return std::unexpected{Error::invalid_input};
        }
        const auto policy = policy_source_.load_current();
        if (!policy.has_value()) {
            return std::unexpected{policy.error()};
        }
        if (policy->policy_generation() != expected_generation) {
            return std::unexpected{Error::denied};
        }
        const RouteEnrollment *const enrollment = policy->find_route(attestation->route_id);
        if (enrollment == nullptr ||
            enrollment->requester_broker.pinned_key != identity.pinned_key) {
            return std::unexpected{Error::denied};
        }
        return verify_origin_attestation(*attestation, *enrollment, attestation->target_nonce,
                                         attestation->invocation_digest);
    }

  private:
    OriginProofPolicySource &policy_source_;
    std::filesystem::path signing_key_;
};

class ControllerBinder final : public OnwardPrecommitBinder {
  public:
    ControllerBinder(TargetControllerRelay relay, LauncherTargetControllerOperations &operations,
                     const std::chrono::steady_clock::time_point deadline,
                     std::unique_ptr<TargetController> &controller) noexcept
        : relay_{std::move(relay)}, operations_{operations}, deadline_{deadline},
          controller_{controller} {}

    [[nodiscard]] auto bind(const OwnedJob &job) -> Result<void> override {
        if (controller_ != nullptr) {
            std::cerr << "broker target-prepare stage=controller_present error="
                      << static_cast<int>(Error::denied) << '\n';
            return std::unexpected{Error::denied};
        }
        auto created = TargetController::create(std::move(relay_), job, deadline_, operations_);
        if (!created.has_value()) {
            std::cerr << "broker target-prepare stage=controller_create error="
                      << static_cast<int>(created.error()) << '\n';
            return std::unexpected{created.error()};
        }
        controller_ = std::move(*created);
        const auto bound = controller_->bind_precommit_sources();
        if (!bound.has_value()) {
            std::cerr << "broker target-prepare stage=bind_precommit_sources error="
                      << static_cast<int>(bound.error()) << '\n';
        }
        return bound;
    }

  private:
    TargetControllerRelay relay_;
    LauncherTargetControllerOperations &operations_;
    std::chrono::steady_clock::time_point deadline_;
    std::unique_ptr<TargetController> &controller_;
};

class Descriptor final {
  public:
    explicit Descriptor(const int descriptor = -1) noexcept : descriptor_{descriptor} {}
    Descriptor(const Descriptor &) = delete;
    auto operator=(const Descriptor &) -> Descriptor & = delete;
    Descriptor(Descriptor &&other) noexcept : descriptor_{std::exchange(other.descriptor_, -1)} {}
    auto operator=(Descriptor &&other) noexcept -> Descriptor & {
        if (this != &other) {
            reset();
            descriptor_ = std::exchange(other.descriptor_, -1);
        }
        return *this;
    }
    ~Descriptor() { reset(); }

    [[nodiscard]] auto get() const noexcept -> int { return descriptor_; }
    [[nodiscard]] auto valid() const noexcept -> bool { return descriptor_ >= 0; }
    auto reset(const int replacement = -1) noexcept -> void {
        if (descriptor_ >= 0) {
            (void)::close(descriptor_);
        }
        descriptor_ = replacement;
    }

  private:
    int descriptor_;
};

class BoundSocketPath final {
  public:
    BoundSocketPath(std::filesystem::path path, const struct stat &metadata)
        : path_{std::move(path)}, device_{metadata.st_dev}, inode_{metadata.st_ino} {}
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

    [[nodiscard]] auto matches(const struct stat &metadata) const noexcept -> bool {
        return S_ISSOCK(metadata.st_mode) && metadata.st_dev == device_ &&
               metadata.st_ino == inode_;
    }

  private:
    auto cleanup() noexcept -> void {
        if (!active_) {
            return;
        }
        struct stat current{};
        if (::lstat(path_.c_str(), &current) == 0 && S_ISSOCK(current.st_mode) &&
            current.st_dev == device_ && current.st_ino == inode_) {
            (void)::unlink(path_.c_str());
        }
        active_ = false;
    }

    std::filesystem::path path_;
    dev_t device_{};
    ino_t inode_{};
    bool active_{true};
};

[[nodiscard]] auto safe_endpoint(const BrokerSocketEndpoint &endpoint) -> bool {
    const auto parent = endpoint.path.parent_path();
    const auto name = endpoint.path.filename();
    if (!endpoint.path.is_absolute() || parent.empty() || name.empty() || name == "." ||
        name == ".." || endpoint.mode != 0660U ||
        endpoint.path.string().size() >= sizeof(sockaddr_un::sun_path)) {
        return false;
    }
    struct stat directory{};
    return ::lstat(parent.c_str(), &directory) == 0 && S_ISDIR(directory.st_mode) &&
           directory.st_uid == endpoint.owner && (directory.st_mode & 0022U) == 0U;
}

[[nodiscard]] auto socket_address(const std::filesystem::path &path) -> sockaddr_un {
    sockaddr_un result{};
    result.sun_family = AF_UNIX;
    const std::string text = path.string();
    // INVARIANT: text fits sun_path and sockaddr_un is zero initialized.
    std::memcpy(result.sun_path, text.data(), text.size());
    return result;
}

[[nodiscard]] auto status_response(const Request &request) -> Result<Bytes> {
    if (request.operation != BrokerOperation::status) {
        return std::unexpected{Error::unsupported_operation};
    }
    const auto *const status = std::get_if<StatusRequest>(&request.payload);
    if (status == nullptr) {
        return std::unexpected{Error::invalid_input};
    }
    return encode_broker_status_response(
        {.request_id = status->request_id, .outcome = ExecutionOutcome{Unknown{}}});
}

[[nodiscard]] auto is_status_wire_request(const ByteView frame) -> bool {
    constexpr std::array magic{
        std::byte{'P'}, std::byte{'S'}, std::byte{'R'}, std::byte{'Q'}, std::byte{1},
    };
    return frame.size() >= magic.size() && std::ranges::equal(frame.first(magic.size()), magic);
}

[[nodiscard]] auto send_scoped_relay_response(const int socket, Bytes &response,
                                              const std::optional<int> launcher_pidfd) -> bool {
    if (socket < 0 || response.empty() || (launcher_pidfd.has_value() && *launcher_pidfd < 0)) {
        return false;
    }
    iovec payload{.iov_base = response.data(), .iov_len = response.size()};
    msghdr message{};
    message.msg_iov = &payload;
    message.msg_iovlen = 1U;
    alignas(cmsghdr) std::array<std::byte, CMSG_SPACE(sizeof(int))> control{};
    if (launcher_pidfd.has_value()) {
        message.msg_control = control.data();
        message.msg_controllen = control.size();
        cmsghdr *const header = CMSG_FIRSTHDR(&message);
        if (header == nullptr) {
            return false;
        }
        header->cmsg_level = SOL_SOCKET;
        header->cmsg_type = SCM_RIGHTS;
        header->cmsg_len = CMSG_LEN(sizeof(int));
        // INVARIANT: control has one CMSG_LEN(sizeof(int)) payload for the checked pidfd.
        std::memcpy(CMSG_DATA(header), &*launcher_pidfd, sizeof(*launcher_pidfd));
    }
    return ::sendmsg(socket, &message, MSG_NOSIGNAL | MSG_DONTWAIT) ==
           static_cast<ssize_t>(response.size());
}

[[nodiscard]] auto status_wire_operation(const StatusWireRequest &request) -> StatusWireOperation {
    return std::holds_alternative<StatusIssueWireRequest>(request) ? StatusWireOperation::issue
                                                                   : StatusWireOperation::answer;
}

[[nodiscard]] auto policy_matches_authority(const RootPolicy &policy,
                                            const AuthorityInstance &authority) -> bool {
    return policy.profile().value == authority.profile.value &&
           policy.policy_generation() == authority.policy_generation &&
           policy.boot_identity().value == authority.broker_boot_identity.value;
}

[[nodiscard]] auto closed_runtime_bindings_match(const ProfileId &profile,
                                                 const PolicyGeneration generation,
                                                 const BootIdentity &boot,
                                                 const Bytes &authority_record_digest,
                                                 const CurrentPolicyWitness &witness) -> bool {
    return profile.value == witness.profile.value && generation == witness.profile_epoch &&
           generation == witness.authority_instance_generation &&
           generation == witness.root_policy_generation && boot.value == witness.boot.value &&
           authority_record_digest == witness.authority_record_digest;
}

[[nodiscard]] auto closed_runtime_factory_evidence_matches(
    const RootPolicy &retained, const RootPolicy &current, const ProfileId &prepared_profile,
    const PolicyGeneration prepared_generation, const Bytes &prepared_record_digest,
    const CurrentPolicyWitness &witness) -> bool {
    return root_policies_equal(retained, current) &&
           closed_runtime_bindings_match(retained.profile(), retained.policy_generation(),
                                         retained.boot_identity(), prepared_record_digest,
                                         witness) &&
           retained.profile().value == prepared_profile.value &&
           retained.policy_generation() == prepared_generation;
}

[[nodiscard]] auto wait_for_packet(const int socket) -> bool {
    constexpr auto read_timeout = std::chrono::seconds{1};
    const auto deadline = std::chrono::steady_clock::now() + read_timeout;
    for (;;) {
        const auto remaining = deadline - std::chrono::steady_clock::now();
        if (remaining <= std::chrono::steady_clock::duration::zero()) {
            return false;
        }
        const auto milliseconds = std::chrono::duration_cast<std::chrono::milliseconds>(remaining);
        pollfd pending{.fd = socket, .events = POLLIN, .revents = 0};
        const int ready = ::poll(&pending, 1, static_cast<int>(milliseconds.count()) + 1);
        if (ready > 0) {
            return (static_cast<unsigned int>(pending.revents) &
                    static_cast<unsigned int>(POLLNVAL)) == 0U;
        }
        if (ready == 0) {
            return false;
        }
        if (errno != EINTR) {
            return false;
        }
    }
}

[[nodiscard]] auto reportable_target_state(const TargetControllerState state,
                                           const ExecutionOutcome &outcome) -> bool {
    if (state == TargetControllerState::cancelled) {
        return std::holds_alternative<NotStarted>(outcome);
    }
    if (state == TargetControllerState::committed || state == TargetControllerState::finished) {
        return std::holds_alternative<Committed>(outcome) ||
               std::holds_alternative<Finished>(outcome);
    }
    return state == TargetControllerState::unknown && std::holds_alternative<Unknown>(outcome);
}

struct ReleasedInteractiveControllerCandidate final {
    ProcessIdentity peer;
    CgroupIdentity peer_cgroup{};
    RouteId route_id;
    int peer_pidfd{-1};
    int parked_socket{-1};
    bool released{};
};

[[nodiscard]] auto pidfd_is_live(const int pidfd) noexcept -> bool {
    if (pidfd < 0) {
        return false;
    }
    pollfd pending{.fd = pidfd, .events = POLLIN, .revents = 0};
    return ::poll(&pending, 1U, 0) == 0;
}

[[nodiscard]] auto socket_identity(const int socket) -> Result<SocketIdentity> {
    struct stat status{};
    if (socket < 0 || ::fstat(socket, &status) != 0 || !S_ISSOCK(status.st_mode) ||
        status.st_ino == 0) {
        return std::unexpected{Error::denied};
    }
    return SocketIdentity{.device = status.st_dev, .inode = status.st_ino};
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

[[nodiscard]] auto select_unique_released_interactive_controller(
    const std::span<const ReleasedInteractiveControllerCandidate> candidates,
    const KernelPeer &peer, const RouteId &route_id) -> Result<std::size_t> {
    std::optional<std::size_t> selected;
    for (std::size_t index{}; index < candidates.size(); ++index) {
        const ReleasedInteractiveControllerCandidate &candidate = candidates[index];
        if (!candidate.released || candidate.route_id.value != route_id.value ||
            candidate.peer.uid != peer.process().uid || candidate.peer.pid != peer.process().pid ||
            candidate.peer.start_identity != peer.process().start_identity ||
            candidate.peer_cgroup != peer.cgroup_identity() ||
            !pidfd_is_live(candidate.peer_pidfd) ||
            !parked_socket_is_live(candidate.parked_socket)) {
            continue;
        }
        if (selected.has_value()) {
            return std::unexpected{Error::denied};
        }
        selected = index;
    }
    return selected.has_value() ? Result<std::size_t>{*selected}
                                : Result<std::size_t>{std::unexpected{Error::denied}};
}

[[nodiscard]] auto same_signed_challenge(const SignedChallengeV2 &left,
                                         const SignedChallengeV2 &right) noexcept -> bool {
    return left.frame == right.frame && left.signature == right.signature &&
           left.signer.pinned_key == right.signer.pinned_key &&
           left.origin_record == right.origin_record &&
           left.origin_signature == right.origin_signature &&
           left.origin_signer.pinned_key == right.origin_signer.pinned_key;
}

[[nodiscard]] auto key_is_listed(const std::span<const HardwareKeyFingerprint> keys,
                                 const HardwareKeyFingerprint &key) -> bool {
    return std::ranges::any_of(
        keys, [&key](const HardwareKeyFingerprint &listed) { return listed.value == key.value; });
}

} // namespace

auto approval_key_allowed(const RouteEnrollment &current, const ChallengeV2 &retained,
                          const HardwareKeyFingerprint &used,
                          const ApprovalVerification verification) -> bool {
    if (!is_challenge_v4(retained)) {
        return key_is_listed(current.allowed_keys, retained.selected_key);
    }
    const bool touch = verification == ApprovalVerification::touch;
    return (current.seat_key_choice || touch) && !used.value.empty() &&
           key_is_listed(retained.allowed_keys, used) && key_is_listed(current.allowed_keys, used);
}

class DirectQueuedBinder final : public OnwardPrecommitBinder {
  public:
    DirectQueuedBinder(Broker &broker, Launcher &launcher, OutcomeStore &outcomes,
                       RootSelectedDirectQueuedRole &role,
                       std::unique_ptr<VerifiedDirectQueuedPrecommitAuthority> &authority,
                       std::optional<OwnedJob> &job,
                       std::optional<DirectQueuedNativeAssociation> &association,
                       std::unique_ptr<DirectQueuedOutcomePublisher> &publisher,
                       std::unique_ptr<DirectQueuedPrecommitProtection> &protection) noexcept
        : broker_{broker}, launcher_{launcher}, outcomes_{outcomes}, role_{role},
          authority_{authority}, job_{job}, association_{association}, publisher_{publisher},
          protection_{protection} {}

    [[nodiscard]] auto bind(const OwnedJob &job) -> Result<void> override {
        if (authority_ == nullptr || job_.has_value() || association_.has_value() ||
            publisher_ != nullptr || protection_ != nullptr) {
            return std::unexpected{Error::denied};
        }
        // Retain the exact native identity before any source, publisher, or signer boundary.
        job_.emplace(job);
        auto association = broker_.mint_direct_queued_native_association_internal(*authority_, job);
        if (!association.has_value()) {
            return std::unexpected{association.error()};
        }
        association_.emplace(std::move(*association));
        auto publisher =
            broker_.make_direct_queued_outcome_publisher_internal(*association_, outcomes_);
        if (!publisher.has_value()) {
            return std::unexpected{publisher.error()};
        }
        publisher_ = std::move(*publisher);
        auto protection = broker_.make_direct_queued_precommit_protection_internal(
            *authority_, role_, job, launcher_);
        if (!protection.has_value()) {
            return std::unexpected{protection.error()};
        }
        protection_ = std::move(*protection);
        return {};
    }

  private:
    Broker &broker_;
    Launcher &launcher_;
    OutcomeStore &outcomes_;
    RootSelectedDirectQueuedRole &role_;
    std::unique_ptr<VerifiedDirectQueuedPrecommitAuthority> &authority_;
    std::optional<OwnedJob> &job_;
    std::optional<DirectQueuedNativeAssociation> &association_;
    std::unique_ptr<DirectQueuedOutcomePublisher> &publisher_;
    std::unique_ptr<DirectQueuedPrecommitProtection> &protection_;
};

struct BrokerStatusServer::Impl final {
    Impl(Descriptor source_listener, BoundSocketPath source_socket,
         std::optional<BrokerListenerWitness> source_witness)
        : socket{std::move(source_socket)}, listener{std::move(source_listener)},
          listener_witness{std::move(source_witness)} {}

    [[nodiscard]] auto accept_fair_client() -> Result<void> {
        auto free_slot = std::ranges::find_if(
            fair_clients, [](const ClientSlot &slot) { return !slot.socket.valid(); });
        if (free_slot == fair_clients.end()) {
            const auto evicted = evict_oldest_idle_unregistered_client();
            if (!evicted.has_value()) {
                // Leave the connection in the listener queue until an unregistered slot expires.
                // This is a temporary capacity condition, never a broker-service failure.
                return std::unexpected{evicted.error() == Error::denied ? Error::unavailable
                                                                        : evicted.error()};
            }
            free_slot = std::ranges::find_if(
                fair_clients, [](const ClientSlot &slot) { return !slot.socket.valid(); });
            if (free_slot == fair_clients.end()) {
                return std::unexpected{Error::unavailable};
            }
        }
        const int accepted =
            ::accept4(listener.get(), nullptr, nullptr, SOCK_CLOEXEC | SOCK_NONBLOCK);
        if (accepted < 0) {
            return std::unexpected{errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK
                                       ? Error::unavailable
                                       : Error::denied};
        }
        Descriptor candidate{accepted};
        if (!KernelPeer::enable_capture(candidate.get()).has_value()) {
            return std::unexpected{Error::unavailable};
        }
        free_slot->socket = std::move(candidate);
        free_slot->accepted = std::chrono::steady_clock::now();
        return {};
    }

    [[nodiscard]] auto load_fair_client(const std::size_t index) -> Result<void> {
        if (index >= fair_clients.size() || client.valid() || interactive_controller.has_value()) {
            return std::unexpected{Error::denied};
        }
        ClientSlot &slot = fair_clients[index];
        if (!slot.socket.valid()) {
            return std::unexpected{Error::denied};
        }
        client = std::move(slot.socket);
        if (slot.interactive_controller.has_value()) {
            interactive_controller.emplace(std::move(*slot.interactive_controller));
            slot.interactive_controller.reset();
        }
        return {};
    }

    auto store_fair_client(const std::size_t index) -> void {
        if (index >= fair_clients.size()) {
            return;
        }
        ClientSlot &slot = fair_clients[index];
        slot.socket = std::move(client);
        if (interactive_controller.has_value()) {
            slot.interactive_controller.emplace(std::move(*interactive_controller));
            interactive_controller.reset();
        }
    }

    auto erase_fair_client(const std::size_t index) -> void {
        if (index < fair_clients.size()) {
            clear_inbox_registration_for_socket(fair_clients[index].socket.get());
            std::optional<InteractiveController> &controller =
                fair_clients[index].interactive_controller;
            if (controller.has_value() && controller->role_witness != nullptr) {
                controller->role_witness->revoke();
            }
            controller.reset();
            fair_clients[index].socket.reset();
            fair_clients[index].accepted = {};
        }
    }

    [[nodiscard]] auto evict_oldest_idle_unregistered_client() -> Result<void> {
        const auto current = std::chrono::steady_clock::now();
        std::optional<std::size_t> oldest;
        for (std::size_t index{}; index < fair_clients.size(); ++index) {
            const ClientSlot &slot = fair_clients[index];
            if (!slot.socket.valid() || slot.interactive_controller.has_value() ||
                inbox_registration_uses_socket(slot.socket.get()) ||
                current - slot.accepted < maximum_unregistered_client_idle) {
                continue;
            }
            pollfd pending{.fd = slot.socket.get(), .events = POLLIN, .revents = 0};
            if (::poll(&pending, 1U, 0) != 0) {
                continue;
            }
            if (!oldest.has_value() || slot.accepted < fair_clients[oldest.value()].accepted) {
                oldest = index;
            }
        }
        if (!oldest.has_value()) {
            return std::unexpected{Error::denied};
        }
        erase_fair_client(oldest.value());
        return {};
    }

    auto expire_idle_unregistered_clients() -> void {
        const auto current = std::chrono::steady_clock::now();
        for (std::size_t index{}; index < fair_clients.size(); ++index) {
            const ClientSlot &slot = fair_clients[index];
            if (!slot.socket.valid() || slot.interactive_controller.has_value() ||
                inbox_registration_uses_socket(slot.socket.get()) ||
                current - slot.accepted < maximum_unregistered_client_idle) {
                continue;
            }
            pollfd pending{.fd = slot.socket.get(), .events = POLLIN, .revents = 0};
            if (::poll(&pending, 1U, 0) == 0) {
                erase_fair_client(index);
            }
        }
    }

    [[nodiscard]] auto expire_unacknowledged_interactive_clients() -> Result<void> {
        const auto current = std::chrono::steady_clock::now();
        for (ClientSlot &slot : fair_clients) {
            if (!slot.interactive_controller.has_value() || slot.interactive_controller->released ||
                !held_pila_expired(slot.interactive_controller->prepared, current)) {
                continue;
            }
            interactive_controller.emplace(std::move(slot.interactive_controller.value()));
            slot.interactive_controller.reset();
            const auto cancelled = cancel_interactive_controller();
            if (!cancelled.has_value()) {
                return std::unexpected{cancelled.error()};
            }
            slot.socket.reset();
            slot.accepted = {};
        }
        return {};
    }

    [[nodiscard]] auto close_disconnected_fair_client(const std::size_t index) -> Result<void> {
        if (index >= fair_clients.size()) {
            return std::unexpected{Error::invalid_input};
        }
        ClientSlot &slot = fair_clients[index];
        if (slot.interactive_controller.has_value()) {
            interactive_controller.emplace(std::move(slot.interactive_controller.value()));
            slot.interactive_controller.reset();
            const auto cancelled = cancel_interactive_controller();
            if (!cancelled.has_value()) {
                return std::unexpected{cancelled.error()};
            }
        }
        erase_fair_client(index);
        return {};
    }

    [[nodiscard]] auto poll_fair_clients(const std::chrono::milliseconds timeout)
        -> Result<std::optional<FairPollSet>> {
        FairPollSet pending{};
        pending[0] = pollfd{.fd = listener.get(), .events = POLLIN, .revents = 0};
        for (std::size_t index{}; index < fair_clients.size(); ++index) {
            pending[index + 1U] = pollfd{
                .fd = fair_clients[index].socket.get(),
                .events = POLLIN,
                .revents = 0,
            };
        }
        const int ready = ::poll(pending.data(), static_cast<nfds_t>(pending.size()),
                                 static_cast<int>(timeout.count()));
        if (ready < 0) {
            return std::unexpected{errno == EINTR ? Error::unavailable : Error::denied};
        }
        if (ready == 0) {
            return std::optional<FairPollSet>{};
        }
        return std::optional<FairPollSet>{pending};
    }

    [[nodiscard]] auto accept_ready_fair_client(const FairPollSet &pending) -> Result<void> {
        const auto listener_events = static_cast<unsigned int>(pending[0].revents);
        if ((listener_events & static_cast<unsigned int>(POLLIN)) == 0U) {
            return {};
        }
        const auto accepted = accept_fair_client();
        if (!accepted.has_value() && accepted.error() != Error::unavailable) {
            return std::unexpected{accepted.error()};
        }
        return {};
    }

    [[nodiscard]] auto service_ready_fair_client(BrokerStatusServer &server,
                                                 const std::size_t index, const unsigned int events)
        -> Result<bool> {
        if (!fair_clients[index].socket.valid()) {
            return false;
        }
        const unsigned int closed_events = static_cast<unsigned int>(POLLERR) |
                                           static_cast<unsigned int>(POLLHUP) |
                                           static_cast<unsigned int>(POLLNVAL);
        if ((events & closed_events) != 0U) {
            const auto closed = close_disconnected_fair_client(index);
            if (!closed.has_value()) {
                return std::unexpected{closed.error()};
            }
            next_fair_client = (index + 1U) % fair_clients.size();
            return true;
        }
        if ((events & static_cast<unsigned int>(POLLIN)) == 0U) {
            return false;
        }
        const auto loaded = load_fair_client(index);
        if (!loaded.has_value()) {
            return std::unexpected{loaded.error()};
        }
        const auto served = server.serve_request();
        store_fair_client(index);
        if (!fair_clients[index].socket.valid()) {
            const auto closed = close_disconnected_fair_client(index);
            if (!closed.has_value()) {
                return std::unexpected{closed.error()};
            }
        } else if (!fair_clients[index].interactive_controller.has_value() &&
                   !inbox_registration_uses_socket(fair_clients[index].socket.get())) {
            // Fair-mode callers use one connection per noninteractive request. Keeping such a
            // slot would let a silent client consume bounded fair-client capacity indefinitely.
            erase_fair_client(index);
        }
        next_fair_client = (index + 1U) % fair_clients.size();
        return served.has_value() ? Result<bool>{true}
                                  : Result<bool>{std::unexpected{Error::unavailable}};
    }

    [[nodiscard]] auto service_one_ready_fair_client(BrokerStatusServer &server,
                                                     const FairPollSet &pending) -> Result<bool> {
        for (std::size_t offset{}; offset < fair_clients.size(); ++offset) {
            const std::size_t index = (next_fair_client + offset) % fair_clients.size();
            const auto events = static_cast<unsigned int>(pending[index + 1U].revents);
            const auto served = service_ready_fair_client(server, index, events);
            if (!served.has_value() || *served) {
                return served;
            }
        }
        return false;
    }

    [[nodiscard]] auto bindings() const -> Result<std::vector<BrokerLauncherBinding>> {
        if (policy == nullptr || launchers.size() != policy->routes().size()) {
            return std::unexpected{Error::denied};
        }
        std::vector<BrokerLauncherBinding> result;
        result.reserve(launchers.size());
        for (std::size_t index{}; index < launchers.size(); ++index) {
            const auto &launcher = launchers[index];
            if (launcher == nullptr) {
                return std::unexpected{Error::denied};
            }
            result.push_back({.route_id = policy->routes()[index].route.id, .launcher = *launcher});
        }
        return result;
    }

    [[nodiscard]] auto launcher_for(const RouteId &route_id) const -> Result<Launcher *> {
        if (policy == nullptr || launchers.size() != policy->routes().size()) {
            return std::unexpected{Error::denied};
        }
        for (std::size_t index{}; index < launchers.size(); ++index) {
            if (policy->routes()[index].route.id.value == route_id.value &&
                launchers[index] != nullptr) {
                return launchers[index].get();
            }
        }
        return std::unexpected{Error::denied};
    }

    enum class ControllerKind : std::uint8_t {
        scoped_relay,
        direct_queued,
    };

    struct ControllerEntry final {
        ControllerKind kind{ControllerKind::scoped_relay};
        std::unique_ptr<LauncherTargetControllerOperations> operations;
        std::unique_ptr<TargetController> controller;
        std::optional<SignedChallengeV2> challenge;
        std::unique_ptr<RootSeatObservationVerifier> seat_verifier;
        std::unique_ptr<TargetSeatProofState> seat_state;
        // A direct terminal job remains owned until its recipient receives an independently
        // signed ACTIVE_RESULT. Losing the controller here would turn a real durable outcome into
        // an unauthenticated denial on the next frontend turn.
        bool direct_terminal_result_delivered{};
    };

    struct DirectQueuedPreparation final {
        std::optional<RootSelectedDirectQueuedRole> selected_role;
        std::unique_ptr<LauncherTargetControllerOperations> operations;
        std::unique_ptr<VerifiedDirectQueuedPrecommitAuthority> authority;
        std::optional<OwnedJob> job;
        std::optional<DirectQueuedNativeAssociation> association;
        std::unique_ptr<DirectQueuedPrecommitProtection> protection;
        std::optional<SignedChallengeV2> signed_supplement;
        std::optional<VerifiedDirectQueuedPrepare> prepared;
        std::optional<RootValidatedDirectQueuedControllerCapability> capability;
        std::unique_ptr<DirectQueuedOutcomePublisher> publisher;
        std::unique_ptr<TargetController> constructed_controller;
    };

    struct InteractiveController final {
        RouteId route_id;
        RequestId scope_id;
        Nonce acknowledgement_nonce;
        ProcessIdentity peer;
        CgroupIdentity peer_cgroup{};
        ReceivedFd peer_pidfd;
        PendingInteractiveScopeLaunch pending;
        std::shared_ptr<DirectQueuedRoleWitness> role_witness;
        bool released{};
        std::chrono::steady_clock::time_point prepared;
    };

    struct PendingInboxRegistration final {
        struct Relay final {
            Nonce nonce;
            ProcessIdentity peer;
            CgroupIdentity peer_cgroup{};
            ReceivedFd peer_pidfd;
            SocketIdentity socket;
            bool claim_verified{};
        };

        struct Notification final {
            ProcessIdentity peer;
            CgroupIdentity peer_cgroup{};
            ReceivedFd peer_pidfd;
            SocketIdentity socket;
            InboxBinding binding;
            std::optional<TargetExchangeOperation> outstanding_target_operation;
            bool boot_requested{};
            bool admission_requested{};
            bool cancellation_requested{};
            bool approval_reply_delivered{};
            bool approval_result_submitted{};
            std::array<Nonce, maximum_completed_inbox_sessions> completed_session_nonces{};
            std::size_t completed_session_count{};
        };

        InboxRegistrationChallenge challenge;
        ProcessIdentity frontend;
        CgroupIdentity frontend_cgroup{};
        ProcessIdentity launcher;
        std::optional<Relay> relay;
        std::optional<Notification> notification;
        bool frontend_verified{};
    };

    struct ClientSlot final {
        Descriptor socket{-1};
        std::optional<InteractiveController> interactive_controller;
        std::chrono::steady_clock::time_point accepted;
    };

    struct ReleasedInteractiveController final {
        const InteractiveController *controller{};
        int parked_socket{-1};
    };

    [[nodiscard]] auto released_interactive_controller_for(KernelPeer &peer,
                                                           const RouteId &route_id) const
        -> Result<ReleasedInteractiveController> {
        std::array<ReleasedInteractiveControllerCandidate, maximum_fair_clients + 1U> candidates{};
        std::array<const InteractiveController *, maximum_fair_clients + 1U> controller_records{};
        std::size_t count{};
        const auto append = [&candidates, &controller_records, &count](
                                const InteractiveController &controller, const int socket) -> void {
            candidates[count] = {
                .peer = controller.peer,
                .peer_cgroup = controller.peer_cgroup,
                .route_id = controller.route_id,
                .peer_pidfd = controller.peer_pidfd.get(),
                .parked_socket = socket,
                .released = controller.released,
            };
            controller_records[count] = &controller;
            ++count;
        };
        if (interactive_controller.has_value()) {
            append(*interactive_controller, client.get());
        }
        for (const ClientSlot &slot : fair_clients) {
            if (slot.interactive_controller.has_value()) {
                append(*slot.interactive_controller, slot.socket.get());
            }
        }
        const auto selected = select_unique_released_interactive_controller(
            std::span<const ReleasedInteractiveControllerCandidate>{candidates.data(), count}, peer,
            route_id);
        if (!selected.has_value()) {
            return std::unexpected{selected.error()};
        }
        return ReleasedInteractiveController{
            .controller = controller_records[*selected],
            .parked_socket = candidates[*selected].parked_socket,
        };
    }

    [[nodiscard]] auto direct_queued_role_binding_for(const ReleasedInteractiveController &released,
                                                      const KernelPeer &peer) const
        -> Result<DirectQueuedRoleBinding> {
        if (released.controller == nullptr || released.controller->role_witness == nullptr ||
            released.controller->peer_cgroup != peer.cgroup_identity()) {
            return std::unexpected{Error::denied};
        }
        return DirectQueuedRoleBinding{DirectQueuedRoleBinding::ConstructionToken{},
                                       released.controller->route_id,
                                       released.controller->scope_id,
                                       released.controller->peer,
                                       released.controller->peer_cgroup,
                                       released.controller->role_witness};
    }

    [[nodiscard]] auto select_direct_queued_role(const ReleasedInteractiveController &released,
                                                 const KernelPeer &peer)
        -> Result<RootSelectedDirectQueuedRole> {
        if (released.controller == nullptr || released.controller->role_witness == nullptr ||
            released.controller->peer_cgroup != peer.cgroup_identity() ||
            released.parked_socket < 0) {
            return std::unexpected{Error::denied};
        }
        const int pidfd = ::fcntl(released.controller->peer_pidfd.get(), F_DUPFD_CLOEXEC, 3);
        const int parked = ::fcntl(released.parked_socket, F_DUPFD_CLOEXEC, 3);
        if (pidfd < 0 || parked < 0) {
            if (pidfd >= 0) {
                (void)::close(pidfd);
            }
            if (parked >= 0) {
                (void)::close(parked);
            }
            return std::unexpected{Error::unavailable};
        }
        return RootSelectedDirectQueuedRole{RootSelectedDirectQueuedRole::ConstructionToken{},
                                            released.controller->route_id,
                                            released.controller->scope_id,
                                            released.controller->peer,
                                            released.controller->peer_cgroup,
                                            ReceivedFd{pidfd},
                                            ReceivedFd{parked},
                                            released.controller->role_witness};
    }

    [[nodiscard]] auto
    retain_controller(std::unique_ptr<LauncherTargetControllerOperations> &operations,
                      std::unique_ptr<TargetController> &controller,
                      const std::optional<SignedChallengeV2> &challenge,
                      const ControllerKind kind = ControllerKind::scoped_relay) -> Result<void> {
        if (operations == nullptr || controller == nullptr) {
            return std::unexpected{Error::invalid_input};
        }
        const auto request_id = controller->job().request_id.value;
        if (controllers.contains(request_id)) {
            const auto closed = controller->close();
            return std::unexpected{closed.has_value() ? Error::denied : closed.error()};
        }
        // Copy before map insertion. If it cannot be retained, the caller still owns the direct
        // preparation and can settle its exact native job.
        auto retained_challenge = challenge;
        const auto [inserted, added] = controllers.try_emplace(request_id);
        (void)inserted;
        if (!added) {
            return std::unexpected{Error::unavailable};
        }
        // The node exists before any unique owner moves. A failed insertion therefore leaves the
        // direct preparation retryable with its operations, controller, and signed supplement.
        ControllerEntry &entry = inserted->second;
        entry.kind = kind;
        entry.challenge = std::move(retained_challenge);
        entry.operations = std::move(operations);
        entry.controller = std::move(controller);
        return {};
    }

    [[nodiscard]] auto
    retain_controller(std::unique_ptr<LauncherTargetControllerOperations> &operations,
                      std::unique_ptr<TargetController> &controller) -> Result<void> {
        return retain_controller(operations, controller, std::nullopt);
    }

    [[nodiscard]] auto
    fail_onward_prepare(std::unique_ptr<LauncherTargetControllerOperations> &operations,
                        std::unique_ptr<TargetController> &controller, const RouteId &route_id,
                        const RequestId &scope_id, const Error failure)
        -> Result<PreparedOnwardChallenge> {
        if (controller != nullptr) {
            const auto closed = controller->close();
            if (!closed.has_value()) {
                const auto retained = retain_controller(operations, controller);
                return std::unexpected{retained.has_value() ? closed.error() : retained.error()};
            }
        }
        if (broker == nullptr) {
            return std::unexpected{Error::denied};
        }
        const auto revoked = broker->revoke_scoped_relay_internal(route_id, scope_id);
        return revoked.has_value()
                   ? Result<PreparedOnwardChallenge>{std::unexpected{failure}}
                   : Result<PreparedOnwardChallenge>{std::unexpected{revoked.error()}};
    }

    [[nodiscard]] auto
    ensure_direct_preparation_publication(DirectQueuedPreparation &preparation) const
        -> Result<void> {
        if (broker == nullptr || outcomes == nullptr || preparation.authority == nullptr ||
            !preparation.job.has_value()) {
            return std::unexpected{Error::unknown_execution_outcome};
        }
        if (!preparation.association.has_value()) {
            auto association = broker->mint_direct_queued_native_association_internal(
                *preparation.authority, *preparation.job);
            if (!association.has_value()) {
                return std::unexpected{association.error()};
            }
            preparation.association.emplace(std::move(*association));
        }
        if (preparation.publisher == nullptr) {
            auto publisher = broker->make_direct_queued_outcome_publisher_internal(
                *preparation.association, *outcomes);
            if (!publisher.has_value()) {
                return std::unexpected{publisher.error()};
            }
            preparation.publisher = std::move(*publisher);
        }
        return {};
    }

    [[nodiscard]] auto publish_direct_preparation_result(DirectQueuedPreparation &preparation,
                                                         const ExecutionResult &result)
        -> Result<bool> {
        if (!preparation.job.has_value() || preparation.publisher == nullptr ||
            result.request_id.value != preparation.job->request_id.value) {
            return std::unexpected{Error::unknown_execution_outcome};
        }
        const auto published = preparation.publisher->publish_from_store(*preparation.job, result);
        if (!published.has_value()) {
            return std::unexpected{published.error()};
        }
        if (std::holds_alternative<Committed>(result.outcome)) {
            preparation.job->state = ExecutionState::committed;
            return false;
        }
        if (std::holds_alternative<NotStarted>(result.outcome) ||
            std::holds_alternative<Finished>(result.outcome) ||
            std::holds_alternative<Unknown>(result.outcome)) {
            return true;
        }
        return std::unexpected{Error::unknown_execution_outcome};
    }

    [[nodiscard]] auto settle_direct_preparation(DirectQueuedPreparation &preparation)
        -> Result<bool> {
        if (!preparation.job.has_value() || preparation.operations == nullptr) {
            return std::unexpected{Error::unknown_execution_outcome};
        }
        // A partially failed binder still retains the exact native job. Recreate only its
        // immutable association and store publisher before any cancellation or query result is
        // projected; this remains possible after the released frontend has disappeared.
        const auto publication_ready = ensure_direct_preparation_publication(preparation);
        if (!publication_ready.has_value()) {
            return std::unexpected{publication_ready.error()};
        }
        if (preparation.job->state == ExecutionState::committed) {
            const auto polled = preparation.operations->poll_committed_job(*preparation.job);
            if (!polled.has_value()) {
                return std::unexpected{polled.error()};
            }
            if (!polled->has_value()) {
                return false;
            }
            if (std::holds_alternative<NotStarted>((*polled)->outcome)) {
                return std::unexpected{Error::unknown_execution_outcome};
            }
            return publish_direct_preparation_result(preparation, **polled);
        }
        if (preparation.job->state != ExecutionState::not_started) {
            return std::unexpected{Error::unknown_execution_outcome};
        }
        const auto cancelled = preparation.operations->cancel_job(preparation.job->request_id);
        if (!cancelled.has_value()) {
            return std::unexpected{cancelled.error()};
        }
        return publish_direct_preparation_result(preparation, *cancelled);
    }

    [[nodiscard]] auto
    settle_direct_preparation_after_failure(std::optional<DirectQueuedPreparation> &record,
                                            const Error failure) -> Result<void> {
        DirectQueuedPreparation *const preparation =
            record.transform([](DirectQueuedPreparation &value) { return &value; })
                .value_or(nullptr);
        if (preparation == nullptr) {
            return std::unexpected{Error::unknown_execution_outcome};
        }
        const auto settled = settle_direct_preparation(*preparation);
        if (!settled.has_value()) {
            return std::unexpected{settled.error()};
        }
        if (*settled) {
            record.reset();
        }
        return std::unexpected{failure};
    }

    [[nodiscard]] auto
    direct_preparation_waits_for_bind(const DirectQueuedPreparation &preparation) const -> bool {
        if (!preparation.job.has_value()) {
            return false;
        }
        const bool frontend_live = preparation.selected_role.has_value() &&
                                   preparation.selected_role->verify_live().has_value();
        const bool owner_live =
            broker != nullptr && preparation.authority != nullptr &&
            broker->direct_queued_precommit_authority_current_internal(*preparation.authority)
                .has_value();
        const bool before_scope_deadline =
            std::chrono::steady_clock::now() <
            std::chrono::steady_clock::time_point{preparation.job->scope.deadline};
        const auto launcher = launcher_for(preparation.job->route_id);
        const auto target_deadline =
            launcher.has_value()
                ? (*launcher)->target_deadline(preparation.job->request_id)
                : Result<std::chrono::steady_clock::time_point>{std::unexpected{launcher.error()}};
        const bool before_target_deadline =
            target_deadline.has_value() && std::chrono::steady_clock::now() < *target_deadline;
        return preparation.signed_supplement.has_value() && frontend_live && owner_live &&
               before_scope_deadline && before_target_deadline &&
               preparation.job->state == ExecutionState::not_started;
    }

    [[nodiscard]] auto advance_constructed_direct_preparation(DirectQueuedPreparation &preparation)
        -> Result<bool> {
        if (preparation.constructed_controller == nullptr) {
            return false;
        }
        const auto advanced = preparation.constructed_controller->tick();
        const TargetControllerState state = preparation.constructed_controller->state();
        if (!advanced.has_value() && state != TargetControllerState::cancelled &&
            state != TargetControllerState::finished && state != TargetControllerState::unknown) {
            return std::unexpected{advanced.error()};
        }
        if (!preparation.constructed_controller->ready_for_terminal_cleanup()) {
            return false;
        }
        const auto closed = preparation.constructed_controller->close();
        return closed.has_value() ? Result<bool>{true}
                                  : Result<bool>{std::unexpected{closed.error()}};
    }

    [[nodiscard]] auto tick_direct_preparations() -> Result<void> {
        for (auto found = direct_preparations.begin(); found != direct_preparations.end();) {
            if (!found->has_value()) {
                ++found;
                continue;
            }
            DirectQueuedPreparation *const preparation =
                found->transform([](DirectQueuedPreparation &value) { return &value; })
                    .value_or(nullptr);
            if (preparation == nullptr) {
                ++found;
                continue;
            }
            const auto constructed = advance_constructed_direct_preparation(*preparation);
            if (!constructed.has_value()) {
                // The controller, exact native job, and publisher remain owned by the record.
                // Retry this transient native/store/close failure next tick without starving
                // other committed controllers or turning an indeterminate result into NotStarted.
                ++found;
                continue;
            }
            if (*constructed) {
                found->reset();
                ++found;
                continue;
            }
            if (preparation->constructed_controller != nullptr ||
                direct_preparation_waits_for_bind(*preparation)) {
                ++found;
                continue;
            }
            const auto settled = settle_direct_preparation(*preparation);
            if (!settled.has_value()) {
                // Settlement is deliberately retried from the retained exact job. Event-loop
                // maintenance must not make a cancel, store, or publisher retry daemon-fatal.
                ++found;
                continue;
            }
            if (*settled) {
                found->reset();
            }
            ++found;
        }
        return {};
    }

    [[nodiscard]] auto tick_controllers() -> Result<void> {
        if (broker == nullptr) {
            return std::unexpected{Error::denied};
        }
        for (auto found = controllers.begin(); found != controllers.end();) {
            TargetController &controller = *found->second.controller;
            const auto advanced = controller.tick();
            const TargetControllerState state = controller.state();
            if (!advanced.has_value() && state != TargetControllerState::cancelled &&
                state != TargetControllerState::finished &&
                state != TargetControllerState::unknown) {
                ++found;
                continue;
            }
            if (state == TargetControllerState::precommit ||
                state == TargetControllerState::cancelling ||
                state == TargetControllerState::committed) {
                ++found;
                continue;
            }
            if (!controller.ready_for_terminal_cleanup()) {
                ++found;
                continue;
            }
            if (found->second.kind == ControllerKind::direct_queued &&
                !found->second.direct_terminal_result_delivered) {
                ++found;
                continue;
            }
            const ControllerKind kind = found->second.kind;
            const RouteId route_id = controller.job().route_id;
            const RequestId scope_id = controller.job().scope.request_id;
            const auto closed = controller.close();
            if (!closed.has_value()) {
                ++found;
                continue;
            }
            if (kind == ControllerKind::scoped_relay) {
                const auto revoked = broker->revoke_scoped_relay_internal(route_id, scope_id);
                if (!revoked.has_value()) {
                    return std::unexpected{revoked.error()};
                }
            }
            found = controllers.erase(found);
        }
        return {};
    }

    [[nodiscard]] auto close_controller_for_route(const RouteId &route_id) -> Result<void> {
        for (auto found = controllers.begin(); found != controllers.end();) {
            TargetController &controller = *found->second.controller;
            if (controller.job().route_id.value != route_id.value) {
                ++found;
                continue;
            }
            const auto closed = controller.close();
            if (!closed.has_value()) {
                return std::unexpected{closed.error()};
            }
            found = controllers.erase(found);
        }
        return {};
    }

    [[nodiscard]] auto close_all_controllers() -> Result<void> {
        revoke_all_interactive_role_witnesses();
        const auto direct_quiesced = quiesce_direct_preparations();
        if (!direct_quiesced.has_value()) {
            return std::unexpected{direct_quiesced.error()};
        }
        for (auto found = controllers.begin(); found != controllers.end();) {
            const ControllerKind kind = found->second.kind;
            TargetController &controller = *found->second.controller;
            const RouteId route_id = controller.job().route_id;
            const RequestId scope_id = controller.job().scope.request_id;
            const auto closed = controller.close();
            if (!closed.has_value()) {
                return std::unexpected{closed.error()};
            }
            if (kind == ControllerKind::scoped_relay && broker != nullptr) {
                const auto revoked = broker->revoke_scoped_relay_internal(route_id, scope_id);
                if (!revoked.has_value()) {
                    return std::unexpected{revoked.error()};
                }
            }
            found = controllers.erase(found);
        }
        return {};
    }

    [[nodiscard]] auto maintenance_status() const noexcept -> BrokerMaintenanceStatus {
        const auto controller_committed =
            static_cast<std::size_t>(std::ranges::count_if(controllers, [](const auto &entry) {
                return entry.second.controller->state() == TargetControllerState::committed;
            }));
        const auto preparation_committed = static_cast<std::size_t>(
            std::ranges::count_if(direct_preparations, [](const auto &entry) {
                return entry.has_value() && entry->job.has_value() &&
                       entry->job->state == ExecutionState::committed;
            }));
        return {
            .admission_closed = admission_closed,
            .scopes_closed = scopes_closed,
            .active_committed_jobs = controller_committed + preparation_committed,
        };
    }

    [[nodiscard]] auto prepare_restart_for_lifecycle() -> Result<LifecycleSettlementStatus> {
        if (authority == nullptr || policy == nullptr ||
            !verify_closing_instance(*authority).has_value() ||
            !policy_matches_authority(*policy, *authority)) {
            return std::unexpected{Error::denied};
        }
        const auto current_policy = RootPolicy::load_root_owned(policy_path);
        if (!current_policy.has_value() || !root_policies_equal(*policy, *current_policy)) {
            return std::unexpected{Error::denied};
        }
        const auto status = maintenance_status();
        if (status.active_committed_jobs == 0U) {
            // The same event loop gates every later approval before it can commit.
            admission_closed = true;
        }
        LifecycleSettlementStatus result{};
        result.boot = authority->broker_boot_identity;
        result.profile_epoch = authority->policy_generation;
        result.policy_generation = policy->policy_generation();
        result.active_committed_jobs = status.active_committed_jobs;
        return result;
    }

    [[nodiscard]] auto quiesce_for_maintenance() -> Result<BrokerMaintenanceStatus> {
        admission_closed = true;
        scopes_closed = false;
        revoke_inbox_registration();
        const auto direct_quiesced = quiesce_direct_preparations();
        if (!direct_quiesced.has_value()) {
            return std::unexpected{direct_quiesced.error()};
        }
        const auto controllers_quiesced = quiesce_controllers_for_maintenance();
        if (!controllers_quiesced.has_value()) {
            return std::unexpected{controllers_quiesced.error()};
        }
        if (broker != nullptr) {
            const auto closed = broker->enter_maintenance_internal();
            if (!closed.has_value()) {
                return std::unexpected{closed.error()};
            }
        }
        scopes_closed = true;
        return maintenance_status();
    }

    // This path follows a durable acknowledgement failure. It deliberately does not call the
    // ordinary maintenance transition, because that transition advances the profile epoch.
    [[nodiscard]] auto quiesce_after_admission_handoff_failure()
        -> Result<BrokerMaintenanceStatus> {
        admission_closed = true;
        scopes_closed = false;
        revoke_inbox_registration();
        const auto direct_quiesced = quiesce_direct_preparations();
        if (!direct_quiesced.has_value()) {
            return std::unexpected{direct_quiesced.error()};
        }
        const auto controllers_quiesced = quiesce_controllers_for_maintenance();
        if (!controllers_quiesced.has_value()) {
            return std::unexpected{controllers_quiesced.error()};
        }
        scopes_closed = true;
        return maintenance_status();
    }

    [[nodiscard]] auto quiesce_controllers_for_maintenance() -> Result<void> {
        for (auto found = controllers.begin(); found != controllers.end();) {
            TargetController &controller = *found->second.controller;
            const auto quiesced = controller.quiesce_for_maintenance();
            if (!quiesced.has_value()) {
                return std::unexpected{quiesced.error()};
            }
            if (controller.state() == TargetControllerState::committed) {
                ++found;
                continue;
            }
            found = controllers.erase(found);
        }
        return {};
    }

    [[nodiscard]] auto quiesce_direct_preparations() -> Result<void> {
        for (auto found = direct_preparations.begin(); found != direct_preparations.end();) {
            if (!found->has_value()) {
                ++found;
                continue;
            }
            DirectQueuedPreparation *const preparation =
                found->transform([](DirectQueuedPreparation &value) { return &value; })
                    .value_or(nullptr);
            if (preparation == nullptr) {
                return std::unexpected{Error::unknown_execution_outcome};
            }
            if (preparation->constructed_controller != nullptr) {
                const auto quiesced =
                    preparation->constructed_controller->quiesce_for_maintenance();
                if (!quiesced.has_value()) {
                    return std::unexpected{quiesced.error()};
                }
                if (preparation->constructed_controller->state() ==
                    TargetControllerState::committed) {
                    return std::unexpected{Error::unavailable};
                }
                const auto closed = preparation->constructed_controller->close();
                if (!closed.has_value()) {
                    return std::unexpected{closed.error()};
                }
                found->reset();
                ++found;
                continue;
            }
            const auto settled = settle_direct_preparation(*preparation);
            if (!settled.has_value()) {
                return std::unexpected{settled.error()};
            }
            if (!*settled) {
                return std::unexpected{Error::unavailable};
            }
            found->reset();
            ++found;
        }
        return {};
    }

    [[nodiscard]] auto refuse_after_runtime_drift() -> Result<void> {
        const auto quiesced = quiesce_for_maintenance();
        return quiesced.has_value() ? Result<void>{}
                                    : Result<void>{std::unexpected{quiesced.error()}};
    }

    [[nodiscard]] auto has_current_policy_and_authority() const -> bool {
        if (policy == nullptr || authority == nullptr) {
            return false;
        }
        const auto current_policy = RootPolicy::load_root_owned(policy_path);
        if (!current_policy.has_value() || !root_policies_equal(*policy, *current_policy) ||
            !verify_instance(*authority).has_value() || admission_closed) {
            return false;
        }
        if (!durable_admission_ack_required) {
            return true;
        }
        const auto lock = acquire_lifecycle_write_lock();
        if (!lock.has_value()) {
            return false;
        }
        const auto witness = verify_published_witness_for_active_handoff_with_lock(*lock);
        const auto transaction = read_activation_transaction();
        return witness.has_value() && transaction.has_value() &&
               transaction->state == ActivationTransactionState::acknowledged &&
               current_policy_witnesses_match(transaction->witness, *witness);
    }

    [[nodiscard]] auto
    close_authenticated_route(KernelPeer &peer, const CloseRequest &request,
                              const std::span<const BrokerLauncherBinding> current_bindings)
        -> Result<Response> {
        if (broker == nullptr) {
            return std::unexpected{Error::denied};
        }
        const BrokerRouteCloseCleanup cleanup = [this](const RouteId &route_id) -> Result<void> {
            return close_controller_for_route(route_id);
        };
        return broker->close_internal(peer, request, current_bindings, cleanup);
    }

    [[nodiscard]] auto handle_route(KernelPeer &peer, const Request &request) -> Result<Response> {
        if (broker == nullptr || policy == nullptr || authority == nullptr || outcomes == nullptr) {
            return std::unexpected{Error::unsupported_operation};
        }
        const bool requires_current_admission = request.operation == BrokerOperation::open ||
                                                request.operation == BrokerOperation::launch ||
                                                request.operation == BrokerOperation::classify;
        if (admission_closed && requires_current_admission) {
            return std::unexpected{Error::denied};
        }
        if (requires_current_admission) {
            const auto current_policy = RootPolicy::load_root_owned(policy_path);
            if (!current_policy.has_value() || !root_policies_equal(*policy, *current_policy) ||
                !verify_instance(*authority).has_value()) {
                return std::unexpected{Error::denied};
            }
        }
        auto current_bindings = bindings();
        if (!current_bindings.has_value()) {
            return std::unexpected{current_bindings.error()};
        }
        const auto retired = broker->retire_internal(*current_bindings);
        if (!retired.has_value()) {
            return std::unexpected{retired.error()};
        }
        if (request.operation == BrokerOperation::close) {
            const auto *const close = std::get_if<CloseRequest>(&request.payload);
            if (close == nullptr) {
                return std::unexpected{Error::denied};
            }
            return close_authenticated_route(peer, *close, *current_bindings);
        }
        return broker->handle(peer, request);
    }

    [[nodiscard]] auto handle_scoped_relay(KernelPeer &peer,
                                           const ScopedRelayLaunchRequest &request) const
        -> Result<PendingScopedRelayLaunch> {
        if (admission_closed || broker == nullptr || policy == nullptr || authority == nullptr ||
            outcomes == nullptr) {
            return std::unexpected{Error::unsupported_operation};
        }
        const auto current_policy = RootPolicy::load_root_owned(policy_path);
        if (!current_policy.has_value() || !root_policies_equal(*policy, *current_policy) ||
            !verify_instance(*authority).has_value()) {
            return std::unexpected{Error::denied};
        }
        auto current_bindings = bindings();
        if (!current_bindings.has_value()) {
            return std::unexpected{current_bindings.error()};
        }
        const auto retired = broker->retire_internal(*current_bindings);
        if (!retired.has_value()) {
            return std::unexpected{retired.error()};
        }
        return broker->launch_scoped_relay_internal(peer, request.route_id);
    }

    [[nodiscard]] auto handle_interactive_launch(KernelPeer &peer, const RouteId &route_id,
                                                 const InteractiveLaunchRequest &request) const
        -> Result<PendingInteractiveScopeLaunch> {
        if (admission_closed || broker == nullptr || policy == nullptr || authority == nullptr ||
            outcomes == nullptr || interactive_controller.has_value()) {
            return std::unexpected{Error::denied};
        }
        const auto current_policy = RootPolicy::load_root_owned(policy_path);
        if (!current_policy.has_value() || !root_policies_equal(*policy, *current_policy) ||
            !verify_instance(*authority).has_value()) {
            return std::unexpected{Error::denied};
        }
        auto current_bindings = bindings();
        if (!current_bindings.has_value()) {
            return std::unexpected{current_bindings.error()};
        }
        const auto retired = broker->retire_internal(*current_bindings);
        if (!retired.has_value()) {
            return std::unexpected{retired.error()};
        }
        return broker->launch_interactive_internal(peer, route_id, request);
    }

    [[nodiscard]] auto interactive_peer_matches(const KernelPeer &peer) const -> bool {
        if (!interactive_controller.has_value()) {
            return false;
        }
        const InteractiveController &controller = *interactive_controller;
        if (controller.peer.uid != peer.process().uid ||
            controller.peer.pid != peer.process().pid ||
            controller.peer.start_identity != peer.process().start_identity ||
            controller.peer_pidfd.get() < 0) {
            return false;
        }
        pollfd pending{.fd = controller.peer_pidfd.get(), .events = POLLIN, .revents = 0};
        return ::poll(&pending, 1U, 0) == 0;
    }

    [[nodiscard]] auto interactive_query_matches(const InteractiveExitQuery &query) const -> bool {
        return interactive_controller.has_value() &&
               query.route_id.value == interactive_controller->route_id.value &&
               query.scope_id.value == interactive_controller->scope_id.value;
    }

    [[nodiscard]] auto cancel_interactive_controller() -> Result<void> {
        if (!interactive_controller.has_value()) {
            return {};
        }
        InteractiveController &controller = *interactive_controller;
        if (inbox_registration.has_value() &&
            inbox_registration->challenge.route_id.value == controller.route_id.value &&
            inbox_registration->challenge.scope_id.value == controller.scope_id.value) {
            revoke_inbox_registration();
        }
        if (controller.role_witness != nullptr) {
            controller.role_witness->revoke();
        }
        if (controller.released) {
            Result<void> revoked{};
            if (broker != nullptr) {
                revoked =
                    broker->revoke_interactive_internal(controller.route_id, controller.scope_id);
            }
            interactive_controller.reset();
            return revoked;
        }
        const auto cancelled = controller.pending.cancel();
        Result<void> revoked{};
        if (broker != nullptr) {
            revoked = broker->revoke_interactive_internal(controller.route_id, controller.scope_id);
        }
        interactive_controller.reset();
        if (!cancelled.has_value()) {
            return std::unexpected{cancelled.error()};
        }
        if (!revoked.has_value()) {
            return std::unexpected{revoked.error()};
        }
        return {};
    }

    [[nodiscard]] auto close_client_after_interactive_cancellation(const Error failure)
        -> Result<void> {
        const auto cancelled = cancel_interactive_controller();
        client.reset();
        if (!cancelled.has_value()) {
            return std::unexpected{cancelled.error()};
        }
        return std::unexpected{failure};
    }

    [[nodiscard]] auto recover_after_response_failure(const bool opened_handoff,
                                                      const Result<Bytes> &response)
        -> Result<void> {
        const auto recovered =
            opened_handoff ? recover_after_admission_handoff_failure() : Result<void>{};
        const auto cancelled = cancel_interactive_controller();
        client.reset();
        if (!recovered.has_value()) {
            return std::unexpected{recovered.error()};
        }
        if (!cancelled.has_value()) {
            return std::unexpected{cancelled.error()};
        }
        return response.has_value() ? Result<void>{std::unexpected{Error::unavailable}}
                                    : Result<void>{std::unexpected{response.error()}};
    }

    [[nodiscard]] auto refuse_held_interactive_controller(const Error reason) -> Result<void> {
        const auto cancelled = cancel_interactive_controller();
        const auto delivered = send_interactive_release_reply(
            InteractiveReleaseReply{InteractiveWireRefusal{.error = reason}});
        if (!delivered.has_value()) {
            client.reset();
            return std::unexpected{delivered.error()};
        }
        return cancelled;
    }

    [[nodiscard]] auto cancel_interactive_pending(PendingInteractiveScopeLaunch &pending,
                                                  const RouteId &route_id) const -> Result<void> {
        if (broker == nullptr) {
            return pending.cancel();
        }
        const RequestId scope_id = pending.scope().request_id;
        const auto cancelled = pending.cancel();
        const auto revoked = broker->revoke_interactive_internal(route_id, scope_id);
        if (!cancelled.has_value()) {
            return std::unexpected{cancelled.error()};
        }
        return revoked;
    }

    [[nodiscard]] auto send_interactive_launch_reply(const InteractiveLaunchReply &reply,
                                                     const std::optional<int> launcher_pidfd) const
        -> Result<void> {
        auto response = encode_interactive_launch_reply(reply);
        if (!response.has_value()) {
            return std::unexpected{response.error()};
        }
        return send_scoped_relay_response(client.get(), *response, launcher_pidfd)
                   ? Result<void>{}
                   : Result<void>{std::unexpected{Error::unavailable}};
    }

    [[nodiscard]] auto send_interactive_release_reply(const InteractiveReleaseReply &reply) const
        -> Result<void> {
        auto response = encode_interactive_release_reply(reply);
        if (!response.has_value()) {
            return std::unexpected{response.error()};
        }
        return send_scoped_relay_response(client.get(), *response, {})
                   ? Result<void>{}
                   : Result<void>{std::unexpected{Error::unavailable}};
    }

    [[nodiscard]] auto send_interactive_exit_reply(const InteractiveExitReply &reply) const
        -> Result<void> {
        auto response = encode_interactive_exit_reply(reply);
        if (!response.has_value()) {
            return std::unexpected{response.error()};
        }
        return send_scoped_relay_response(client.get(), *response, {})
                   ? Result<void>{}
                   : Result<void>{std::unexpected{Error::unavailable}};
    }

    [[nodiscard]] auto send_inbox_registration_reply(const InboxRegistrationReply &reply) const
        -> Result<void> {
        auto response = encode_inbox_registration_reply(reply);
        if (!response.has_value()) {
            return std::unexpected{response.error()};
        }
        return send_scoped_relay_response(client.get(), *response, {})
                   ? Result<void>{}
                   : Result<void>{std::unexpected{Error::unavailable}};
    }

    [[nodiscard]] auto
    send_inbox_verification_reply(const InboxRegistrationVerificationReply &reply) const
        -> Result<void> {
        auto response = encode_inbox_registration_verification_reply(reply);
        if (!response.has_value()) {
            return std::unexpected{response.error()};
        }
        return send_scoped_relay_response(client.get(), *response, {})
                   ? Result<void>{}
                   : Result<void>{std::unexpected{Error::unavailable}};
    }

    [[nodiscard]] auto serve_inbox_registration(KernelPeer &peer, const ByteView input)
        -> Result<void> {
        const BrokerPacketMetadata metadata{
            .received_file_descriptors = peer.transferred_descriptor_count(),
            .packet_truncated = false,
            .control_truncated = false,
        };
        const auto request = decode_inbox_registration_request(input, metadata);
        if (!request.has_value() || !interactive_peer_matches(peer) || broker == nullptr ||
            policy == nullptr || !interactive_controller.has_value() ||
            interactive_controller->released ||
            request->route_id.value != interactive_controller->route_id.value ||
            request->scope_id.value != interactive_controller->scope_id.value) {
            const Error error = request.has_value() ? Error::denied : request.error();
            return send_inbox_registration_reply(
                InboxRegistrationReply{InteractiveCommandWireRefusal{.error = error}});
        }
        const RouteEnrollment *const enrollment = policy->find_route(request->route_id);
        // The challenge carries the key of the current route lease. It can differ from the
        // enrolled default key, and the frontend checks it against the lease key.
        const auto lease_key = broker->interactive_scope_selected_key_internal(
            interactive_controller->route_id, interactive_controller->scope_id,
            interactive_controller->pending.scope().launcher);
        const auto nonce = interactive_nonce();
        if (enrollment == nullptr || !lease_key.has_value() || !nonce.has_value()) {
            const Error error = enrollment == nullptr    ? Error::denied
                                : !lease_key.has_value() ? lease_key.error()
                                                         : nonce.error();
            return send_inbox_registration_reply(
                InboxRegistrationReply{InteractiveCommandWireRefusal{.error = error}});
        }
        if (inbox_registration.has_value()) {
            return send_inbox_registration_reply(
                InboxRegistrationReply{InteractiveCommandWireRefusal{.error = Error::denied}});
        }
        InboxRegistrationChallenge challenge{
            .route_id = request->route_id,
            .scope_id = request->scope_id,
            .inbox_nonce = *nonce,
            .selected_key = *lease_key,
            .common_generation = enrollment->route.policy_generation,
        };
        inbox_registration.emplace(PendingInboxRegistration{
            .challenge = challenge,
            .frontend = peer.process(),
            .frontend_cgroup = peer.cgroup_identity(),
            .launcher = interactive_controller->pending.scope().launcher,
            .relay = std::nullopt,
            .notification = std::nullopt,
            .frontend_verified = false,
        });
        const auto delivered = send_inbox_registration_reply(InboxRegistrationReply{challenge});
        if (!delivered.has_value()) {
            revoke_inbox_registration();
        }
        return delivered;
    }

    [[nodiscard]] auto serve_inbox_verification(KernelPeer &peer, const ByteView input)
        -> Result<void> {
        const BrokerPacketMetadata metadata{
            .received_file_descriptors = peer.transferred_descriptor_count(),
            .packet_truncated = false,
            .control_truncated = false,
        };
        const auto request = decode_inbox_registration_verification(input, metadata);
        PendingInboxRegistration *const pending =
            inbox_registration.transform([](PendingInboxRegistration &value) { return &value; })
                .value_or(nullptr);
        const bool matches = request.has_value() && pending != nullptr &&
                             interactive_controller.has_value() && interactive_peer_matches(peer) &&
                             !interactive_controller->released &&
                             same_process_identity(pending->frontend, peer.process()) &&
                             pending->frontend_cgroup == peer.cgroup_identity() &&
                             request->route_id.value == pending->challenge.route_id.value &&
                             request->scope_id.value == pending->challenge.scope_id.value &&
                             request->inbox_nonce.value == pending->challenge.inbox_nonce.value;
        if (!matches) {
            const Error error = request.has_value() ? Error::denied : request.error();
            return send_inbox_verification_reply(
                InboxRegistrationVerificationReply{InteractiveCommandWireRefusal{.error = error}});
        }
        const bool registered = pending->relay.has_value() && pending->relay->claim_verified;
        if (!registered) {
            return send_inbox_verification_reply(InboxRegistrationVerificationReply{
                InteractiveCommandWireRefusal{.error = Error::unavailable}});
        }
        pending->frontend_verified = true;
        return send_inbox_verification_reply(InboxRegistrationVerificationReply{*request});
    }

    [[nodiscard]] auto held_inbox_frontend_is_current(const PendingInboxRegistration &pending) const
        -> bool {
        if (broker == nullptr) {
            return false;
        }
        // A reopened route may carry another key. The registration stays valid only while the
        // lease still has the key its challenge was issued for.
        const auto lease_key = broker->interactive_scope_selected_key_internal(
            pending.challenge.route_id, pending.challenge.scope_id, pending.launcher);
        if (!lease_key.has_value() || lease_key->value != pending.challenge.selected_key.value) {
            return false;
        }
        const auto matches = [&pending](const InteractiveController &controller) -> bool {
            return !controller.released &&
                   controller.route_id.value == pending.challenge.route_id.value &&
                   controller.scope_id.value == pending.challenge.scope_id.value &&
                   same_process_identity(controller.peer, pending.frontend) &&
                   controller.peer_cgroup == pending.frontend_cgroup &&
                   same_process_identity(controller.pending.scope().launcher, pending.launcher) &&
                   pidfd_is_live(controller.peer_pidfd.get());
        };
        if (interactive_controller.has_value() && matches(*interactive_controller)) {
            return true;
        }
        return std::ranges::any_of(fair_clients, [&matches](const ClientSlot &slot) {
            return slot.interactive_controller.has_value() && matches(*slot.interactive_controller);
        });
    }

    [[nodiscard]] auto inbox_relay_uses_socket(const int descriptor) const -> bool {
        const PendingInboxRegistration *const pending =
            inbox_registration
                .transform([](const PendingInboxRegistration &value) { return &value; })
                .value_or(nullptr);
        const PendingInboxRegistration::Relay *const relay =
            pending == nullptr ? nullptr
                               : pending->relay
                                     .transform([](const PendingInboxRegistration::Relay &value) {
                                         return &value;
                                     })
                                     .value_or(nullptr);
        const auto identity = socket_identity(descriptor);
        return relay != nullptr && identity.has_value() &&
               relay->socket.device == identity->device && relay->socket.inode == identity->inode;
    }

    [[nodiscard]] auto inbox_notification_uses_socket(const int descriptor) const -> bool {
        const PendingInboxRegistration *const pending =
            inbox_registration
                .transform([](const PendingInboxRegistration &value) { return &value; })
                .value_or(nullptr);
        const PendingInboxRegistration::Notification *const notification =
            pending == nullptr
                ? nullptr
                : pending->notification
                      .transform([](const PendingInboxRegistration::Notification &value) {
                          return &value;
                      })
                      .value_or(nullptr);
        const auto identity = socket_identity(descriptor);
        return notification != nullptr && identity.has_value() &&
               notification->socket.device == identity->device &&
               notification->socket.inode == identity->inode;
    }

    [[nodiscard]] auto inbox_registration_uses_socket(const int descriptor) const -> bool {
        return inbox_relay_uses_socket(descriptor) || inbox_notification_uses_socket(descriptor);
    }

    [[nodiscard]] auto retained_socket(const SocketIdentity &identity) const -> std::optional<int> {
        const auto matches = [&identity](const int descriptor) -> bool {
            const auto candidate = socket_identity(descriptor);
            return candidate.has_value() && candidate->device == identity.device &&
                   candidate->inode == identity.inode;
        };
        if (client.valid() && matches(client.get())) {
            return client.get();
        }
        for (const ClientSlot &slot : fair_clients) {
            if (slot.socket.valid() && matches(slot.socket.get())) {
                return slot.socket.get();
            }
        }
        return std::nullopt;
    }

    auto shutdown_retained_inbox_socket(const SocketIdentity &identity) const -> void {
        const auto descriptor = retained_socket(identity);
        if (descriptor.has_value()) {
            // The held server descriptor must stop carrying authority before registration is
            // erased. A socket that is already lost needs no replacement connection or
            // notification.
            static_cast<void>(::shutdown(*descriptor, SHUT_RDWR));
        }
    }

    auto revoke_inbox_registration() -> void {
        const PendingInboxRegistration *const pending =
            inbox_registration
                .transform([](const PendingInboxRegistration &value) { return &value; })
                .value_or(nullptr);
        if (pending == nullptr) {
            return;
        }
        const PendingInboxRegistration::Relay *const relay =
            pending->relay
                .transform([](const PendingInboxRegistration::Relay &value) { return &value; })
                .value_or(nullptr);
        const PendingInboxRegistration::Notification *const notification =
            pending->notification
                .transform(
                    [](const PendingInboxRegistration::Notification &value) { return &value; })
                .value_or(nullptr);
        if (relay != nullptr) {
            shutdown_retained_inbox_socket(relay->socket);
        }
        if (notification != nullptr) {
            shutdown_retained_inbox_socket(notification->socket);
        }
        inbox_registration.reset();
    }

    auto clear_inbox_registration_for_socket(const int descriptor) -> void {
        if (inbox_registration_uses_socket(descriptor)) {
            revoke_inbox_registration();
        }
    }

    [[nodiscard]] auto inbox_binding_matches(const InboxBinding &binding,
                                             const PendingInboxRegistration &pending) const noexcept
        -> bool {
        const PendingInboxRegistration::Notification *const notification =
            pending.notification
                .transform(
                    [](const PendingInboxRegistration::Notification &value) { return &value; })
                .value_or(nullptr);
        return notification != nullptr &&
               binding.route_id.value == pending.challenge.route_id.value &&
               binding.scope_id.value == pending.challenge.scope_id.value &&
               binding.inbox_nonce.value == pending.challenge.inbox_nonce.value &&
               binding.route_id.value == notification->binding.route_id.value &&
               binding.scope_id.value == notification->binding.scope_id.value &&
               binding.inbox_nonce.value == notification->binding.inbox_nonce.value &&
               binding.approval_session_nonce.value ==
                   notification->binding.approval_session_nonce.value &&
               binding.request_id.value == notification->binding.request_id.value &&
               binding.target_preflight_nonce.value ==
                   notification->binding.target_preflight_nonce.value &&
               binding.challenge_digest.value == notification->binding.challenge_digest.value;
    }

    [[nodiscard]] static auto
    inbox_session_nonce_was_completed(const PendingInboxRegistration::Notification &notification,
                                      const Nonce &nonce) noexcept -> bool {
        return std::ranges::any_of(
            std::span{notification.completed_session_nonces}.first(
                notification.completed_session_count),
            [&nonce](const Nonce &completed) { return completed.value == nonce.value; });
    }

    [[nodiscard]] auto inbox_relay_is_current(const PendingInboxRegistration &pending,
                                              const KernelPeer &peer) const -> bool {
        const PendingInboxRegistration::Relay *const relay =
            pending.relay
                .transform([](const PendingInboxRegistration::Relay &value) { return &value; })
                .value_or(nullptr);
        const auto identity = socket_identity(client.get());
        return relay != nullptr && relay->claim_verified && identity.has_value() &&
               relay->socket.device == identity->device && relay->socket.inode == identity->inode &&
               same_process_identity(relay->peer, peer.process()) &&
               relay->peer_cgroup == peer.cgroup_identity() &&
               pidfd_is_live(relay->peer_pidfd.get());
    }

    [[nodiscard]] auto inbox_notification_is_current(const PendingInboxRegistration &pending,
                                                     const KernelPeer &peer) const -> bool {
        const PendingInboxRegistration::Notification *const notification =
            pending.notification
                .transform(
                    [](const PendingInboxRegistration::Notification &value) { return &value; })
                .value_or(nullptr);
        const auto identity = socket_identity(client.get());
        return notification != nullptr && identity.has_value() &&
               notification->socket.device == identity->device &&
               notification->socket.inode == identity->inode &&
               same_process_identity(notification->peer, peer.process()) &&
               notification->peer_cgroup == peer.cgroup_identity() &&
               pidfd_is_live(notification->peer_pidfd.get());
    }

    [[nodiscard]] auto forward_inbox_frame(const SocketIdentity &destination, Bytes frame)
        -> Result<void> {
        const auto destination_socket = retained_socket(destination);
        if (!destination_socket.has_value() ||
            !send_scoped_relay_response(*destination_socket, frame, {})) {
            revoke_inbox_registration();
            return std::unexpected{Error::unavailable};
        }
        return {};
    }

    [[nodiscard]] auto
    direct_prepared_inbox_challenge_is_current(const SignedChallengeV2 &challenge) const -> bool {
        const auto found = controllers.find(challenge.challenge.request_id.value);
        if (found == controllers.end() || found->second.kind != ControllerKind::direct_queued ||
            found->second.controller == nullptr || !found->second.challenge.has_value()) {
            return false;
        }
        const TargetController &controller = *found->second.controller;
        const OwnedJob &job = controller.job();
        const SignedChallengeV2 *const retained_challenge =
            found->second.challenge.transform([](const SignedChallengeV2 &value) { return &value; })
                .value_or(nullptr);
        return controller.state() == TargetControllerState::precommit &&
               job.state == ExecutionState::not_started &&
               job.request_id.value == challenge.challenge.request_id.value &&
               job.route_id.value == challenge.challenge.route_id.value &&
               retained_challenge != nullptr &&
               same_signed_challenge(*retained_challenge, challenge);
    }

    [[nodiscard]] auto serve_inbox_envelope(KernelPeer &peer, const ByteView input)
        -> Result<void> {
        const auto decoded = decode_inbox_approval_envelope(
            input, {.received_file_descriptors = peer.transferred_descriptor_count()});
        const auto inbox_challenge =
            decoded.has_value()
                ? decode_target_prepare_success_tuple(decoded->canonical_signed_target_challenge)
                : Result<SignedChallengeV2>{std::unexpected{decoded.error()}};
        PendingInboxRegistration *const pending =
            inbox_registration.transform([](PendingInboxRegistration &value) { return &value; })
                .value_or(nullptr);
        PendingInboxRegistration::Notification *const notification =
            pending == nullptr ? nullptr
                               : pending->notification
                                     .transform([](PendingInboxRegistration::Notification &value) {
                                         return &value;
                                     })
                                     .value_or(nullptr);
        PendingInboxRegistration::Relay const *const relay =
            pending == nullptr
                ? nullptr
                : pending->relay
                      .transform([](PendingInboxRegistration::Relay &value) { return &value; })
                      .value_or(nullptr);
        const auto connection = socket_identity(client.get());
        const auto released =
            pending != nullptr
                ? released_interactive_controller_for(peer, pending->challenge.route_id)
                : Result<ReleasedInteractiveController>{std::unexpected{Error::denied}};
        const bool rebinds_notification =
            notification != nullptr && notification->approval_result_submitted &&
            inbox_notification_is_current(*pending, peer) && decoded.has_value() &&
            !inbox_session_nonce_was_completed(*notification,
                                               decoded->binding.approval_session_nonce);
        const int duplicated_pidfd = notification == nullptr && peer.pidfd() >= 0
                                         ? ::fcntl(peer.pidfd(), F_DUPFD_CLOEXEC, 3)
                                         : -1;
        const bool permitted =
            decoded.has_value() && inbox_challenge.has_value() && pending != nullptr &&
            (notification == nullptr || rebinds_notification) && pending->frontend_verified &&
            relay != nullptr && relay->claim_verified && connection.has_value() &&
            same_process_identity(pending->frontend, peer.process()) &&
            pending->frontend_cgroup == peer.cgroup_identity() && released.has_value() &&
            released->controller != nullptr &&
            released->controller->scope_id.value == pending->challenge.scope_id.value &&
            released->parked_socket >= 0 && has_current_policy_and_authority() &&
            broker != nullptr &&
            decoded->binding.route_id.value == pending->challenge.route_id.value &&
            decoded->binding.scope_id.value == pending->challenge.scope_id.value &&
            decoded->binding.inbox_nonce.value == pending->challenge.inbox_nonce.value &&
            direct_prepared_inbox_challenge_is_current(*inbox_challenge) &&
            (rebinds_notification || duplicated_pidfd >= 0) &&
            broker
                ->queued_interactive_turn_confirmed_for_inbox_internal(decoded->binding.request_id,
                                                                       decoded->binding.route_id)
                .has_value();
        if (!permitted) {
            std::cerr << "broker inbox-envelope refused decoded=" << decoded.has_value()
                      << " challenge=" << inbox_challenge.has_value()
                      << " pending=" << (pending != nullptr) << " relay=" << (relay != nullptr)
                      << " released=" << released.has_value() << '\n';
            if (duplicated_pidfd >= 0) {
                (void)::close(duplicated_pidfd);
            }
            revoke_inbox_registration();
            return std::unexpected{decoded.has_value() ? Error::denied : decoded.error()};
        }
        const auto delivery = encode_inbox_approval_delivery(*decoded);
        const SocketIdentity relay_socket = relay->socket;
        if (notification == nullptr) {
            pending->notification.emplace(PendingInboxRegistration::Notification{
                .peer = peer.process(),
                .peer_cgroup = peer.cgroup_identity(),
                .peer_pidfd = ReceivedFd{duplicated_pidfd},
                .socket = *connection,
                .binding = decoded->binding,
                .outstanding_target_operation = std::nullopt,
                .boot_requested = false,
                .admission_requested = false,
                .cancellation_requested = false,
                .approval_reply_delivered = false,
                .approval_result_submitted = false,
                .completed_session_nonces = std::array<Nonce, maximum_completed_inbox_sessions>(),
                .completed_session_count = 0U,
            });
        } else {
            notification->binding = decoded->binding;
            notification->outstanding_target_operation.reset();
            notification->boot_requested = false;
            notification->admission_requested = false;
            notification->cancellation_requested = false;
            notification->approval_reply_delivered = false;
            notification->approval_result_submitted = false;
        }
        if (!delivery.has_value()) {
            revoke_inbox_registration();
            return std::unexpected{delivery.error()};
        }
        return forward_inbox_frame(relay_socket, *delivery);
    }

    [[nodiscard]] auto reject_inbox_frame(const Error error) -> Result<void> {
        revoke_inbox_registration();
        return std::unexpected{error};
    }

    [[nodiscard]] static auto notification_for(PendingInboxRegistration &pending)
        -> PendingInboxRegistration::Notification * {
        return pending.notification
            .transform([](PendingInboxRegistration::Notification &value) { return &value; })
            .value_or(nullptr);
    }

    [[nodiscard]] auto
    serve_inbox_relay_target_request(PendingInboxRegistration &pending, const ByteView input,
                                     const InboxFreshnessPacketMetadata &metadata) -> Result<void> {
        const auto request = decode_inbox_target_request(input, metadata);
        PendingInboxRegistration::Notification *const notification = notification_for(pending);
        if (!request.has_value()) {
            return reject_inbox_frame(request.error());
        }
        if (notification == nullptr || !inbox_binding_matches(request->binding, pending)) {
            return reject_inbox_frame(Error::denied);
        }
        const bool repeated_boot = request->operation == TargetExchangeOperation::seat_boot_proof &&
                                   notification->boot_requested;
        const bool repeated_admission =
            request->operation == TargetExchangeOperation::admission_probe &&
            notification->admission_requested;
        if (notification->outstanding_target_operation.has_value() || repeated_boot ||
            repeated_admission) {
            return reject_inbox_frame(Error::denied);
        }
        notification->outstanding_target_operation = request->operation;
        notification->boot_requested =
            notification->boot_requested ||
            request->operation == TargetExchangeOperation::seat_boot_proof;
        notification->admission_requested =
            notification->admission_requested ||
            request->operation == TargetExchangeOperation::admission_probe;
        return forward_inbox_frame(notification->socket, Bytes{input.begin(), input.end()});
    }

    [[nodiscard]] auto
    serve_inbox_relay_approval_reply(PendingInboxRegistration &pending, const ByteView input,
                                     const InboxFreshnessPacketMetadata &metadata) -> Result<void> {
        const auto reply = decode_inbox_approval_reply(input, metadata);
        PendingInboxRegistration::Notification *const notification = notification_for(pending);
        if (!reply.has_value()) {
            return reject_inbox_frame(reply.error());
        }
        if (notification == nullptr || !inbox_binding_matches(reply->binding, pending) ||
            notification->approval_reply_delivered) {
            return reject_inbox_frame(Error::denied);
        }
        const auto delivery = encode_inbox_approval_reply_delivery(*reply);
        if (!delivery.has_value()) {
            return reject_inbox_frame(delivery.error());
        }
        notification->approval_reply_delivered = true;
        return forward_inbox_frame(notification->socket, *delivery);
    }

    [[nodiscard]] auto serve_inbox_relay_cancellation(PendingInboxRegistration &pending,
                                                      const ByteView input,
                                                      const InboxFreshnessPacketMetadata &metadata)
        -> Result<void> {
        const auto binding = decode_inbox_cancel_request(input, metadata);
        PendingInboxRegistration::Notification *const notification = notification_for(pending);
        if (!binding.has_value()) {
            return reject_inbox_frame(binding.error());
        }
        if (notification == nullptr || !inbox_binding_matches(*binding, pending) ||
            notification->outstanding_target_operation.has_value() ||
            notification->cancellation_requested) {
            return reject_inbox_frame(Error::denied);
        }
        notification->outstanding_target_operation = TargetExchangeOperation::cancel;
        notification->cancellation_requested = true;
        return forward_inbox_frame(notification->socket, Bytes{input.begin(), input.end()});
    }

    [[nodiscard]] auto serve_inbox_relay_frame(KernelPeer &peer, const ByteView input)
        -> Result<void> {
        PendingInboxRegistration *const pending =
            inbox_registration.transform([](PendingInboxRegistration &value) { return &value; })
                .value_or(nullptr);
        if (pending == nullptr || !inbox_relay_is_current(*pending, peer)) {
            revoke_inbox_registration();
            return std::unexpected{Error::denied};
        }
        const auto metadata = InboxFreshnessPacketMetadata{
            .received_file_descriptors = peer.transferred_descriptor_count(),
        };
        if (has_inbox_magic(input, 'B') || has_inbox_magic(input, 'O') ||
            has_inbox_magic(input, 'A')) {
            return serve_inbox_relay_target_request(*pending, input, metadata);
        }
        if (has_inbox_magic(input, 'U')) {
            return serve_inbox_relay_approval_reply(*pending, input, metadata);
        }
        if (has_inbox_magic(input, 'K')) {
            return serve_inbox_relay_cancellation(*pending, input, metadata);
        }
        return reject_inbox_frame(Error::denied);
    }

    [[nodiscard]] auto serve_inbox_notification_target_response(
        PendingInboxRegistration &pending, const SocketIdentity &relay_socket, const ByteView input,
        const InboxFreshnessPacketMetadata &metadata) -> Result<void> {
        const auto response = decode_inbox_target_response(input, metadata);
        PendingInboxRegistration::Notification *const notification = notification_for(pending);
        if (!response.has_value()) {
            return reject_inbox_frame(response.error());
        }
        if (notification == nullptr || !inbox_binding_matches(response->binding, pending) ||
            !notification->outstanding_target_operation.has_value() ||
            *notification->outstanding_target_operation != response->operation) {
            return reject_inbox_frame(Error::denied);
        }
        notification->outstanding_target_operation.reset();
        const auto forwarded = forward_inbox_frame(relay_socket, Bytes{input.begin(), input.end()});
        const TargetExchangePacketMetadata target_metadata{};
        const auto decoded_target = decode_target_exchange_wire_response(
            response->canonical_target_response, target_metadata, response->operation);
        if (forwarded.has_value() && decoded_target.has_value() &&
            std::holds_alternative<TargetExchangeWireRefusal>(*decoded_target)) {
            revoke_inbox_registration();
        }
        return forwarded;
    }

    [[nodiscard]] auto serve_inbox_notification_approval_result(
        PendingInboxRegistration &pending, const SocketIdentity &relay_socket, const ByteView input,
        const InboxFreshnessPacketMetadata &metadata) -> Result<void> {
        const auto response = decode_inbox_approval_result(input, metadata);
        PendingInboxRegistration::Notification *const notification = notification_for(pending);
        if (!response.has_value()) {
            return reject_inbox_frame(response.error());
        }
        if (notification == nullptr || !inbox_binding_matches(response->binding, pending) ||
            !notification->approval_reply_delivered || notification->approval_result_submitted) {
            return reject_inbox_frame(Error::denied);
        }
        if (notification->completed_session_count == maximum_completed_inbox_sessions) {
            return reject_inbox_frame(Error::unavailable);
        }
        const auto forwarded = forward_inbox_frame(relay_socket, Bytes{input.begin(), input.end()});
        if (!forwarded.has_value()) {
            return forwarded;
        }
        notification->completed_session_nonces[notification->completed_session_count] =
            notification->binding.approval_session_nonce;
        ++notification->completed_session_count;
        notification->approval_result_submitted = true;
        return {};
    }

    [[nodiscard]] auto serve_inbox_notification_cancellation(
        PendingInboxRegistration &pending, const SocketIdentity &relay_socket, const ByteView input,
        const InboxFreshnessPacketMetadata &metadata) -> Result<void> {
        const auto binding = decode_inbox_cancel_request(input, metadata);
        PendingInboxRegistration::Notification *const notification = notification_for(pending);
        if (!binding.has_value()) {
            return reject_inbox_frame(binding.error());
        }
        if (notification == nullptr || !inbox_binding_matches(*binding, pending) ||
            notification->outstanding_target_operation.has_value() ||
            notification->cancellation_requested) {
            return reject_inbox_frame(Error::denied);
        }
        notification->outstanding_target_operation = TargetExchangeOperation::cancel;
        notification->cancellation_requested = true;
        return forward_inbox_frame(relay_socket, Bytes{input.begin(), input.end()});
    }

    [[nodiscard]] auto serve_inbox_notification_frame(KernelPeer &peer, const ByteView input)
        -> Result<void> {
        PendingInboxRegistration *const pending =
            inbox_registration.transform([](PendingInboxRegistration &value) { return &value; })
                .value_or(nullptr);
        PendingInboxRegistration::Relay const *const relay =
            pending == nullptr
                ? nullptr
                : pending->relay
                      .transform([](PendingInboxRegistration::Relay &value) { return &value; })
                      .value_or(nullptr);
        if (pending == nullptr || !inbox_notification_is_current(*pending, peer) ||
            relay == nullptr) {
            revoke_inbox_registration();
            return std::unexpected{Error::denied};
        }
        const auto metadata = InboxFreshnessPacketMetadata{
            .received_file_descriptors = peer.transferred_descriptor_count(),
        };
        if (has_inbox_magic(input, 'C')) {
            return serve_inbox_notification_target_response(*pending, relay->socket, input,
                                                            metadata);
        }
        if (has_inbox_magic(input, 'T')) {
            return serve_inbox_notification_approval_result(*pending, relay->socket, input,
                                                            metadata);
        }
        if (has_inbox_magic(input, 'K')) {
            return serve_inbox_notification_cancellation(*pending, relay->socket, input, metadata);
        }
        return reject_inbox_frame(Error::denied);
    }

    [[nodiscard]] auto send_inbox_relay_discovery_reply(const InboxRelayDiscoveryReply &reply) const
        -> Result<void> {
        auto response = encode_inbox_relay_discovery_reply(reply);
        if (!response.has_value()) {
            return std::unexpected{response.error()};
        }
        return send_scoped_relay_response(client.get(), *response, {})
                   ? Result<void>{}
                   : Result<void>{std::unexpected{Error::unavailable}};
    }

    [[nodiscard]] auto serve_inbox_relay_query(KernelPeer &peer, const ByteView input)
        -> Result<void> {
        const BrokerPacketMetadata metadata{
            .received_file_descriptors = peer.transferred_descriptor_count(),
            .packet_truncated = false,
            .control_truncated = false,
        };
        const auto request = decode_inbox_relay_query(input, metadata);
        PendingInboxRegistration *const pending =
            inbox_registration.transform([](PendingInboxRegistration &value) { return &value; })
                .value_or(nullptr);
        const RouteEnrollment *const enrollment = request.has_value() && policy != nullptr
                                                      ? policy->find_route(request->route_id)
                                                      : nullptr;
        const auto nonce = interactive_nonce();
        const auto connection_identity = socket_identity(client.get());
        const int relay_pidfd = peer.pidfd() >= 0 ? ::fcntl(peer.pidfd(), F_DUPFD_CLOEXEC, 3) : -1;
        const bool permitted =
            request.has_value() && pending != nullptr && enrollment != nullptr &&
            !pending->relay.has_value() && nonce.has_value() && connection_identity.has_value() &&
            relay_pidfd >= 0 && has_current_policy_and_authority() &&
            held_inbox_frontend_is_current(*pending) &&
            request->route_id.value == pending->challenge.route_id.value &&
            std::ranges::any_of(enrollment->allowed_keys,
                                [pending](const HardwareKeyFingerprint &key) {
                                    return key.value == pending->challenge.selected_key.value;
                                }) &&
            enrollment->route.policy_generation == pending->challenge.common_generation;
        if (!permitted) {
            if (relay_pidfd >= 0) {
                (void)::close(relay_pidfd);
            }
            const Error error = !request.has_value() ? request.error()
                                : !nonce.has_value() ? nonce.error()
                                                     : Error::denied;
            return send_inbox_relay_discovery_reply(
                InboxRelayDiscoveryReply{InteractiveCommandWireRefusal{.error = error}});
        }
        pending->relay.emplace(PendingInboxRegistration::Relay{
            .nonce = *nonce,
            .peer = peer.process(),
            .peer_cgroup = peer.cgroup_identity(),
            .peer_pidfd = ReceivedFd{relay_pidfd},
            .socket = *connection_identity,
        });
        const InboxRelayDiscovery discovery{
            .route_id = pending->challenge.route_id,
            .scope_id = pending->challenge.scope_id,
            .inbox_nonce = pending->challenge.inbox_nonce,
            .relay_nonce = *nonce,
            .selected_key = pending->challenge.selected_key,
            .common_generation = pending->challenge.common_generation,
            .requester_broker = enrollment->requester_broker,
            .seat_broker = enrollment->seat_broker,
        };
        const auto delivered =
            send_inbox_relay_discovery_reply(InboxRelayDiscoveryReply{discovery});
        if (!delivered.has_value()) {
            revoke_inbox_registration();
        }
        return delivered;
    }

    [[nodiscard]] auto serve_inbox_claim_submission(KernelPeer &peer, const ByteView input)
        -> Result<void> {
        const BrokerPacketMetadata metadata{
            .received_file_descriptors = peer.transferred_descriptor_count(),
            .packet_truncated = false,
            .control_truncated = false,
        };
        const auto submission = decode_inbox_claim_submission(input, metadata);
        PendingInboxRegistration *const pending =
            inbox_registration.transform([](PendingInboxRegistration &value) { return &value; })
                .value_or(nullptr);
        PendingInboxRegistration::Relay *const relay =
            pending == nullptr
                ? nullptr
                : pending->relay
                      .transform([](PendingInboxRegistration::Relay &value) { return &value; })
                      .value_or(nullptr);
        const auto connection_identity = socket_identity(client.get());
        const auto claim =
            submission.has_value()
                ? decode_seat_inbox_controller_claim(submission->claim_record)
                : Result<SeatInboxControllerClaim>{std::unexpected{submission.error()}};
        const RouteEnrollment *const enrollment =
            claim.has_value() && policy != nullptr ? policy->find_route(claim->route_id) : nullptr;
        const bool matches =
            pending != nullptr && relay != nullptr && !relay->claim_verified &&
            connection_identity.has_value() &&
            relay->socket.device == connection_identity->device &&
            relay->socket.inode == connection_identity->inode &&
            same_process_identity(relay->peer, peer.process()) &&
            relay->peer_cgroup == peer.cgroup_identity() &&
            pidfd_is_live(relay->peer_pidfd.get()) && claim.has_value() && enrollment != nullptr &&
            has_current_policy_and_authority() && held_inbox_frontend_is_current(*pending) &&
            claim->route_id.value == pending->challenge.route_id.value &&
            claim->scope_id.value == pending->challenge.scope_id.value &&
            claim->inbox_nonce.value == pending->challenge.inbox_nonce.value &&
            claim->relay_nonce.value == relay->nonce.value &&
            claim->selected_key.value == pending->challenge.selected_key.value &&
            claim->common_generation == pending->challenge.common_generation &&
            claim->requester_broker.pinned_key == enrollment->requester_broker.pinned_key &&
            claim->seat_broker.pinned_key == enrollment->seat_broker.pinned_key &&
            target_result_crypto != nullptr;
        if (!matches || !target_result_crypto
                             ->verify_seat_inbox_controller_claim(submission->claim_record,
                                                                  submission->signature,
                                                                  enrollment->seat_broker)
                             .has_value()) {
            revoke_inbox_registration();
            return std::unexpected{Error::denied};
        }
        relay->claim_verified = true;
        return {};
    }

    [[nodiscard]] auto
    inbox_registration_is_verified_for(const InteractiveController &controller) const -> bool {
        const PendingInboxRegistration *const pending =
            inbox_registration
                .transform([](const PendingInboxRegistration &value) { return &value; })
                .value_or(nullptr);
        return pending != nullptr && pending->frontend_verified && pending->relay.has_value() &&
               pending->relay->claim_verified &&
               pending->challenge.route_id.value == controller.route_id.value &&
               pending->challenge.scope_id.value == controller.scope_id.value &&
               same_process_identity(pending->frontend, controller.peer) &&
               pending->frontend_cgroup == controller.peer_cgroup &&
               held_inbox_frontend_is_current(*pending);
    }

    [[nodiscard]] auto serve_interactive_launch(KernelPeer &peer, const ByteView input)
        -> Result<void> {
        const BrokerPacketMetadata metadata{
            .received_file_descriptors = peer.transferred_descriptor_count(),
            .packet_truncated = false,
            .control_truncated = false,
        };
        const auto request = decode_interactive_launch_request(input, metadata);
        if (!request.has_value()) {
            client.reset();
            return std::unexpected{request.error()};
        }
        auto pending = handle_interactive_launch(peer, request->first, request->second);
        if (!pending.has_value()) {
            const auto delivered = send_interactive_launch_reply(
                InteractiveLaunchReply{InteractiveWireRefusal{.error = pending.error()}}, {});
            if (delivered.has_value()) {
                return {};
            }
            client.reset();
            return std::unexpected{delivered.error()};
        }
        if (broker == nullptr) {
            const auto cancelled = pending->cancel();
            client.reset();
            return std::unexpected{cancelled.has_value() ? Error::denied : cancelled.error()};
        }
        const auto retained =
            broker->retain_interactive_exit_internal(pending->scope(), pending->launcher_pidfd());
        const auto nonce = interactive_nonce();
        const int peer_pidfd = ::fcntl(peer.pidfd(), F_DUPFD_CLOEXEC, STDERR_FILENO + 1);
        if (!retained.has_value() || !nonce.has_value() || peer_pidfd < 0) {
            const Error reason = !retained.has_value() ? retained.error()
                                 : !nonce.has_value()  ? nonce.error()
                                                       : Error::unavailable;
            const auto cancelled = cancel_interactive_pending(*pending, request->first);
            const auto delivered = send_interactive_launch_reply(
                InteractiveLaunchReply{InteractiveWireRefusal{.error = reason}}, {});
            if (!delivered.has_value()) {
                client.reset();
                return std::unexpected{delivered.error()};
            }
            return cancelled;
        }
        const InteractiveLaunchReply reply{InteractiveLaunchPrepared{
            .route_id = request->first,
            .scope_id = pending->scope().request_id,
            .acknowledgement_nonce = *nonce,
            .uid = pending->scope().launcher.uid,
            .launcher = pending->scope().launcher,
            .remaining_lifetime = std::chrono::duration_cast<std::chrono::nanoseconds>(
                std::chrono::steady_clock::time_point{pending->scope().deadline} -
                std::chrono::steady_clock::now()),
        }};
        const auto delivered = send_interactive_launch_reply(reply, pending->launcher_pidfd());
        if (!delivered.has_value()) {
            (void)::close(peer_pidfd);
            const auto cancelled = cancel_interactive_pending(*pending, request->first);
            client.reset();
            return cancelled.has_value() ? Result<void>{std::unexpected{delivered.error()}}
                                         : Result<void>{std::unexpected{cancelled.error()}};
        }
        interactive_controller.emplace(InteractiveController{
            .route_id = request->first,
            .scope_id = pending->scope().request_id,
            .acknowledgement_nonce = *nonce,
            .peer = peer.process(),
            .peer_cgroup = peer.cgroup_identity(),
            .peer_pidfd = ReceivedFd{peer_pidfd},
            .pending = std::move(*pending),
            .role_witness = nullptr,
            .prepared = std::chrono::steady_clock::now(),
        });
        return {};
    }

    [[nodiscard]] auto serve_interactive_acknowledgement(KernelPeer &peer, const ByteView input)
        -> Result<void> {
        const BrokerPacketMetadata metadata{
            .received_file_descriptors = peer.transferred_descriptor_count(),
            .packet_truncated = false,
            .control_truncated = false,
        };
        const auto request = decode_interactive_launch_acknowledgement(input, metadata);
        if (!request.has_value() || !interactive_peer_matches(peer) || broker == nullptr ||
            !interactive_controller.has_value()) {
            return refuse_held_interactive_controller(request.has_value() ? Error::denied
                                                                          : request.error());
        }
        InteractiveController &controller = interactive_controller.value();
        if (request->route_id.value != controller.route_id.value ||
            request->scope_id.value != controller.scope_id.value ||
            request->acknowledgement_nonce.value != controller.acknowledgement_nonce.value ||
            request->launcher.uid != controller.pending.scope().launcher.uid ||
            request->launcher.pid != controller.pending.scope().launcher.pid ||
            request->launcher.start_identity !=
                controller.pending.scope().launcher.start_identity) {
            return refuse_held_interactive_controller(Error::denied);
        }
        if (!inbox_registration_is_verified_for(controller)) {
            return refuse_held_interactive_controller(Error::denied);
        }
        const auto current_scope = broker->interactive_scope_is_current_internal(
            controller.route_id, controller.scope_id, controller.pending.scope().launcher);
        if (!current_scope.has_value()) {
            return refuse_held_interactive_controller(Error::denied);
        }
        RootInteractiveLaunchAcknowledgement acknowledgement;
        acknowledgement.scope_id_ = request->scope_id;
        acknowledgement.acknowledgement_nonce_ = request->acknowledgement_nonce;
        acknowledgement.launcher_ = request->launcher;
        acknowledgement.route_id_ = request->route_id;
        const auto instance = current_interactive_broker_instance();
        if (!instance.has_value()) {
            const auto cancelled = cancel_interactive_controller();
            return std::unexpected{cancelled.has_value() ? instance.error() : cancelled.error()};
        }
        acknowledgement.broker_instance_ = *instance;
        auto role_witness = DirectQueuedRoleWitness::create();
        if (!role_witness.has_value()) {
            return refuse_held_interactive_controller(role_witness.error());
        }
        const auto released = controller.pending.release(std::move(acknowledgement));
        if (!released.has_value()) {
            const auto revoked =
                broker->revoke_interactive_internal(controller.route_id, controller.scope_id);
            interactive_controller.reset();
            const auto delivered = send_interactive_release_reply(
                InteractiveReleaseReply{InteractiveWireRefusal{.error = released.error()}});
            if (!delivered.has_value()) {
                client.reset();
                return std::unexpected{delivered.error()};
            }
            return revoked;
        }
        controller.role_witness = std::move(*role_witness);
        const InteractiveReleaseReply reply{InteractiveReleaseConfirmed{
            .route_id = controller.route_id,
            .scope_id = controller.scope_id,
            .acknowledgement_nonce = controller.acknowledgement_nonce,
            .launcher = controller.pending.scope().launcher,
        }};
        controller.released = true;
        const auto delivered = send_interactive_release_reply(reply);
        if (!delivered.has_value()) {
            const auto cancelled = cancel_interactive_controller();
            client.reset();
            return std::unexpected{cancelled.has_value() ? delivered.error() : cancelled.error()};
        }
        return {};
    }

    [[nodiscard]] auto serve_interactive_exit_query(KernelPeer &peer, const ByteView input)
        -> Result<void> {
        const BrokerPacketMetadata metadata{
            .received_file_descriptors = peer.transferred_descriptor_count(),
            .packet_truncated = false,
            .control_truncated = false,
        };
        const auto request = decode_interactive_exit_query(input, metadata);
        if (!request.has_value() || !interactive_peer_matches(peer) || broker == nullptr ||
            !interactive_query_matches(request.value())) {
            const Error error = request.has_value() ? Error::denied : request.error();
            const auto delivered = send_interactive_exit_reply(
                InteractiveExitReply{InteractiveWireRefusal{.error = error}});
            if (delivered.has_value()) {
                return {};
            }
            const auto cancelled = cancel_interactive_controller();
            client.reset();
            return std::unexpected{!cancelled.has_value() ? cancelled.error() : delivered.error()};
        }
        const auto result =
            broker->query_interactive_exit_internal(peer, request->route_id, request->scope_id);
        const InteractiveExitReply reply = result.has_value()
                                               ? InteractiveExitReply{*result}
                                               : InteractiveExitReply{InteractiveWireRefusal{
                                                     .error = result.error(),
                                                 }};
        const auto delivered = send_interactive_exit_reply(reply);
        if (delivered.has_value()) {
            return {};
        }
        const auto cancelled = cancel_interactive_controller();
        client.reset();
        return std::unexpected{!cancelled.has_value() ? cancelled.error() : delivered.error()};
    }

    [[nodiscard]] auto serve_interactive_packet(KernelPeer &peer, const ByteView input)
        -> std::optional<Result<void>> {
        if (interactive_controller.has_value() && !interactive_controller->released) {
            if (is_inbox_registration_request(input)) {
                return serve_inbox_registration(peer, input);
            }
            if (is_inbox_registration_verification(input)) {
                return serve_inbox_verification(peer, input);
            }
            if (held_pila_requires_acknowledgement(input)) {
                return refuse_held_interactive_controller(Error::denied);
            }
            return serve_interactive_acknowledgement(peer, input);
        }
        if (has_inbox_magic(input, 'M')) {
            return serve_inbox_envelope(peer, input);
        }
        if (has_inbox_magic(input, 'B') || has_inbox_magic(input, 'O') ||
            has_inbox_magic(input, 'A') || has_inbox_magic(input, 'U')) {
            return serve_inbox_relay_frame(peer, input);
        }
        if (has_inbox_magic(input, 'C') || has_inbox_magic(input, 'T')) {
            return serve_inbox_notification_frame(peer, input);
        }
        if (has_inbox_magic(input, 'K')) {
            return inbox_relay_uses_socket(client.get())
                       ? serve_inbox_relay_frame(peer, input)
                       : serve_inbox_notification_frame(peer, input);
        }
        if (is_inbox_relay_query(input)) {
            return serve_inbox_relay_query(peer, input);
        }
        if (is_inbox_claim_submission(input)) {
            return serve_inbox_claim_submission(peer, input);
        }
        if (is_interactive_launch_request(input)) {
            return serve_interactive_launch(peer, input);
        }
        if (is_interactive_launch_acknowledgement(input)) {
            return serve_interactive_acknowledgement(peer, input);
        }
        if (is_interactive_exit_query(input)) {
            return serve_interactive_exit_query(peer, input);
        }
        return std::nullopt;
    }

    [[nodiscard]] auto handle_origin_relay(KernelPeer &peer,
                                           const OriginRelayRequest &request) const
        -> Result<OriginRelayReply> {
        if (admission_closed || broker == nullptr || policy == nullptr || authority == nullptr ||
            outcomes == nullptr) {
            return std::unexpected{Error::unsupported_operation};
        }
        const auto current_policy = RootPolicy::load_root_owned(policy_path);
        if (!current_policy.has_value() || !root_policies_equal(*policy, *current_policy) ||
            !verify_instance(*authority).has_value()) {
            return std::unexpected{Error::denied};
        }
        auto current_bindings = bindings();
        if (!current_bindings.has_value()) {
            return std::unexpected{current_bindings.error()};
        }
        const auto retired = broker->retire_internal(*current_bindings);
        if (!retired.has_value()) {
            return std::unexpected{retired.error()};
        }
        if (const auto *const activate = std::get_if<OriginRelayActivateRequest>(&request);
            activate != nullptr) {
            const auto lease = broker->activate_origin_route_internal(peer, activate->route_id);
            return lease.has_value() ? Result<OriginRelayReply>{OriginRelayActivateSuccess{
                                           .route_id = lease->route_id,
                                       }}
                                     : Result<OriginRelayReply>{std::unexpected{lease.error()}};
        }
        const auto *const preflight = std::get_if<OriginRelayPreflightRequest>(&request);
        if (preflight == nullptr) {
            return std::unexpected{Error::invalid_input};
        }
        const auto issued = broker->issue_origin_preflight_internal(peer, preflight->request_id,
                                                                    preflight->invocation_digest);
        return issued.has_value() ? Result<OriginRelayReply>{OriginRelayPreflightSuccess{
                                        .request_id = issued->request_id,
                                        .route_id = issued->route_id,
                                        .target_nonce = issued->target_nonce,
                                        .target_boot_identity = issued->target_boot_identity,
                                        .policy_generation = issued->policy_generation,
                                        .invocation_digest = issued->invocation_digest,
                                    }}
                                  : Result<OriginRelayReply>{std::unexpected{issued.error()}};
    }

    [[nodiscard]] auto serve_origin_relay(KernelPeer &peer, const ByteView input) const
        -> Result<Bytes> {
        const BrokerPacketMetadata metadata{
            .received_file_descriptors = peer.transferred_descriptor_count(),
            .packet_truncated = false,
            .control_truncated = false,
        };
        const auto request = decode_origin_relay_request(input, metadata);
        if (!request.has_value()) {
            return std::unexpected{request.error()};
        }
        const std::uint8_t operation =
            std::holds_alternative<OriginRelayActivateRequest>(*request) ? 0U : 1U;
        const auto handled = handle_origin_relay(peer, *request);
        const OriginRelayReply reply = handled.has_value() ? *handled
                                                           : OriginRelayReply{OriginRelayRefusal{
                                                                 .operation = operation,
                                                                 .error = handled.error(),
                                                             }};
        return encode_origin_relay_response(reply);
    }

    [[nodiscard]] auto serve_requester_proof(KernelPeer &peer, const ByteView input) const
        -> Result<Bytes> {
        const RequesterProofPacketMetadata metadata{
            .received_file_descriptors = peer.transferred_descriptor_count(),
            .packet_truncated = false,
            .control_truncated = false,
        };
        const auto request = decode_requester_proof_wire_request(input, metadata);
        if (!request.has_value()) {
            return encode_requester_proof_wire_response(
                RequesterProofWireRefusal{.error = request.error()});
        }
        if (admission_closed || requester_origin_proof == nullptr) {
            return encode_requester_proof_wire_response(
                RequesterProofWireRefusal{.error = Error::unsupported_operation});
        }
        if (policy == nullptr || authority == nullptr || outcomes == nullptr) {
            return encode_requester_proof_wire_response(
                RequesterProofWireRefusal{.error = Error::unsupported_operation});
        }
        if (!has_current_policy_and_authority()) {
            std::cerr << "broker requester-origin-proof stage=current_authority_before_proof "
                         "error="
                      << static_cast<int>(Error::denied) << '\n';
            return encode_requester_proof_wire_response(
                RequesterProofWireRefusal{.error = Error::denied});
        }
        const auto attestation =
            requester_origin_proof->submit_and_issue(peer, request->notice, request->invocation);
        if (!attestation.has_value()) {
            return encode_requester_proof_wire_response(
                RequesterProofWireRefusal{.error = attestation.error()});
        }
        if (!has_current_policy_and_authority()) {
            std::cerr << "broker requester-origin-proof stage=current_authority_after_proof "
                         "error="
                      << static_cast<int>(Error::denied) << '\n';
            return encode_requester_proof_wire_response(
                RequesterProofWireRefusal{.error = Error::denied});
        }
        const auto record = encode_origin_attestation_record(*attestation);
        if (!record.has_value() || attestation->signature.empty()) {
            return std::unexpected{record.has_value() ? Error::denied : record.error()};
        }
        return encode_requester_proof_wire_response(RequesterProofWireSuccess{
            .attestation = *attestation,
            .record = *record,
            .signature = attestation->signature,
        });
    }

    [[nodiscard]] auto serve_requester_status_proof(KernelPeer &peer, const ByteView input) const
        -> Result<Bytes> {
        const RequesterStatusProofPacketMetadata metadata{
            .received_file_descriptors = peer.transferred_descriptor_count(),
            .packet_truncated = false,
            .control_truncated = false,
        };
        const auto request = decode_requester_status_proof_wire_request(input, metadata);
        if (!request.has_value()) {
            return encode_requester_status_proof_wire_response(
                RequesterStatusProofWireRefusal{.error = request.error()});
        }
        if (requester_status_proof == nullptr) {
            return encode_requester_status_proof_wire_response(
                RequesterStatusProofWireRefusal{.error = Error::unsupported_operation});
        }
        if (policy == nullptr || authority == nullptr || outcomes == nullptr) {
            return encode_requester_status_proof_wire_response(
                RequesterStatusProofWireRefusal{.error = Error::unsupported_operation});
        }
        if (!has_current_policy_and_authority()) {
            return encode_requester_status_proof_wire_response(
                RequesterStatusProofWireRefusal{.error = Error::denied});
        }
        const auto proof = requester_status_proof->sign_proof(peer, request->challenge);
        if (!proof.has_value()) {
            return encode_requester_status_proof_wire_response(
                RequesterStatusProofWireRefusal{.error = proof.error()});
        }
        if (!has_current_policy_and_authority()) {
            return encode_requester_status_proof_wire_response(
                RequesterStatusProofWireRefusal{.error = Error::denied});
        }
        return encode_requester_status_proof_wire_response(
            RequesterStatusProofWireSuccess{.proof = *proof});
    }

    [[nodiscard]] auto seat_entry(KernelPeer &peer, const RequestId &request_id,
                                  const RouteId &route_id) -> Result<ControllerEntry *> {
        if (admission_closed || broker == nullptr || policy == nullptr ||
            !has_current_policy_and_authority()) {
            return std::unexpected{Error::denied};
        }
        const auto found = controllers.find(request_id.value);
        if (found == controllers.end()) {
            return std::unexpected{Error::denied};
        }
        const SignedChallengeV2 *const retained_challenge =
            found->second.challenge.transform([](const SignedChallengeV2 &value) { return &value; })
                .value_or(nullptr);
        if (retained_challenge == nullptr) {
            return std::unexpected{Error::denied};
        }
        TargetController &controller = *found->second.controller;
        if (found->second.kind == ControllerKind::direct_queued) {
            if (!controller.verify_direct_precommit_sender(peer).has_value()) {
                return std::unexpected{Error::denied};
            }
        } else {
            const auto scope = broker->active_scope_for_remote_peer_internal(peer);
            if (!scope.has_value() || scope->route_id.value != route_id.value ||
                controller.job().scope.request_id.value != scope->request_id.value) {
                return std::unexpected{Error::denied};
            }
        }
        const auto state = controller.tick();
        const OwnedJob &job = controller.job();
        const ChallengeV2 &challenge = retained_challenge->challenge;
        if (!state.has_value() || *state != TargetControllerState::precommit ||
            job.request_id.value != request_id.value || job.route_id.value != route_id.value ||
            challenge.request_id.value != request_id.value ||
            challenge.route_id.value != route_id.value) {
            return std::unexpected{Error::denied};
        }
        return &found->second;
    }

    [[nodiscard]] auto accept_seat_boot_proof(KernelPeer &peer, const SignedSeatBootProof &proof)
        -> Result<SeatFreshnessChallenge> {
        auto found = seat_entry(peer, proof.proof.request_id, proof.proof.route_id);
        if (!found.has_value()) {
            return std::unexpected{found.error()};
        }
        if ((*found)->seat_state != nullptr) {
            return (*found)->seat_state->accept_boot_proof(proof);
        }
        const RouteEnrollment *const enrollment = policy->find_route(proof.proof.route_id);
        auto launcher = launcher_for(proof.proof.route_id);
        if (enrollment == nullptr || !launcher.has_value()) {
            return std::unexpected{Error::denied};
        }
        auto verifier = RootSeatObservationVerifier::create(enrollment->seat_broker);
        if (!verifier.has_value()) {
            const auto cancelled = (*found)->controller->cancel_for_reply();
            return std::unexpected{cancelled.has_value() ? verifier.error() : cancelled.error()};
        }
        const SignedChallengeV2 *const retained_challenge =
            (*found)
                ->challenge.transform([](const SignedChallengeV2 &value) { return &value; })
                .value_or(nullptr);
        if (retained_challenge == nullptr) {
            return std::unexpected{Error::denied};
        }
        auto state = TargetSeatProofState::create_root_owned(
            *retained_challenge, *policy, *(*found)->controller, **launcher, **verifier, **verifier,
            seat_nonces, seat_clock);
        if (!state.has_value()) {
            const auto cancelled = (*found)->controller->cancel_for_reply();
            return std::unexpected{cancelled.has_value() ? state.error() : cancelled.error()};
        }
        (*found)->seat_verifier = std::move(*verifier);
        (*found)->seat_state = std::move(*state);
        return (*found)->seat_state->accept_boot_proof(proof);
    }

    [[nodiscard]] auto accept_seat_observation(KernelPeer &peer,
                                               const SignedSeatObservation &observation)
        -> Result<SeatFreshnessChallenge> {
        auto found = seat_entry(peer, observation.observation.context.request_id,
                                observation.observation.context.route_id);
        if (!found.has_value() || (*found)->seat_state == nullptr) {
            return std::unexpected{found.has_value() ? Error::denied : found.error()};
        }
        const auto accepted = (*found)->seat_state->accept_observation(observation);
        return accepted.has_value()
                   ? (*found)->seat_state->issue_next()
                   : Result<SeatFreshnessChallenge>{std::unexpected{accepted.error()}};
    }

    [[nodiscard]] auto approve_target(KernelPeer &peer, const Approval &approval)
        -> Result<SignedTargetExecutionResult> {
        if (target_result_crypto == nullptr || !has_current_policy_and_authority()) {
            report_target_approve_stage("authority_before_verify", Error::denied);
            return std::unexpected{Error::denied};
        }
        auto found = seat_entry(peer, approval.request_id, approval.route_id);
        if (!found.has_value() || (*found)->seat_state == nullptr) {
            const Error error = found.has_value() ? Error::denied : found.error();
            report_target_approve_stage("seat_entry", error);
            return std::unexpected{error};
        }
        const SignedChallengeV2 *const challenge =
            (*found)
                ->challenge.transform([](const SignedChallengeV2 &value) { return &value; })
                .value_or(nullptr);
        if (challenge == nullptr) {
            report_target_approve_stage("retained_challenge", Error::denied);
            return std::unexpected{Error::denied};
        }
        const RouteEnrollment *const enrollment = policy->find_route(approval.route_id);
        auto launcher = launcher_for(approval.route_id);
        const auto public_key = policy->public_key_for_selected(approval.selected_key);
        if (enrollment == nullptr || !launcher.has_value() || !public_key.has_value()) {
            report_target_approve_stage("route_launcher_key", Error::denied);
            return std::unexpected{Error::denied};
        }
        const auto deadline = (*launcher)->target_deadline(approval.request_id);
        if (!deadline.has_value()) {
            report_target_approve_stage("deadline", deadline.error());
            return std::unexpected{deadline.error()};
        }
        // The verifier holds the receipt to route.selected_key. For v2 that is the challenge's
        // fixed key, which may be a lease key other than the enrolled default. For v4 it is the
        // listed key the approval names as the one that signed. Either way the key must still be
        // allowed by current policy. Touch mode accepts that listed key while the flag is off.
        // Pin mode does not. This second shell-file read fails closed if the setting changed
        // after the challenge was issued.
        if (!approval_key_allowed(
                *enrollment, challenge->challenge, approval.selected_key,
                approval_verification_from_shell_toml(approval_verification_shell_path))) {
            report_target_approve_stage("route_key", Error::denied);
            return std::unexpected{Error::denied};
        }
        Route job_route = enrollment->route;
        job_route.selected_key = approval.selected_key;
        auto receipt = OfflineApprovalVerifier::verify(challenge->challenge, approval, *public_key,
                                                       job_route, *deadline);
        if (!receipt.has_value()) {
            report_target_approve_stage("receipt_verify", receipt.error());
            return std::unexpected{receipt.error()};
        }
        if (!has_current_policy_and_authority()) {
            const auto cancelled = (*found)->controller->cancel_for_reply();
            const Error error = cancelled.has_value() ? Error::denied : cancelled.error();
            report_target_approve_stage("authority_after_verify", error);
            return std::unexpected{error};
        }
        LauncherTargetControllerCommitter committer{**launcher, std::move(*receipt)};
        const auto committed = (*found)->controller->begin_commit(*(*found)->seat_state, committer);
        if (!committed.has_value()) {
            report_target_approve_stage("controller_commit", committed.error());
            return std::unexpected{committed.error()};
        }
        const auto result = target_execution_result_for_challenge(TargetExchangeOperation::approve,
                                                                  *challenge, *committed);
        if (!result.has_value()) {
            report_target_approve_stage("result_encode", result.error());
            return std::unexpected{result.error()};
        }
        const auto signed_result =
            target_result_crypto->sign_target_result(*result, enrollment->target_broker);
        if (!signed_result.has_value()) {
            report_target_approve_stage("result_sign", signed_result.error());
        }
        return signed_result;
    }

    [[nodiscard]] auto verify_target_result_caller(KernelPeer &peer, const ControllerEntry &entry,
                                                   const RequestId &request_id) const
        -> Result<void> {
        const TargetController &controller = *entry.controller;
        const OwnedJob &job = controller.job();
        const SignedChallengeV2 *const challenge =
            entry.challenge.transform([](const SignedChallengeV2 &value) { return &value; })
                .value_or(nullptr);
        if (challenge == nullptr || job.request_id.value != request_id.value ||
            challenge->challenge.request_id.value != request_id.value) {
            return std::unexpected{Error::denied};
        }
        if (entry.kind == ControllerKind::direct_queued) {
            const auto verified = controller.verify_direct_result_recipient(peer);
            return verified.has_value() && job.route_id.value == challenge->challenge.route_id.value
                       ? Result<void>{}
                       : Result<void>{std::unexpected{Error::denied}};
        }
        if (broker == nullptr) {
            return std::unexpected{Error::denied};
        }
        const auto scope = broker->active_scope_for_remote_peer_internal(peer);
        return scope.has_value() && job.scope.request_id.value == scope->request_id.value &&
                       job.route_id.value == scope->route_id.value &&
                       challenge->challenge.route_id.value == scope->route_id.value
                   ? Result<void>{}
                   : Result<void>{std::unexpected{Error::denied}};
    }

    [[nodiscard]] auto target_result(KernelPeer &peer, const RequestId &request_id,
                                     const TargetExchangeOperation operation)
        -> Result<SignedTargetExecutionResult> {
        if (broker == nullptr || policy == nullptr || outcomes == nullptr ||
            target_result_crypto == nullptr || !has_current_policy_and_authority()) {
            return std::unexpected{Error::denied};
        }
        const auto found = controllers.find(request_id.value);
        if (found == controllers.end()) {
            return std::unexpected{Error::denied};
        }
        const auto &retained_challenge = found->second.challenge;
        if (!retained_challenge.has_value()) {
            return std::unexpected{Error::denied};
        }
        TargetController &controller = *found->second.controller;
        const OwnedJob &job = controller.job();
        const SignedChallengeV2 &challenge = *retained_challenge;
        const auto caller = found->second.kind == ControllerKind::direct_queued &&
                                    operation == TargetExchangeOperation::cancel
                                ? controller.verify_direct_precommit_sender(peer)
                                : verify_target_result_caller(peer, found->second, request_id);
        if (!caller.has_value()) {
            return std::unexpected{caller.error()};
        }
        const RouteEnrollment *const enrollment = policy->find_route(job.route_id);
        if (enrollment == nullptr ||
            enrollment->target_broker.pinned_key != challenge.signer.pinned_key) {
            return std::unexpected{Error::denied};
        }
        if (operation == TargetExchangeOperation::cancel) {
            // Keep the relay alive until the signed response is sent. Terminal cleanup follows
            // on the next event-loop turn, including when durable cancellation needs a retry.
            const auto cancelled = controller.cancel_for_reply();
            if (!cancelled.has_value() &&
                (controller.state() == TargetControllerState::precommit ||
                 controller.state() == TargetControllerState::cancelling)) {
                return std::unexpected{cancelled.error()};
            }
        } else if (operation != TargetExchangeOperation::active_result) {
            return std::unexpected{Error::invalid_input};
        }
        const TargetControllerState state = controller.state();
        if (state == TargetControllerState::precommit ||
            state == TargetControllerState::cancelling) {
            return std::unexpected{Error::unavailable};
        }
        const auto execution = outcomes->query(request_id);
        if (!execution.has_value()) {
            return std::unexpected{execution.error()};
        }
        if (!reportable_target_state(state, execution->outcome)) {
            return std::unexpected{Error::unavailable};
        }
        const auto result = target_execution_result_for_challenge(operation, challenge, *execution);
        if (!result.has_value()) {
            return std::unexpected{result.error()};
        }
        const auto signed_result =
            target_result_crypto->sign_target_result(*result, enrollment->target_broker);
        return signed_result;
    }

    [[nodiscard]] auto mark_direct_terminal_result_delivered(
        const RequestId &request_id, const SignedTargetExecutionResult &result) -> Result<void> {
        const auto found = controllers.find(request_id.value);
        if (found == controllers.end() || found->second.kind != ControllerKind::direct_queued) {
            return {};
        }
        if (found->second.controller == nullptr || !found->second.challenge.has_value()) {
            return std::unexpected{Error::denied};
        }
        const TargetController &controller = *found->second.controller;
        const SignedChallengeV2 &challenge = *found->second.challenge;
        const StatusOutcome &outcome = result.state.outcome;
        if (result.state.operation != TargetExchangeOperation::active_result ||
            !controller.ready_for_terminal_cleanup() ||
            controller.job().request_id.value != request_id.value ||
            outcome.request_id.value != request_id.value ||
            outcome.route_id.value != controller.job().route_id.value ||
            outcome.target_nonce.value != challenge.challenge.target_nonce.value ||
            result.signer.pinned_key != challenge.signer.pinned_key) {
            return std::unexpected{Error::denied};
        }
        found->second.direct_terminal_result_delivered = true;
        return {};
    }

    [[nodiscard]] auto complete_direct_terminal_result_delivery(const ByteView request_frame,
                                                                const ByteView response_frame)
        -> Result<void> {
        if (!is_target_exchange_wire_request(request_frame)) {
            return {};
        }
        const TargetExchangePacketMetadata metadata{};
        const auto request = decode_target_exchange_wire_request(request_frame, metadata);
        const auto *const active =
            request.has_value() ? std::get_if<TargetActiveResultWireRequest>(&*request) : nullptr;
        if (active == nullptr) {
            return {};
        }
        const auto response = decode_target_exchange_wire_response(
            response_frame, metadata, TargetExchangeOperation::active_result);
        const auto *const success =
            response.has_value() ? std::get_if<TargetActiveResultWireSuccess>(&*response) : nullptr;
        if (success == nullptr) {
            return {};
        }
        return mark_direct_terminal_result_delivered(active->request_id, success->result);
    }

    [[nodiscard]] auto target_admission_probe(KernelPeer &peer,
                                              const TargetAdmissionProbeWireRequest &request)
        -> Result<SignedTargetAdmissionProbe> {
        if (admission_closed || target_result_crypto == nullptr || policy == nullptr ||
            !has_current_policy_and_authority()) {
            return std::unexpected{Error::denied};
        }
        auto found = seat_entry(peer, request.request_id, request.route_id);
        if (!found.has_value()) {
            return std::unexpected{found.error()};
        }
        const SignedChallengeV2 *const retained =
            (*found)
                ->challenge.transform([](const SignedChallengeV2 &value) { return &value; })
                .value_or(nullptr);
        const RouteEnrollment *const enrollment = policy->find_route(request.route_id);
        auto launcher = launcher_for(request.route_id);
        if (retained == nullptr || enrollment == nullptr || !launcher.has_value() ||
            retained->challenge.request_id.value != request.request_id.value ||
            retained->challenge.route_id.value != request.route_id.value) {
            return std::unexpected{Error::denied};
        }
        const auto deadline = (*launcher)->target_deadline(request.request_id);
        const auto issued_at = std::chrono::steady_clock::now();
        if (!deadline.has_value() || issued_at >= *deadline) {
            return std::unexpected{deadline.has_value() ? Error::expired : deadline.error()};
        }
        const auto total_remaining =
            std::chrono::duration_cast<std::chrono::nanoseconds>(*deadline - issued_at);
        const auto signer_reserve = std::chrono::duration_cast<std::chrono::nanoseconds>(
            StatusHelperCrypto::target_admission_signing_reserve());
        if (total_remaining <= signer_reserve) {
            return std::unexpected{Error::expired};
        }
        const auto remaining = total_remaining - signer_reserve;
        const auto digest = onward_challenge_digest(retained->challenge);
        if (!digest.has_value() || remaining <= std::chrono::nanoseconds{0} ||
            remaining > retained->challenge.approval_deadline ||
            remaining > policy->limits().maximum_approval_lifetime) {
            return std::unexpected{Error::denied};
        }
        const auto wire_boot = canonical_wire_boot_identity(policy->boot_identity());
        if (!wire_boot.has_value() ||
            wire_boot->value != retained->challenge.broker_boot_identity.value) {
            return std::unexpected{Error::denied};
        }
        const auto proof = target_result_crypto->sign_target_admission_probe(
            {
                .request_id = request.request_id,
                .route_id = request.route_id,
                .seat_nonce = request.seat_nonce,
                .challenge_digest = *digest,
                .target_boot_identity = policy->boot_identity(),
                .remaining_lifetime = remaining,
            },
            enrollment->target_broker);
        if (!proof.has_value()) {
            return std::unexpected{proof.error()};
        }
        const auto still_live = seat_entry(peer, request.request_id, request.route_id);
        if (!still_live.has_value()) {
            return std::unexpected{still_live.error()};
        }
        const auto emitted_deadline = (*launcher)->target_deadline(request.request_id);
        const auto emitted_at = std::chrono::steady_clock::now();
        if (!emitted_deadline.has_value() || emitted_at >= *emitted_deadline ||
            proof->probe.remaining_lifetime > std::chrono::duration_cast<std::chrono::nanoseconds>(
                                                  *emitted_deadline - emitted_at)) {
            return std::unexpected{Error::expired};
        }
        return *proof;
    }

    [[nodiscard]] auto serve_target_prepare_exchange(BrokerStatusServer &server, KernelPeer &peer,
                                                     const TargetPrepareWireRequest &prepare)
        -> Result<Bytes> {
        const auto classification = classify_caller(peer);
        const auto prepared =
            classification.has_value() && classification->disposition == ScopeDisposition::local &&
                    !classification->route_id.has_value()
                ? server.prepare_direct_queued_internal(peer, prepare.invocation,
                                                        prepare.attestation)
                : server.prepare_onward_internal(peer, prepare.invocation, prepare.attestation);
        if (prepared.has_value()) {
            const auto response = encode_target_exchange_wire_response(TargetExchangeWireResponse{
                TargetPrepareWireSuccess{
                    .challenge = prepared->challenge,
                },
            });
            if (!response.has_value()) {
                std::cerr << "broker target-prepare stage=encode_response error="
                          << static_cast<int>(response.error()) << '\n';
            }
            return response;
        }
        return encode_target_exchange_wire_response(TargetExchangeWireResponse{
            TargetExchangeWireRefusal{
                .operation = TargetExchangeOperation::prepare,
                .error = prepared.error(),
            },
        });
    }

    [[nodiscard]] auto serve_target_exchange(BrokerStatusServer &server, KernelPeer &peer,
                                             const ByteView input) -> Result<Bytes> {
        const TargetExchangePacketMetadata metadata{
            .received_file_descriptors = peer.transferred_descriptor_count(),
            .packet_truncated = false,
            .control_truncated = false,
        };
        const auto request = decode_target_exchange_wire_request(input, metadata);
        if (!request.has_value()) {
            return std::unexpected{request.error()};
        }
        if (const auto *const prepare = std::get_if<TargetPrepareWireRequest>(&*request);
            prepare != nullptr) {
            return serve_target_prepare_exchange(server, peer, *prepare);
        }
        if (const auto *const boot = std::get_if<TargetSeatBootProofWireRequest>(&*request);
            boot != nullptr) {
            const auto challenge = accept_seat_boot_proof(peer, boot->proof);
            return challenge.has_value()
                       ? encode_target_exchange_wire_response(TargetExchangeWireResponse{
                             TargetSeatBootProofWireSuccess{.challenge = *challenge}})
                       : encode_target_exchange_wire_response(
                             TargetExchangeWireResponse{TargetExchangeWireRefusal{
                                 .operation = TargetExchangeOperation::seat_boot_proof,
                                 .error = challenge.error(),
                             }});
        }
        if (const auto *const observation =
                std::get_if<TargetSeatObservationWireRequest>(&*request);
            observation != nullptr) {
            const auto challenge = accept_seat_observation(peer, observation->observation);
            return challenge.has_value()
                       ? encode_target_exchange_wire_response(TargetExchangeWireResponse{
                             TargetSeatObservationWireSuccess{.next_challenge = *challenge}})
                       : encode_target_exchange_wire_response(
                             TargetExchangeWireResponse{TargetExchangeWireRefusal{
                                 .operation = TargetExchangeOperation::seat_observation,
                                 .error = challenge.error(),
                             }});
        }
        if (const auto *const cancel = std::get_if<TargetCancelWireRequest>(&*request);
            cancel != nullptr) {
            const auto result =
                target_result(peer, cancel->request_id, TargetExchangeOperation::cancel);
            return result.has_value()
                       ? encode_target_exchange_wire_response(
                             TargetExchangeWireResponse{TargetCancelWireSuccess{.result = *result}})
                       : encode_target_exchange_wire_response(
                             TargetExchangeWireResponse{TargetExchangeWireRefusal{
                                 .operation = TargetExchangeOperation::cancel,
                                 .error = result.error(),
                             }});
        }
        if (const auto *const active = std::get_if<TargetActiveResultWireRequest>(&*request);
            active != nullptr) {
            const auto result =
                target_result(peer, active->request_id, TargetExchangeOperation::active_result);
            return result.has_value()
                       ? encode_target_exchange_wire_response(TargetExchangeWireResponse{
                             TargetActiveResultWireSuccess{.result = *result}})
                       : encode_target_exchange_wire_response(
                             TargetExchangeWireResponse{TargetExchangeWireRefusal{
                                 .operation = TargetExchangeOperation::active_result,
                                 .error = result.error(),
                             }});
        }
        if (const auto *const probe = std::get_if<TargetAdmissionProbeWireRequest>(&*request);
            probe != nullptr) {
            const auto proof = target_admission_probe(peer, *probe);
            return proof.has_value()
                       ? encode_target_exchange_wire_response(TargetExchangeWireResponse{
                             TargetAdmissionProbeWireSuccess{.proof = *proof}})
                       : encode_target_exchange_wire_response(
                             TargetExchangeWireResponse{TargetExchangeWireRefusal{
                                 .operation = TargetExchangeOperation::admission_probe,
                                 .error = proof.error(),
                             }});
        }
        const auto *const approve = std::get_if<TargetApproveWireRequest>(&*request);
        if (approve == nullptr) {
            return std::unexpected{Error::invalid_input};
        }
        const auto result = approve_target(peer, approve->approval);
        return result.has_value() ? encode_target_exchange_wire_response(TargetExchangeWireResponse{
                                        TargetApproveWireSuccess{.result = *result}})
                                  : encode_target_exchange_wire_response(
                                        TargetExchangeWireResponse{TargetExchangeWireRefusal{
                                            .operation = TargetExchangeOperation::approve,
                                            .error = result.error(),
                                        }});
    }

    [[nodiscard]] auto attach_target_authentication_turn(
        KernelPeer &peer, const TargetAuthenticationTurnWireRequest &request) -> Result<void> {
        if (admission_closed || broker == nullptr) {
            return std::unexpected{Error::denied};
        }
        const auto found = controllers.find(request.request_id.value);
        if (found == controllers.end() || found->second.operations == nullptr ||
            found->second.controller == nullptr) {
            return std::unexpected{Error::denied};
        }
        const TargetController &controller = *found->second.controller;
        const OwnedJob &job = controller.job();
        if (controller.state() != TargetControllerState::precommit ||
            job.state != ExecutionState::not_started ||
            job.request_id.value != request.request_id.value ||
            job.route_id.value != request.route_id.value) {
            return std::unexpected{Error::denied};
        }
        if (found->second.kind == ControllerKind::direct_queued &&
            !controller.verify_direct_original_owner_turn_sender(peer).has_value()) {
            return std::unexpected{Error::denied};
        }
        // The adapter delegates to Launcher, which verifies the exact captured remote peer,
        // prepared scope, cgroup, route, deadline, and held descriptor before taking ownership.
        const auto attached = found->second.operations->attach_authentication_turn(job, peer);
        if (!attached.has_value()) {
            return std::unexpected{attached.error()};
        }
        if (found->second.kind != ControllerKind::direct_queued) {
            return {};
        }
        return broker->mark_queued_interactive_turn_attached_internal(peer, request.request_id,
                                                                      request.route_id);
    }

    [[nodiscard]] auto serve_target_authentication_turn(KernelPeer &peer, const ByteView input)
        -> Result<Bytes> {
        const BrokerPacketMetadata metadata{
            .received_file_descriptors = peer.transferred_descriptor_count(),
            .packet_truncated = false,
            .control_truncated = false,
        };
        const auto request = decode_target_authentication_turn_wire_request(input, metadata);
        const Result<void> attached = request.has_value()
                                          ? attach_target_authentication_turn(peer, *request)
                                          : Result<void>{std::unexpected{request.error()}};
        return encode_target_authentication_turn_wire_response(attached);
    }

    [[nodiscard]] auto serve_broker_packet(KernelPeer &peer, const ByteView input)
        -> Result<Bytes> {
        const BrokerPacketMetadata metadata{
            .received_file_descriptors = peer.transferred_descriptor_count(),
            .packet_truncated = false,
            .control_truncated = false,
        };
        const auto request = decode_broker_request(input, metadata);
        if (!request.has_value()) {
            return std::unexpected{request.error()};
        }
        if (request->operation == BrokerOperation::status) {
            if (admission_closed && broker == nullptr) {
                return encode_broker_error_response(request->operation,
                                                    Error::unsupported_operation);
            }
            return status_response(*request);
        }
        const auto handled = handle_route(peer, *request);
        if (!handled.has_value() && broker == nullptr) {
            return std::unexpected{handled.error()};
        }
        return handled.has_value()
                   ? encode_broker_route_response(request->operation, *handled,
                                                  std::chrono::steady_clock::now())
                   : encode_broker_error_response(request->operation, handled.error());
    }

    [[nodiscard]] auto dispatch_packet(BrokerStatusServer &server, KernelPeer &peer,
                                       const ByteView input, bool &close_after_response)
        -> Result<Bytes> {
        if (is_lifecycle_settlement_wire_candidate(input)) {
            return serve_lifecycle_settlement_wire(server, peer, input);
        }
        if (is_admission_handoff_wire_candidate(input)) {
            return serve_admission_handoff_wire(server, peer, input);
        }
        if (is_closed_status_wire_candidate(input)) {
            return serve_closed_status_wire(peer, input);
        }
        if (is_maintenance_wire_candidate(input)) {
            return serve_maintenance_wire(peer, input);
        }
        if (is_status_wire_request(input)) {
            return handle_status_wire(peer, input);
        }
        if (is_requester_status_proof_wire_request(input)) {
            return serve_requester_status_proof(peer, input);
        }
        if (is_requester_proof_wire_request(input)) {
            return serve_requester_proof(peer, input);
        }
        if (is_origin_relay_request(input)) {
            close_after_response = true;
            return serve_origin_relay(peer, input);
        }
        if (is_queue_interactive_command_request(input)) {
            return serve_queue_interactive_command(peer, input);
        }
        if (is_read_queued_interactive_command_request(input)) {
            return serve_read_queued_interactive_command(peer, input);
        }
        if (is_cancel_queued_interactive_command_request(input)) {
            return serve_cancel_queued_interactive_command(peer, input);
        }
        if (is_query_queued_interactive_command_request(input)) {
            return serve_query_queued_interactive_command(peer, input);
        }
        if (is_query_queued_interactive_readiness_request(input)) {
            return serve_query_queued_interactive_readiness(peer, input);
        }
        if (is_confirm_queued_interactive_turn_request(input)) {
            return serve_confirm_queued_interactive_turn(peer, input);
        }
        if (is_queued_origin_proof_request(input)) {
            return serve_queued_origin_proof(peer, input);
        }
        if (is_direct_queued_prepare_bind_request(input)) {
            return serve_direct_queued_prepare_bind(server, peer, input);
        }
        if (is_target_authentication_turn_wire_candidate(input)) {
            return serve_target_authentication_turn(peer, input);
        }
        if (is_target_exchange_wire_request(input)) {
            return serve_target_exchange(server, peer, input);
        }
        return serve_broker_packet(peer, input);
    }

    [[nodiscard]] auto serve_queue_interactive_command(KernelPeer &peer, const ByteView input) const
        -> Result<Bytes> {
        const BrokerPacketMetadata metadata{
            .received_file_descriptors = peer.transferred_descriptor_count(),
            .packet_truncated = false,
            .control_truncated = false,
        };
        const auto request = decode_queue_interactive_command_request(input, metadata);
        if (!request.has_value()) {
            return encode_queue_interactive_command_reply(QueueInteractiveCommandReply{
                InteractiveCommandWireRefusal{.error = request.error()}});
        }
        if (admission_closed || broker == nullptr) {
            return encode_queue_interactive_command_reply(QueueInteractiveCommandReply{
                InteractiveCommandWireRefusal{.error = Error::unsupported_operation}});
        }
        const auto invocation = decode_invocation_record(request->canonical_invocation);
        if (!invocation.has_value()) {
            return encode_queue_interactive_command_reply(QueueInteractiveCommandReply{
                InteractiveCommandWireRefusal{.error = invocation.error()}});
        }
        auto descriptors = peer.take_transferred_descriptors();
        if (descriptors.size() != 2U) {
            return encode_queue_interactive_command_reply(QueueInteractiveCommandReply{
                InteractiveCommandWireRefusal{.error = Error::denied}});
        }
        auto writers = OutputWriterPair::capture(
            OutputWriterPair{std::move(descriptors[0]), std::move(descriptors[1])});
        if (!writers.has_value()) {
            return encode_queue_interactive_command_reply(QueueInteractiveCommandReply{
                InteractiveCommandWireRefusal{.error = writers.error()}});
        }
        const auto queued = broker->enqueue_interactive_command_internal(
            peer, request->route_id, *invocation, request->mode, std::move(*writers));
        return encode_queue_interactive_command_reply(
            queued.has_value() ? QueueInteractiveCommandReply{*queued}
                               : QueueInteractiveCommandReply{
                                     InteractiveCommandWireRefusal{.error = queued.error()}});
    }

    [[nodiscard]] auto serve_read_queued_interactive_command(KernelPeer &peer,
                                                             const ByteView input) const
        -> Result<Bytes> {
        const BrokerPacketMetadata metadata{
            .received_file_descriptors = peer.transferred_descriptor_count(),
            .packet_truncated = false,
            .control_truncated = false,
        };
        const auto request = decode_read_queued_interactive_command_request(input, metadata);
        if (!request.has_value()) {
            return encode_read_queued_interactive_command_reply(ReadQueuedInteractiveCommandReply{
                InteractiveCommandWireRefusal{.error = request.error()}});
        }
        if (admission_closed || broker == nullptr) {
            return encode_read_queued_interactive_command_reply(ReadQueuedInteractiveCommandReply{
                InteractiveCommandWireRefusal{.error = Error::unsupported_operation}});
        }
        const auto controller = released_interactive_controller_for(peer, request->route_id);
        if (!controller.has_value()) {
            return encode_read_queued_interactive_command_reply(ReadQueuedInteractiveCommandReply{
                InteractiveCommandWireRefusal{.error = Error::denied}});
        }
        auto binding = direct_queued_role_binding_for(*controller, peer);
        const auto dispatch =
            binding.has_value()
                ? broker->read_direct_queued_interactive_command_internal(peer, request->route_id,
                                                                          std::move(*binding))
                : Result<QueuedInteractiveCommandDispatch>{std::unexpected{binding.error()}};
        return encode_read_queued_interactive_command_reply(
            dispatch.has_value() ? ReadQueuedInteractiveCommandReply{*dispatch}
                                 : ReadQueuedInteractiveCommandReply{
                                       InteractiveCommandWireRefusal{.error = dispatch.error()}});
    }

    [[nodiscard]] auto serve_cancel_queued_interactive_command(KernelPeer &peer,
                                                               const ByteView input) const
        -> Result<Bytes> {
        const BrokerPacketMetadata metadata{
            .received_file_descriptors = peer.transferred_descriptor_count(),
            .packet_truncated = false,
            .control_truncated = false,
        };
        const auto request = decode_cancel_queued_interactive_command_request(input, metadata);
        if (!request.has_value()) {
            return encode_cancel_queued_interactive_command_reply(
                CancelQueuedInteractiveCommandResult{
                    InteractiveCommandWireRefusal{.error = request.error()}});
        }
        if (admission_closed || broker == nullptr) {
            return encode_cancel_queued_interactive_command_reply(
                CancelQueuedInteractiveCommandResult{
                    InteractiveCommandWireRefusal{.error = Error::unsupported_operation}});
        }
        const auto controller = released_interactive_controller_for(peer, request->route_id);
        if (!controller.has_value()) {
            return encode_cancel_queued_interactive_command_reply(
                CancelQueuedInteractiveCommandResult{
                    InteractiveCommandWireRefusal{.error = Error::denied}});
        }
        const auto cancelled = broker->cancel_queued_interactive_command_internal(
            peer, request->request_id, request->ticket, request->route_id);
        return encode_cancel_queued_interactive_command_reply(
            cancelled.has_value()
                ? CancelQueuedInteractiveCommandResult{CancelQueuedInteractiveCommandReply{
                      .request_id = request->request_id,
                      .route_id = request->route_id,
                  }}
                : CancelQueuedInteractiveCommandResult{
                      InteractiveCommandWireRefusal{.error = cancelled.error()}});
    }

    [[nodiscard]] auto serve_query_queued_interactive_command(KernelPeer &peer,
                                                              const ByteView input) const
        -> Result<Bytes> {
        const BrokerPacketMetadata metadata{
            .received_file_descriptors = peer.transferred_descriptor_count(),
            .packet_truncated = false,
            .control_truncated = false,
        };
        const auto request = decode_query_queued_interactive_command_request(input, metadata);
        if (!request.has_value()) {
            return encode_query_queued_interactive_command_reply(QueryQueuedInteractiveCommandReply{
                InteractiveCommandWireRefusal{.error = request.error()}});
        }
        if (broker == nullptr) {
            return encode_query_queued_interactive_command_reply(QueryQueuedInteractiveCommandReply{
                InteractiveCommandWireRefusal{.error = Error::unsupported_operation}});
        }
        const auto queried = broker->query_queued_interactive_terminal_internal(
            peer, request->request_id, request->ticket, request->route_id);
        return encode_query_queued_interactive_command_reply(
            queried.has_value() ? QueryQueuedInteractiveCommandReply{*queried}
                                : QueryQueuedInteractiveCommandReply{
                                      InteractiveCommandWireRefusal{.error = queried.error()}});
    }

    [[nodiscard]] auto serve_query_queued_interactive_readiness(KernelPeer &peer,
                                                                const ByteView input) const
        -> Result<Bytes> {
        const BrokerPacketMetadata metadata{
            .received_file_descriptors = peer.transferred_descriptor_count(),
            .packet_truncated = false,
            .control_truncated = false,
        };
        const auto request = decode_query_queued_interactive_readiness_request(input, metadata);
        const auto readiness =
            request.has_value() && broker != nullptr
                ? broker->query_queued_interactive_readiness_internal(
                      peer, request->request_id, request->ticket, request->route_id,
                      controllers.contains(request->request_id.value))
                : Result<QueuedInteractiveCommandReadiness>{std::unexpected{
                      request.has_value() ? Error::unsupported_operation : request.error()}};
        return encode_query_queued_interactive_readiness_reply(
            readiness.has_value() ? QueryQueuedInteractiveReadinessReply{*readiness}
                                  : QueryQueuedInteractiveReadinessReply{
                                        InteractiveCommandWireRefusal{.error = readiness.error()}});
    }

    [[nodiscard]] auto serve_confirm_queued_interactive_turn(KernelPeer &peer,
                                                             const ByteView input) const
        -> Result<Bytes> {
        const BrokerPacketMetadata metadata{
            .received_file_descriptors = peer.transferred_descriptor_count(),
            .packet_truncated = false,
            .control_truncated = false,
        };
        const auto request = decode_confirm_queued_interactive_turn_request(input, metadata);
        const auto confirmed =
            request.has_value() && broker != nullptr
                ? broker->confirm_queued_interactive_turn_internal(
                      peer, request->request_id, request->ticket, request->route_id)
                : Result<void>{std::unexpected{request.has_value() ? Error::unsupported_operation
                                                                   : request.error()}};
        using Reply =
            std::variant<CancelQueuedInteractiveCommandReply, InteractiveCommandWireRefusal>;
        return encode_confirm_queued_interactive_turn_reply(
            confirmed.has_value()
                ? Reply{CancelQueuedInteractiveCommandReply{
                      .request_id = request->request_id,
                      .route_id = request->route_id,
                  }}
                : Reply{InteractiveCommandWireRefusal{.error = confirmed.error()}});
    }

    [[nodiscard]] auto serve_queued_origin_proof(KernelPeer &peer, const ByteView input) const
        -> Result<Bytes> {
        const BrokerPacketMetadata metadata{
            .received_file_descriptors = peer.transferred_descriptor_count(),
            .packet_truncated = false,
            .control_truncated = false,
        };
        const auto request = decode_queued_origin_proof_request(input, metadata);
        if (!request.has_value()) {
            return encode_queued_origin_proof_reply(
                QueuedOriginProofReply{InteractiveCommandWireRefusal{.error = request.error()}});
        }
        const auto controller = released_interactive_controller_for(peer, request->route_id);
        if (admission_closed || broker == nullptr || requester_origin_proof == nullptr ||
            !controller.has_value()) {
            return encode_queued_origin_proof_reply(
                QueuedOriginProofReply{InteractiveCommandWireRefusal{.error = Error::denied}});
        }
        auto delegate = broker->claim_queued_original_owner_internal(
            peer, request->request_id, request->ticket, request->route_id, request->notice);
        if (!delegate.has_value()) {
            return encode_queued_origin_proof_reply(
                QueuedOriginProofReply{InteractiveCommandWireRefusal{.error = delegate.error()}});
        }
        auto issued = requester_origin_proof->issue_for_queued_owner(*delegate, request->notice);
        if (!issued.has_value()) {
            return encode_queued_origin_proof_reply(
                QueuedOriginProofReply{InteractiveCommandWireRefusal{.error = issued.error()}});
        }
        const auto record = encode_origin_attestation_record(*issued);
        if (!record.has_value() || issued->signature.empty()) {
            return encode_queued_origin_proof_reply(
                QueuedOriginProofReply{InteractiveCommandWireRefusal{.error = Error::denied}});
        }
        return encode_queued_origin_proof_reply(QueuedOriginProofReply{QueuedOriginProofSuccess{
            .attestation = *issued,
            .record = *record,
            .signature = issued->signature,
            .requester_broker = issued->requester_broker,
        }});
    }

    [[nodiscard]] auto serve_direct_queued_prepare_bind(BrokerStatusServer &server,
                                                        KernelPeer &peer,
                                                        const ByteView input) const
        -> Result<Bytes> {
        const BrokerPacketMetadata metadata{
            .received_file_descriptors = peer.transferred_descriptor_count(),
            .packet_truncated = false,
            .control_truncated = false,
        };
        const auto request = decode_direct_queued_prepare_bind_request(input, metadata);
        if (!request.has_value()) {
            return encode_direct_queued_prepare_bind_reply(DirectQueuedPrepareBindReply{
                InteractiveCommandWireRefusal{.error = request.error()}});
        }
        const auto controller = released_interactive_controller_for(peer, request->route_id);
        if (admission_closed || broker == nullptr || !controller.has_value()) {
            return encode_direct_queued_prepare_bind_reply(DirectQueuedPrepareBindReply{
                InteractiveCommandWireRefusal{.error = Error::denied}});
        }
        const auto bound = server.bind_direct_queued_output_after_prepare_internal(
            peer, request->request_id, request->ticket, request->route_id, request->challenge);
        if (!bound.has_value()) {
            return encode_direct_queued_prepare_bind_reply(DirectQueuedPrepareBindReply{
                InteractiveCommandWireRefusal{.error = bound.error()}});
        }
        const auto digest = onward_challenge_digest(request->challenge.challenge);
        if (!digest.has_value()) {
            return encode_direct_queued_prepare_bind_reply(DirectQueuedPrepareBindReply{
                InteractiveCommandWireRefusal{.error = digest.error()}});
        }
        return encode_direct_queued_prepare_bind_reply(
            DirectQueuedPrepareBindReply{DirectQueuedPrepareBindSuccess{
                .request_id = request->request_id,
                .route_id = request->route_id,
                .target_nonce = request->challenge.challenge.target_nonce,
                .challenge_digest = *digest,
            }});
    }

    [[nodiscard]] auto serve_maintenance_wire(KernelPeer &peer, const ByteView input)
        -> Result<Bytes> {
        const BrokerPacketMetadata metadata{
            .received_file_descriptors = peer.transferred_descriptor_count(),
            .packet_truncated = false,
            .control_truncated = false,
        };
        const auto request = decode_maintenance_wire_request(input, metadata);
        if (!request.has_value()) {
            return encode_maintenance_wire_response(
                MaintenanceWireRefusal{.error = request.error()});
        }
        if (peer.process().uid != 0U) {
            return encode_maintenance_wire_response(MaintenanceWireRefusal{.error = Error::denied});
        }
        const auto status = *request == MaintenanceWireOperation::status
                                ? Result<BrokerMaintenanceStatus>{maintenance_status()}
                                : quiesce_for_maintenance();
        if (!status.has_value()) {
            return encode_maintenance_wire_response(
                MaintenanceWireRefusal{.error = status.error()});
        }
        const auto response = encode_maintenance_wire_response(*status);
        return response.has_value() ? response
                                    : encode_maintenance_wire_response(
                                          MaintenanceWireRefusal{.error = response.error()});
    }

    [[nodiscard]] auto serve_lifecycle_settlement_wire(BrokerStatusServer &server, KernelPeer &peer,
                                                       const ByteView input) -> Result<Bytes> {
        const LifecycleSettlementPacketMetadata metadata{
            .received_file_descriptors = peer.transferred_descriptor_count(),
            .packet_truncated = false,
            .control_truncated = false,
        };
        const auto operation = decode_lifecycle_settlement_wire_request(input, metadata);
        if (!operation.has_value()) {
            return std::unexpected{operation.error()};
        }
        if (peer.process().uid != 0U) {
            return encode_lifecycle_settlement_wire_response(LifecycleSettlementWireRefusal{
                .operation = *operation,
                .error = Error::denied,
            });
        }
        const auto settled = server.settle_for_lifecycle_internal(*operation);
        if (!settled.has_value()) {
            return encode_lifecycle_settlement_wire_response(LifecycleSettlementWireRefusal{
                .operation = *operation,
                .error = settled.error(),
            });
        }
        return encode_lifecycle_settlement_wire_response(
            *operation, {
                            .boot = settled->boot,
                            .profile_epoch = settled->profile_epoch,
                            .policy_generation = settled->policy_generation,
                            .active_committed_jobs = settled->active_committed_jobs,
                        });
    }

    [[nodiscard]] auto serves_prepared_closed_runtime() const noexcept -> bool {
        return admission_closed && broker == nullptr && policy != nullptr && authority == nullptr &&
               prepared_authority != nullptr && eligibility == nullptr &&
               requester_submissions == nullptr && requester_policy_source == nullptr &&
               requester_signer == nullptr && requester_origin_proof == nullptr &&
               requester_status_crypto == nullptr && requester_status_proof == nullptr &&
               target_result_crypto == nullptr && status_runtime == nullptr && launchers.empty() &&
               controllers.empty() && !interactive_controller.has_value() &&
               !inbox_registration.has_value();
    }

    [[nodiscard]] auto serve_admission_handoff_wire(BrokerStatusServer &server, KernelPeer &peer,
                                                    const ByteView input) -> Result<Bytes> {
        const AdmissionHandoffPacketMetadata metadata{
            .received_file_descriptors = peer.transferred_descriptor_count(),
            .packet_truncated = false,
            .control_truncated = false,
        };
        const auto request = decode_admission_handoff_wire_request(input, metadata);
        if (!request.has_value()) {
            return encode_admission_handoff_wire_response(
                AdmissionHandoffWireRefusal{.error = request.error()});
        }
        if (peer.process().uid != 0U) {
            return encode_admission_handoff_wire_response(
                AdmissionHandoffWireRefusal{.error = Error::denied});
        }
        const auto handed_off = server.admission_handoff_internal();
        if (!handed_off.has_value()) {
            return encode_admission_handoff_wire_response(
                AdmissionHandoffWireRefusal{.error = handed_off.error()});
        }
        const auto response = encode_admission_handoff_wire_response(AdmissionHandoffWireSuccess{});
        if (response.has_value()) {
            return response;
        }
        const auto recovered = recover_after_admission_handoff_failure();
        return std::unexpected{recovered.has_value() ? response.error() : recovered.error()};
    }

    [[nodiscard]] auto serve_closed_status_wire(KernelPeer &peer, const ByteView input) const
        -> Result<Bytes> {
        const ClosedStatusPacketMetadata metadata{
            .received_file_descriptors = peer.transferred_descriptor_count(),
            .packet_truncated = false,
            .control_truncated = false,
        };
        const auto request = decode_closed_status_wire_request(input, metadata);
        if (!request.has_value()) {
            return encode_closed_status_wire_response(
                ClosedStatusWireRefusal{.error = request.error()});
        }
        if (peer.process().uid != 0U || !serves_prepared_closed_runtime()) {
            return encode_closed_status_wire_response(
                ClosedStatusWireRefusal{.error = Error::denied});
        }
        return encode_closed_status_wire_response(ClosedStatusWireProof{});
    }

    [[nodiscard]] auto configure_requester_origin_proof(const BrokerRuntimePaths &paths)
        -> Result<void> {
        if (paths.requester_submissions.empty() && paths.requester_signing_key.empty()) {
            return {};
        }
        if (paths.requester_submissions.empty() || paths.requester_signing_key.empty()) {
            return std::unexpected{Error::denied};
        }
        auto submissions = RequesterSubmissionStore::open(paths.requester_submissions);
        if (!submissions.has_value()) {
            return std::unexpected{submissions.error()};
        }
        auto policy_source = std::make_unique<RootOwnedOriginProofPolicySource>(policy_path);
        auto signer =
            std::make_unique<BrokerOriginProofSigner>(*policy_source, paths.requester_signing_key);
        auto origin_proof =
            RequesterOriginProofService::create(**submissions, *policy_source, *signer);
        if (!origin_proof.has_value()) {
            return std::unexpected{origin_proof.error()};
        }
        requester_submissions = std::move(*submissions);
        requester_policy_source = std::move(policy_source);
        requester_signer = std::move(signer);
        requester_origin_proof = std::move(*origin_proof);
        return {};
    }

    [[nodiscard]] auto configure_requester_status_proof(const BrokerRuntimePaths &paths)
        -> Result<void> {
        if (paths.requester_status_signing_key.empty()) {
            return {};
        }
        if (requester_submissions == nullptr || policy == nullptr) {
            return std::unexpected{Error::denied};
        }
        auto crypto =
            StatusHelperCrypto::create({.signing_key = paths.requester_status_signing_key});
        if (!crypto.has_value()) {
            return std::unexpected{crypto.error()};
        }
        auto status_proof = RequesterStatusProofService::create(*requester_submissions, *policy,
                                                                **crypto, **crypto);
        if (!status_proof.has_value()) {
            return std::unexpected{status_proof.error()};
        }
        requester_status_crypto = std::move(*crypto);
        requester_status_proof = std::move(*status_proof);
        return {};
    }

    [[nodiscard]] auto clear_active_dependencies() -> Result<void> {
        revoke_all_interactive_role_witnesses();
        const auto direct_quiesced = quiesce_direct_preparations();
        if (!direct_quiesced.has_value()) {
            return std::unexpected{direct_quiesced.error()};
        }
        const auto controllers_quiesced = quiesce_controllers_for_maintenance();
        if (!controllers_quiesced.has_value()) {
            return std::unexpected{controllers_quiesced.error()};
        }
        if (maintenance_status().active_committed_jobs != 0U) {
            return std::unexpected{Error::unavailable};
        }
        interactive_controller.reset();
        revoke_inbox_registration();
        controllers.clear();
        direct_preparations = {};
        requester_status_proof.reset();
        requester_status_crypto.reset();
        requester_origin_proof.reset();
        requester_signer.reset();
        requester_policy_source.reset();
        requester_submissions.reset();
        status_runtime.reset();
        target_result_crypto.reset();
        launchers.clear();
        outcomes.reset();
        eligibility.reset();
        authority.reset();
        broker.reset();
        target_challenge_signing_key.clear();
        return {};
    }

    [[nodiscard]] auto clear_active_dependencies_after(const Error failure) -> Result<void> {
        const auto cleared = clear_active_dependencies();
        return cleared.has_value() ? Result<void>{std::unexpected{failure}}
                                   : Result<void>{std::unexpected{cleared.error()}};
    }

    auto revoke_all_interactive_role_witnesses() noexcept -> void {
        if (interactive_controller.has_value() && interactive_controller->role_witness != nullptr) {
            interactive_controller->role_witness->revoke();
        }
        for (ClientSlot &slot : fair_clients) {
            if (slot.interactive_controller.has_value() &&
                slot.interactive_controller->role_witness != nullptr) {
                slot.interactive_controller->role_witness->revoke();
            }
        }
    }

    [[nodiscard]] auto
    recover_after_admission_handoff_failure_with_lock(const LifecycleWriteLock &lock)
        -> Result<void> {
        if (!lock.valid()) {
            return std::unexpected{Error::denied};
        }
        admission_closed = true;
        const auto persisted = persist_maintenance_after_admission_handoff_failure();
        const auto quiesced = quiesce_after_admission_handoff_failure();
        const auto authenticated =
            authority != nullptr && policy != nullptr
                ? AuthenticationSettlementLedger::verify_settled(authority->broker_boot_identity,
                                                                 authority->policy_generation,
                                                                 policy->policy_generation())
                : Result<std::size_t>{std::unexpected{Error::denied}};
        const auto settled =
            outcomes != nullptr
                ? outcomes->settle_for_lifecycle()
                : Result<LifecycleOutcomeSettlement>{std::unexpected{Error::denied}};
        if (!persisted.has_value()) {
            return std::unexpected{persisted.error()};
        }
        if (!quiesced.has_value()) {
            return std::unexpected{quiesced.error()};
        }
        if (!authenticated.has_value()) {
            return std::unexpected{authenticated.error()};
        }
        if (!settled.has_value()) {
            return std::unexpected{settled.error()};
        }
        return settled->active_committed_jobs == 0U ? Result<void>{}
                                                    : Result<void>{std::unexpected{Error::denied}};
    }

    [[nodiscard]] auto recover_after_admission_handoff_failure() -> Result<void> {
        const auto lock = acquire_lifecycle_write_lock();
        if (!lock.has_value()) {
            return std::unexpected{lock.error()};
        }
        return recover_after_admission_handoff_failure_with_lock(*lock);
    }

    [[nodiscard]] auto install_active_dependencies(AuthorityInstance active,
                                                   const BrokerRuntimePaths &paths)
        -> Result<void> {
        if (policy == nullptr || paths.policy.empty() || paths.outcomes.empty() ||
            paths.administrator_enrollment.empty() || !policy_matches_authority(*policy, active) ||
            !verify_instance(active).has_value()) {
            report_admission_handoff_stage("dependency-policy-authority", Error::denied);
            return std::unexpected{Error::denied};
        }
        auto eligibility_candidate = VerifiedRuntimeEligibility::capture_active(active);
        std::unique_ptr<OutcomeStore> opened_outcomes;
        OutcomeStore *selected_outcomes = outcomes.get();
        if (selected_outcomes == nullptr) {
            auto outcomes_candidate = OutcomeStore::open(paths.outcomes);
            if (!outcomes_candidate.has_value()) {
                report_admission_handoff_stage("dependency-outcomes-open",
                                               outcomes_candidate.error());
                return std::unexpected{outcomes_candidate.error()};
            }
            opened_outcomes = std::move(*outcomes_candidate);
            selected_outcomes = opened_outcomes.get();
        }
        auto broker_candidate = Broker::create(*policy);
        if (!eligibility_candidate.has_value()) {
            report_admission_handoff_stage("dependency-eligibility", eligibility_candidate.error());
            return std::unexpected{eligibility_candidate.error()};
        }
        if (!broker_candidate.has_value()) {
            report_admission_handoff_stage("dependency-broker", broker_candidate.error());
            return std::unexpected{broker_candidate.error()};
        }
        std::vector<std::unique_ptr<Launcher>> launcher_candidates;
        launcher_candidates.reserve(policy->routes().size());
        for (const RouteEnrollment &enrollment : policy->routes()) {
            auto launcher = Launcher::create(active, enrollment.route, enrollment.requester_broker,
                                             *selected_outcomes, paths.administrator_enrollment);
            if (!launcher.has_value()) {
                report_admission_handoff_stage("dependency-launcher", launcher.error());
                return std::unexpected{launcher.error()};
            }
            launcher_candidates.push_back(std::move(*launcher));
        }
        std::unique_ptr<StatusRuntime> status_candidate;
        if (!paths.status_signing_key.empty()) {
            auto runtime = StatusRuntime::create(
                *policy, active, *selected_outcomes,
                {.policy_path = paths.policy, .signing_key = paths.status_signing_key});
            if (!runtime.has_value()) {
                report_admission_handoff_stage("dependency-status-runtime", runtime.error());
                return std::unexpected{runtime.error()};
            }
            status_candidate = std::move(*runtime);
        }
        std::unique_ptr<StatusHelperCrypto> target_crypto_candidate;
        if (!paths.target_challenge_signing_key.empty()) {
            auto crypto =
                StatusHelperCrypto::create({.signing_key = paths.target_challenge_signing_key});
            if (!crypto.has_value()) {
                report_admission_handoff_stage("dependency-target-crypto", crypto.error());
                return std::unexpected{crypto.error()};
            }
            target_crypto_candidate = std::move(*crypto);
        }
        broker = std::move(*broker_candidate);
        authority = std::make_unique<AuthorityInstance>(std::move(active));
        eligibility =
            std::make_unique<VerifiedRuntimeEligibility>(std::move(*eligibility_candidate));
        if (outcomes == nullptr) {
            outcomes = std::move(opened_outcomes);
        }
        launchers = std::move(launcher_candidates);
        status_runtime = std::move(status_candidate);
        target_result_crypto = std::move(target_crypto_candidate);
        policy_path = paths.policy;
        target_challenge_signing_key = paths.target_challenge_signing_key;
        const auto origin_configured = configure_requester_origin_proof(paths);
        const auto status_configured =
            origin_configured.has_value()
                ? configure_requester_status_proof(paths)
                : Result<void>{std::unexpected{origin_configured.error()}};
        if (!origin_configured.has_value() || !status_configured.has_value()) {
            const Error error = origin_configured.has_value() ? status_configured.error()
                                                              : origin_configured.error();
            report_admission_handoff_stage(origin_configured.has_value()
                                               ? "dependency-requester-status"
                                               : "dependency-requester-origin",
                                           error);
            return clear_active_dependencies_after(error);
        }
        return {};
    }

    [[nodiscard]] auto revoke_scoped_relay(const RouteId &route_id, const RequestId &scope_id) const
        -> Result<void> {
        if (broker == nullptr || policy == nullptr || authority == nullptr || outcomes == nullptr) {
            return std::unexpected{Error::unsupported_operation};
        }
        return broker->revoke_scoped_relay_internal(route_id, scope_id);
    }

    [[nodiscard]] auto serve_scoped_relay(KernelPeer &peer, const ByteView input) -> Result<void> {
        const BrokerPacketMetadata metadata{
            .received_file_descriptors = peer.transferred_descriptor_count(),
            .packet_truncated = false,
            .control_truncated = false,
        };
        const auto request = decode_scoped_relay_launch_request(input, metadata);
        if (!request.has_value()) {
            client.reset();
            return std::unexpected{request.error()};
        }
        auto launched = handle_scoped_relay(peer, *request);
        if (!launched.has_value()) {
            const ScopedRelayLaunchReply refusal{
                ScopedRelayLaunchRefusal{
                    .error = launched.error(),
                },
            };
            auto response = encode_scoped_relay_launch_response(refusal);
            if (response.has_value() && send_scoped_relay_response(client.get(), *response, {})) {
                return {};
            }
            client.reset();
            return std::unexpected{response.has_value() ? Error::unavailable : response.error()};
        }
        const ScopedRelayLaunchReply success{
            ScopedRelayLaunchSuccess{
                .route_id = request->route_id,
                .scope_id = launched->scope().request_id,
            },
        };
        auto response = encode_scoped_relay_launch_response(success);
        if (response.has_value() &&
            send_scoped_relay_response(client.get(), *response, launched->launcher_pidfd())) {
            const auto released = launched->release();
            if (released.has_value()) {
                return {};
            }
            // The acknowledgement was sent but the relay never crossed its root-held gate.
            // If durable closure fails, the helper cannot distinguish that from a late relay.
            const auto revoked =
                revoke_scoped_relay(request->route_id, launched->scope().request_id);
            client.reset();
            return std::unexpected{revoked.has_value() ? Error::unavailable
                                                       : Error::unknown_execution_outcome};
        }
        const auto cancelled = launched->cancel();
        const auto closed = revoke_scoped_relay(request->route_id, launched->scope().request_id);
        client.reset();
        return std::unexpected{cancelled.has_value() && closed.has_value()
                                   ? Error::unavailable
                                   : Error::unknown_execution_outcome};
    }

    [[nodiscard]] auto handle_status_wire(const KernelPeer &peer, const ByteView frame) const
        -> Result<Bytes> {
        const auto request = decode_status_wire_request(frame);
        if (!request.has_value()) {
            return std::unexpected{request.error()};
        }
        const StatusWireOperation operation = status_wire_operation(*request);
        if (status_runtime == nullptr || peer.transferred_descriptor_count() != 0U) {
            return encode_status_wire_response(StatusWireResponse{
                StatusWireRefusal{.operation = operation, .error = Error::denied}});
        }
        if (const auto *const issue = std::get_if<StatusIssueWireRequest>(&*request);
            issue != nullptr) {
            const auto challenge = status_runtime->issue(peer, issue->request_id);
            const StatusWireResponse response = challenge.has_value()
                                                    ? StatusWireResponse{StatusIssueWireResponse{
                                                          .challenge = *challenge,
                                                      }}
                                                    : StatusWireResponse{StatusWireRefusal{
                                                          .operation = operation,
                                                          .error = challenge.error(),
                                                      }};
            return encode_status_wire_response(response);
        }
        const auto *const answer = std::get_if<StatusAnswerWireRequest>(&*request);
        if (answer == nullptr) {
            return std::unexpected{Error::invalid_input};
        }
        const auto outcome = status_runtime->answer(peer, answer->proof);
        const StatusWireResponse response = outcome.has_value()
                                                ? StatusWireResponse{StatusAnswerWireResponse{
                                                      .outcome = *outcome,
                                                  }}
                                                : StatusWireResponse{StatusWireRefusal{
                                                      .operation = operation,
                                                      .error = outcome.error(),
                                                  }};
        return encode_status_wire_response(response);
    }

    BoundSocketPath socket;
    Descriptor listener;
    Descriptor client;
    std::unique_ptr<Broker> broker;
    std::unique_ptr<RootPolicy> policy;
    std::unique_ptr<AuthorityInstance> authority;
    // A closed server keeps only the maintenance binding. It is deliberately not convertible to
    // AuthorityInstance, so no active-only dependency can borrow it.
    std::unique_ptr<PreparedAuthorityInstance> prepared_authority;
    std::unique_ptr<VerifiedRuntimeEligibility> eligibility;
    // The requester service borrows its policy source, signer, and submission store. These
    // declarations ensure it is destroyed before every borrowed root-owned dependency.
    std::unique_ptr<RequesterSubmissionStore> requester_submissions;
    std::unique_ptr<RootOwnedOriginProofPolicySource> requester_policy_source;
    std::unique_ptr<BrokerOriginProofSigner> requester_signer;
    std::unique_ptr<RequesterOriginProofService> requester_origin_proof;
    // The PSPQ service borrows the retained policy, root submission store, and crypto adapter.
    // It appears after its dependencies so it is destroyed before them.
    std::unique_ptr<StatusHelperCrypto> requester_status_crypto;
    std::unique_ptr<RequesterStatusProofService> requester_status_proof;
    // Launchers borrow this store, so it is declared before them and outlives their destruction.
    std::unique_ptr<OutcomeStore> outcomes;
    std::unique_ptr<StatusHelperCrypto> target_result_crypto;
    // The runtime borrows outcomes and must be destroyed before it.
    std::unique_ptr<BrokerStatusRuntime> status_runtime;
    std::vector<std::unique_ptr<Launcher>> launchers;
    SystemSeatObservationClock seat_clock;
    SystemSeatObservationNonceSource seat_nonces;
    // Each controller borrows exactly one launcher through its operations adapter. This map is
    // declared after launchers so controllers are destroyed before the launchers they borrow.
    std::map<std::array<std::byte, 16>, ControllerEntry> controllers;
    // Direct preparations retain operations and publishers that borrow launchers, outcomes, and
    // the broker. This declaration makes them die before each dependency during destruction.
    std::array<std::optional<DirectQueuedPreparation>, 16U> direct_preparations{};
    std::optional<InteractiveController> interactive_controller;
    // This state is scoped to the held frontend. It contains no relay authority until a claim is
    // verified and bound to a live PICQ connection below.
    std::optional<PendingInboxRegistration> inbox_registration;
    std::array<ClientSlot, maximum_fair_clients> fair_clients{};
    std::size_t next_fair_client{};
    bool admission_closed{};
    bool durable_admission_ack_required{};
    bool scopes_closed{};
    std::mutex admission_handoff_mutex;
    BrokerRuntimePaths runtime_paths;
    std::filesystem::path policy_path;
    std::filesystem::path target_challenge_signing_key;
    // Destroy this before listener and socket so the scope registry cannot retain a dead server.
    std::optional<BrokerListenerWitness> listener_witness;
};

BrokerStatusServer::BrokerStatusServer(std::unique_ptr<Impl> impl) : impl_{std::move(impl)} {}

BrokerStatusServer::~BrokerStatusServer() {
    if (impl_ != nullptr && !impl_->close_all_controllers().has_value()) {
        std::terminate();
    }
}

auto BrokerStatusServer::create(const BrokerSocketEndpoint &endpoint)
    -> Result<std::unique_ptr<BrokerStatusServer>> {
    if (!safe_endpoint(endpoint)) {
        return std::unexpected{Error::denied};
    }
    struct stat existing{};
    if (::lstat(endpoint.path.c_str(), &existing) == 0 || errno != ENOENT) {
        return std::unexpected{Error::denied};
    }
    Descriptor listener{::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0)};
    // A peer may send its first packet before accept4 returns. Enable capture on the listener
    // before bind/listen so the accepted socket inherits both options from its first packet.
    if (!listener.valid() || !KernelPeer::enable_capture(listener.get()).has_value()) {
        return std::unexpected{Error::unavailable};
    }
    const sockaddr_un address = socket_address(endpoint.path);
    if (::bind(listener.get(),
               // INVARIANT: sockaddr_un begins with sa_family_t and address is fully initialized.
               reinterpret_cast<const sockaddr *>(&address), sizeof(address)) != 0) {
        return std::unexpected{Error::unavailable};
    }
    struct stat bound{};
    if (::lstat(endpoint.path.c_str(), &bound) != 0 || !S_ISSOCK(bound.st_mode)) {
        return std::unexpected{Error::unavailable};
    }
    BoundSocketPath socket_path{endpoint.path, bound};
    if (::chown(endpoint.path.c_str(), endpoint.owner, endpoint.group) != 0 ||
        ::chmod(endpoint.path.c_str(), endpoint.mode) != 0 ||
        ::lstat(endpoint.path.c_str(), &bound) != 0 || !socket_path.matches(bound) ||
        bound.st_uid != endpoint.owner || bound.st_gid != endpoint.group ||
        (bound.st_mode & 0777U) != endpoint.mode || ::listen(listener.get(), 16) != 0) {
        return std::unexpected{Error::denied};
    }
    std::optional<BrokerListenerWitness> witness;
    if (endpoint.path == root_broker_socket_path) {
        auto registered = BrokerListenerWitness::register_owned_listener(listener.get());
        if (!registered.has_value()) {
            return std::unexpected{registered.error()};
        }
        witness.emplace(std::move(*registered));
    }
    auto impl =
        std::make_unique<Impl>(std::move(listener), std::move(socket_path), std::move(witness));
    return std::make_unique<BrokerStatusServer>(std::move(impl));
}

auto BrokerStatusServer::create_with_routes(const BrokerSocketEndpoint &endpoint, RootPolicy policy,
                                            AuthorityInstance authority, BrokerRuntimePaths paths)
    -> Result<std::unique_ptr<BrokerStatusServer>> {
    if (paths.policy.empty() || paths.outcomes.empty() || paths.administrator_enrollment.empty() ||
        !policy_matches_authority(policy, authority) || !verify_instance(authority).has_value()) {
        return std::unexpected{Error::denied};
    }
    const auto current_policy = RootPolicy::load_root_owned(paths.policy);
    if (!current_policy.has_value() || !root_policies_equal(policy, *current_policy)) {
        return std::unexpected{Error::denied};
    }
    auto eligibility = VerifiedRuntimeEligibility::capture_active(authority);
    if (!eligibility.has_value()) {
        return std::unexpected{eligibility.error()};
    }
    auto outcomes = OutcomeStore::open(paths.outcomes);
    if (!outcomes.has_value()) {
        std::cerr << "broker startup stage=outcomes error=" << static_cast<int>(outcomes.error())
                  << '\n';
        return std::unexpected{outcomes.error()};
    }
    auto broker = Broker::create(policy);
    if (!broker.has_value()) {
        return std::unexpected{broker.error()};
    }
    std::vector<std::unique_ptr<Launcher>> launchers;
    launchers.reserve(policy.routes().size());
    for (const RouteEnrollment &enrollment : policy.routes()) {
        auto launcher = Launcher::create(authority, enrollment.route, enrollment.requester_broker,
                                         **outcomes, paths.administrator_enrollment);
        if (!launcher.has_value()) {
            std::cerr << "broker startup stage=launcher error="
                      << static_cast<int>(launcher.error()) << '\n';
            return std::unexpected{launcher.error()};
        }
        launchers.push_back(std::move(*launcher));
    }
    std::unique_ptr<StatusRuntime> status_runtime;
    if (!paths.status_signing_key.empty()) {
        auto runtime = StatusRuntime::create(policy, authority, **outcomes,
                                             {
                                                 .policy_path = paths.policy,
                                                 .signing_key = paths.status_signing_key,
                                             });
        if (!runtime.has_value()) {
            std::cerr << "broker startup stage=status-runtime error="
                      << static_cast<int>(runtime.error()) << '\n';
            return std::unexpected{runtime.error()};
        }
        status_runtime = std::move(*runtime);
    }
    std::unique_ptr<StatusHelperCrypto> target_result_crypto;
    if (!paths.target_challenge_signing_key.empty()) {
        auto crypto =
            StatusHelperCrypto::create({.signing_key = paths.target_challenge_signing_key});
        if (!crypto.has_value()) {
            std::cerr << "broker startup stage=target-crypto error="
                      << static_cast<int>(crypto.error()) << '\n';
            return std::unexpected{crypto.error()};
        }
        target_result_crypto = std::move(*crypto);
    }
    auto server = create(endpoint);
    if (!server.has_value()) {
        std::cerr << "broker startup stage=socket error=" << static_cast<int>(server.error())
                  << '\n';
        return std::unexpected{server.error()};
    }
    (*server)->impl_->broker = std::move(*broker);
    (*server)->impl_->policy = std::make_unique<RootPolicy>(std::move(policy));
    (*server)->impl_->authority = std::make_unique<AuthorityInstance>(std::move(authority));
    (*server)->impl_->eligibility =
        std::make_unique<VerifiedRuntimeEligibility>(std::move(*eligibility));
    (*server)->impl_->outcomes = std::move(*outcomes);
    (*server)->impl_->target_result_crypto = std::move(target_result_crypto);
    (*server)->impl_->status_runtime = std::move(status_runtime);
    (*server)->impl_->launchers = std::move(launchers);
    (*server)->impl_->policy_path = std::move(paths.policy);
    (*server)->impl_->target_challenge_signing_key = std::move(paths.target_challenge_signing_key);
    auto interactive_source = std::make_shared<RootOwnedInteractivePolicySnapshotSource>(
        *(*server)->impl_->authority, (*server)->impl_->policy_path);
    const auto witness = RootInteractivePolicyWitness::install(
        RootInteractivePolicyWitness{std::move(interactive_source)});
    if (!witness.has_value()) {
        return std::unexpected{witness.error()};
    }
    const auto origin_configured = (*server)->impl_->configure_requester_origin_proof(paths);
    if (!origin_configured.has_value()) {
        std::cerr << "broker startup stage=origin-config error="
                  << static_cast<int>(origin_configured.error()) << '\n';
        return std::unexpected{origin_configured.error()};
    }
    const auto status_configured = (*server)->impl_->configure_requester_status_proof(paths);
    if (!status_configured.has_value()) {
        std::cerr << "broker startup stage=status-config error="
                  << static_cast<int>(status_configured.error()) << '\n';
        return std::unexpected{status_configured.error()};
    }
    return server;
}

auto BrokerStatusServer::create_closed(const BrokerSocketEndpoint &endpoint, RootPolicy policy,
                                       PreparedAuthorityInstance prepared,
                                       BrokerRuntimePaths runtime_paths)
    -> Result<std::unique_ptr<BrokerStatusServer>> {
#ifdef OMARCHY_PRIVILEGE_BROKER_SERVER_TEST_HARNESS
    std::optional<ClosedRuntimeTestEvidence> evidence;
    auto &test_evidence = closed_runtime_test_evidence();
    if (test_evidence.has_value()) {
        evidence.emplace(std::move(*test_evidence));
        test_evidence.reset();
    }
#endif
    const auto prepared_verified =
#ifdef OMARCHY_PRIVILEGE_BROKER_SERVER_TEST_HARNESS
        evidence.has_value()
            ? (evidence->prepared_verified ? Result<void>{}
                                           : Result<void>{std::unexpected{Error::denied}})
            : verify_prepared_instance(prepared);
#else
        verify_prepared_instance(prepared);
#endif
    if (!prepared_verified.has_value()) {
        return std::unexpected{Error::denied};
    }
    const auto current_policy =
#ifdef OMARCHY_PRIVILEGE_BROKER_SERVER_TEST_HARNESS
        evidence.has_value() ? Result<RootPolicy>{std::move(evidence->current_policy)}
                             : RootPolicy::load_root_owned(std::filesystem::path{root_policy_path});
#else
        RootPolicy::load_root_owned(std::filesystem::path{root_policy_path});
#endif
    const auto witness =
#ifdef OMARCHY_PRIVILEGE_BROKER_SERVER_TEST_HARNESS
        evidence.has_value() ? Result<CurrentPolicyWitness>{evidence->witness}
                             : capture_current_policy_witness();
#else
        capture_current_policy_witness();
#endif
    if (!current_policy.has_value() || !witness.has_value() ||
        !closed_runtime_factory_evidence_matches(policy, *current_policy, prepared.profile(),
                                                 prepared.policy_generation(),
                                                 prepared.authority_record_digest(), *witness)) {
        return std::unexpected{Error::denied};
    }
    std::unique_ptr<OutcomeStore> outcomes;
    if (!runtime_paths.outcomes.empty()) {
        auto retained_outcomes = OutcomeStore::open_audit_for_lifecycle(runtime_paths.outcomes);
        if (!retained_outcomes.has_value()) {
            return std::unexpected{retained_outcomes.error()};
        }
        outcomes = std::move(*retained_outcomes);
    }
    auto server = create(endpoint);
    if (!server.has_value()) {
        return std::unexpected{server.error()};
    }
    (*server)->impl_->policy = std::make_unique<RootPolicy>(std::move(policy));
    (*server)->impl_->prepared_authority =
        std::make_unique<PreparedAuthorityInstance>(std::move(prepared));
    (*server)->impl_->outcomes = std::move(outcomes);
    (*server)->impl_->admission_closed = true;
    (*server)->impl_->durable_admission_ack_required = true;
    (*server)->impl_->policy_path = std::filesystem::path{root_policy_path};
    (*server)->impl_->runtime_paths = std::move(runtime_paths);
    const auto published =
#ifdef OMARCHY_PRIVILEGE_BROKER_SERVER_TEST_HARNESS
        evidence.has_value()
            ? (evidence->witness_published ? Result<void>{}
                                           : Result<void>{std::unexpected{Error::denied}})
            : publish_current_policy_witness(*(*server)->impl_->policy,
                                             *(*server)->impl_->prepared_authority);
#else
        publish_current_policy_witness(*(*server)->impl_->policy,
                                       *(*server)->impl_->prepared_authority);
#endif
    if (!published.has_value()) {
        return std::unexpected{published.error()};
    }
    return server;
}

#ifdef OMARCHY_PRIVILEGE_BROKER_SERVER_TEST_HARNESS
auto BrokerStatusServer::create_with_status_runtime_for_test(
    const BrokerSocketEndpoint &endpoint, std::unique_ptr<StatusWireRuntime> runtime)
    -> Result<std::unique_ptr<BrokerStatusServer>> {
    if (runtime == nullptr) {
        return std::unexpected{Error::invalid_input};
    }
    auto server = create(endpoint);
    if (!server.has_value()) {
        return std::unexpected{server.error()};
    }
    (*server)->impl_->status_runtime = std::move(runtime);
    return server;
}

auto BrokerStatusServer::reviewed_invocation_is_eligible_for_test(
    const ProfileManifest &manifest, const AuthorityInstance &authority,
    const Invocation &invocation) -> Result<bool> {
    const auto eligibility = VerifiedRuntimeEligibility::bind_captured_profile(manifest, authority);
    return eligibility.has_value() ? Result<bool>{eligibility->allows(invocation)}
                                   : Result<bool>{false};
}

auto BrokerStatusServer::held_pila_requires_acknowledgement_for_test(const ByteView input) -> bool {
    return held_pila_requires_acknowledgement(input);
}

auto BrokerStatusServer::cancel_retained_inbox_for_test() -> Result<void> {
    const auto identity = socket_identity(impl_->client.get());
    if (!identity) {
        return std::unexpected{Error::unavailable};
    }
    Impl::PendingInboxRegistration pending{};
    pending.relay.emplace(Impl::PendingInboxRegistration::Relay{
        .nonce = Nonce(),
        .peer = ProcessIdentity(),
        .peer_cgroup = 0U,
        .peer_pidfd = ReceivedFd{-1},
        .socket = *identity,
        .claim_verified = false,
    });
    impl_->inbox_registration.emplace(std::move(pending));
    auto &slot = impl_->fair_clients.front();
    slot.socket = std::move(impl_->client);
    slot.accepted = std::chrono::steady_clock::now() - maximum_unregistered_client_idle;
    impl_->expire_idle_unregistered_clients();
    if (!slot.socket.valid() || impl_->evict_oldest_idle_unregistered_client().has_value()) {
        return std::unexpected{Error::denied};
    }
    impl_->client = std::move(slot.socket);
    slot.accepted = {};
    const auto unrelated = impl_->cancel_interactive_controller();
    if (!unrelated.has_value() || !impl_->inbox_registration.has_value()) {
        return std::unexpected{Error::denied};
    }
    impl_->revoke_inbox_registration();
    return {};
}

auto BrokerStatusServer::held_pila_expired_for_test(
    const std::chrono::steady_clock::time_point prepared,
    const std::chrono::steady_clock::time_point now) -> bool {
    return held_pila_expired(prepared, now);
}

auto BrokerStatusServer::released_interactive_controller_socket_for_test(
    KernelPeer &peer, const RouteId &route_id,
    const std::span<const ReleasedInteractiveControllerLookupTestCandidate> candidates)
    -> Result<int> {
    std::vector<ReleasedInteractiveControllerCandidate> production_candidates;
    production_candidates.reserve(candidates.size());
    for (const ReleasedInteractiveControllerLookupTestCandidate &candidate : candidates) {
        production_candidates.push_back({
            .peer = candidate.peer,
            .peer_cgroup = candidate.peer_cgroup,
            .route_id = candidate.route_id,
            .peer_pidfd = candidate.peer_pidfd,
            .parked_socket = candidate.parked_socket,
            .released = candidate.released,
        });
    }
    const auto selected =
        select_unique_released_interactive_controller(production_candidates, peer, route_id);
    return selected.has_value() ? Result<int>{production_candidates[*selected].parked_socket}
                                : Result<int>{std::unexpected{selected.error()}};
}

auto BrokerStatusServer::closed_runtime_binding_matches_for_test(
    const ClosedRuntimeTestBinding &binding, const CurrentPolicyWitness &witness) -> bool {
    return closed_runtime_bindings_match(binding.profile, binding.generation, binding.boot,
                                         binding.authority_record_digest, witness);
}

auto BrokerStatusServer::closed_runtime_factory_evidence_matches_for_test(
    const RootPolicy &retained, const RootPolicy &current, const ClosedRuntimeTestBinding &binding,
    const CurrentPolicyWitness &witness) -> bool {
    return closed_runtime_factory_evidence_matches(retained, current, binding.profile,
                                                   binding.generation,
                                                   binding.authority_record_digest, witness);
}

auto BrokerStatusServer::install_closed_runtime_evidence_for_test(
    ClosedRuntimeTestEvidence evidence) -> void {
    closed_runtime_test_evidence().emplace(std::move(evidence));
}
#endif

auto BrokerStatusServer::accept_client() -> Result<void> {
    if (impl_->client.valid()) {
        return std::unexpected{Error::denied};
    }
    const int accepted =
        ::accept4(impl_->listener.get(), nullptr, nullptr, SOCK_CLOEXEC | SOCK_NONBLOCK);
    if (accepted < 0) {
        return std::unexpected{errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK
                                   ? Error::unavailable
                                   : Error::denied};
    }
    Descriptor candidate{accepted};
    if (!KernelPeer::enable_capture(candidate.get()).has_value()) {
        return std::unexpected{Error::unavailable};
    }
    impl_->client = std::move(candidate);
    return {};
}

auto BrokerStatusServer::accept_client_for(const std::chrono::milliseconds timeout)
    -> Result<void> {
    if (timeout < std::chrono::milliseconds::zero() || timeout > std::chrono::minutes{1} ||
        impl_->client.valid()) {
        return std::unexpected{Error::invalid_input};
    }
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    for (;;) {
        const auto now = std::chrono::steady_clock::now();
        if (now > deadline) {
            return std::unexpected{Error::unavailable};
        }
        const auto remaining =
            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now);
        pollfd pending{.fd = impl_->listener.get(), .events = POLLIN, .revents = 0};
        const int ready = ::poll(&pending, 1, static_cast<int>(remaining.count()) + 1);
        if (ready > 0) {
            if ((static_cast<unsigned int>(pending.revents) & static_cast<unsigned int>(POLLIN)) ==
                0U) {
                return std::unexpected{Error::unavailable};
            }
            const auto accepted = accept_client();
            if (!accepted.has_value() && accepted.error() == Error::unavailable) {
                continue;
            }
            return accepted;
        }
        if (ready == 0 || errno != EINTR) {
            return std::unexpected{Error::unavailable};
        }
    }
}

auto BrokerStatusServer::discard_clean_disconnect() -> Result<std::optional<bool>> {
    if (!impl_->client.valid()) {
        return std::unexpected{Error::denied};
    }
    std::byte byte{};
    iovec payload{.iov_base = &byte, .iov_len = sizeof(byte)};
    msghdr message{};
    message.msg_iov = &payload;
    message.msg_iovlen = 1U;
    // Leave msg_control empty. A zero-byte SOCK_SEQPACKET packet from this credential-capturing
    // socket sets MSG_CTRUNC, while a clean peer close has no ancillary data. This also avoids
    // installing an attacker-supplied descriptor while peeking.
    const ssize_t received = ::recvmsg(impl_->client.get(), &message, MSG_PEEK | MSG_DONTWAIT);
    if (received < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            return std::optional<bool>{};
        }
        return std::unexpected{Error::unavailable};
    }
    const unsigned int disallowed_flags =
        static_cast<unsigned int>(MSG_CTRUNC) | static_cast<unsigned int>(MSG_TRUNC);
    if (received != 0 || (static_cast<unsigned int>(message.msg_flags) & disallowed_flags) != 0U) {
        return std::optional<bool>{false};
    }
    const auto cancelled = impl_->cancel_interactive_controller();
    impl_->client.reset();
    return cancelled.has_value() ? Result<std::optional<bool>>{std::optional<bool>{true}}
                                 : Result<std::optional<bool>>{std::unexpected{cancelled.error()}};
}

auto BrokerStatusServer::serve_request() -> Result<void> {
    if (!impl_->client.valid()) {
        return std::unexpected{Error::denied};
    }
    if (!wait_for_packet(impl_->client.get())) {
        return impl_->close_client_after_interactive_cancellation(Error::unavailable);
    }
    std::array<std::byte, Limits::maximum_frame_bytes> frame{};
    auto received = KernelPeer::receive(impl_->client.get(), frame);
    if (!received.has_value()) {
        return impl_->close_client_after_interactive_cancellation(received.error());
    }
    auto [peer, length] = std::move(*received);
    const std::scoped_lock dispatch_lock{impl_->admission_handoff_mutex};
    Result<Bytes> response = std::unexpected{Error::unsupported_operation};
    bool close_after_response{false};
    const ByteView input{frame.data(), length};
    auto interactive = impl_->serve_interactive_packet(peer, input);
    if (interactive.has_value()) {
        return *interactive;
    }
    if (is_scoped_relay_launch_request(input)) {
        return impl_->serve_scoped_relay(peer, input);
    }
    response = impl_->dispatch_packet(*this, peer, input, close_after_response);
    const auto handoff_reply =
        response.has_value()
            ? decode_admission_handoff_wire_response(*response, AdmissionHandoffPacketMetadata{})
            : Result<AdmissionHandoffWireReply>{std::unexpected{response.error()}};
    const bool opened_handoff = handoff_reply.has_value() &&
                                std::holds_alternative<AdmissionHandoffWireSuccess>(*handoff_reply);
    if (!response.has_value() ||
        ::send(impl_->client.get(), response->data(), response->size(),
               MSG_NOSIGNAL | MSG_DONTWAIT) != static_cast<ssize_t>(response->size())) {
        return impl_->recover_after_response_failure(opened_handoff, response);
    }
    // A direct terminal result remains retained until this exact decoded ACTIVE_RESULT success
    // has crossed the full seqpacket send boundary. Encode, refusal, partial-send, and send
    // failures leave the controller retryable.
    const auto delivered = impl_->complete_direct_terminal_result_delivery(input, *response);
    if (!delivered.has_value()) {
        return std::unexpected{delivered.error()};
    }
    if (close_after_response) {
        const auto cancelled = impl_->cancel_interactive_controller();
        impl_->client.reset();
        if (!cancelled.has_value()) {
            return std::unexpected{cancelled.error()};
        }
    }
    return {};
}

auto BrokerStatusServer::serve_fair_once(const std::chrono::milliseconds timeout) -> Result<void> {
    if (timeout < std::chrono::milliseconds::zero() || timeout > std::chrono::minutes{1} ||
        impl_->client.valid() || impl_->interactive_controller.has_value()) {
        return std::unexpected{Error::invalid_input};
    }
    impl_->expire_idle_unregistered_clients();
    if (impl_->broker != nullptr) {
        const auto advanced = tick();
        if (!advanced.has_value()) {
            return std::unexpected{advanced.error()};
        }
    }
    const auto pending = impl_->poll_fair_clients(timeout);
    if (!pending.has_value()) {
        return std::unexpected{pending.error()};
    }
    if (!pending->has_value()) {
        return {};
    }
    const auto accepted = impl_->accept_ready_fair_client(**pending);
    if (!accepted.has_value()) {
        return std::unexpected{accepted.error()};
    }
    const auto served = impl_->service_one_ready_fair_client(*this, **pending);
    if (!served.has_value()) {
        return std::unexpected{served.error()};
    }
    return {};
}

auto BrokerStatusServer::has_client() const noexcept -> bool { return impl_->client.valid(); }

auto BrokerStatusServer::quiesce_for_maintenance_internal() -> Result<BrokerMaintenanceStatus> {
    return impl_->quiesce_for_maintenance();
}

#ifdef OMARCHY_PRIVILEGE_BROKER_SERVER_TEST_HARNESS
auto BrokerStatusServer::quiesce_after_admission_handoff_failure_for_test()
    -> Result<BrokerMaintenanceStatus> {
    return impl_->quiesce_after_admission_handoff_failure();
}
#endif

auto BrokerStatusServer::maintenance_status_internal() const noexcept -> BrokerMaintenanceStatus {
    return impl_->maintenance_status();
}

auto BrokerStatusServer::settle_for_lifecycle_internal(const LifecycleSettlementOperation operation)
    -> Result<LifecycleSettlementStatus> {
    if (operation == LifecycleSettlementOperation::prepare_restart) {
        return impl_->prepare_restart_for_lifecycle();
    }
    if (operation != LifecycleSettlementOperation::settle &&
        operation != LifecycleSettlementOperation::quiesce) {
        return std::unexpected{Error::invalid_input};
    }
    const auto quiesced = impl_->quiesce_for_maintenance();
    if (!quiesced.has_value()) {
        report_lifecycle_settlement_stage("close-admission", quiesced.error());
        return std::unexpected{quiesced.error()};
    }
    if (!quiesced->admission_closed || !quiesced->scopes_closed || impl_->policy == nullptr ||
        impl_->outcomes == nullptr) {
        return std::unexpected{Error::denied};
    }
    if (impl_->authority == nullptr && impl_->prepared_authority != nullptr) {
        const auto current_policy = RootPolicy::load_root_owned(impl_->runtime_paths.policy);
        const auto witness = capture_current_policy_witness();
        const auto fresh_prepared = load_prepared_instance();
        if (!current_policy.has_value() || !witness.has_value() || !fresh_prepared.has_value() ||
            !verify_prepared_instance(*impl_->prepared_authority).has_value() ||
            !verify_prepared_instance(*fresh_prepared).has_value() ||
            !root_policies_equal(*impl_->policy, *current_policy) ||
            !closed_runtime_factory_evidence_matches(
                *impl_->policy, *current_policy, impl_->prepared_authority->profile(),
                impl_->prepared_authority->policy_generation(),
                impl_->prepared_authority->authority_record_digest(), *witness) ||
            impl_->prepared_authority->profile().value != fresh_prepared->profile().value ||
            impl_->prepared_authority->policy_generation() != fresh_prepared->policy_generation() ||
            impl_->prepared_authority->broker_boot_identity().value !=
                fresh_prepared->broker_boot_identity().value ||
            impl_->prepared_authority->authority_record_digest() !=
                fresh_prepared->authority_record_digest() ||
            current_policy->profile().value != fresh_prepared->profile().value ||
            current_policy->policy_generation() != fresh_prepared->policy_generation() ||
            current_policy->boot_identity().value != fresh_prepared->broker_boot_identity().value) {
            return std::unexpected{Error::denied};
        }
        const auto authentication = AuthenticationSettlementLedger::verify_settled(
            fresh_prepared->broker_boot_identity(), fresh_prepared->policy_generation(),
            current_policy->policy_generation());
        if (!authentication.has_value()) {
            report_lifecycle_settlement_stage("authentication-ledger", authentication.error());
            return std::unexpected{authentication.error()};
        }
        const auto outcomes = impl_->outcomes->settle_for_lifecycle();
        if (!outcomes.has_value()) {
            report_lifecycle_settlement_stage("outcome-store", outcomes.error());
            return std::unexpected{outcomes.error()};
        }
        LifecycleSettlementStatus status{};
        status.boot = fresh_prepared->broker_boot_identity();
        status.profile_epoch = fresh_prepared->policy_generation();
        status.policy_generation = current_policy->policy_generation();
        status.active_committed_jobs = outcomes->active_committed_jobs;
        return status;
    }
    if (impl_->authority == nullptr || !verify_closing_instance(*impl_->authority).has_value() ||
        !policy_matches_authority(*impl_->policy, *impl_->authority)) {
        return std::unexpected{Error::denied};
    }
    // Reopen every durable binding after closing admission. The retained instance only proves
    // what this process saw at startup; settlement must not authorize a replaced policy,
    // authority record, boot, or profile epoch.
    const auto current_policy = RootPolicy::load_root_owned(impl_->runtime_paths.policy);
    if (!current_policy.has_value() || !verify_closing_instance(*impl_->authority).has_value() ||
        !root_policies_equal(*impl_->policy, *current_policy) ||
        !policy_matches_authority(*current_policy, *impl_->authority)) {
        return std::unexpected{Error::denied};
    }
    const auto authentication = AuthenticationSettlementLedger::verify_settled(
        impl_->authority->broker_boot_identity, impl_->authority->policy_generation,
        current_policy->policy_generation());
    if (!authentication.has_value()) {
        report_lifecycle_settlement_stage("authentication-ledger", authentication.error());
        return std::unexpected{authentication.error()};
    }
    const auto outcomes = impl_->outcomes->settle_for_lifecycle();
    if (!outcomes.has_value()) {
        report_lifecycle_settlement_stage("outcome-store", outcomes.error());
        return std::unexpected{outcomes.error()};
    }
    LifecycleSettlementStatus status{};
    status.boot = impl_->authority->broker_boot_identity;
    status.profile_epoch = impl_->authority->policy_generation;
    status.policy_generation = current_policy->policy_generation();
    status.active_committed_jobs = outcomes->active_committed_jobs;
    return status;
}

auto BrokerStatusServer::admission_handoff_internal() -> Result<void> {
    if (!impl_->serves_prepared_closed_runtime() || impl_->runtime_paths.policy.empty() ||
        impl_->runtime_paths.outcomes.empty() ||
        impl_->runtime_paths.administrator_enrollment.empty()) {
        report_admission_handoff_stage("prepared-runtime", Error::denied);
        return std::unexpected{Error::denied};
    }
    const auto lock = acquire_lifecycle_write_lock();
    if (!lock.has_value()) {
        report_admission_handoff_stage("lifecycle-lock", lock.error());
        return std::unexpected{lock.error()};
    }
    const auto witness = verify_published_witness_for_active_handoff_with_lock(*lock);
    const auto pending = read_activation_transaction();
    const auto current_policy =
        RootPolicy::load_root_owned(std::filesystem::path{root_policy_path});
    const auto active = load_active_instance();
    if (!witness.has_value() || !pending.has_value() ||
        pending->state != ActivationTransactionState::pending || !current_policy.has_value() ||
        !active.has_value() || impl_->policy == nullptr || impl_->prepared_authority == nullptr ||
        !current_policy_witnesses_match(pending->witness, *witness) ||
        !closed_runtime_factory_evidence_matches(
            *impl_->policy, *current_policy, impl_->prepared_authority->profile(),
            impl_->prepared_authority->policy_generation(),
            impl_->prepared_authority->authority_record_digest(), *witness) ||
        !policy_matches_authority(*current_policy, *active) ||
        !verify_instance(*active).has_value()) {
        report_admission_handoff_stage("active-bindings", Error::denied);
        return std::unexpected{Error::denied};
    }
    const auto authentication_settlement = AuthenticationSettlementLedger::verify_settled(
        witness->boot, witness->profile_epoch, witness->root_policy_generation);
    if (!authentication_settlement.has_value()) {
        report_admission_handoff_stage("authentication-settlement",
                                       authentication_settlement.error());
        return std::unexpected{authentication_settlement.error()};
    }
    const auto installed = impl_->install_active_dependencies(*active, impl_->runtime_paths);
    if (!installed.has_value()) {
        report_admission_handoff_stage("active-dependencies", installed.error());
        return impl_->clear_active_dependencies_after(installed.error());
    }
    if (impl_->outcomes == nullptr) {
        report_admission_handoff_stage("outcomes", Error::denied);
        return impl_->clear_active_dependencies_after(Error::denied);
    }
    const auto outcome_settlement = impl_->outcomes->settle_for_lifecycle();
    if (!outcome_settlement.has_value() || outcome_settlement->active_committed_jobs != 0U) {
        report_admission_handoff_stage("outcome-settlement", outcome_settlement.has_value()
                                                                 ? Error::denied
                                                                 : outcome_settlement.error());
        return impl_->clear_active_dependencies_after(
            outcome_settlement.has_value() ? Error::denied : outcome_settlement.error());
    }
    const ActivationTransaction acknowledged{
        .state = ActivationTransactionState::acknowledged,
        .witness = *witness,
    };
    const auto written = write_activation_transaction(acknowledged);
    if (!written.has_value()) {
        report_admission_handoff_stage("acknowledgement-write", written.error());
        return impl_->clear_active_dependencies_after(written.error());
    }
    const auto reread = read_activation_transaction();
    if (!reread.has_value() || reread->state != ActivationTransactionState::acknowledged ||
        !current_policy_witnesses_match(reread->witness, *witness)) {
        const Error failure = reread.has_value() ? Error::denied : reread.error();
        report_admission_handoff_stage("acknowledgement-reread", failure);
        const auto recovered = impl_->recover_after_admission_handoff_failure_with_lock(*lock);
        return impl_->clear_active_dependencies_after(recovered.has_value() ? failure
                                                                            : recovered.error());
    }
    auto interactive_source = std::make_shared<RootOwnedInteractivePolicySnapshotSource>(
        *impl_->authority, impl_->policy_path);
    const auto interactive_witness = RootInteractivePolicyWitness::install(
        RootInteractivePolicyWitness{std::move(interactive_source)});
    if (!interactive_witness.has_value()) {
        report_admission_handoff_stage("interactive-witness", interactive_witness.error());
        const auto recovered = impl_->recover_after_admission_handoff_failure_with_lock(*lock);
        return impl_->clear_active_dependencies_after(
            recovered.has_value() ? interactive_witness.error() : recovered.error());
    }
    impl_->admission_closed = false;
    return {};
}

auto BrokerStatusServer::tick() -> Result<void> {
    impl_->expire_idle_unregistered_clients();
    const auto expired = impl_->expire_unacknowledged_interactive_clients();
    if (!expired.has_value()) {
        return std::unexpected{expired.error()};
    }
    const auto direct_preparations = impl_->tick_direct_preparations();
    if (!direct_preparations.has_value()) {
        return std::unexpected{direct_preparations.error()};
    }
    if (impl_->broker == nullptr) {
        const auto closed = impl_->close_all_controllers();
        if (!closed.has_value()) {
            return std::unexpected{closed.error()};
        }
        return std::unexpected{Error::denied};
    }
    const auto controllers = impl_->tick_controllers();
    if (!controllers.has_value()) {
        return std::unexpected{controllers.error()};
    }
    if (impl_->admission_closed) {
        if (impl_->broker == nullptr) {
            return {};
        }
        const auto bindings = impl_->bindings();
        if (!bindings.has_value()) {
            return std::unexpected{bindings.error()};
        }
        return impl_->broker->retire_internal(*bindings);
    }
    if (impl_->policy == nullptr || impl_->authority == nullptr) {
        return impl_->refuse_after_runtime_drift();
    }
    const auto current_policy = RootPolicy::load_root_owned(impl_->policy_path);
    if (!current_policy.has_value() || !root_policies_equal(*impl_->policy, *current_policy) ||
        !verify_instance(*impl_->authority).has_value()) {
        return impl_->refuse_after_runtime_drift();
    }
    auto bindings = impl_->bindings();
    if (!bindings.has_value()) {
        const auto drift = impl_->refuse_after_runtime_drift();
        return drift.has_value() ? Result<void>{std::unexpected{bindings.error()}} : drift;
    }
    return impl_->broker->retire_internal(*bindings);
}

auto BrokerStatusServer::prepare_internal(KernelPeer &peer, const PrepareRequest &request)
    -> Result<OwnedJob> {
    if (impl_->admission_closed || impl_->broker == nullptr || impl_->policy == nullptr ||
        impl_->authority == nullptr || impl_->outcomes == nullptr ||
        impl_->launchers.size() != impl_->policy->routes().size()) {
        return std::unexpected{Error::denied};
    }
    const auto current_policy = RootPolicy::load_root_owned(impl_->policy_path);
    if (!current_policy.has_value() || !root_policies_equal(*impl_->policy, *current_policy) ||
        !verify_instance(*impl_->authority).has_value()) {
        return std::unexpected{Error::denied};
    }
    auto bindings = impl_->bindings();
    if (!bindings.has_value()) {
        return std::unexpected{bindings.error()};
    }
    return impl_->broker->prepare_internal(peer, request, *impl_->authority, *bindings);
}

auto BrokerStatusServer::prepare_onward_internal(KernelPeer &peer, const Invocation &invocation,
                                                 const OriginAttestation &attestation)
    -> Result<PreparedOnwardChallenge> {
    if (impl_->admission_closed || impl_->broker == nullptr || impl_->policy == nullptr ||
        impl_->authority == nullptr || impl_->outcomes == nullptr ||
        impl_->eligibility == nullptr || impl_->target_challenge_signing_key.empty()) {
        return std::unexpected{Error::denied};
    }
    const auto current_policy = RootPolicy::load_root_owned(impl_->policy_path);
    if (!current_policy.has_value() || !root_policies_equal(*impl_->policy, *current_policy) ||
        !verify_instance(*impl_->authority).has_value() ||
        !impl_->eligibility->matches(*impl_->authority) ||
        !impl_->eligibility->allows(invocation)) {
        return std::unexpected{Error::denied};
    }
    auto bindings = impl_->bindings();
    if (!bindings.has_value()) {
        return std::unexpected{bindings.error()};
    }
    const auto scope = impl_->broker->active_scope_for_remote_peer_internal(peer);
    if (!scope.has_value()) {
        return std::unexpected{scope.error()};
    }
    auto capability = impl_->broker->claim_relay_capability_internal(peer);
    if (!capability.has_value()) {
        return std::unexpected{capability.error()};
    }
    auto relay = TargetControllerRelay::create(std::move(*capability));
    if (!relay.has_value()) {
        const auto revoked =
            impl_->broker->revoke_scoped_relay_internal(scope->route_id, scope->request_id);
        return std::unexpected{revoked.has_value() ? relay.error() : revoked.error()};
    }
    auto launcher = impl_->launcher_for(attestation.route_id);
    if (!launcher.has_value()) {
        const auto revoked =
            impl_->broker->revoke_scoped_relay_internal(scope->route_id, scope->request_id);
        return std::unexpected{revoked.has_value() ? launcher.error() : revoked.error()};
    }
    auto operations = std::make_unique<LauncherTargetControllerOperations>(**launcher);
    std::unique_ptr<TargetController> controller;
    ControllerBinder binder{std::move(*relay), *operations,
                            std::chrono::steady_clock::time_point{scope->deadline}, controller};
    const auto prepared = impl_->broker->prepare_and_sign_onward_internal(
        peer,
        {
            .scope = *scope,
            .invocation = invocation,
            .attestation = attestation,
            .private_key = impl_->target_challenge_signing_key,
        },
        *impl_->authority, *bindings, impl_->eligibility.get(), binder);
    if (!prepared.has_value()) {
        std::cerr << "broker target-prepare stage=broker_prepare error="
                  << static_cast<int>(prepared.error()) << '\n';
        return impl_->fail_onward_prepare(operations, controller, scope->route_id,
                                          scope->request_id, prepared.error());
    }
    if (controller == nullptr) {
        std::cerr << "broker target-prepare stage=controller_missing error="
                  << static_cast<int>(Error::denied) << '\n';
        return impl_->fail_onward_prepare(operations, controller, scope->route_id,
                                          scope->request_id, Error::denied);
    }
    const auto job_deadline = (*launcher)->target_deadline(prepared->job.request_id);
    const auto bound_deadline = job_deadline.has_value()
                                    ? controller->bind_approval_deadline(*job_deadline)
                                    : Result<void>{std::unexpected{job_deadline.error()}};
    if (!bound_deadline.has_value()) {
        std::cerr << "broker target-prepare stage=approval_deadline error="
                  << static_cast<int>(bound_deadline.error()) << '\n';
        return impl_->fail_onward_prepare(operations, controller, scope->route_id,
                                          scope->request_id, bound_deadline.error());
    }
    const auto retained = impl_->retain_controller(operations, controller, prepared->challenge);
    if (!retained.has_value()) {
        std::cerr << "broker target-prepare stage=retain_controller error="
                  << static_cast<int>(retained.error()) << '\n';
        return std::unexpected{retained.error()};
    }
    return *prepared;
}

auto BrokerStatusServer::prepare_direct_queued_internal(KernelPeer &peer,
                                                        const Invocation &invocation,
                                                        const OriginAttestation &attestation)
    -> Result<PreparedOnwardChallenge> {
    if (impl_->admission_closed || impl_->broker == nullptr || impl_->policy == nullptr ||
        impl_->authority == nullptr || impl_->outcomes == nullptr ||
        impl_->eligibility == nullptr || impl_->target_challenge_signing_key.empty() ||
        !impl_->has_current_policy_and_authority() ||
        !impl_->eligibility->matches(*impl_->authority) ||
        !impl_->eligibility->allows(invocation)) {
        return std::unexpected{Error::denied};
    }
    const auto bindings = impl_->bindings();
    if (!bindings.has_value()) {
        return std::unexpected{bindings.error()};
    }
    const auto released = impl_->released_interactive_controller_for(peer, attestation.route_id);
    if (!released.has_value()) {
        return std::unexpected{released.error()};
    }
    auto selected_role = impl_->select_direct_queued_role(*released, peer);
    if (!selected_role.has_value()) {
        return std::unexpected{selected_role.error()};
    }
    auto launcher = impl_->launcher_for(attestation.route_id);
    if (!launcher.has_value()) {
        return std::unexpected{launcher.error()};
    }
    auto slot = std::ranges::find_if(impl_->direct_preparations,
                                     [](const auto &entry) { return !entry.has_value(); });
    if (slot == impl_->direct_preparations.end()) {
        return std::unexpected{Error::unavailable};
    }
    slot->emplace();
    auto &preparation = **slot;
    preparation.selected_role.emplace(std::move(*selected_role));
    preparation.operations = std::make_unique<LauncherTargetControllerOperations>(**launcher);
    DirectQueuedBinder binder{
        *impl_->broker,        **launcher,      *impl_->outcomes,        *preparation.selected_role,
        preparation.authority, preparation.job, preparation.association, preparation.publisher,
        preparation.protection};
    const auto prepared = impl_->broker->prepare_direct_queued_internal(
        peer, invocation, attestation, *impl_->authority, *bindings, impl_->eligibility.get(),
        impl_->target_challenge_signing_key, preparation.authority, binder);
    if (!prepared.has_value()) {
        if (!preparation.job.has_value()) {
            slot->reset();
            return std::unexpected{prepared.error()};
        }
        const auto settled = impl_->settle_direct_preparation(preparation);
        if (!settled.has_value()) {
            return std::unexpected{settled.error()};
        }
        if (*settled) {
            slot->reset();
        }
        return std::unexpected{prepared.error()};
    }
    if (!preparation.job.has_value() || preparation.authority == nullptr ||
        !preparation.association.has_value() || preparation.protection == nullptr) {
        return std::unexpected{Error::denied};
    }
    preparation.signed_supplement.emplace(prepared->challenge);
    return *prepared;
}

auto BrokerStatusServer::bind_direct_queued_output_after_prepare_internal(
    KernelPeer &peer, const RequestId &request_id, const QueueTicket &ticket,
    const RouteId &route_id, const SignedChallengeV2 &challenge) -> Result<void> {
    if (impl_->admission_closed || impl_->broker == nullptr || impl_->policy == nullptr ||
        impl_->authority == nullptr || !impl_->has_current_policy_and_authority()) {
        return std::unexpected{Error::denied};
    }
    auto launcher = impl_->launcher_for(route_id);
    if (!launcher.has_value()) {
        return std::unexpected{launcher.error()};
    }
    auto retained =
        std::ranges::find_if(impl_->direct_preparations, [&challenge](const auto &entry) {
            return entry.has_value() && entry->selected_role.has_value() &&
                   entry->signed_supplement.has_value() && !entry->prepared.has_value() &&
                   !entry->capability.has_value() && entry->protection != nullptr &&
                   same_signed_challenge(*entry->signed_supplement, challenge);
        });
    if (retained == impl_->direct_preparations.end()) {
        return std::unexpected{Error::denied};
    }
    if (!retained->has_value()) {
        return std::unexpected{Error::denied};
    }
    auto *const preparation_pointer =
        retained->transform([](auto &value) { return &value; }).value_or(nullptr);
    if (preparation_pointer == nullptr) {
        return std::unexpected{Error::denied};
    }
    auto &preparation = *preparation_pointer;
    RootSelectedDirectQueuedRole *const selected_role =
        preparation.selected_role
            .transform([](RootSelectedDirectQueuedRole &value) { return &value; })
            .value_or(nullptr);
    const SignedChallengeV2 *const signed_supplement =
        preparation.signed_supplement
            .transform([](const SignedChallengeV2 &value) { return &value; })
            .value_or(nullptr);
    if (selected_role == nullptr || signed_supplement == nullptr ||
        !selected_role->verify_current_frontend(peer).has_value() ||
        signed_supplement->challenge.request_id.value != request_id.value ||
        signed_supplement->challenge.route_id.value != route_id.value) {
        return std::unexpected{Error::denied};
    }
    // The frontend may echo only the broker-retained signed supplement. It never supplies the
    // authority used for late verification or controller-capability minting.
    auto prepared = impl_->broker->verify_direct_queued_prepare_internal(
        peer, request_id, ticket, route_id, *signed_supplement, **launcher);
    if (!prepared.has_value()) {
        return std::unexpected{prepared.error()};
    }
    if (!impl_->has_current_policy_and_authority()) {
        return std::unexpected{Error::denied};
    }
    const auto writers_bound =
        impl_->broker->bind_direct_queued_output_after_prepare(*prepared, **launcher);
    if (!writers_bound.has_value()) {
        return impl_->settle_direct_preparation_after_failure(*retained, writers_bound.error());
    }
    auto capability = impl_->broker->mint_direct_queued_controller_capability_internal(
        *prepared, std::move(*selected_role), preparation.protection);
    if (!capability.has_value()) {
        return impl_->settle_direct_preparation_after_failure(*retained, capability.error());
    }
    preparation.prepared.emplace(std::move(*prepared));
    preparation.capability.emplace(std::move(*capability));
    const auto deadline = (*launcher)->target_deadline(request_id);
    if (!deadline.has_value() || preparation.operations == nullptr ||
        preparation.publisher == nullptr) {
        return impl_->settle_direct_preparation_after_failure(
            *retained, deadline.has_value() ? Error::denied : deadline.error());
    }
    auto controller = TargetController::create_direct(
        preparation.capability, *deadline, *preparation.operations, preparation.publisher);
    if (!controller.has_value()) {
        return impl_->settle_direct_preparation_after_failure(*retained, controller.error());
    }
    preparation.constructed_controller = std::move(*controller);
    const auto bound_deadline =
        preparation.constructed_controller->bind_approval_deadline(*deadline);
    if (!bound_deadline.has_value()) {
        const auto closed = preparation.constructed_controller->close();
        if (!closed.has_value()) {
            return std::unexpected{closed.error()};
        }
        preparation.constructed_controller.reset();
        return impl_->settle_direct_preparation_after_failure(*retained, bound_deadline.error());
    }
    const auto inserted = impl_->retain_controller(
        preparation.operations, preparation.constructed_controller, preparation.signed_supplement,
        Impl::ControllerKind::direct_queued);
    if (!inserted.has_value()) {
        return std::unexpected{inserted.error()};
    }
    retained->reset();
    return {};
}

auto BrokerStatusServer::close_internal(KernelPeer &peer, const CloseRequest &request)
    -> Result<Response> {
    if (impl_->broker == nullptr || impl_->policy == nullptr || impl_->authority == nullptr ||
        impl_->outcomes == nullptr) {
        return std::unexpected{Error::denied};
    }
    auto bindings = impl_->bindings();
    if (!bindings.has_value()) {
        return std::unexpected{bindings.error()};
    }
    return impl_->close_authenticated_route(peer, request, *bindings);
}

} // namespace omarchy::privilege
