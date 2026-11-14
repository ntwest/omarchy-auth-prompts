#pragma once

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <variant>
#include <vector>

namespace omarchy::privilege {

using Bytes = std::vector<std::byte>;
using ByteView = std::span<const std::byte>;
using Argv = std::vector<Bytes>;
using UserId = std::uint32_t;
using ProcessId = std::int32_t;
using ProcessStartIdentity = std::uint64_t;
using PolicyGeneration = std::uint64_t;
using NamespaceIdentity = std::uint64_t;
using CgroupIdentity = std::uint64_t;
using ProtocolVersion = std::uint32_t;

struct RequestId final {
    std::array<std::byte, 16> value{};
};

struct RouteId final {
    std::array<std::byte, 16> value{};
};

struct Nonce final {
    std::array<std::byte, 32> value{};
};

struct BootIdentity final {
    Bytes value;
};

struct MachineIdentity final {
    Bytes pinned_key;
};

struct HardwareKeyFingerprint final {
    Bytes value;
};

struct AdministratorPolicy final {
    Bytes digest;
};

struct EnvironmentPolicy final {
    Bytes digest;
};

struct ChallengeDigest final {
    Bytes value;
};

struct ExecutableIdentity final {
    Bytes path;
    Bytes file_identity;
};

struct ProcessIdentity final {
    UserId uid{};
    ProcessId pid{};
    ProcessStartIdentity start_identity{};
};

struct OutputRecipient final {
    MachineIdentity machine;
    UserId uid{};
};

enum class StdinPolicy {
    closed,
};

enum class SignedPurpose {
    challenge = 0,
    origin = 1,
    route = 2,
    approval = 3,
    // Purpose five belongs exclusively to the detached recovery-status protocol.
    challenge_v2 = 5,
    approval_v2 = 6,
    challenge_v4 = 7,
    approval_v4 = 8,
};

enum class ScopeState {
    active,
    refusing,
    closed,
};

enum class ExecutionState {
    not_started,
    committed,
    finished,
    unknown,
};

struct NotStarted final {};

struct Committed final {};

struct Exited final {
    std::int32_t status{};
};

struct Signaled final {
    std::int32_t signal{};
};

using TerminalStatus = std::variant<Exited, Signaled>;

class Finished final {
  public:
    explicit Finished(Exited exited) : termination_{exited} {}
    explicit Finished(Signaled signaled) : termination_{signaled} {}

    [[nodiscard]] auto termination() const noexcept -> const TerminalStatus & {
        return termination_;
    }

  private:
    TerminalStatus termination_;
};

struct Unknown final {};

using ExecutionOutcome = std::variant<NotStarted, Committed, Finished, Unknown>;

enum class Error {
    invalid_input,
    unsupported_operation,
    denied,
    expired,
    cancelled,
    unavailable,
    unknown_execution_outcome,
};

template <typename Value> using Result = std::expected<Value, Error>;

struct Limits final {
    static constexpr std::size_t maximum_frame_bytes{65'536U};
    static constexpr std::size_t maximum_arguments{64U};
    static constexpr std::size_t maximum_argument_bytes{4'096U};
    static constexpr std::size_t maximum_aggregate_argument_bytes{16'384U};
    static constexpr std::size_t maximum_rendered_command_bytes{16'384U};
    static constexpr auto maximum_route_duration = std::chrono::seconds{86'400};
    static constexpr auto default_route_duration = std::chrono::seconds{600};
    static constexpr auto default_approval_deadline = std::chrono::seconds{120};
    static constexpr auto maximum_approval_duration = std::chrono::seconds{600};
    static constexpr std::size_t maximum_pending_jobs_per_uid{16U};
    static constexpr std::size_t maximum_active_routes_per_uid{8U};
    static constexpr std::size_t maximum_allowed_keys{8U};
    static constexpr std::size_t maximum_allowed_key_bytes{512U};
};

struct ProfileId final {
    Bytes value;
};

struct Invocation final {
    Argv argv;
    ExecutableIdentity executable;
    Bytes working_directory;
    EnvironmentPolicy environment_policy;
    StdinPolicy stdin_policy{StdinPolicy::closed};
    OutputRecipient output_recipient;
};

struct Challenge final {
    ProtocolVersion protocol_version{};
    SignedPurpose purpose{SignedPurpose::challenge};
    RequestId request_id;
    Nonce nonce;
    BootIdentity broker_boot_identity;
    PolicyGeneration policy_generation{};
    RouteId route_id;
    std::chrono::nanoseconds approval_deadline{};
    MachineIdentity requester;
    MachineIdentity target;
    MachineIdentity seat;
    ProcessIdentity caller;
    UserId execution_uid{};
    HardwareKeyFingerprint selected_key;
    AdministratorPolicy administrator_policy;
    Invocation invocation;
};

struct Approval final {
    ProtocolVersion protocol_version{};
    SignedPurpose purpose{SignedPurpose::approval};
    RequestId request_id;
    RouteId route_id;
    Nonce nonce;
    ChallengeDigest challenge_digest;
    HardwareKeyFingerprint selected_key;
    Bytes signature;
    bool user_present{};
    bool user_verified{};
};

struct ApprovalRecord final {
    ProtocolVersion protocol_version{};
    RequestId request_id;
    RouteId route_id;
    Nonce nonce;
    HardwareKeyFingerprint selected_key;
    ChallengeDigest challenge_digest;
};

// This is SHA-256 over a domain-separated, length-prefixed exact POR record and its requester
// broker signature. It is not the POR's invocation digest and cannot be substituted for one.
struct OriginProofBindingDigest final {
    Bytes value;
};

// V2 is an onward-request challenge only. The target copies target_nonce from a claimed origin
// preflight, and attested_original_caller from the verified POR, before this record is signed.
struct ChallengeV2 final {
    ProtocolVersion protocol_version{};
    SignedPurpose purpose{SignedPurpose::challenge_v2};
    RequestId request_id;
    Nonce target_nonce;
    BootIdentity broker_boot_identity;
    PolicyGeneration policy_generation{};
    RouteId route_id;
    std::chrono::nanoseconds approval_deadline{};
    MachineIdentity requester;
    MachineIdentity target;
    MachineIdentity seat;
    ProcessIdentity attested_original_caller;
    UserId execution_uid{};
    // A v2 challenge sets selected_key and leaves allowed_keys and hint_key empty. A v4 challenge
    // leaves selected_key empty, lists 1 to 8 strictly ascending keys and names one as the hint.
    HardwareKeyFingerprint selected_key;
    std::vector<HardwareKeyFingerprint> allowed_keys;
    HardwareKeyFingerprint hint_key;
    AdministratorPolicy administrator_policy;
    OriginProofBindingDigest origin_proof_binding;
    Invocation invocation;
};

// PAP\x02 has the same fixed identity binding as PAP\x01, but its digest is SHA-256 of the
// framed ChallengeV2 bytes. PAP\x04 answers a v4 challenge and its selected_key is the listed key
// that signed. Magic and protocol version make cross-version reuse fail closed.
struct ApprovalRecordV2 final {
    ProtocolVersion protocol_version{};
    RequestId request_id;
    RouteId route_id;
    Nonce target_nonce;
    HardwareKeyFingerprint selected_key;
    ChallengeDigest challenge_digest;
};

struct Route final {
    RouteId id;
    ProfileId profile;
    MachineIdentity requester;
    MachineIdentity target;
    MachineIdentity seat;
    HardwareKeyFingerprint selected_key;
    PolicyGeneration policy_generation{};
    std::chrono::nanoseconds remaining_lifetime{};
};

struct AuthorityInstance final {
    ProfileId profile;
    BootIdentity broker_boot_identity;
    PolicyGeneration policy_generation{};
    ProcessIdentity authority_process;
    NamespaceIdentity mount_namespace{};
    Bytes system_bus_owner;
    Bytes policy_snapshot_digest;
    Bytes policy_snapshot_verity_digest;
    std::uint64_t policy_snapshot_device{};
    std::uint64_t policy_snapshot_inode{};
};

struct Scope final {
    RouteId route_id;
    RequestId request_id;
    ProcessIdentity launcher;
    CgroupIdentity cgroup_identity{};
    std::chrono::nanoseconds deadline{};
    ScopeState state{ScopeState::active};
};

// This is derived inside the root launcher from its enrolled route and verified kernel scope.
// It is durable audit metadata, never a caller-supplied status credential.
struct RequestOwner final {
    RouteId route_id;
    RequestId scope_id;
    CgroupIdentity scope_cgroup{};
    MachineIdentity requester_broker;
    UserId caller_uid{};
    ProcessIdentity original_caller;
};

struct OwnedJob final {
    RequestId request_id;
    RouteId route_id;
    Scope scope;
    ProcessIdentity parent;
    ProcessIdentity child;
    ExecutionState state{ExecutionState::not_started};
};

struct ExecutionResult final {
    RequestId request_id;
    ExecutionOutcome outcome;
};

} // namespace omarchy::privilege
