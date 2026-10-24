#include "broker.hpp"
#include "requester_status_proof.hpp"
#include "requester_submissions.hpp"
#include "scope.hpp"
#include "status_protocol.hpp"
#include "status_session.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdlib>
#include <expected>
#include <fcntl.h>
#include <filesystem>
#include <iostream>
#include <memory>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <system_error>
#include <unistd.h>
#include <utility>
#include <vector>

namespace privilege = omarchy::privilege;

namespace {

constexpr privilege::UserId requester_uid{1000U};

class CapturedPeer final {
  public:
    CapturedPeer(privilege::KernelPeer peer, const int release,
                 const decltype(::getpid()) child) noexcept
        : peer_{std::move(peer)}, release_{release}, child_{child} {}
    CapturedPeer(const CapturedPeer &) = delete;
    auto operator=(const CapturedPeer &) -> CapturedPeer & = delete;
    CapturedPeer(CapturedPeer &&) = delete;
    auto operator=(CapturedPeer &&) -> CapturedPeer & = delete;
    ~CapturedPeer() { release(); }
    auto release() -> void {
        if (release_ < 0) {
            return;
        }
        const std::byte permit{1};
        (void)::write(release_, &permit, 1U);
        (void)::close(release_);
        (void)::waitpid(child_, nullptr, 0);
        release_ = -1;
    }

    [[nodiscard]] auto peer() const noexcept -> const privilege::KernelPeer & { return peer_; }

  private:
    privilege::KernelPeer peer_;
    int release_;
    decltype(::getpid()) child_;
};

class FixtureSigner final : public privilege::StatusRecordSigner {
  public:
    [[nodiscard]] auto sign_status(const privilege::StatusSignaturePurpose purpose,
                                   const privilege::ByteView record) const
        -> privilege::Result<privilege::Bytes> override {
        if (purpose != privilege::StatusSignaturePurpose::recovery_status_v1 || record.empty()) {
            return std::unexpected{privilege::Error::denied};
        }
        ++calls_;
        return privilege::Bytes{
            std::byte{'r'}, std::byte{'e'}, std::byte{'q'}, std::byte{'u'}, std::byte{'e'},
            std::byte{'s'}, std::byte{'t'}, std::byte{'e'}, std::byte{'r'},
        };
    }

    [[nodiscard]] auto calls() const noexcept -> unsigned int { return calls_; }

  private:
    mutable unsigned int calls_{};
};

class FixtureVerifier final : public privilege::StatusRecordVerifier {
  public:
    FixtureVerifier(privilege::MachineIdentity target, privilege::MachineIdentity requester)
        : target_{std::move(target)}, requester_{std::move(requester)} {}

    [[nodiscard]] auto verify_status(const privilege::StatusSignaturePurpose purpose,
                                     const privilege::MachineIdentity &identity,
                                     const privilege::ByteView record,
                                     const privilege::ByteView signature) const
        -> privilege::Result<void> override {
        if (purpose != privilege::StatusSignaturePurpose::recovery_status_v1 || record.empty()) {
            return std::unexpected{privilege::Error::denied};
        }
        if (identity.pinned_key == target_.pinned_key &&
            std::ranges::equal(signature, target_signature())) {
            ++target_calls_;
            return {};
        }
        if (identity.pinned_key == requester_.pinned_key &&
            std::ranges::equal(signature, requester_signature())) {
            ++requester_calls_;
            if (release_on_requester_ != nullptr) {
                release_on_requester_->release();
                release_on_requester_ = nullptr;
            }
            return {};
        }
        return std::unexpected{privilege::Error::denied};
    }

    [[nodiscard]] static auto target_signature() -> privilege::Bytes {
        return {
            std::byte{'t'}, std::byte{'a'}, std::byte{'r'},
            std::byte{'g'}, std::byte{'e'}, std::byte{'t'},
        };
    }

    [[nodiscard]] static auto requester_signature() -> privilege::Bytes {
        return {
            std::byte{'r'}, std::byte{'e'}, std::byte{'q'}, std::byte{'u'}, std::byte{'e'},
            std::byte{'s'}, std::byte{'t'}, std::byte{'e'}, std::byte{'r'},
        };
    }

    [[nodiscard]] auto target_calls() const noexcept -> unsigned int { return target_calls_; }
    [[nodiscard]] auto requester_calls() const noexcept -> unsigned int { return requester_calls_; }
    auto release_peer_on_requester_verification(CapturedPeer &peer) noexcept -> void {
        release_on_requester_ = &peer;
    }

  private:
    privilege::MachineIdentity target_;
    privilege::MachineIdentity requester_;
    mutable unsigned int target_calls_{};
    mutable unsigned int requester_calls_{};
    mutable CapturedPeer *release_on_requester_{};
};

class Cleanup final {
  public:
    explicit Cleanup(std::filesystem::path path) : path_{std::move(path)} {}
    Cleanup(const Cleanup &) = delete;
    auto operator=(const Cleanup &) -> Cleanup & = delete;
    Cleanup(Cleanup &&) = delete;
    auto operator=(Cleanup &&) -> Cleanup & = delete;
    ~Cleanup() {
        std::error_code error;
        std::filesystem::remove_all(path_, error);
    }

  private:
    std::filesystem::path path_;
};

[[nodiscard]] auto bytes(const std::string_view text) -> privilege::Bytes {
    privilege::Bytes result;
    result.reserve(text.size());
    for (const char value : text) {
        result.push_back(static_cast<std::byte>(static_cast<unsigned char>(value)));
    }
    return result;
}

[[nodiscard]] auto broker_key(const std::byte fill) -> privilege::Bytes {
    constexpr std::array<std::byte, 19> prefix{
        std::byte{0},   std::byte{0},   std::byte{0},   std::byte{11},  std::byte{'s'},
        std::byte{'s'}, std::byte{'h'}, std::byte{'-'}, std::byte{'e'}, std::byte{'d'},
        std::byte{'2'}, std::byte{'5'}, std::byte{'5'}, std::byte{'1'}, std::byte{'9'},
        std::byte{0},   std::byte{0},   std::byte{0},   std::byte{32},
    };
    privilege::Bytes result{prefix.begin(), prefix.end()};
    result.insert(result.end(), 32U, fill);
    return result;
}

[[nodiscard]] auto identifier(const std::byte first) -> std::array<std::byte, 16> {
    std::array<std::byte, 16> result{};
    result.front() = first;
    return result;
}

[[nodiscard]] auto nonce() -> privilege::Nonce {
    privilege::Nonce result{};
    result.value.front() = std::byte{3};
    return result;
}

[[nodiscard]] auto captured_requester_peer() -> privilege::Result<std::unique_ptr<CapturedPeer>> {
    std::array<int, 2> sockets{};
    std::array<int, 2> release{};
    if (::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sockets.data()) != 0 ||
        ::pipe2(release.data(), O_CLOEXEC) != 0 ||
        !privilege::KernelPeer::enable_capture(sockets[1]).has_value()) {
        (void)::close(sockets[0]);
        (void)::close(sockets[1]);
        (void)::close(release[0]);
        (void)::close(release[1]);
        return std::unexpected{privilege::Error::unavailable};
    }
    const auto child = ::fork();
    if (child < 0) {
        (void)::close(sockets[0]);
        (void)::close(sockets[1]);
        (void)::close(release[0]);
        (void)::close(release[1]);
        return std::unexpected{privilege::Error::unavailable};
    }
    if (child == 0) {
        (void)::close(sockets[1]);
        (void)::close(release[1]);
        const bool demoted = ::setgid(requester_uid) == 0 && ::setuid(requester_uid) == 0;
        const std::byte marker{1};
        const bool sent = demoted && ::send(sockets[0], &marker, 1U, MSG_NOSIGNAL) == 1;
        (void)::close(sockets[0]);
        std::byte permit{};
        const bool released = ::read(release[0], &permit, 1U) == 1;
        (void)::close(release[0]);
        _exit(sent && released ? EXIT_SUCCESS : EXIT_FAILURE);
    }
    (void)::close(sockets[0]);
    (void)::close(release[0]);
    std::array<std::byte, 1> payload{};
    auto received = privilege::KernelPeer::receive(sockets[1], payload);
    (void)::close(sockets[1]);
    if (!received.has_value() || received->second != 1U || payload.front() != std::byte{1}) {
        const std::byte permit{1};
        (void)::write(release[1], &permit, 1U);
        (void)::close(release[1]);
        (void)::waitpid(child, nullptr, 0);
        return std::unexpected{privilege::Error::unavailable};
    }
    return std::make_unique<CapturedPeer>(std::move(received->first), release[1], child);
}

[[nodiscard]] auto policy(const privilege::MachineIdentity &requester,
                          const privilege::MachineIdentity &target)
    -> privilege::Result<privilege::RootPolicy> {
    const privilege::BrokerLimits limits;
    const std::vector<privilege::RouteEnrollment> no_routes;
    privilege::RootPolicyConfiguration configuration{
        .boot_identity = {.value = privilege::Bytes(32U, std::byte{7})},
        .profile = {.value = bytes("profile")},
        .policy_generation = 9U,
        .limits = limits,
        .routes = no_routes,
        .displayed_keys = {},
    };
    privilege::Route route{
        .id = {.value = identifier(std::byte{2})},
        .profile = configuration.profile,
        .requester = requester,
        .target = target,
        .seat = {.pinned_key = bytes("seat")},
        .selected_key = {.value = bytes("key")},
        .policy_generation = configuration.policy_generation,
        .remaining_lifetime = std::chrono::seconds{5},
    };
    configuration.routes.push_back({
        .route = std::move(route),
        .requester_broker = requester,
        .target_broker = target,
        .seat_broker = {.pinned_key = broker_key(std::byte{3})},
        .allowed_keys = {{.value = bytes("key")}},
        .caller_uids = {requester_uid},
        .administrator_uids = {1U},
    });
    return privilege::RootPolicy::create(std::move(configuration));
}

[[nodiscard]] auto submission(const privilege::MachineIdentity &target)
    -> privilege::RequesterSubmission {
    return {
        .request_id = {.value = identifier(std::byte{1})},
        .route_id = {.value = identifier(std::byte{2})},
        .requester_uid = requester_uid,
        .target_broker = target,
        // This intentionally differs from the captured child. Same enrolled
        // account may recover.
        .original_caller =
            privilege::ProcessIdentity{
                .uid = requester_uid,
                .pid = 42,
                .start_identity = 99U,
            },
        .requester_cgroup_identity = 7U,
        .invocation_digest = {.value = privilege::Bytes(32U, std::byte{6})},
        .target_boot_identity = {.value = privilege::Bytes(32U, std::byte{4})},
        .policy_generation = 9U,
    };
}

[[nodiscard]] auto challenge(const privilege::MachineIdentity &requester,
                             const privilege::MachineIdentity &target)
    -> privilege::StatusChallenge {
    return {
        .request_id = {.value = identifier(std::byte{1})},
        .route_id = {.value = identifier(std::byte{2})},
        .target_nonce = nonce(),
        .target_boot_identity = {.value = privilege::Bytes(32U, std::byte{4})},
        .policy_generation = 9U,
        .target_broker = target,
        .requester_broker = requester,
        .requester_uid = requester_uid,
        .response_deadline = std::chrono::seconds{5},
    };
}

[[nodiscard]] auto unprivileged_service_refuses() -> bool {
    return !privilege::RequesterStatusProofService::is_available_to_current_process();
}

[[nodiscard]] auto emit_guest_marker() -> bool {
    constexpr int marker_descriptor{3};
    constexpr std::string_view marker{"OMARCHY_PRIVILEGE_LAB requester_status_proof passed\n"};
    struct stat metadata{};
    if (::fstat(marker_descriptor, &metadata) != 0 || !S_ISREG(metadata.st_mode) ||
        metadata.st_uid != 0 || metadata.st_nlink != 0 || (metadata.st_mode & 07777U) != 0600U) {
        return false;
    }
    std::size_t written{};
    while (written < marker.size()) {
        const auto count =
            ::write(marker_descriptor, marker.data() + written, marker.size() - written);
        if (count <= 0) {
            return false;
        }
        // INVARIANT: a positive write count fits the remaining marker bytes.
        written += static_cast<std::size_t>(count);
    }
    return true;
}

[[nodiscard]] auto root_guest_case() -> bool {
    const std::filesystem::path parent{"/var/lib/omarchy-privilege-lab"};
    if (::mkdir(parent.c_str(), 0700) != 0 && !std::filesystem::is_directory(parent)) {
        return false;
    }
    const auto directory = parent / ("requester-status-" + std::to_string(::getpid()));
    if (::mkdir(directory.c_str(), 0700) != 0) {
        return false;
    }
    const Cleanup cleanup{directory};
    privilege::MachineIdentity requester;
    requester.pinned_key = broker_key(std::byte{1});
    const privilege::MachineIdentity target{.pinned_key = broker_key(std::byte{2})};
    const auto current_policy = policy(requester, target);
    const auto store = privilege::RequesterSubmissionStore::open(directory);
    const auto admission = submission(target);
    const auto peer = captured_requester_peer();
    if (!current_policy.has_value() || !store.has_value() ||
        !(*store)->record(admission).has_value() || !peer.has_value() ||
        (*peer)->peer().process().pid == admission.original_caller.pid) {
        return false;
    }
    FixtureSigner signer;
    FixtureVerifier verifier{target, requester};
    const auto service =
        privilege::RequesterStatusProofService::create(**store, *current_policy, signer, verifier);
    const auto target_challenge = challenge(requester, target);
    const auto target_record = privilege::encode_status_challenge(target_challenge);
    if (!service.has_value() || !target_record.has_value()) {
        return false;
    }
    const privilege::SignedTargetStatusChallenge signed_challenge{
        .record = *target_record,
        .signature = FixtureVerifier::target_signature(),
    };
    const auto proof = (*service)->sign_proof((*peer)->peer(), signed_challenge);
    const auto decoded =
        proof.has_value()
            ? privilege::decode_status_proof(proof->record)
            : privilege::Result<privilege::StatusProof>{std::unexpected{privilege::Error::denied}};
    const auto digest = privilege::status_challenge_digest(target_challenge);
    auto wrong_route = target_challenge;
    wrong_route.route_id.value.front() = std::byte{8};
    const auto wrong_route_record = privilege::encode_status_challenge(wrong_route);
    const privilege::SignedTargetStatusChallenge wrong_route_challenge{
        .record = wrong_route_record.has_value() ? *wrong_route_record : privilege::Bytes{},
        .signature = FixtureVerifier::target_signature(),
    };
    const auto route_refusal = (*service)->sign_proof((*peer)->peer(), wrong_route_challenge);
    const auto bad_signature = (*service)->sign_proof(
        (*peer)->peer(), {.record = *target_record, .signature = bytes("not-target")});
    const auto refuses_challenge = [&service, &peer](const privilege::StatusChallenge &candidate) {
        const auto candidate_record = privilege::encode_status_challenge(candidate);
        const privilege::SignedTargetStatusChallenge signed_candidate{
            .record = candidate_record.has_value() ? *candidate_record : privilege::Bytes{},
            .signature = FixtureVerifier::target_signature(),
        };
        return !candidate_record.has_value() ||
               !(*service)->sign_proof((*peer)->peer(), signed_candidate).has_value();
    };
    auto wrong_target = target_challenge;
    wrong_target.target_broker.pinned_key = broker_key(std::byte{4});
    auto wrong_requester = target_challenge;
    wrong_requester.requester_broker.pinned_key = broker_key(std::byte{5});
    auto wrong_generation = target_challenge;
    wrong_generation.policy_generation = 10U;
    auto wrong_uid = target_challenge;
    wrong_uid.requester_uid = privilege::UserId{999U};
    auto wrong_request = target_challenge;
    wrong_request.request_id.value.front() = std::byte{9};
    auto wrong_boot = target_challenge;
    wrong_boot.target_boot_identity.value.resize(31U);
    const bool baseline =
        proof.has_value() && decoded.has_value() && digest.has_value() &&
        decoded->request_id.value == admission.request_id.value &&
        decoded->route_id.value == admission.route_id.value &&
        decoded->target_nonce.value == target_challenge.target_nonce.value &&
        decoded->challenge_digest.value == digest->value &&
        decoded->requester_broker.pinned_key == requester.pinned_key &&
        decoded->requester_uid == requester_uid &&
        proof->signature == FixtureVerifier::requester_signature() && signer.calls() == 1U &&
        verifier.target_calls() == 1U && verifier.requester_calls() == 1U &&
        !route_refusal.has_value() && !bad_signature.has_value() &&
        refuses_challenge(wrong_target) && refuses_challenge(wrong_requester) &&
        refuses_challenge(wrong_generation) && refuses_challenge(wrong_uid) &&
        refuses_challenge(wrong_request) && refuses_challenge(wrong_boot) && signer.calls() == 1U &&
        verifier.target_calls() == 1U && verifier.requester_calls() == 1U;
    verifier.release_peer_on_requester_verification(**peer);
    const auto exited_peer = (*service)->sign_proof((*peer)->peer(), signed_challenge);
    return baseline && !exited_peer.has_value() && verifier.requester_calls() == 2U;
}

} // namespace

auto main(const int argc, char *const *const argv) -> int {
    if (argc == 2 && std::string_view{argv[1]} == "--guest") {
        return ::geteuid() == 0 && root_guest_case() && emit_guest_marker() ? EXIT_SUCCESS
                                                                            : EXIT_FAILURE;
    }
    if (argc != 1) {
        return EXIT_FAILURE;
    }
    if (!unprivileged_service_refuses()) {
        std::cerr << "unprivileged requester status service appears available\n";
        return EXIT_FAILURE;
    }
    return EXIT_SUCCESS;
}
