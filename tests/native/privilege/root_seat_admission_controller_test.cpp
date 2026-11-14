#include "root_seat_admission_controller.hpp"

#include "broker.hpp"
#include "popup_admission.hpp"
#include "protocol.hpp"
#include "seat_admission_wire.hpp"
#include "seat_popup_request_verifier.hpp"
#include "seat_popup_service.hpp"
#include "target_exchange_wire.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <future>
#include <iostream>
#include <memory>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <variant>

namespace privilege = omarchy::privilege;
namespace {

[[nodiscard]] auto check(const bool condition, const std::string_view message) -> bool {
    if (!condition) {
        std::cerr << "failed: " << message << '\n';
    }
    return condition;
}

[[nodiscard]] auto bytes(const std::string_view text) -> privilege::Bytes {
    privilege::Bytes result;
    result.reserve(text.size());
    for (const char character : text) {
        result.push_back(static_cast<std::byte>(static_cast<unsigned char>(character)));
    }
    return result;
}

template <std::size_t Size>
[[nodiscard]] auto filled(const std::byte value) -> std::array<std::byte, Size> {
    std::array<std::byte, Size> result{};
    result.fill(value);
    return result;
}

[[nodiscard]] auto broker(const std::uint8_t first) -> privilege::MachineIdentity {
    privilege::MachineIdentity result;
    constexpr std::array<unsigned char, 19U> header{
        0U, 0U, 0U, 11U, 's', 's', 'h', '-', 'e', 'd', '2', '5', '5', '1', '9', 0U, 0U, 0U, 32U,
    };
    for (const unsigned char value : header) {
        result.pinned_key.push_back(static_cast<std::byte>(value));
    }
    for (std::uint8_t offset{}; offset < 32U; ++offset) {
        result.pinned_key.push_back(static_cast<std::byte>(first + offset));
    }
    return result;
}

[[nodiscard]] auto root_policy() -> std::shared_ptr<const privilege::RootPolicy> {
    privilege::RouteEnrollment route{
        .route =
            {
                .id = {.value = filled<16U>(std::byte{1})},
                .profile = {.value = bytes("profile")},
                .requester = {.pinned_key = bytes("main")},
                .target = {.pinned_key = bytes("basement")},
                .seat = {.pinned_key = bytes("laptop")},
                .selected_key =
                    {
                        .value = bytes("SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"),
                    },
                .policy_generation = 7U,
                .remaining_lifetime = std::chrono::seconds{60},
            },
        .requester_broker = broker(1U),
        .target_broker = broker(40U),
        .seat_broker = broker(80U),
        .allowed_keys = {{.value = bytes("SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB")}},
        .caller_uids = {1000U},
        .administrator_uids = {1000U},
    };
    auto result = privilege::RootPolicy::create({
        .boot_identity = {.value = privilege::Bytes(32U, std::byte{9})},
        .profile = {.value = bytes("profile")},
        .policy_generation = 7U,
        .limits = {.maximum_approval_lifetime = std::chrono::seconds{120}},
        .routes = {route},
        .displayed_keys =
            {
                {
                    .label = bytes("0407"),
                    .fingerprint =
                        {
                            .value = bytes("SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"),
                        },
                    .public_key = {},
                },
            },
    });
    return result.has_value() ? std::make_shared<const privilege::RootPolicy>(std::move(*result))
                              : nullptr;
}

[[nodiscard]] auto invocation() -> privilege::Invocation {
    return {
        .argv = {bytes("/usr/bin/id")},
        .executable = {.path = bytes("/usr/bin/id"), .file_identity = bytes("inode")},
        .working_directory = bytes("/"),
        .environment_policy = {.digest = bytes("environment")},
        .output_recipient = {.machine = {.pinned_key = bytes("main")}, .uid = 1000U},
    };
}

[[nodiscard]] auto popup_request(const privilege::RootPolicy &policy,
                                 const std::byte request_id_byte = std::byte{2})
    -> privilege::Result<privilege::SeatAdmissionBeginWireRequest> {
    const privilege::RouteId route{.value = filled<16U>(std::byte{1})};
    const auto *const enrolled = policy.find_route(route);
    if (enrolled == nullptr) {
        return std::unexpected{privilege::Error::invalid_input};
    }
    privilege::ChallengeV2 challenge{
        .protocol_version = 2U,
        .purpose = privilege::SignedPurpose::challenge_v2,
        .request_id = {.value = filled<16U>(request_id_byte)},
        .target_nonce = {.value = filled<32U>(std::byte{3})},
        .broker_boot_identity = {.value = privilege::Bytes(32U, std::byte{4})},
        .policy_generation = policy.policy_generation(),
        .route_id = route,
        .approval_deadline = std::chrono::seconds{30},
        .requester = enrolled->route.requester,
        .target = enrolled->route.target,
        .seat = enrolled->route.seat,
        .attested_original_caller = {.uid = 1000U, .pid = 44, .start_identity = 55U},
        .execution_uid = 0U,
        .selected_key = {.value = bytes("SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB")},
        .allowed_keys = {},
        .hint_key = {.value = {}},
        .administrator_policy = {.digest = bytes("1000")},
        .origin_proof_binding = {.value = privilege::Bytes(32U, std::byte{5})},
        .invocation = invocation(),
    };
    const auto digest = privilege::invocation_digest(challenge.invocation);
    if (!digest.has_value()) {
        return std::unexpected{digest.error()};
    }
    const privilege::OriginAttestation origin{
        .route_id = route,
        .request_id = challenge.request_id,
        .target_nonce = challenge.target_nonce,
        .requester_caller = challenge.attested_original_caller,
        .invocation_digest = *digest,
        .requester_broker = enrolled->requester_broker,
        .signature = bytes("origin-signature"),
    };
    const auto origin_record = privilege::encode_origin_attestation_record(origin);
    if (!origin_record.has_value()) {
        return std::unexpected{origin_record.error()};
    }
    const auto binding = privilege::origin_proof_binding_digest(*origin_record, origin.signature);
    if (!binding.has_value()) {
        return std::unexpected{binding.error()};
    }
    challenge.origin_proof_binding = *binding;
    const auto challenge_record = privilege::encode_challenge_v2(challenge);
    if (!challenge_record.has_value()) {
        return std::unexpected{challenge_record.error()};
    }
    return privilege::SeatAdmissionBeginWireRequest{
        .route_id = route,
        .target_challenge_record = *challenge_record,
        .target_challenge_signature = bytes("target-signature"),
        .requester_origin_record = *origin_record,
        .requester_origin_signature = origin.signature,
    };
}

[[nodiscard]] auto proof_for(const privilege::SeatAdmissionBeginWireRequest &begin,
                             const privilege::Nonce &nonce) -> privilege::Result<privilege::Bytes> {
    const auto challenge = privilege::decode_challenge_v2(begin.target_challenge_record);
    const auto approval =
        challenge.has_value()
            ? privilege::approval_record_v2_for_challenge(*challenge)
            : privilege::Result<privilege::ApprovalRecordV2>{std::unexpected{challenge.error()}};
    if (!challenge.has_value() || !approval.has_value()) {
        return std::unexpected{privilege::Error::invalid_input};
    }
    return privilege::encode_target_admission_probe_record({
        .request_id = challenge->request_id,
        .route_id = challenge->route_id,
        .seat_nonce = nonce,
        .challenge_digest = approval->challenge_digest,
        .target_boot_identity = challenge->broker_boot_identity,
        .remaining_lifetime = std::chrono::seconds{12},
    });
}

class Clock final : public privilege::SeatPopupClock {
  public:
    [[nodiscard]] auto now() const noexcept -> std::chrono::nanoseconds override { return value; }
    std::chrono::nanoseconds value{std::chrono::seconds{10}};
};

class Nonces final : public privilege::SeatPopupNonceSource {
  public:
    [[nodiscard]] auto next() -> privilege::Result<privilege::Nonce> override {
        ++calls;
        return privilege::Nonce{.value = filled<32U>(std::byte{static_cast<unsigned char>(calls)})};
    }
    unsigned int calls{};
};

class Lock final : public privilege::SeatPopupLockSource {
  public:
    [[nodiscard]] auto state() const -> privilege::Result<privilege::SeatPopupLockState> override {
        return value;
    }
    privilege::SeatPopupLockState value{privilege::SeatPopupLockState::unlocked};
};

struct ReplyState final {
    std::atomic_bool cancellation_requested;
    bool cancellation_binding_matches{true};
    privilege::RequestId accepted_request_id{};
    privilege::Bytes accepted_request_key;
};

class Endpoint final : public privilege::RootPopupReplyEndpoint {
  public:
    explicit Endpoint(ReplyState &state) noexcept : state_{state} {}

    [[nodiscard]] auto identity() const -> const privilege::RootPopupReplyIdentity & override {
        return identity_;
    }
    [[nodiscard]] auto receive_pin(const privilege::RequestId &request_id,
                                   const privilege::ByteView request_key, std::chrono::nanoseconds)
        -> privilege::Result<privilege::Bytes> override {
        state_.accepted_request_id = request_id;
        state_.accepted_request_key.assign(request_key.begin(), request_key.end());
        return state_.cancellation_requested.load()
                   ? privilege::Result<privilege::Bytes>{std::unexpected{
                         privilege::Error::cancelled}}
                   : privilege::Result<privilege::Bytes>{bytes("123456")};
    }
    [[nodiscard]] auto check_cancellation(const privilege::RequestId &request_id,
                                          const privilege::ByteView request_key,
                                          std::chrono::nanoseconds)
        -> privilege::Result<void> override {
        const bool exact_binding = state_.cancellation_binding_matches &&
                                   request_id.value == state_.accepted_request_id.value &&
                                   std::ranges::equal(request_key, state_.accepted_request_key);
        return state_.cancellation_requested.load() && exact_binding
                   ? privilege::Result<void>{std::unexpected{privilege::Error::cancelled}}
                   : privilege::Result<void>{};
    }

  private:
    privilege::RootPopupReplyIdentity identity_{
        .abstract_socket_address = {std::byte{}, std::byte{'p'}},
        .uid = 0U,
        .pid = 9,
        .start_identity = 10U,
    };
    ReplyState &state_;
};

class Listener final : public privilege::RootPopupReplyListener {
  public:
    [[nodiscard]] auto open(const privilege::RequestId &)
        -> privilege::Result<std::unique_ptr<privilege::RootPopupReplyEndpoint>> override {
        ++calls;
        return std::make_unique<Endpoint>(reply_state);
    }
    unsigned int calls{};
    ReplyState reply_state;
};

class Issuer final : public privilege::PopupAdmissionIssuer {
  public:
    [[nodiscard]] auto issue(const privilege::PopupAdmission &admission)
        -> privilege::Result<privilege::SignedPopupAdmission> override {
        ++calls;
        return privilege::SignedPopupAdmission{
            .admission = admission,
            .signature = bytes("signature"),
        };
    }
    unsigned int calls{};
};

class KeyResolver final : public privilege::PopupAdmissionKeyResolver {
  public:
    [[nodiscard]] auto resolve_displayed_key(privilege::ByteView label)
        -> privilege::Result<privilege::HardwareKeyFingerprint> override {
        return std::ranges::equal(label, bytes("0407"))
                   ? privilege::Result<privilege::HardwareKeyFingerprint>{{
                         .value = bytes("SHA256:"
                                        "BBBBBBBBBBBBBBBBBBBBBBBBBBB"
                                        "BBBBBBBBBBBBBBBB"),
                     }}
                   : privilege::Result<privilege::HardwareKeyFingerprint>{
                         std::unexpected{privilege::Error::denied}};
    }
};

class Signatures final : public privilege::PopupSignedRecordVerifier {
  public:
    [[nodiscard]] auto verify_target_challenge(const privilege::MachineIdentity &,
                                               privilege::ByteView, privilege::ByteView) const
        -> privilege::Result<void> override {
        return {};
    }
    [[nodiscard]] auto verify_origin_proof(const privilege::MachineIdentity &, privilege::ByteView,
                                           privilege::ByteView) const
        -> privilege::Result<void> override {
        return {};
    }
    [[nodiscard]] auto verify_target_admission_probe(const privilege::MachineIdentity &,
                                                     privilege::ByteView, privilege::ByteView) const
        -> privilege::Result<void> override {
        return {};
    }
};

class Accounts final : public privilege::PopupAccountResolver {
  public:
    [[nodiscard]] auto name_for(const privilege::UserId uid) const
        -> privilege::Result<privilege::Bytes> override {
        return uid == 1000U ? privilege::Result<privilege::Bytes>{bytes("ntw")}
                            : privilege::Result<privilege::Bytes>{bytes("root")};
    }
};

class Authority final : public privilege::SeatAdmissionAuthority {
  public:
    explicit Authority(std::shared_ptr<const privilege::RootPolicy> policy)
        : policy_{std::move(policy)} {}
    [[nodiscard]] auto create_exchange(privilege::RootRetainedPopupBegin begin,
                                       privilege::SeatPopupClock &clock)
        -> privilege::Result<std::unique_ptr<privilege::AuthenticatedTargetExchange>> override {
        return privilege::AuthenticatedTargetExchange::create_for_testing(
            policy_, std::move(begin), clock, std::make_unique<Signatures>());
    }
    [[nodiscard]] auto
    create_request_verifier(const privilege::SeatPopupTrustedTargetSession &session,
                            privilege::SeatPopupClock &clock)
        -> privilege::Result<std::unique_ptr<privilege::RootSeatPopupRequestVerifier>> override {
        return privilege::RootSeatPopupRequestVerifier::create_for_testing(
            policy_, session, clock, std::make_unique<Signatures>(), std::make_unique<Accounts>());
    }

  private:
    std::shared_ptr<const privilege::RootPolicy> policy_;
};

struct Fixture final {
    Clock *clock{};
    Nonces *nonces{};
    Lock *lock{};
    Listener *listener{};
    Issuer *issuer{};
    std::shared_ptr<const privilege::RootPolicy> policy;
    std::unique_ptr<privilege::RootSeatAdmissionController> controller;
    std::optional<privilege::SeatAdmissionWireSuccess> admitted;
};

[[nodiscard]] auto fixture(const std::size_t capacity = 2U) -> Fixture {
    Fixture result;
    result.policy = root_policy();
    auto clock = std::make_unique<Clock>();
    result.clock = clock.get();
    auto nonces = std::make_unique<Nonces>();
    result.nonces = nonces.get();
    auto lock = std::make_unique<Lock>();
    result.lock = lock.get();
    auto listener = std::make_unique<Listener>();
    result.listener = listener.get();
    auto issuer = std::make_unique<Issuer>();
    result.issuer = issuer.get();
    privilege::SeatAdmissionControllerDependencies dependencies{
        .clock = std::move(clock),
        .nonces = std::move(nonces),
        .lock_source = std::move(lock),
        .reply_listener = std::move(listener),
        .issuer = std::move(issuer),
        .key_resolver = std::make_unique<KeyResolver>(),
        .authority = std::make_unique<Authority>(result.policy),
    };
    auto made = privilege::RootSeatAdmissionController::create_for_testing(
        {
            .maximum_active = capacity,
            .maximum_tracked_requests = capacity,
            .admission_open_lifetime = std::chrono::seconds{2},
            .maximum_reply_lifetime = std::chrono::seconds{30},
        },
        std::move(dependencies));
    if (made.has_value()) {
        result.controller = std::move(*made);
    }
    return result;
}

[[nodiscard]] auto begin(Fixture &value, const privilege::SeatAdmissionBeginWireRequest &request)
    -> std::optional<privilege::SeatAdmissionBeginWireSuccess> {
    const auto response = value.controller->handle(request);
    const auto *const success = std::get_if<privilege::SeatAdmissionBeginWireSuccess>(&response);
    return success == nullptr ? std::nullopt
                              : std::optional<privilege::SeatAdmissionBeginWireSuccess>{*success};
}

[[nodiscard]] auto claim_popup_context(Fixture &value,
                                       const privilege::SeatAdmissionWireSuccess &admitted)
    -> bool {
    return value.controller->popup_service()
        .verifier_context({
            .admission_record = admitted.admission_record,
            .signature = admitted.admission_signature,
            .card_record = admitted.card_record,
        })
        .has_value();
}

class FixtureHardwareSigner final : public privilege::SeatHardwareApprovalSigner {
  public:
    [[nodiscard]] auto sign(const privilege::ApprovalRecordV2 &, privilege::ByteView pin,
                            const privilege::SeatHardwareApprovalGuard &)
        -> privilege::Result<privilege::Bytes> override {
        return std::ranges::equal(pin, bytes("123456"))
                   ? privilege::Result<privilege::Bytes>{bytes("hardware-signature")}
                   : privilege::Result<privilege::Bytes>{std::unexpected{privilege::Error::denied}};
    }
};

[[nodiscard]] auto test_exact_begin_admit_cancel_and_replay_refusal() -> bool {
    auto value = fixture(1U);
    const auto request = value.policy ? popup_request(*value.policy)
                                      : privilege::Result<privilege::SeatAdmissionBeginWireRequest>{
                                            std::unexpected{privilege::Error::invalid_input}};
    if (!check(value.controller != nullptr && request.has_value(),
               "controller fixture constructs")) {
        return false;
    }
    const auto started = begin(value, *request);
    if (!started.has_value()) {
        static_cast<void>(check(false, "begin returns a root nonce"));
        return false;
    }
    const privilege::Nonce seat_nonce = started->nonce;
    const auto proof = proof_for(*request, seat_nonce);
    if (!check(proof.has_value(), "target proof fixture encodes")) {
        return false;
    }
    const privilege::SeatAdmissionWireRequest admit{
        .begin = *request,
        .target_live_proof_record = *proof,
        .target_live_proof_signature = bytes("probe-signature"),
    };
    const auto approved = value.controller->handle(admit);
    const auto *const admitted = std::get_if<privilege::SeatAdmissionWireSuccess>(&approved);
    if (admitted == nullptr || !claim_popup_context(value, *admitted)) {
        return false;
    }
    const auto replay = value.controller->handle(admit);
    const auto decoded = privilege::decode_challenge_v2(request->target_challenge_record);
    if (!check(decoded.has_value(), "request ID decodes")) {
        return false;
    }
    FixtureHardwareSigner signer;
    const auto pin = value.controller->sign_approval(decoded->request_id, signer);
    const auto held = begin(value, *request);
    value.clock->value += std::chrono::seconds{13};
    value.controller->tick();
    const auto recovered = begin(value, *request);
    if (!recovered.has_value()) {
        static_cast<void>(check(false, "expiry frees bounded controller capacity"));
        return false;
    }
    const privilege::Nonce recovered_nonce = recovered->nonce;
    const auto recovered_proof = proof_for(*request, recovered_nonce);
    if (!recovered_proof.has_value()) {
        static_cast<void>(check(false, "recovered target proof fixture encodes"));
        return false;
    }
    const auto recovered_admission = value.controller->handle(privilege::SeatAdmissionWireRequest{
        .begin = *request,
        .target_live_proof_record = *recovered_proof,
        .target_live_proof_signature = bytes("probe-signature"),
    });
    const auto cancelled = value.controller->handle(
        privilege::SeatAdmissionCancelWireRequest{.request_id = decoded->request_id});
    const auto held_after_cancel = begin(value, *request);
    value.clock->value += std::chrono::seconds{13};
    value.controller->tick();
    const auto after_cancel_expiry = begin(value, *request);
    return check(std::get_if<privilege::SeatAdmissionWireSuccess>(&approved) != nullptr,
                 "exact TAP issues popup admission") &&
           check(std::get_if<privilege::SeatAdmissionWireRefusal>(&replay) != nullptr,
                 "admit replay is refused") &&
           check(pin.has_value() && pin->signature == bytes("hardware-signature"),
                 "PIN consumption removes the live popup endpoint") &&
           check(!held.has_value(), "completed request remains denied until its signed deadline") &&
           check(recovered.has_value(), "expiry frees bounded controller capacity") &&
           check(std::get_if<privilege::SeatAdmissionWireSuccess>(&recovered_admission) != nullptr,
                 "expired service tombstone permits a fresh bounded admission") &&
           check(std::get_if<privilege::SeatAdmissionCancelWireSuccess>(&cancelled) != nullptr,
                 "cancel acknowledges the exact request") &&
           check(!held_after_cancel.has_value(),
                 "cancelled request remains denied until its signed deadline") &&
           check(after_cancel_expiry.has_value(),
                 "cancelled request capacity is also recovered after expiry") &&
           check(value.listener->calls == 2U && value.issuer->calls == 2U,
                 "each bounded live proof opens and signs one popup request");
}

[[nodiscard]] auto test_lock_expiry_and_substitution_refuse() -> bool {
    auto value = fixture();
    const auto request = value.policy ? popup_request(*value.policy)
                                      : privilege::Result<privilege::SeatAdmissionBeginWireRequest>{
                                            std::unexpected{privilege::Error::invalid_input}};
    if (!check(value.controller != nullptr && request.has_value(), "refusal fixture constructs")) {
        return false;
    }
    const auto started = begin(value, *request);
    if (!started.has_value()) {
        static_cast<void>(check(false, "begin for refusal checks"));
        return false;
    }
    const privilege::Nonce seat_nonce = started->nonce;
    const auto proof = proof_for(*request, seat_nonce);
    if (!check(proof.has_value(), "refusal proof encodes")) {
        return false;
    }
    auto substituted = *request;
    substituted.target_challenge_signature = bytes("substituted");
    const auto wrong = value.controller->handle(privilege::SeatAdmissionWireRequest{
        .begin = substituted,
        .target_live_proof_record = *proof,
        .target_live_proof_signature = bytes("probe-signature"),
    });
    value.lock->value = privilege::SeatPopupLockState::locked;
    const auto locked = value.controller->handle(privilege::SeatAdmissionWireRequest{
        .begin = *request,
        .target_live_proof_record = *proof,
        .target_live_proof_signature = bytes("probe-signature"),
    });
    auto stale = fixture();
    const auto stale_request = stale.policy
                                   ? popup_request(*stale.policy)
                                   : privilege::Result<privilege::SeatAdmissionBeginWireRequest>{
                                         std::unexpected{privilege::Error::invalid_input}};
    const auto stale_started = stale_request.has_value()
                                   ? begin(stale, *stale_request)
                                   : std::optional<privilege::SeatAdmissionBeginWireSuccess>{};
    if (!stale_started.has_value()) {
        static_cast<void>(check(false, "stale begin succeeds"));
        return false;
    }
    const privilege::Nonce stale_nonce = stale_started->nonce;
    const auto stale_proof = proof_for(*stale_request, stale_nonce);
    stale.clock->value += std::chrono::seconds{3};
    const auto expired = stale.controller->handle(privilege::SeatAdmissionWireRequest{
        .begin = *stale_request,
        .target_live_proof_record = *stale_proof,
        .target_live_proof_signature = bytes("probe-signature"),
    });
    return check(std::get_if<privilege::SeatAdmissionWireRefusal>(&wrong) != nullptr,
                 "substituted begin bytes are refused") &&
           check(std::get_if<privilege::SeatAdmissionWireRefusal>(&locked) != nullptr,
                 "locked seat is refused before popup endpoint") &&
           check(std::get_if<privilege::SeatAdmissionWireRefusal>(&expired) != nullptr,
                 "TAP after the two-second window is refused") &&
           check(value.listener->calls == 0U && stale.listener->calls == 0U,
                 "refusal paths do not open popup reply endpoints");
}

class HardwareSigner final : public privilege::SeatHardwareApprovalSigner {
  public:
    [[nodiscard]] auto sign(const privilege::ApprovalRecordV2 &record, privilege::ByteView pin,
                            const privilege::SeatHardwareApprovalGuard &guard)
        -> privilege::Result<privilege::Bytes> override {
        ++calls;
        seen = record;
        correct_pin = std::ranges::equal(pin, bytes("123456"));
        if (lock_after != nullptr) {
            lock_after->value = privilege::SeatPopupLockState::locked;
        }
        if (advance_clock != nullptr) {
            advance_clock->value += std::chrono::seconds{60};
        }
        if (cancel_controller != nullptr) {
            const auto cancelled = cancel_controller->handle(
                privilege::SeatAdmissionCancelWireRequest{.request_id = record.request_id});
            static_cast<void>(cancelled);
        }
        const auto live = guard.check();
        return live.has_value() && !fail
                   ? privilege::Result<privilege::Bytes>{bytes("hardware-signature")}
                   : privilege::Result<privilege::Bytes>{
                         std::unexpected{privilege::Error::cancelled}};
    }
    unsigned int calls{};
    bool correct_pin{};
    bool fail{};
    Lock *lock_after{};
    Clock *advance_clock{};
    privilege::RootSeatAdmissionController *cancel_controller{};
    privilege::ApprovalRecordV2 seen;
};

class CancellingHardwareSigner final : public privilege::SeatHardwareApprovalSigner {
  public:
    explicit CancellingHardwareSigner(std::atomic_bool &cancellation_requested) noexcept
        : cancellation_requested_{cancellation_requested} {}

    [[nodiscard]] auto sign(const privilege::ApprovalRecordV2 &, privilege::ByteView,
                            const privilege::SeatHardwareApprovalGuard &guard)
        -> privilege::Result<privilege::Bytes> override {
        ++calls_;
        cancellation_requested_.store(true);
        const auto first_check = guard.check();
        const auto second_check = guard.check();
        both_checks_cancelled_ = !first_check.has_value() && !second_check.has_value() &&
                                 first_check.error() == privilege::Error::cancelled &&
                                 second_check.error() == privilege::Error::cancelled;
        return first_check.has_value() || second_check.has_value()
                   ? privilege::Result<privilege::Bytes>{bytes("hardware-signature")}
                   : privilege::Result<privilege::Bytes>{
                         std::unexpected{privilege::Error::cancelled}};
    }

    [[nodiscard]] auto call_count() const noexcept -> unsigned int { return calls_; }
    [[nodiscard]] auto checks_cancelled() const noexcept -> bool { return both_checks_cancelled_; }

  private:
    std::atomic_bool &cancellation_requested_;
    unsigned int calls_{};
    bool both_checks_cancelled_{};
};

[[nodiscard]] auto admit_for_signing(Fixture &value, const bool context_ready = true,
                                     const std::byte request_id_byte = std::byte{2})
    -> privilege::Result<privilege::ChallengeV2> {
    const auto request = popup_request(*value.policy, request_id_byte);
    if (!request.has_value()) {
        return std::unexpected{request.error()};
    }
    const auto started = begin(value, *request);
    if (!started.has_value()) {
        return std::unexpected{privilege::Error::denied};
    }
    const auto proof = proof_for(*request, started->nonce);
    if (!proof.has_value()) {
        return std::unexpected{proof.error()};
    }
    const auto response = value.controller->handle(privilege::SeatAdmissionWireRequest{
        .begin = *request,
        .target_live_proof_record = *proof,
        .target_live_proof_signature = bytes("probe-signature"),
    });
    const auto *const admitted = std::get_if<privilege::SeatAdmissionWireSuccess>(&response);
    if (admitted == nullptr) {
        return std::unexpected{privilege::Error::denied};
    }
    value.admitted = *admitted;
    if (context_ready && !claim_popup_context(value, *admitted)) {
        return std::unexpected{privilege::Error::denied};
    }
    return privilege::decode_challenge_v2(request->target_challenge_record);
}

[[nodiscard]] auto test_retained_challenge_signs_once() -> bool {
    auto value = fixture();
    const auto challenge = admit_for_signing(value);
    if (!check(challenge.has_value(), "signing fixture admits target challenge")) {
        return false;
    }
    HardwareSigner signer;
    auto unknown = challenge->request_id;
    unknown.value.front() ^= std::byte{1};
    const auto refused = value.controller->sign_approval(unknown, signer);
    const auto signed_approval = value.controller->sign_approval(challenge->request_id, signer);
    const auto replay = value.controller->sign_approval(challenge->request_id, signer);
    const auto expected = privilege::approval_record_v2_for_challenge(*challenge);
    if (!check(signed_approval.has_value() && expected.has_value(),
               "one admitted PIN produces a hardware approval")) {
        return false;
    }
    const auto encoded = privilege::encode_approval_record_v2(*expected);
    const auto seen = privilege::encode_approval_record_v2(signer.seen);
    return check(!refused.has_value() && !replay.has_value() && signer.calls == 1U,
                 "unknown and replayed requests never reach the hardware signer") &&
           check(signer.correct_pin, "only the root signer receives the admitted PIN") &&
           check(encoded.has_value() && seen == encoded && signed_approval->record == *encoded &&
                     signed_approval->signature == bytes("hardware-signature"),
                 "PAP2 and selected key derive from the retained verified challenge");
}

[[nodiscard]] auto test_signing_loss_and_failure_consume_approval() -> bool {
    for (unsigned int scenario{}; scenario < 4U; ++scenario) {
        auto value = fixture();
        const auto challenge = admit_for_signing(value);
        if (!challenge.has_value()) {
            return false;
        }
        HardwareSigner signer;
        signer.lock_after = scenario == 0U ? value.lock : nullptr;
        signer.advance_clock = scenario == 1U ? value.clock : nullptr;
        signer.cancel_controller = scenario == 2U ? value.controller.get() : nullptr;
        signer.fail = scenario == 3U;
        const auto result = value.controller->sign_approval(challenge->request_id, signer);
        const auto replay = value.controller->sign_approval(challenge->request_id, signer);
        if (!check(!result.has_value() && !replay.has_value() && signer.calls == 1U,
                   "lock, expiry, cancellation and helper failure consume the PIN and refuse")) {
            return false;
        }
    }
    return true;
}

[[nodiscard]] auto post_pin_cancellation_stops_signer() -> bool {
    auto value = fixture();
    const auto challenge = admit_for_signing(value);
    if (!challenge.has_value()) {
        return false;
    }
    CancellingHardwareSigner signer{value.listener->reply_state.cancellation_requested};
    const auto result = value.controller->sign_approval(challenge->request_id, signer);
    const bool cancellation_sent = value.listener->reply_state.cancellation_requested.load();
    value.listener->reply_state.cancellation_requested.store(false);
    const auto fresh = admit_for_signing(value, true, std::byte{3});
    HardwareSigner fresh_signer;
    const auto fresh_result = fresh.has_value()
                                  ? value.controller->sign_approval(fresh->request_id, fresh_signer)
                                  : privilege::Result<privilege::SignedSeatHardwareApproval>{
                                        std::unexpected{fresh.error()}};
    return check(cancellation_sent && signer.call_count() == 1U,
                 "the test models a cancel reply after the root consumed the "
                 "PIN") &&
           check(signer.checks_cancelled(),
                 "accepted cancellation remains latched for later signer checks") &&
           check(!result.has_value() && result.error() == privilege::Error::cancelled,
                 "post-PIN cancellation prevents a hardware approval") &&
           check(fresh_result.has_value() && fresh_signer.calls == 1U,
                 "a fresh request after cancellation signs without stale "
                 "cancellation state");
}

[[nodiscard]] auto wrong_bound_post_pin_cancellation_does_not_cancel() -> bool {
    auto value = fixture();
    const auto challenge = admit_for_signing(value);
    if (!challenge.has_value()) {
        return false;
    }
    value.listener->reply_state.cancellation_binding_matches = false;
    CancellingHardwareSigner signer{value.listener->reply_state.cancellation_requested};
    const auto result = value.controller->sign_approval(challenge->request_id, signer);
    return check(result.has_value() && signer.call_count() == 1U && !signer.checks_cancelled(),
                 "a wrong-bound post-PIN cancellation cannot cancel the request");
}

[[nodiscard]] auto signing_waits_for_the_fixed_popup_verifier() -> bool {
    auto value = fixture();
    const auto challenge = admit_for_signing(value, false);
    if (!challenge.has_value() || !value.admitted.has_value()) {
        return false;
    }
    HardwareSigner signer;
    auto signing = std::async(std::launch::async, [&value, &challenge, &signer] {
        return value.controller->sign_approval(challenge->request_id, signer);
    });
    const bool waited =
        signing.wait_for(std::chrono::milliseconds{20}) == std::future_status::timeout;
    const bool claimed = claim_popup_context(value, *value.admitted);
    const auto result = signing.get();
    return check(waited && claimed && result.has_value() && signer.calls == 1U,
                 "signing preserves the root context until the fixed verifier claims it");
}

[[nodiscard]] auto uncertain_lock_names_the_guard_stage() -> bool {
    auto value = fixture();
    const auto challenge = admit_for_signing(value);
    if (!challenge.has_value()) {
        return false;
    }
    value.lock->value = privilege::SeatPopupLockState::uncertain;
    HardwareSigner signer;
    const std::ostringstream captured;
    auto *const previous = std::cerr.rdbuf(captured.rdbuf());
    const auto result = value.controller->sign_approval(challenge->request_id, signer);
    std::cerr.rdbuf(previous);
    const std::string log = captured.str();
    return check(!result.has_value() && result.error() == privilege::Error::cancelled &&
                     signer.calls == 0U,
                 "an uncertain seat lock cancels before the hardware signer") &&
           check(log == "omarchy-privilege seat-hardware stage=20 lock=2 exit=0\n",
                 "the guard names the uncertain lock state and nothing else");
}

} // namespace

int main() {
    return test_exact_begin_admit_cancel_and_replay_refusal() &&
                   test_lock_expiry_and_substitution_refuse() &&
                   test_retained_challenge_signs_once() &&
                   test_signing_loss_and_failure_consume_approval() &&
                   post_pin_cancellation_stops_signer() &&
                   wrong_bound_post_pin_cancellation_does_not_cancel() &&
                   signing_waits_for_the_fixed_popup_verifier() &&
                   uncertain_lock_names_the_guard_stage()
               ? 0
               : 1;
}
