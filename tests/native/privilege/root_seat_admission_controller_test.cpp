#include "root_seat_admission_controller.hpp"

#include "approval_verification.hpp"
#include "broker.hpp"
#include "popup_admission.hpp"
#include "protocol.hpp"
#include "seat_admission_wire.hpp"
#include "seat_hardware_signer.hpp"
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
#include <span>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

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

constexpr std::string_view key_0406{"SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"};
constexpr std::string_view key_0407{"SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"};

// The v2 route allows 0407 only. A key-choice route allows 0406 and 0407, which
// sort in that order, and enrolls a label for each. A touch route lists the same
// two keys with key choice off. touch_class marks 0406 as the touch class; with
// it clear, an unflagged v4 route has only PIN-class credentials.
[[nodiscard]] auto root_policy(const bool key_choice = false, const bool touch_route = false,
                               const bool touch_class = true)
    -> std::shared_ptr<const privilege::RootPolicy> {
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
    std::vector<privilege::DisplayedHardwareKeyEnrollment> displayed{
        {
            .label = bytes("0407"),
            .fingerprint = {.value = bytes(key_0407)},
            .public_key = {},
        },
    };
    if (key_choice || touch_route) {
        route.allowed_keys = {{.value = bytes(key_0406)}, {.value = bytes(key_0407)}};
        route.seat_key_choice = key_choice;
        displayed.insert(displayed.begin(), {
                                                .label = bytes("0406"),
                                                .fingerprint = {.value = bytes(key_0406)},
                                                .public_key = {},
                                                .approval = touch_route && touch_class
                                                                ? privilege::ApprovalFactor::touch
                                                                : privilege::ApprovalFactor::pin,
                                            });
    }
    auto result = privilege::RootPolicy::create({
        .boot_identity = {.value = privilege::Bytes(32U, std::byte{9})},
        .profile = {.value = bytes("profile")},
        .policy_generation = 7U,
        .limits = {.maximum_approval_lifetime = std::chrono::seconds{120}},
        .routes = {route},
        .displayed_keys = displayed,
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

// A v4 request lists both keys and names hint as the hint; a v2 request fixes
// 0407.
[[nodiscard]] auto popup_request(const privilege::RootPolicy &policy,
                                 const std::byte request_id_byte = std::byte{2},
                                 const std::optional<std::string_view> hint = std::nullopt)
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
    if (hint.has_value()) {
        challenge.protocol_version = 4U;
        challenge.purpose = privilege::SignedPurpose::challenge_v4;
        challenge.selected_key = {.value = {}};
        challenge.allowed_keys = {{.value = bytes(key_0406)}, {.value = bytes(key_0407)}};
        challenge.hint_key = {.value = bytes(*hint)};
    }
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
    const auto digest =
        challenge.has_value()
            ? privilege::onward_challenge_digest(*challenge)
            : privilege::Result<privilege::ChallengeDigest>{std::unexpected{challenge.error()}};
    if (!challenge.has_value() || !digest.has_value()) {
        return std::unexpected{privilege::Error::invalid_input};
    }
    return privilege::encode_target_admission_probe_record({
        .request_id = challenge->request_id,
        .route_id = challenge->route_id,
        .seat_nonce = nonce,
        .challenge_digest = *digest,
        .target_boot_identity = challenge->broker_boot_identity,
        .remaining_lifetime = std::chrono::seconds{12},
    });
}

// Observes the controller's claimed PIN buffer after signing returns. A fake
// signer arms it with the PIN view it received; the controller's next clock
// read comes from its after-signing guard check, which runs after the WipePin
// scope closes and while the buffer is still alive.
struct PinProbe final {
    privilege::ByteView pin;
    bool armed{};
    std::optional<bool> zero_after_signing;
};

class Clock final : public privilege::SeatPopupClock {
  public:
    [[nodiscard]] auto now() const noexcept -> std::chrono::nanoseconds override {
        if (probe != nullptr && probe->armed && !probe->zero_after_signing.has_value()) {
            probe->zero_after_signing =
                !probe->pin.empty() && std::ranges::all_of(probe->pin, [](const std::byte value) {
                    return value == std::byte{};
                });
        }
        return value;
    }
    std::chrono::nanoseconds value{std::chrono::seconds{10}};
    PinProbe *probe{};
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
        if (std::ranges::equal(label, bytes("0406"))) {
            return privilege::HardwareKeyFingerprint{.value = bytes(key_0406)};
        }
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

[[nodiscard]] auto fixture(const std::size_t capacity = 2U, const bool key_choice = false,
                           const bool touch_route = false, const bool touch_class = true)
    -> Fixture {
    Fixture result;
    result.policy = root_policy(key_choice, touch_route, touch_class);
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
    stale.clock->value += std::chrono::seconds{5};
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
                 "TAP at the five-second deadline is refused") &&
           check(value.listener->calls == 0U && stale.listener->calls == 0U,
                 "refusal paths do not open popup reply endpoints");
}

[[nodiscard]] auto test_five_second_begin_window() -> bool {
    for (const auto delay : {
             std::chrono::milliseconds{2300},
             std::chrono::milliseconds{4999},
             std::chrono::milliseconds{5000},
             std::chrono::milliseconds{5001},
         }) {
        auto value = fixture();
        const auto request = popup_request(*value.policy);
        if (!check(request.has_value(), "window test request encodes")) {
            return false;
        }
        const auto started = begin(value, *request);
        if (!started.has_value()) {
            static_cast<void>(check(false, "window test begin succeeds"));
            return false;
        }
        const auto proof = proof_for(*request, started->nonce);
        if (!check(proof.has_value(), "window test proof encodes")) {
            return false;
        }
        value.clock->value += delay;
        value.controller->tick();
        const auto response = value.controller->handle(privilege::SeatAdmissionWireRequest{
            .begin = *request,
            .target_live_proof_record = *proof,
            .target_live_proof_signature = bytes("probe-signature"),
        });
        const bool within_window = delay < std::chrono::seconds{5};
        if (!check((std::get_if<privilege::SeatAdmissionWireSuccess>(&response) != nullptr) ==
                       within_window,
                   "admission succeeds before five seconds and refuses at or after it") ||
            !check(value.listener->calls == (within_window ? 1U : 0U),
                   "only timely admissions open a popup reply endpoint")) {
            return false;
        }
    }
    return true;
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
    // Runs the production try loop with scripted helper outcomes, so every v4
    // exit path goes through the same loop RootSeatHardwareSigner uses. A try
    // beyond the script signs.
    [[nodiscard]] auto sign_listed(const privilege::ChallengeV2 &challenge, privilege::ByteView pin,
                                   const privilege::SeatHardwareApprovalGuard &guard,
                                   const std::chrono::nanoseconds time_left,
                                   const privilege::ApprovalVerification verification,
                                   bool *const touch_missed,
                                   const std::span<const privilege::HardwareKeyFingerprint> only)
        -> privilege::Result<privilege::SignedSeatKeyApproval> override {
        static_cast<void>(verification);
        ++listed_calls;
        received_time_left = time_left;
        auto result = missing_binding
                          ? privilege::Result<privilege::SignedSeatKeyApproval>{std::unexpected{
                                privilege::Error::denied}}
                          : run_listed(challenge, pin, guard, time_left, only, touch_missed);
        if (result.has_value()) {
            result->key_label =
                std::ranges::equal(result->record.selected_key.value, bytes(key_0406))
                    ? bytes("0406")
                    : bytes("0407");
            if (forge_key) {
                result->record.selected_key = {.value = bytes("SHA256:forged")};
            }
        }
        if (probe != nullptr) {
            probe->pin = pin;
            probe->armed = true;
        }
        return result;
    }
    unsigned int calls{};
    unsigned int listed_calls{};
    bool correct_pin{};
    bool fail{};
    bool missing_binding{};
    bool forge_key{};
    std::size_t devices{1U};
    // The census check that first reports a change, counted from 1; 0 never
    // changes.
    unsigned int change_at_census{};
    std::vector<privilege::SeatHelperOutcome> outcomes;
    std::atomic_bool *cancel_after_first_try{};
    Lock *lock_after{};
    Clock *advance_clock{};
    privilege::RootSeatAdmissionController *cancel_controller{};
    PinProbe *probe{};
    privilege::ApprovalRecordV2 seen;
    std::vector<privilege::Bytes> tried_keys;
    std::vector<privilege::Bytes> pins_seen;
    std::chrono::nanoseconds received_time_left{};

  private:
    [[nodiscard]] auto run_listed(const privilege::ChallengeV2 &challenge,
                                  const privilege::ByteView pin,
                                  const privilege::SeatHardwareApprovalGuard &guard,
                                  const std::chrono::nanoseconds time_left,
                                  const std::span<const privilege::HardwareKeyFingerprint> only,
                                  bool *const touch_missed)
        -> privilege::Result<privilege::SignedSeatKeyApproval> {
        unsigned int census_checks{};
        return privilege::detail::sign_trying_keys(
            challenge, devices,
            [this, pin](const privilege::ApprovalRecordV2 &record, std::chrono::milliseconds) {
                const std::size_t index = tried_keys.size();
                tried_keys.push_back(record.selected_key.value);
                pins_seen.emplace_back(pin.begin(), pin.end());
                if (cancel_after_first_try != nullptr) {
                    cancel_after_first_try->store(true);
                }
                return index < outcomes.size() ? outcomes[index]
                                               : privilege::SeatHelperOutcome{
                                                     .signature = bytes("hardware-signature"),
                                                     .diagnostic = std::nullopt,
                                                 };
            },
            [this, &census_checks] -> privilege::Result<void> {
                ++census_checks;
                return change_at_census != 0U && census_checks >= change_at_census
                           ? privilege::Result<void>{std::unexpected{privilege::Error::denied}}
                           : privilege::Result<void>{};
            },
            guard, [time_left] { return time_left; }, only, touch_missed);
    }
};

[[nodiscard]] auto helper_refusal(const std::optional<privilege::SeatHelperDiagnostic> diagnostic)
    -> privilege::SeatHelperOutcome {
    return {.signature = std::unexpected{privilege::Error::denied}, .diagnostic = diagnostic};
}

[[nodiscard]] auto wrong_handle() -> privilege::SeatHelperOutcome {
    return helper_refusal(privilege::SeatHelperDiagnostic{.stage = 7U, .error = -4});
}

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
                                     const std::byte request_id_byte = std::byte{2},
                                     const std::optional<std::string_view> hint = std::nullopt)
    -> privilege::Result<privilege::ChallengeV2> {
    const auto request = popup_request(*value.policy, request_id_byte, hint);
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
                 "PAP2 and selected key derive from the retained verified "
                 "challenge");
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
                   "lock, expiry, cancellation and helper failure consume the PIN "
                   "and refuse")) {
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
           check(log.contains("omarchy-privilege seat-admission event=approval_started\n") &&
                     log.contains("omarchy-privilege seat-hardware stage=20 lock=2 "
                                  "exit=0\n") &&
                     log.contains("omarchy-privilege seat-admission "
                                  "event=approval_stopped_before_pin error="),
                 "the guard records the lock refusal and its approval phase");
}

[[nodiscard]] auto controller_v4_returns_pap4_naming_the_signing_key() -> bool {
    auto value = fixture(2U, true);
    const auto challenge = admit_for_signing(value, true, std::byte{2}, key_0407);
    if (!check(challenge.has_value(), "a v4 challenge is admitted at the seat")) {
        return false;
    }
    HardwareSigner signer;
    signer.outcomes = {wrong_handle()};
    const std::ostringstream captured;
    auto *const previous = std::cerr.rdbuf(captured.rdbuf());
    const auto result = value.controller->sign_approval(challenge->request_id, signer);
    std::cerr.rdbuf(previous);
    const auto decoded =
        result.has_value()
            ? privilege::decode_approval_record_v2(result->record)
            : privilege::Result<privilege::ApprovalRecordV2>{std::unexpected{result.error()}};
    const auto expected =
        privilege::approval_record_for_onward_challenge(*challenge, {.value = bytes(key_0406)});
    const auto expected_record = expected.has_value()
                                     ? privilege::encode_approval_record_v2(*expected)
                                     : privilege::Result<privilege::Bytes>{};
    return check(signer.calls == 0U && signer.listed_calls == 1U,
                 "a v4 challenge signs through sign_listed only") &&
           check(signer.tried_keys == std::vector{bytes(key_0407), bytes(key_0406)},
                 "the hint 0407 is tried first, then 0406") &&
           check(signer.received_time_left > std::chrono::nanoseconds{} &&
                     signer.received_time_left <= std::chrono::seconds{30},
                 "the signer receives the approval time left") &&
           check(result.has_value() && decoded.has_value() && decoded->protocol_version == 4U &&
                     decoded->selected_key.value == bytes(key_0406) &&
                     std::ranges::equal(std::span{result->record}.first(4U), bytes("PAP\x04")) &&
                     expected_record.has_value() && result->record == *expected_record &&
                     result->signature == bytes("hardware-signature"),
                 "the controller returns PAP4 naming the key that signed") &&
           check(
               captured.str().contains("omarchy-privilege seat-hardware stage=21 used=0406 tries=2 "
                                       "exit=0\n"),
               "stage 21 names the label that signed and the number of tries");
}

[[nodiscard]] auto controller_refuses_v4_record_outside_the_list() -> bool {
    auto value = fixture(2U, true);
    const auto challenge = admit_for_signing(value, true, std::byte{2}, key_0407);
    if (!challenge.has_value()) {
        return false;
    }
    HardwareSigner signer;
    signer.forge_key = true;
    const auto result = value.controller->sign_approval(challenge->request_id, signer);
    return check(signer.listed_calls == 1U && !result.has_value() &&
                     result.error() == privilege::Error::denied,
                 "a signed record naming a key outside the list is refused");
}

[[nodiscard]] auto controller_v2_path_unchanged() -> bool {
    auto value = fixture();
    const auto challenge = admit_for_signing(value);
    if (!challenge.has_value()) {
        return false;
    }
    HardwareSigner signer;
    const std::ostringstream captured;
    auto *const previous = std::cerr.rdbuf(captured.rdbuf());
    const auto result = value.controller->sign_approval(challenge->request_id, signer);
    std::cerr.rdbuf(previous);
    const auto expected = privilege::approval_record_v2_for_challenge(*challenge);
    const auto encoded = expected.has_value() ? privilege::encode_approval_record_v2(*expected)
                                              : privilege::Result<privilege::Bytes>{};
    return check(signer.calls == 1U && signer.listed_calls == 0U,
                 "a v2 challenge signs through sign() only") &&
           check(result.has_value() && encoded.has_value() && result->record == *encoded &&
                     std::ranges::equal(std::span{result->record}.first(4U), bytes("PAP\x02")),
                 "the v2 record is the fixed PAP2 record") &&
           check(!captured.str().contains("stage=21"), "a v2 approval logs no selected-key line");
}

[[nodiscard]] auto cancellation_logs_origin_without_sensitive_data() -> bool {
    auto value = fixture();
    const auto challenge = admit_for_signing(value);
    if (!challenge.has_value()) {
        return false;
    }
    HardwareSigner signer;
    signer.cancel_controller = value.controller.get();
    const std::ostringstream captured;
    auto *const previous = std::cerr.rdbuf(captured.rdbuf());
    const auto result = value.controller->sign_approval(challenge->request_id, signer);
    std::cerr.rdbuf(previous);
    const std::string log = captured.str();
    return check(!result.has_value() && result.error() == privilege::Error::cancelled,
                 "an explicit cancellation stops the approval") &&
           check(log.contains("omarchy-privilege seat-admission event=cancel_received\n") &&
                     log.contains("event=pending_retired reason=explicit_cancel "
                                  "elapsed_ms=") &&
                     log.contains("event=approval_stopped_after_signing error="),
                 "cancellation logs its source and the interrupted signing "
                 "phase") &&
           check(!log.contains("123456") && !log.contains("hardware-signature") &&
                     !log.contains("PAP"),
                 "cancellation diagnostics contain no PIN, signature or approval "
                 "record");
}

[[nodiscard]] auto pin_reused_across_tries_and_wiped_once() -> bool {
    auto value = fixture(2U, true);
    const auto challenge = admit_for_signing(value, true, std::byte{2}, key_0407);
    if (!challenge.has_value()) {
        return false;
    }
    PinProbe probe;
    value.clock->probe = &probe;
    HardwareSigner signer;
    signer.outcomes = {wrong_handle()};
    signer.probe = &probe;
    const auto result = value.controller->sign_approval(challenge->request_id, signer);
    value.clock->probe = nullptr;
    return check(result.has_value() && signer.pins_seen.size() == 2U &&
                     signer.pins_seen[0] == bytes("123456") &&
                     signer.pins_seen[1] == bytes("123456"),
                 "both handle tries see the same claimed PIN, unwiped between "
                 "them") &&
           check(probe.zero_after_signing == true,
                 "the controller's PIN buffer is all zero once signing returns");
}

enum class ExitPath : std::uint8_t {
    signature,
    wrong_pin,
    missing_diagnostic,
    cancel,
    device_change,
    expiry,
    missing_binding,
};

[[nodiscard]] auto pin_wiped_on_exit_path(const ExitPath path) -> bool {
    auto value = fixture(2U, true);
    const auto challenge = admit_for_signing(value, true, std::byte{2}, key_0407);
    if (!challenge.has_value()) {
        return false;
    }
    PinProbe probe;
    value.clock->probe = &probe;
    HardwareSigner signer;
    signer.probe = &probe;
    switch (path) {
    case ExitPath::signature:
        break;
    case ExitPath::wrong_pin:
        signer.outcomes = {
            helper_refusal(privilege::SeatHelperDiagnostic{.stage = 7U, .error = -43}),
        };
        break;
    case ExitPath::missing_diagnostic:
        signer.outcomes = {helper_refusal(std::nullopt)};
        break;
    case ExitPath::cancel:
        signer.outcomes = {wrong_handle()};
        signer.cancel_after_first_try = &value.listener->reply_state.cancellation_requested;
        break;
    case ExitPath::device_change:
        signer.outcomes = {wrong_handle()};
        signer.change_at_census = 2U;
        break;
    case ExitPath::expiry:
        // The admission deadline is 12 s after the clock; 3 s later under 10 s
        // remain.
        value.clock->value += std::chrono::seconds{3};
        break;
    case ExitPath::missing_binding:
        signer.missing_binding = true;
        break;
    }
    const std::ostringstream captured;
    auto *const previous = std::cerr.rdbuf(captured.rdbuf());
    const auto result = value.controller->sign_approval(challenge->request_id, signer);
    std::cerr.rdbuf(previous);
    value.clock->probe = nullptr;
    const bool signed_expected = path == ExitPath::signature;
    // Expiry and a missing binding end before any helper run; every other path
    // runs one.
    const std::size_t expected_tries =
        path == ExitPath::expiry || path == ExitPath::missing_binding ? 0U : 1U;
    const bool expiry_reached =
        path != ExitPath::expiry || signer.received_time_left < std::chrono::seconds{10};
    return check(signer.listed_calls == 1U && result.has_value() == signed_expected &&
                     signer.tried_keys.size() == expected_tries && expiry_reached,
                 "each exit path ends signing as scripted") &&
           check(probe.zero_after_signing == true,
                 "the controller's PIN buffer is all zero on this exit path");
}

[[nodiscard]] auto pin_wiped_on_every_exit_path() -> bool {
    for (const ExitPath path : {
             ExitPath::signature,
             ExitPath::wrong_pin,
             ExitPath::missing_diagnostic,
             ExitPath::cancel,
             ExitPath::device_change,
             ExitPath::expiry,
             ExitPath::missing_binding,
         }) {
        if (!pin_wiped_on_exit_path(path)) {
            std::cerr << "exit path " << static_cast<unsigned int>(path) << '\n';
            return false;
        }
    }
    return true;
}

[[nodiscard]] auto touch_challenge_signs_before_any_pin_claim() -> bool {
    auto value = fixture(2U, false, true);
    const auto challenge = admit_for_signing(value, true, std::byte{2}, key_0406);
    if (!check(challenge.has_value(), "a touch challenge is admitted while key choice is off")) {
        return false;
    }
    const auto cards = value.listener->calls;
    HardwareSigner signer;
    const auto result = value.controller->sign_approval(challenge->request_id, signer);
    const bool touch_signed = result.has_value() &&
                              signer.tried_keys == std::vector<privilege::Bytes>{bytes(key_0406)} &&
                              signer.pins_seen.size() == 1U && signer.pins_seen[0].empty();
    return check(touch_signed, "a touch challenge signs before any PIN claim") &&
           check(value.listener->calls == cards, "a touch approval does not open a second card");
}

// A missed touch and a missing touch credential share stage 7, error -4. The same open card
// then takes one PIN and signs the PIN-class key. It does not open another card.
[[nodiscard]] auto touch_miss_falls_back_to_one_pin_claim() -> bool {
    auto value = fixture(2U, false, true);
    const auto challenge = admit_for_signing(value, true, std::byte{4}, key_0406);
    if (!check(challenge.has_value(), "a touch challenge for the PIN fallback is admitted")) {
        return false;
    }
    const auto cards = value.listener->calls;
    HardwareSigner signer;
    signer.outcomes = {wrong_handle()};
    const auto result = value.controller->sign_approval(challenge->request_id, signer);
    const bool fell_back = result.has_value() &&
                           signer.tried_keys == std::vector{bytes(key_0406), bytes(key_0407)} &&
                           signer.pins_seen.size() == 2U && signer.pins_seen[0].empty() &&
                           signer.pins_seen[1] == bytes("123456");
    return check(fell_back, "a missed touch claims one PIN and signs the PIN class") &&
           check(value.listener->calls == cards, "the PIN fallback does not open a second card");
}

// Any other helper failure stays a refusal. It must not ask for the PIN.
[[nodiscard]] auto other_touch_failure_does_not_claim_a_pin() -> bool {
    auto value = fixture(2U, false, true);
    const auto challenge = admit_for_signing(value, true, std::byte{5}, key_0406);
    if (!check(challenge.has_value(), "a touch challenge for a hard failure is admitted")) {
        return false;
    }
    const auto cards = value.listener->calls;
    HardwareSigner signer;
    signer.outcomes = {helper_refusal(privilege::SeatHelperDiagnostic{.stage = 7U, .error = -43})};
    const auto result = value.controller->sign_approval(challenge->request_id, signer);
    const bool refused = !result.has_value() && result.error() == privilege::Error::denied &&
                         signer.tried_keys == std::vector<privilege::Bytes>{bytes(key_0406)} &&
                         signer.pins_seen.size() == 1U && signer.pins_seen[0].empty();
    return check(refused, "a touch failure other than stage 7 error -4 does not claim a PIN") &&
           check(value.listener->calls == cards, "a refused touch try does not open a second card");
}

// An unflagged v4 challenge whose enrolled keys are all PIN class claims one PIN and never
// spends a touch try.
[[nodiscard]] auto pin_only_route_claims_one_pin() -> bool {
    auto value = fixture(2U, false, true, false);
    const auto challenge = admit_for_signing(value, true, std::byte{6}, key_0406);
    if (!check(challenge.has_value(), "a PIN-only v4 challenge is admitted with key choice off")) {
        return false;
    }
    const auto cards = value.listener->calls;
    HardwareSigner signer;
    const auto result = value.controller->sign_approval(challenge->request_id, signer);
    const bool claimed_once = result.has_value() && signer.listed_calls == 1U &&
                              signer.pins_seen == std::vector<privilege::Bytes>{bytes("123456")} &&
                              signer.tried_keys == std::vector<privilege::Bytes>{bytes(key_0406)};
    return check(claimed_once, "a PIN-only touch route claims one PIN and signs the PIN class") &&
           check(value.listener->calls == cards, "a PIN-only approval does not open a second card");
}

[[nodiscard]] auto touch_approval_order() -> bool {
    const bool signed_first = touch_challenge_signs_before_any_pin_claim();
    const bool fell_back = touch_miss_falls_back_to_one_pin_claim();
    const bool stayed = other_touch_failure_does_not_claim_a_pin();
    const bool pin_only = pin_only_route_claims_one_pin();
    return signed_first && fell_back && stayed && pin_only;
}

} // namespace

int main() {
    return test_exact_begin_admit_cancel_and_replay_refusal() &&
                   test_lock_expiry_and_substitution_refuse() && test_five_second_begin_window() &&
                   test_retained_challenge_signs_once() &&
                   test_signing_loss_and_failure_consume_approval() &&
                   post_pin_cancellation_stops_signer() &&
                   wrong_bound_post_pin_cancellation_does_not_cancel() &&
                   signing_waits_for_the_fixed_popup_verifier() &&
                   uncertain_lock_names_the_guard_stage() &&
                   controller_v4_returns_pap4_naming_the_signing_key() &&
                   controller_refuses_v4_record_outside_the_list() &&
                   controller_v2_path_unchanged() && pin_reused_across_tries_and_wiped_once() &&
                   pin_wiped_on_every_exit_path() &&
                   cancellation_logs_origin_without_sensitive_data() && touch_approval_order()
               ? 0
               : 1;
}
