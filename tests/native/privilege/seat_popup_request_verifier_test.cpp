#include "seat_popup_request_verifier.hpp"

#include "broker.hpp"
#include "protocol.hpp"
#include "seat_popup_service.hpp"
#include "target_exchange_wire.hpp"
#include "types.hpp"

#include <array>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <iostream>
#include <memory>
#include <mutex>
#include <optional>
#include <string_view>
#include <thread>
#include <utility>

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
[[nodiscard]] auto id(const std::byte value) -> std::array<std::byte, Size> {
    std::array<std::byte, Size> result{};
    result.fill(value);
    return result;
}

[[nodiscard]] auto broker(const std::uint8_t first) -> privilege::MachineIdentity {
    privilege::MachineIdentity result;
    constexpr std::array<unsigned char, 19U> header{
        0U, 0U, 0U, 11U, 's', 's', 'h', '-', 'e', 'd', '2', '5', '5', '1', '9', 0U, 0U, 0U, 32U,
    };
    for (const unsigned char byte : header) {
        result.pinned_key.push_back(static_cast<std::byte>(byte));
    }
    for (std::uint8_t offset{}; offset < 32U; ++offset) {
        result.pinned_key.push_back(static_cast<std::byte>(first + offset));
    }
    return result;
}

[[nodiscard]] auto policy(const privilege::PolicyGeneration local_generation = 7U,
                          const privilege::PolicyGeneration route_generation = 7U)
    -> std::shared_ptr<const privilege::RootPolicy> {
    privilege::RouteEnrollment route{
        .route =
            {
                .id = {.value = id<16U>(std::byte{1})},
                .profile = {.value = bytes("profile")},
                .requester = {.pinned_key = bytes("Main")},
                .target = {.pinned_key = bytes("Basement")},
                .seat = {.pinned_key = bytes("Laptop")},
                .selected_key =
                    {
                        .value = bytes("SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
                    },
                .policy_generation = route_generation,
                .remaining_lifetime = std::chrono::seconds{60},
            },
        .requester_broker = broker(1U),
        .target_broker = broker(40U),
        .seat_broker = broker(80U),
        .allowed_keys =
            {
                {.value = bytes("SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")},
                {.value = bytes("SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB")},
            },
        .caller_uids = {1000U},
        .administrator_uids = {1000U},
    };
    auto
        created =
            privilege::RootPolicy::create(
                {
                    .boot_identity = {.value = privilege::Bytes(32U, std::byte{9})},
                    .profile = {.value = bytes("profile")},
                    .policy_generation = local_generation,
                    .limits = {.maximum_approval_lifetime = std::chrono::seconds{120}},
                    .routes = {route},
                    .displayed_keys =
                        {
                            {
                                .label = bytes("0406"),
                                .fingerprint =
                                    {
                                        .value = bytes(
                                            "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
                                    },
                                .public_key = {},
                            },
                            {
                                .label = bytes("0407"),
                                .fingerprint =
                                    {
                                        .value =
                                            bytes("SHA256:"
                                                  "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"),
                                    },
                                .public_key = {},
                            },
                        },
                });
    if (!created.has_value()) {
        return {};
    }
    return std::make_shared<const privilege::RootPolicy>(std::move(*created));
}

[[nodiscard]] auto invocation() -> privilege::Invocation {
    return {
        .argv = {bytes("/usr/bin/id"), bytes("--user")},
        .executable = {.path = bytes("/usr/bin/id"), .file_identity = bytes("inode")},
        .working_directory = bytes("/"),
        .environment_policy = {.digest = bytes("environment")},
        .output_recipient = {.machine = {.pinned_key = bytes("Main")}, .uid = 1000U},
    };
}

[[nodiscard]] auto target_route_id() -> privilege::RouteId {
    return {.value = id<16U>(std::byte{1})};
}

[[nodiscard]] auto target_boot_identity() -> privilege::BootIdentity {
    return {.value = privilege::Bytes(32U, std::byte{4})};
}

[[nodiscard]] auto challenge(const privilege::RootPolicy &root,
                             const privilege::PolicyGeneration target_generation)
    -> privilege::ChallengeV2 {
    const auto *const route = root.find_route({.value = id<16U>(std::byte{1})});
    return {
        .protocol_version = 2U,
        .purpose = privilege::SignedPurpose::challenge_v2,
        .request_id = {.value = id<16U>(std::byte{2})},
        .target_nonce = {.value = id<32U>(std::byte{3})},
        .broker_boot_identity = {.value = privilege::Bytes(32U, std::byte{4})},
        .policy_generation = target_generation,
        .route_id = route->route.id,
        .approval_deadline = std::chrono::seconds{30},
        .requester = route->route.requester,
        .target = route->route.target,
        .seat = route->route.seat,
        .attested_original_caller = {.uid = 1000U, .pid = 44, .start_identity = 55U},
        .execution_uid = 0U,
        .selected_key = {.value = bytes("SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB")},
        .allowed_keys = {},
        .hint_key = {.value = {}},
        .administrator_policy = {.digest = bytes("1000")},
        .origin_proof_binding = {.value = privilege::Bytes(32U, std::byte{5})},
        .invocation = invocation(),
    };
}

class FixtureSignatureVerifier final : public privilege::PopupSignedRecordVerifier {
  public:
    [[nodiscard]] auto verify_target_challenge(const privilege::MachineIdentity &identity,
                                               const privilege::ByteView record,
                                               const privilege::ByteView signature) const
        -> privilege::Result<void> override {
        ++target_calls;
        target_identity = identity;
        target_record.assign(record.begin(), record.end());
        target_signature.assign(signature.begin(), signature.end());
        return target_result;
    }
    [[nodiscard]] auto verify_origin_proof(const privilege::MachineIdentity &identity,
                                           const privilege::ByteView record,
                                           const privilege::ByteView signature) const
        -> privilege::Result<void> override {
        ++origin_calls;
        origin_identity = identity;
        origin_record.assign(record.begin(), record.end());
        origin_signature.assign(signature.begin(), signature.end());
        return origin_result;
    }
    [[nodiscard]] auto verify_target_admission_probe(const privilege::MachineIdentity &identity,
                                                     const privilege::ByteView record,
                                                     const privilege::ByteView signature) const
        -> privilege::Result<void> override {
        ++probe_calls;
        probe_identity = identity;
        probe_record.assign(record.begin(), record.end());
        probe_signature.assign(signature.begin(), signature.end());
        return probe_result;
    }
    mutable unsigned int target_calls{};
    mutable unsigned int origin_calls{};
    mutable unsigned int probe_calls{};
    mutable privilege::MachineIdentity target_identity{};
    mutable privilege::MachineIdentity origin_identity{};
    mutable privilege::Bytes target_record;
    mutable privilege::Bytes target_signature;
    mutable privilege::Bytes origin_record;
    mutable privilege::Bytes origin_signature;
    mutable privilege::MachineIdentity probe_identity{};
    mutable privilege::Bytes probe_record;
    mutable privilege::Bytes probe_signature;
    privilege::Result<void> target_result;
    privilege::Result<void> origin_result;
    privilege::Result<void> probe_result;
};

class FixtureAccounts final : public privilege::PopupAccountResolver {
  public:
    [[nodiscard]] auto name_for(const privilege::UserId uid) const
        -> privilege::Result<privilege::Bytes> override {
        return uid == 1000U ? privilege::Result<privilege::Bytes>{bytes("ntw")}
                            : privilege::Result<privilege::Bytes>{bytes("root")};
    }
};

class FixtureClock final : public privilege::SeatPopupClock {
  public:
    [[nodiscard]] auto now() const noexcept -> std::chrono::nanoseconds override { return value; }

    std::chrono::nanoseconds value{std::chrono::seconds{10}};
};

class BlockingProbeVerifier final : public privilege::PopupSignedRecordVerifier {
  public:
    [[nodiscard]] auto verify_target_challenge(const privilege::MachineIdentity &,
                                               const privilege::ByteView,
                                               const privilege::ByteView) const
        -> privilege::Result<void> override {
        return {};
    }
    [[nodiscard]] auto verify_origin_proof(const privilege::MachineIdentity &,
                                           const privilege::ByteView,
                                           const privilege::ByteView) const
        -> privilege::Result<void> override {
        return {};
    }
    [[nodiscard]] auto verify_target_admission_probe(const privilege::MachineIdentity &,
                                                     const privilege::ByteView,
                                                     const privilege::ByteView) const
        -> privilege::Result<void> override {
        std::unique_lock lock{mutex_};
        entered_ = true;
        wake_.notify_all();
        wake_.wait(lock, [this] { return released_; });
        return {};
    }

    [[nodiscard]] auto wait_until_entered() const -> bool {
        std::unique_lock lock{mutex_};
        return wake_.wait_for(lock, std::chrono::seconds{1}, [this] { return entered_; });
    }

    void release() const {
        {
            const std::scoped_lock lock{mutex_};
            released_ = true;
        }
        wake_.notify_all();
    }

  private:
    mutable std::mutex mutex_;
    mutable std::condition_variable wake_;
    mutable bool entered_{};
    mutable bool released_{};
};

void admit_on_thread(
    privilege::AuthenticatedTargetExchange *const exchange, const privilege::Bytes *const proof,
    const privilege::Bytes *const signature,
    std::optional<privilege::Result<privilege::SeatPopupTrustedTargetSession>> *const result) {
    result->emplace(exchange->admit(*proof, *signature));
}

[[nodiscard]] auto request(const privilege::RootPolicy &root,
                           const privilege::PolicyGeneration target_generation = 7U)
    -> privilege::Result<privilege::SeatPopupAdmissionRequest> {
    auto signed_challenge = challenge(root, target_generation);
    const auto digest = privilege::invocation_digest(signed_challenge.invocation);
    if (!digest.has_value()) {
        return std::unexpected{digest.error()};
    }
    privilege::OriginAttestation origin{
        .route_id = signed_challenge.route_id,
        .request_id = signed_challenge.request_id,
        .target_nonce = signed_challenge.target_nonce,
        .requester_caller = signed_challenge.attested_original_caller,
        .invocation_digest = *digest,
        .requester_broker = root.find_route(signed_challenge.route_id)->requester_broker,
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
    signed_challenge.origin_proof_binding = *binding;
    const auto encoded_challenge = privilege::encode_challenge_v2(signed_challenge);
    if (!encoded_challenge.has_value()) {
        return std::unexpected{encoded_challenge.error()};
    }
    privilege::SeatPopupAdmissionRequest result{
        .route_id = signed_challenge.route_id,
        .target_challenge_record = *encoded_challenge,
        .target_challenge_signature = bytes("target-signature"),
        .origin_proof_record = *origin_record,
        .origin_proof_signature = origin.signature,
    };
    return result;
}

auto test_verified_records_derive_the_popup_card() -> bool {
    const auto root = policy();
    if (!check(root != nullptr, "fixture policy constructs")) {
        return false;
    }
    auto signatures = std::make_unique<FixtureSignatureVerifier>();
    const FixtureSignatureVerifier *const seen = signatures.get();
    FixtureClock clock;
    const auto verifier = privilege::RootSeatPopupRequestVerifier::create_for_testing(
        root, target_route_id(), target_boot_identity(), clock, std::move(signatures),
        std::make_unique<FixtureAccounts>());
    auto value = request(*root);
    if (!check(value.has_value(), "fixture request encodes") ||
        !check(verifier.has_value(), "fixture verifier constructs")) {
        return false;
    }
    const auto verified = (*verifier)->verify(*value);
    return check(verified.has_value(), "verified request is accepted") &&
           check(seen->target_calls == 1U && seen->origin_calls == 1U,
                 "both exact records verify") &&
           check(seen->target_record == value->target_challenge_record &&
                     seen->target_signature == value->target_challenge_signature &&
                     seen->origin_record == value->origin_proof_record &&
                     seen->origin_signature == value->origin_proof_signature,
                 "helpers receive the exact signed bytes") &&
           check(seen->target_identity.pinned_key ==
                     root->find_route(value->route_id)->target_broker.pinned_key,
                 "target verifier uses enrolled target broker") &&
           check(seen->origin_identity.pinned_key ==
                     root->find_route(value->route_id)->requester_broker.pinned_key,
                 "origin verifier uses enrolled requester broker") &&
           check(verified->card.requester_label == bytes("Main") &&
                     verified->card.target_label == bytes("Basement") &&
                     verified->card.seat_label == bytes("Laptop"),
                 "card labels come from root route") &&
           check(verified->card.requesting_account == bytes("ntw") &&
                     verified->card.execution_account == bytes("root"),
                 "card accounts come from signed uids") &&
           check(verified->card.selected_key_label == bytes("0407") &&
                     verified->card.key_fingerprint.value ==
                         bytes("SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"),
                 "key label comes from root enrollment") &&
           check(verified->target_challenge_digest.value.size() == 32U &&
                     verified->issuer_broker.pinned_key ==
                         root->find_route(value->route_id)->seat_broker.pinned_key &&
                     verified->approval_seat.pinned_key ==
                         root->find_route(value->route_id)->seat_broker.pinned_key,
                 "admission identities are root-owned");
}

auto test_origin_binding_mismatch_refuses_before_signature_helpers() -> bool {
    const auto root = policy();
    auto signatures = std::make_unique<FixtureSignatureVerifier>();
    const FixtureSignatureVerifier *const seen = signatures.get();
    FixtureClock clock;
    const auto verifier = privilege::RootSeatPopupRequestVerifier::create_for_testing(
        root, target_route_id(), target_boot_identity(), clock, std::move(signatures),
        std::make_unique<FixtureAccounts>());
    auto value = request(*root);
    if (!value.has_value() || !verifier.has_value()) {
        return false;
    }
    value->origin_proof_signature = bytes("substituted");
    const auto result = (*verifier)->verify(*value);
    return check(!result.has_value(), "origin signature substitution is refused") &&
           check(seen->target_calls == 0U && seen->origin_calls == 0U,
                 "bad binding reaches no helper");
}

auto test_target_boot_and_output_recipient_must_match_trusted_session_and_route() -> bool {
    const auto root = policy();
    auto signatures = std::make_unique<FixtureSignatureVerifier>();
    const FixtureSignatureVerifier *const seen = signatures.get();
    FixtureClock clock;
    const auto verifier = privilege::RootSeatPopupRequestVerifier::create_for_testing(
        root, target_route_id(), target_boot_identity(), clock, std::move(signatures),
        std::make_unique<FixtureAccounts>());
    auto value = request(*root);
    if (!value.has_value() || !verifier.has_value()) {
        return false;
    }
    const auto decoded = privilege::decode_challenge_v2(value->target_challenge_record);
    if (!decoded.has_value()) {
        return false;
    }
    auto wrong_boot = *decoded;
    wrong_boot.broker_boot_identity.value.front() = std::byte{9};
    const auto boot_record = privilege::encode_challenge_v2(wrong_boot);
    if (!boot_record.has_value()) {
        return false;
    }
    value->target_challenge_record = *boot_record;
    const auto boot = (*verifier)->verify(*value);
    value = request(*root);
    if (!value.has_value()) {
        return false;
    }
    const auto decoded_output = privilege::decode_challenge_v2(value->target_challenge_record);
    if (!decoded_output.has_value()) {
        return false;
    }
    auto wrong_output = *decoded_output;
    wrong_output.invocation.output_recipient.uid = 2000U;
    const auto output_record = privilege::encode_challenge_v2(wrong_output);
    if (!output_record.has_value()) {
        return false;
    }
    value->target_challenge_record = *output_record;
    const auto output = (*verifier)->verify(*value);
    return check(!boot.has_value(), "target boot substitution is refused") &&
           check(!output.has_value(), "output recipient substitution is refused") &&
           check(seen->target_calls == 0U && seen->origin_calls == 0U,
                 "untrusted bindings reach no signature helper");
}

[[nodiscard]] auto retained_begin(const privilege::RootPolicy &root, const privilege::Nonce nonce,
                                  const privilege::PolicyGeneration target_generation = 7U)
    -> privilege::Result<privilege::RootRetainedPopupBegin> {
    const auto value = request(root, target_generation);
    if (!value.has_value()) {
        return std::unexpected{value.error()};
    }
    return privilege::RootRetainedPopupBegin{
        .route_id = value->route_id,
        .target_challenge_record = value->target_challenge_record,
        .target_challenge_signature = value->target_challenge_signature,
        .origin_proof_record = value->origin_proof_record,
        .origin_proof_signature = value->origin_proof_signature,
        .seat_nonce = nonce,
        .receipt_at = std::chrono::seconds{10},
    };
}

[[nodiscard]] auto signed_probe(const privilege::RootPolicy &root, const privilege::Nonce nonce,
                                const std::chrono::nanoseconds remaining,
                                const privilege::PolicyGeneration target_generation = 7U)
    -> privilege::Result<privilege::Bytes> {
    const auto value = request(root, target_generation);
    if (!value.has_value()) {
        return std::unexpected{value.error()};
    }
    const auto decoded = privilege::decode_challenge_v2(value->target_challenge_record);
    const auto approval =
        decoded.has_value()
            ? privilege::approval_record_v2_for_challenge(*decoded)
            : privilege::Result<privilege::ApprovalRecordV2>{std::unexpected{decoded.error()}};
    if (!decoded.has_value() || !approval.has_value()) {
        return std::unexpected{privilege::Error::invalid_input};
    }
    return privilege::encode_target_admission_probe_record({
        .request_id = decoded->request_id,
        .route_id = decoded->route_id,
        .seat_nonce = nonce,
        .challenge_digest = approval->challenge_digest,
        .target_boot_identity = decoded->broker_boot_identity,
        .remaining_lifetime = remaining,
    });
}

auto test_target_generation_is_independent_but_signed() -> bool {
    constexpr privilege::PolicyGeneration target_generation{1U};
    const auto root = policy();
    if (!check(root != nullptr, "fixture policy constructs")) {
        return false;
    }
    auto signatures = std::make_unique<FixtureSignatureVerifier>();
    const FixtureSignatureVerifier *const seen = signatures.get();
    FixtureClock clock;
    const auto verifier = privilege::RootSeatPopupRequestVerifier::create_for_testing(
        root, target_route_id(), target_boot_identity(), clock, std::move(signatures),
        std::make_unique<FixtureAccounts>());
    const auto target_request = request(*root, target_generation);
    const auto zero_generation_request = request(*root, 0U);
    if (!check(verifier.has_value() && target_request.has_value() &&
                   zero_generation_request.has_value(),
               "independent-generation fixture encodes")) {
        return false;
    }
    const auto accepted = (*verifier)->verify(*target_request);
    const auto zero_generation = (*verifier)->verify(*zero_generation_request);

    const auto decoded = privilege::decode_challenge_v2(target_request->target_challenge_record);
    if (!check(decoded.has_value(), "target challenge decodes")) {
        return false;
    }
    auto changed_generation = *decoded;
    ++changed_generation.policy_generation;
    const auto changed_record = privilege::encode_challenge_v2(changed_generation);
    if (!check(changed_record.has_value(), "changed target generation encodes")) {
        return false;
    }
    auto signature_rejecting = std::make_unique<FixtureSignatureVerifier>();
    const FixtureSignatureVerifier *const rejecting_seen = signature_rejecting.get();
    signature_rejecting->target_result = std::unexpected{privilege::Error::denied};
    const auto signature_verifier = privilege::RootSeatPopupRequestVerifier::create_for_testing(
        root, target_route_id(), target_boot_identity(), clock, std::move(signature_rejecting),
        std::make_unique<FixtureAccounts>());
    auto tampered_request = *target_request;
    tampered_request.target_challenge_record = *changed_record;
    const auto tampered = signature_verifier.has_value()
                              ? (*signature_verifier)->verify(tampered_request)
                              : privilege::Result<privilege::VerifiedSeatPopupAdmission>{
                                    std::unexpected{privilege::Error::invalid_input}};
    return check(accepted.has_value(),
                 "target generation may differ from the approval seat generation") &&
           check(!zero_generation.has_value() && seen->target_calls == 1U,
                 "a target challenge still requires a nonzero generation") &&
           check(!tampered.has_value() && rejecting_seen->target_calls == 1U &&
                     rejecting_seen->target_record == *changed_record,
                 "a changed target generation is refused by the target signature verifier");
}

auto test_target_generation_is_bound_to_live_probe() -> bool {
    constexpr privilege::PolicyGeneration target_generation{1U};
    const auto root = policy();
    if (!check(root != nullptr, "fixture policy constructs")) {
        return false;
    }
    const privilege::Nonce nonce{.value = id<32U>(std::byte{10})};
    const auto begin = retained_begin(*root, nonce, target_generation);
    const auto changed_generation_probe =
        signed_probe(*root, nonce, std::chrono::seconds{12}, target_generation + 1U);
    const auto matching_probe =
        signed_probe(*root, nonce, std::chrono::seconds{12}, target_generation);
    if (!check(begin.has_value() && changed_generation_probe.has_value() &&
                   matching_probe.has_value(),
               "target generation TAP fixtures encode")) {
        return false;
    }
    FixtureClock clock;
    clock.value = std::chrono::seconds{11};
    auto digest_signatures = std::make_unique<FixtureSignatureVerifier>();
    const FixtureSignatureVerifier *const digest_seen = digest_signatures.get();
    const auto digest_exchange = privilege::AuthenticatedTargetExchange::create_for_testing(
        root, *begin, clock, std::move(digest_signatures));
    if (!check(digest_exchange.has_value(), "digest exchange constructs")) {
        return false;
    }
    const auto wrong_digest =
        (*digest_exchange)->admit(*changed_generation_probe, bytes("probe-signature"));

    auto signature_rejecting = std::make_unique<FixtureSignatureVerifier>();
    FixtureSignatureVerifier *const signature_seen = signature_rejecting.get();
    const auto signature_exchange = privilege::AuthenticatedTargetExchange::create_for_testing(
        root, *begin, clock, std::move(signature_rejecting));
    if (!check(signature_exchange.has_value(), "signature exchange constructs")) {
        return false;
    }
    signature_seen->probe_result = std::unexpected{privilege::Error::denied};
    const auto wrong_signature =
        (*signature_exchange)->admit(*matching_probe, bytes("probe-signature"));
    return check(!wrong_digest.has_value() && digest_seen->probe_calls == 0U,
                 "a TAP with a generation-derived wrong challenge digest is refused") &&
           check(!wrong_signature.has_value() && signature_seen->probe_calls == 1U,
                 "a target-signed TAP is required after its digest matches");
}

auto test_local_policy_generation_mismatch_is_rejected() -> bool {
    return check(policy(7U, 6U) == nullptr,
                 "the approval seat still rejects an invalid local route generation");
}

auto test_live_target_proof_consumes_nonce_and_caps_popup_deadline() -> bool {
    const auto root = policy();
    const privilege::Nonce nonce{.value = id<32U>(std::byte{6})};
    const auto begin = root == nullptr
                           ? privilege::Result<privilege::RootRetainedPopupBegin>{std::unexpected{
                                 privilege::Error::invalid_input}}
                           : retained_begin(*root, nonce);
    const auto proof =
        root == nullptr
            ? privilege::Result<privilege::Bytes>{std::unexpected{privilege::Error::invalid_input}}
            : signed_probe(*root, nonce, std::chrono::seconds{12});
    auto signatures = std::make_unique<FixtureSignatureVerifier>();
    const FixtureSignatureVerifier *const seen = signatures.get();
    FixtureClock clock;
    clock.value = std::chrono::seconds{11};
    const privilege::Bytes expected_challenge =
        begin.has_value() ? begin->target_challenge_record : privilege::Bytes{};
    const auto exchange =
        (root != nullptr && begin.has_value())
            ? privilege::AuthenticatedTargetExchange::create_for_testing(root, *begin, clock,
                                                                         std::move(signatures))
            : privilege::Result<std::unique_ptr<privilege::AuthenticatedTargetExchange>>{
                  std::unexpected{privilege::Error::invalid_input}};
    if (!check(proof.has_value() && exchange.has_value(), "target exchange fixture constructs")) {
        return false;
    }
    const auto session = (*exchange)->admit(*proof, bytes("probe-signature"));
    const auto replay = (*exchange)->admit(*proof, bytes("probe-signature"));
    return check(session.has_value(), "verified live target proof creates trusted session") &&
           check(session->target_deadline() == std::chrono::seconds{23},
                 "probe receipt and remaining lifetime cap the target deadline") &&
           check(session->has_exact_begin_records() &&
                     session->target_challenge_record() == expected_challenge,
                 "trusted session retains exact root begin bytes") &&
           check(!replay.has_value(), "one seat nonce cannot admit twice") &&
           check(seen->probe_calls == 1U &&
                     seen->probe_identity.pinned_key ==
                         root->find_route(target_route_id())->target_broker.pinned_key,
                 "TAP verification uses the enrolled target broker");
}

auto test_exact_two_second_target_admission_is_accepted() -> bool {
    const auto root = policy();
    if (!check(root != nullptr, "fixture policy constructs")) {
        return false;
    }
    const privilege::Nonce nonce{.value = id<32U>(std::byte{7})};
    const auto begin = retained_begin(*root, nonce);
    const auto proof = signed_probe(*root, nonce, std::chrono::seconds{12});
    if (!check(begin.has_value() && proof.has_value(), "two-second TAP fixture encodes")) {
        return false;
    }
    FixtureClock clock;
    clock.value = std::chrono::seconds{12};
    const auto exchange = privilege::AuthenticatedTargetExchange::create_for_testing(
        root, *begin, clock, std::make_unique<FixtureSignatureVerifier>());
    if (!check(exchange.has_value(), "two-second target exchange constructs")) {
        return false;
    }
    const auto session = (*exchange)->admit(*proof, bytes("probe-signature"));
    return check(session.has_value(), "TAP at exactly two seconds is accepted") &&
           check(session->target_deadline() == std::chrono::seconds{24},
                 "exact two-second TAP uses its local receipt deadline");
}

auto test_stale_or_regressed_probe_receipt_consumes_the_nonce() -> bool {
    const auto root = policy();
    if (!check(root != nullptr, "fixture policy constructs")) {
        return false;
    }
    const privilege::Nonce stale_nonce{.value = id<32U>(std::byte{8})};
    const auto stale_begin = retained_begin(*root, stale_nonce);
    const auto stale_proof = signed_probe(*root, stale_nonce, std::chrono::seconds{12});
    const privilege::Nonce regressed_nonce{.value = id<32U>(std::byte{9})};
    const auto regressed_begin = retained_begin(*root, regressed_nonce);
    const auto regressed_proof = signed_probe(*root, regressed_nonce, std::chrono::seconds{12});
    if (!check(stale_begin.has_value() && stale_proof.has_value() && regressed_begin.has_value() &&
                   regressed_proof.has_value(),
               "stale and regressed TAP fixtures encode")) {
        return false;
    }
    FixtureClock clock;
    clock.value = std::chrono::seconds{13};
    const auto stale_exchange = privilege::AuthenticatedTargetExchange::create_for_testing(
        root, *stale_begin, clock, std::make_unique<FixtureSignatureVerifier>());
    clock.value = std::chrono::seconds{9};
    const auto regressed_exchange = privilege::AuthenticatedTargetExchange::create_for_testing(
        root, *regressed_begin, clock, std::make_unique<FixtureSignatureVerifier>());
    if (!check(stale_exchange.has_value() && regressed_exchange.has_value(),
               "stale and regressed exchanges construct")) {
        return false;
    }
    clock.value = std::chrono::seconds{13};
    const auto stale = (*stale_exchange)->admit(*stale_proof, bytes("probe-signature"));
    clock.value = std::chrono::seconds{9};
    const auto regressed = (*regressed_exchange)->admit(*regressed_proof, bytes("probe-signature"));
    clock.value = std::chrono::seconds{11};
    const auto replay = (*regressed_exchange)->admit(*regressed_proof, bytes("probe-signature"));
    return check(!stale.has_value(), "TAP older than two seconds is refused") &&
           check(!regressed.has_value(), "regressed local receipt time is refused") &&
           check(!replay.has_value(), "failed regressed TAP consumes its one-use nonce");
}

auto test_concurrent_target_admission_mints_only_one_session() -> bool {
    const auto root = policy();
    if (!check(root != nullptr, "fixture policy constructs")) {
        return false;
    }
    const privilege::Nonce nonce{.value = id<32U>(std::byte{9})};
    const auto begin = retained_begin(*root, nonce);
    const auto proof = signed_probe(*root, nonce, std::chrono::seconds{12});
    if (!check(begin.has_value() && proof.has_value(), "concurrent TAP fixture encodes")) {
        return false;
    }
    auto signatures = std::make_unique<BlockingProbeVerifier>();
    const BlockingProbeVerifier *const blocker = signatures.get();
    FixtureClock clock;
    clock.value = std::chrono::seconds{11};
    const auto exchange = privilege::AuthenticatedTargetExchange::create_for_testing(
        root, *begin, clock, std::move(signatures));
    if (!check(exchange.has_value(), "concurrent target exchange constructs")) {
        return false;
    }
    const privilege::Bytes signature = bytes("probe-signature");
    std::optional<privilege::Result<privilege::SeatPopupTrustedTargetSession>> first;
    std::thread first_admit{admit_on_thread, exchange->get(), &*proof, &signature, &first};
    const bool entered = blocker->wait_until_entered();
    const auto second = (*exchange)->admit(*proof, signature);
    blocker->release();
    first_admit.join();
    return check(entered, "first TAP reaches its verifier") &&
           check(first.has_value() && first->has_value(), "first TAP mints one session") &&
           check(!second.has_value(), "concurrent replay cannot mint another session");
}

auto test_trusted_session_binds_exact_begin_bytes_and_reduces_card_lifetime() -> bool {
    const auto root = policy();
    if (!check(root != nullptr, "fixture policy constructs")) {
        return false;
    }
    const privilege::Nonce nonce{.value = id<32U>(std::byte{8})};
    const auto begin = retained_begin(*root, nonce);
    const auto proof = signed_probe(*root, nonce, std::chrono::seconds{12});
    if (!check(begin.has_value() && proof.has_value(), "trusted-session fixture encodes")) {
        return false;
    }
    FixtureClock clock;
    clock.value = std::chrono::seconds{11};
    const auto exchange = privilege::AuthenticatedTargetExchange::create_for_testing(
        root, *begin, clock, std::make_unique<FixtureSignatureVerifier>());
    if (!check(exchange.has_value(), "trusted-session exchange constructs")) {
        return false;
    }
    const auto session = (*exchange)->admit(*proof, bytes("probe-signature"));
    if (!check(session.has_value(), "trusted-session TAP is accepted")) {
        return false;
    }
    clock.value = std::chrono::seconds{12};
    const auto verifier = privilege::RootSeatPopupRequestVerifier::create_for_testing(
        root, *session, clock, std::make_unique<FixtureSignatureVerifier>(),
        std::make_unique<FixtureAccounts>());
    auto value = request(*root);
    if (!check(verifier.has_value() && value.has_value(), "trusted popup verifier constructs")) {
        return false;
    }
    const auto verified = (*verifier)->verify(*value);
    clock.value = std::chrono::seconds{10};
    const auto regressed = (*verifier)->verify(*value);
    clock.value = std::chrono::seconds{12};
    value->origin_proof_signature = bytes("different-origin-signature");
    const auto substituted = (*verifier)->verify(*value);
    return check(verified.has_value(), "trusted session admits its exact begin records") &&
           check(verified->card.target_remaining_lifetime == std::chrono::seconds{11},
                 "popup card uses target deadline minus current local time") &&
           check(!regressed.has_value(), "post-TAP clock regression is refused") &&
           check(!substituted.has_value(), "trusted session rejects substituted begin bytes");
}

} // namespace

int main() {
    return test_verified_records_derive_the_popup_card() &&
                   test_origin_binding_mismatch_refuses_before_signature_helpers() &&
                   test_target_boot_and_output_recipient_must_match_trusted_session_and_route() &&
                   test_target_generation_is_independent_but_signed() &&
                   test_target_generation_is_bound_to_live_probe() &&
                   test_local_policy_generation_mismatch_is_rejected() &&
                   test_live_target_proof_consumes_nonce_and_caps_popup_deadline() &&
                   test_exact_two_second_target_admission_is_accepted() &&
                   test_stale_or_regressed_probe_receipt_consumes_the_nonce() &&
                   test_concurrent_target_admission_mints_only_one_session() &&
                   test_trusted_session_binds_exact_begin_bytes_and_reduces_card_lifetime()
               ? 0
               : 1;
}
