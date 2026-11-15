#include "popup_admission.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <expected>
#include <iostream>
#include <string>
#include <string_view>

namespace privilege = omarchy::privilege;

namespace {

[[nodiscard]] auto check(const bool condition, const std::string_view name) -> bool {
    if (!condition) {
        std::cerr << "failed: " << name << '\n';
    }
    return condition;
}

[[nodiscard]] auto bytes(const std::string_view value) -> privilege::Bytes {
    privilege::Bytes result;
    result.reserve(value.size());
    for (const char character : value) {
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

[[nodiscard]] auto fingerprint() -> privilege::Bytes;

[[nodiscard]] auto admission() -> privilege::PopupAdmission {
    privilege::PopupAdmission result{};
    result.request_id.value = filled<16U>(std::byte{1});
    result.request_key = bytes("0123456789abcdef0123456789abcdef");
    result.target_challenge_digest.value = privilege::Bytes(32U, std::byte{9});
    result.displayed_card_digest.value = privilege::Bytes(32U, std::byte{2});
    result.reply_socket_address = {
        std::byte{}, std::byte{'r'}, std::byte{'e'}, std::byte{'p'}, std::byte{'l'}, std::byte{'y'},
    };
    result.reply_server_uid = 0U;
    result.reply_server_pid = 77;
    result.reply_server_start = 88U;
    result.issued_at = std::chrono::seconds{10};
    result.admission_open_expires_at = result.issued_at + std::chrono::seconds{2};
    result.reply_expires_at = result.issued_at + std::chrono::seconds{120};
    result.issuer_broker.pinned_key = bytes("issuer");
    result.issuer_boot_identity.value = privilege::Bytes(32U, std::byte{3});
    result.approval_seat.pinned_key = bytes("seat");
    result.selected_key.value = fingerprint();
    result.one_use_nonce.value = filled<32U>(std::byte{4});
    return result;
}

[[nodiscard]] auto fingerprint() -> privilege::Bytes {
    privilege::Bytes result(50U, std::byte{'A'});
    constexpr std::string_view prefix{"SHA256:"};
    for (std::size_t index{}; index < prefix.size(); ++index) {
        result[index] = static_cast<std::byte>(static_cast<unsigned char>(prefix[index]));
    }
    return result;
}

[[nodiscard]] auto alternate_fingerprint() -> privilege::Bytes {
    auto result = fingerprint();
    std::ranges::fill(result.begin() + 7, result.end(), std::byte{'B'});
    return result;
}

[[nodiscard]] auto card() -> privilege::PopupAdmissionCard {
    privilege::PopupAdmissionCard result{};
    result.request_id.value = filled<16U>(std::byte{1});
    result.target_boot_identity.value = privilege::Bytes(32U, std::byte{5});
    result.target_remaining_lifetime = std::chrono::seconds{120};
    result.requester_label = bytes("omarchy-main");
    result.target_label = bytes("omarchy-basement");
    result.seat_label = bytes("omarchy-legion-laptop");
    result.requesting_account = bytes("ntw");
    result.execution_account = bytes("root");
    result.selected_key_label = bytes("0406");
    result.key_fingerprint.value = fingerprint();
    result.argv = {bytes("/usr/bin/id"), bytes("--user"), privilege::Bytes{}};
    return result;
}

[[nodiscard]] auto hex(const privilege::Bytes &value) -> std::string {
    constexpr std::array digits{
        '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
    };
    std::string result;
    result.reserve(value.size() * 2U);
    for (const std::byte byte : value) {
        const auto number = std::to_integer<unsigned int>(byte);
        result.push_back(digits[number >> 4U]);
        result.push_back(digits[number & 0x0FU]);
    }
    return result;
}

[[nodiscard]] auto binding(const privilege::PopupAdmission &value,
                           const privilege::PopupAdmissionCard &displayed_card)
    -> privilege::PopupAdmissionBinding {
    return {
        .request_id = value.request_id,
        .request_key = value.request_key,
        .target_challenge_digest = value.target_challenge_digest,
        .displayed_card = displayed_card,
        .reply_socket_address = value.reply_socket_address,
        .reply_server_uid = value.reply_server_uid,
        .reply_server_pid = value.reply_server_pid,
        .reply_server_start = value.reply_server_start,
        .approval_seat = value.approval_seat,
        .selected_key = value.selected_key,
    };
}

class FixtureClock final : public privilege::PopupAdmissionClock {
  public:
    [[nodiscard]] auto now() const noexcept -> std::chrono::nanoseconds override { return value; }

    std::chrono::nanoseconds value{std::chrono::seconds{11}};
};

class FixtureVerifier final : public privilege::PopupAdmissionVerifier {
  public:
    [[nodiscard]] auto verify_popup_admission(
        const privilege::PopupAdmissionSignaturePurpose purpose,
        const privilege::MachineIdentity &issuer, const privilege::ByteView record,
        const privilege::ByteView signature) const -> privilege::Result<void> override {
        ++calls_;
        if (advance_clock_ != nullptr) {
            advance_clock_->value += advance_by_;
            advance_clock_ = nullptr;
        }
        const auto decoded = privilege::decode_popup_admission_record(record);
        return purpose == privilege::PopupAdmissionSignaturePurpose::popup_admission_v1 &&
                       decoded.has_value() &&
                       issuer.pinned_key == decoded->issuer_broker.pinned_key &&
                       std::ranges::equal(signature, bytes("signature"))
                   ? privilege::Result<void>{}
                   : privilege::Result<void>{std::unexpected{privilege::Error::denied}};
    }

    [[nodiscard]] auto calls() const noexcept -> unsigned int { return calls_; }
    auto advance_clock_on_verify(FixtureClock &clock,
                                 const std::chrono::nanoseconds amount) noexcept -> void {
        advance_clock_ = &clock;
        advance_by_ = amount;
    }

  private:
    mutable unsigned int calls_{};
    mutable FixtureClock *advance_clock_{};
    std::chrono::nanoseconds advance_by_{};
};

class FixtureKeyResolver final : public privilege::PopupAdmissionKeyResolver {
  public:
    [[nodiscard]] auto resolve_displayed_key(const privilege::ByteView key_label)
        -> privilege::Result<privilege::HardwareKeyFingerprint> override {
        if (std::ranges::equal(key_label, bytes("0406"))) {
            return privilege::HardwareKeyFingerprint{.value = fingerprint()};
        }
        if (std::ranges::equal(key_label, bytes("0407"))) {
            return privilege::HardwareKeyFingerprint{.value = alternate_fingerprint()};
        }
        return std::unexpected{privilege::Error::denied};
    }
};

[[nodiscard]] auto canonical_record_refuses_changed_bindings() -> bool {
    auto value = admission();
    const auto displayed_card = card();
    const auto card_digest = privilege::popup_admission_card_digest(displayed_card);
    if (!card_digest.has_value()) {
        return false;
    }
    value.displayed_card_digest = *card_digest;
    const auto encoded = privilege::encode_popup_admission_record(value);
    if (!encoded.has_value()) {
        return false;
    }
    const auto decoded = privilege::decode_popup_admission_record(*encoded);
    privilege::Bytes trailing = *encoded;
    trailing.push_back(std::byte{});
    auto non_root = value;
    non_root.reply_server_uid = 1000U;
    auto overlong_open = value;
    overlong_open.admission_open_expires_at += std::chrono::nanoseconds{1};
    auto overlong_reply = value;
    overlong_reply.reply_expires_at = overlong_reply.issued_at +
                                      privilege::Limits::maximum_approval_duration +
                                      std::chrono::nanoseconds{1};
    auto reply_before_open = value;
    reply_before_open.reply_expires_at = reply_before_open.admission_open_expires_at;
    return check(decoded.has_value(), "canonical record decodes") &&
           check(privilege::encode_popup_admission_record(*decoded).has_value() &&
                     *privilege::encode_popup_admission_record(*decoded) == *encoded,
                 "decode re-encodes exact record") &&
           check(!privilege::decode_popup_admission_record(trailing).has_value(),
                 "trailing record refuses") &&
           check(!privilege::encode_popup_admission_record(non_root).has_value(),
                 "non-root reply endpoint refuses") &&
           check(!privilege::encode_popup_admission_record(overlong_open).has_value(),
                 "over-two-second admission opening refuses") &&
           check(!privilege::encode_popup_admission_record(overlong_reply).has_value(),
                 "overlong reply lifetime refuses") &&
           check(!privilege::encode_popup_admission_record(reply_before_open).has_value(),
                 "reply deadline must follow admission opening");
}

[[nodiscard]] auto canonical_card_accepts_0408_and_refuses_0409() -> bool {
    auto enrolled = card();
    enrolled.selected_key_label = bytes("0408");
    auto unrecognized = enrolled;
    unrecognized.selected_key_label = bytes("0409");
    return check(privilege::encode_popup_admission_card(enrolled).has_value(),
                 "0408 card encodes") &&
           check(!privilege::encode_popup_admission_card(unrecognized).has_value(),
                 "unrecognized card key label is refused");
}

[[nodiscard]] auto canonical_admission_record_matches_cross_language_vector() -> bool {
    constexpr std::string_view record_golden{
        "50554101b70101010101010101010101010101010100000020303132333435363738396162636465"
        "66303132333435363738396162636465660000002009090909090909090909090909090909090909"
        "09090909090909090909090909000000200202020202020202020202020202020202020202020202"
        "02020202020202020200000006007265706c7900000000000000000000004d000000000000005800"
        "000002540be40000000002cb4178000000001e449a94000000000669737375657200000020030303"
        "03030303030303030303030303030303030303030303030303030303030000000473656174000000"
        "325348413235363a4141414141414141414141414141414141414141414141414141414141414141"
        "41414141414141414141410404040404040404040404040404040404040404040404040404040404"
        "040404"};
    const auto value = admission();
    const auto encoded = privilege::encode_popup_admission_record(value);
    if (!encoded.has_value()) {
        return false;
    }
    const auto decoded = privilege::decode_popup_admission_record(*encoded);
    return check(hex(*encoded) == record_golden,
                 "admission record matches cross-language vector") &&
           check(decoded.has_value() &&
                     decoded->admission_open_expires_at == value.admission_open_expires_at &&
                     decoded->reply_expires_at == value.reply_expires_at,
                 "admission record preserves distinct deadlines");
}

[[nodiscard]] auto canonical_card_binds_displayed_context() -> bool {
    constexpr std::string_view record_golden{
        "505543010101010101010101010101010101010100000020050505050505050505050505050505050505050505"
        "05050505050505050505050000001bf08eb0000000000c6f6d61726368792d6d61696e000000106f6d61726368"
        "792d626173656d656e74000000156f6d61726368792d6c6567696f6e2d6c6170746f70000000036e7477000000"
        "04726f6f740000000430343036000000325348413235363a414141414141414141414141414141414141414141"
        "41414141414141414141414141414141414141414141000000030000000b2f7573722f62696e2f696400000006"
        "2d2d7573657200000000"};
    constexpr std::string_view digest_golden{
        "22c01397f70cc2af23015286ec83a32f46d7c4e41fd41a4d196089ce2a071f2c"};
    const auto value = card();
    const auto encoded = privilege::encode_popup_admission_card(value);
    const auto digest = privilege::popup_admission_card_digest(value);
    if (!encoded.has_value() || !digest.has_value()) {
        return false;
    }
    const auto decoded = privilege::decode_popup_admission_card(*encoded);
    auto changed = value;
    changed.argv.at(1U) = bytes("--group");
    const auto changed_digest = privilege::popup_admission_card_digest(changed);
    auto changed_label = value;
    changed_label.target_label = bytes("omarchy-main");
    const auto changed_label_digest = privilege::popup_admission_card_digest(changed_label);
    auto malformed_argv = value;
    malformed_argv.argv.at(1U) = {
        static_cast<std::byte>(0xC3U),
        static_cast<std::byte>(0x28U),
    };
    auto control_argv = value;
    control_argv.argv.at(1U) = {
        static_cast<std::byte>(0x1BU),
    };
    return check(decoded.has_value() && decoded->argv == value.argv &&
                     decoded->target_boot_identity.value == value.target_boot_identity.value &&
                     decoded->target_remaining_lifetime == value.target_remaining_lifetime,
                 "canonical card decodes") &&
           check(changed_digest.has_value() && changed_digest->value != digest->value,
                 "changed command changes card digest") &&
           check(changed_label_digest.has_value() && changed_label_digest->value != digest->value,
                 "changed target label changes card digest") &&
           check(!privilege::encode_popup_admission_card(malformed_argv).has_value(),
                 "malformed UTF-8 argv refuses before popup") &&
           check(!privilege::encode_popup_admission_card(control_argv).has_value(),
                 "control-code argv refuses before popup") &&
           check(hex(*encoded) == record_golden, "card record matches cross-language vector") &&
           check(hex(digest->value) == digest_golden, "card digest matches cross-language vector");
}

[[nodiscard]] auto root_signed_record_refuses_key_not_shown_on_card() -> bool {
    const FixtureClock clock;
    FixtureVerifier verifier;
    FixtureKeyResolver key_resolver;
    const auto registry =
        privilege::PopupAdmissionUseRegistry::create(2U, verifier, key_resolver, clock);
    if (!registry.has_value()) {
        return false;
    }
    auto value = admission();
    const auto displayed_card = card();
    const auto card_digest = privilege::popup_admission_card_digest(displayed_card);
    if (!card_digest.has_value()) {
        return false;
    }
    value.displayed_card_digest = *card_digest;
    value.selected_key.value = alternate_fingerprint();
    const privilege::SignedPopupAdmission signed_value{
        .admission = value,
        .signature = bytes("signature"),
    };
    const auto result = (*registry)->consume(signed_value, binding(value, displayed_card),
                                             value.issuer_broker, value.issuer_boot_identity);
    return check(!result.has_value() && result.error() == privilege::Error::invalid_input,
                 "PUA selected key must match the fingerprint shown on the card") &&
           check(verifier.calls() == 0U, "mismatched selected key does not reach verifier");
}

[[nodiscard]] auto root_signed_record_refuses_key_label_not_in_root_enrollment() -> bool {
    const FixtureClock clock;
    FixtureVerifier verifier;
    FixtureKeyResolver key_resolver;
    const auto registry =
        privilege::PopupAdmissionUseRegistry::create(2U, verifier, key_resolver, clock);
    if (!registry.has_value()) {
        return false;
    }
    auto value = admission();
    auto displayed_card = card();
    displayed_card.selected_key_label = bytes("0407");
    const auto card_digest = privilege::popup_admission_card_digest(displayed_card);
    if (!card_digest.has_value()) {
        return false;
    }
    value.displayed_card_digest = *card_digest;
    const privilege::SignedPopupAdmission signed_value{
        .admission = value,
        .signature = bytes("signature"),
    };
    const auto result = (*registry)->consume(signed_value, binding(value, displayed_card),
                                             value.issuer_broker, value.issuer_boot_identity);
    return check(!result.has_value() && result.error() == privilege::Error::invalid_input,
                 "card key label must match root enrollment fingerprint") &&
           check(verifier.calls() == 0U, "unenrolled key label does not reach verifier");
}

[[nodiscard]] auto root_signed_record_refuses_changed_target_challenge() -> bool {
    const FixtureClock clock;
    FixtureVerifier verifier;
    FixtureKeyResolver key_resolver;
    const auto registry =
        privilege::PopupAdmissionUseRegistry::create(2U, verifier, key_resolver, clock);
    if (!registry.has_value()) {
        return false;
    }
    auto value = admission();
    const auto displayed_card = card();
    const auto card_digest = privilege::popup_admission_card_digest(displayed_card);
    if (!card_digest.has_value()) {
        return false;
    }
    value.displayed_card_digest = *card_digest;
    auto changed_binding = binding(value, displayed_card);
    changed_binding.target_challenge_digest.value.front() = std::byte{8};
    const privilege::SignedPopupAdmission signed_value{
        .admission = value,
        .signature = bytes("signature"),
    };
    const auto result = (*registry)->consume(signed_value, changed_binding, value.issuer_broker,
                                             value.issuer_boot_identity);
    return check(!result.has_value() && result.error() == privilege::Error::invalid_input,
                 "PUA target challenge must match the verified target challenge") &&
           check(verifier.calls() == 0U, "changed target challenge does not reach verifier");
}

[[nodiscard]] auto root_signed_record_refuses_card_for_another_request() -> bool {
    const FixtureClock clock;
    FixtureVerifier verifier;
    FixtureKeyResolver key_resolver;
    const auto registry =
        privilege::PopupAdmissionUseRegistry::create(2U, verifier, key_resolver, clock);
    if (!registry.has_value()) {
        return false;
    }
    auto value = admission();
    auto displayed_card = card();
    displayed_card.request_id.value = filled<16U>(std::byte{7});
    const auto card_digest = privilege::popup_admission_card_digest(displayed_card);
    if (!card_digest.has_value()) {
        return false;
    }
    value.displayed_card_digest = *card_digest;
    const privilege::SignedPopupAdmission signed_value{
        .admission = value,
        .signature = bytes("signature"),
    };
    const auto result = (*registry)->consume(signed_value, binding(value, displayed_card),
                                             value.issuer_broker, value.issuer_boot_identity);
    return check(!result.has_value() && result.error() == privilege::Error::invalid_input,
                 "card request ID must match the signed admission request") &&
           check(verifier.calls() == 0U, "wrong card request ID does not reach verifier");
}

[[nodiscard]] auto root_signed_record_enforces_target_reply_lifetime() -> bool {
    const FixtureClock clock;
    FixtureVerifier verifier;
    FixtureKeyResolver key_resolver;
    const auto registry =
        privilege::PopupAdmissionUseRegistry::create(2U, verifier, key_resolver, clock);
    if (!registry.has_value()) {
        return false;
    }
    auto value = admission();
    const auto displayed_card = card();
    const auto card_digest = privilege::popup_admission_card_digest(displayed_card);
    if (!card_digest.has_value()) {
        return false;
    }
    value.displayed_card_digest = *card_digest;
    value.reply_expires_at += std::chrono::nanoseconds{1};
    const privilege::SignedPopupAdmission signed_value{
        .admission = value,
        .signature = bytes("signature"),
    };
    const auto result = (*registry)->consume(signed_value, binding(value, displayed_card),
                                             value.issuer_broker, value.issuer_boot_identity);
    return check(!result.has_value() && result.error() == privilege::Error::invalid_input,
                 "reply deadline cannot exceed target signed remaining lifetime") &&
           check(verifier.calls() == 0U, "overlong target reply lifetime does not reach verifier");
}

[[nodiscard]] auto admission_open_window_expires_before_reply_window() -> bool {
    FixtureClock clock;
    FixtureVerifier verifier;
    FixtureKeyResolver key_resolver;
    const auto registry =
        privilege::PopupAdmissionUseRegistry::create(2U, verifier, key_resolver, clock);
    if (!registry.has_value()) {
        return false;
    }
    auto value = admission();
    const auto displayed_card = card();
    const auto card_digest = privilege::popup_admission_card_digest(displayed_card);
    if (!card_digest.has_value()) {
        return false;
    }
    value.displayed_card_digest = *card_digest;
    clock.value = value.admission_open_expires_at;
    const privilege::SignedPopupAdmission signed_value{
        .admission = value,
        .signature = bytes("signature"),
    };
    const auto result = (*registry)->consume(signed_value, binding(value, displayed_card),
                                             value.issuer_broker, value.issuer_boot_identity);
    return check(!result.has_value() && result.error() == privilege::Error::expired,
                 "card opening refuses after its short admission window") &&
           check(clock.value < value.reply_expires_at,
                 "reply window remains distinct from expired admission opening") &&
           check(verifier.calls() == 0U, "expired opening does not reach verifier");
}

[[nodiscard]] auto root_signed_record_consumes_once() -> bool {
    const FixtureClock clock;
    FixtureVerifier verifier;
    FixtureKeyResolver key_resolver;
    const auto registry =
        privilege::PopupAdmissionUseRegistry::create(2U, verifier, key_resolver, clock);
    if (!registry.has_value()) {
        return false;
    }
    auto value = admission();
    const auto displayed_card = card();
    const auto card_digest = privilege::popup_admission_card_digest(displayed_card);
    if (!card_digest.has_value()) {
        return false;
    }
    value.displayed_card_digest = *card_digest;
    const privilege::SignedPopupAdmission signed_value{
        .admission = value,
        .signature = bytes("signature"),
    };
    const auto expected = binding(value, displayed_card);
    const auto accepted = (*registry)->consume(signed_value, expected, value.issuer_broker,
                                               value.issuer_boot_identity);
    const auto replay = (*registry)->consume(signed_value, expected, value.issuer_broker,
                                             value.issuer_boot_identity);
    auto changed_card = displayed_card;
    changed_card.target_label = bytes("omarchy-main");
    const auto changed = (*registry)->consume(signed_value, binding(value, changed_card),
                                              value.issuer_broker, value.issuer_boot_identity);
    return check(accepted.has_value(), "valid signed admission is accepted") &&
           check(!replay.has_value() && replay.error() == privilege::Error::expired,
                 "one-use nonce refuses replay") &&
           check(!changed.has_value() && changed.error() == privilege::Error::invalid_input,
                 "changed displayed card refuses") &&
           check(verifier.calls() == 1U, "replay and changed card do not reach verifier");
}

[[nodiscard]] auto rejects_expiry_and_issuer_changes() -> bool {
    FixtureClock clock;
    FixtureVerifier verifier;
    FixtureKeyResolver key_resolver;
    const auto registry =
        privilege::PopupAdmissionUseRegistry::create(2U, verifier, key_resolver, clock);
    if (!registry.has_value()) {
        return false;
    }
    auto value = admission();
    const auto displayed_card = card();
    const auto card_digest = privilege::popup_admission_card_digest(displayed_card);
    if (!card_digest.has_value()) {
        return false;
    }
    value.displayed_card_digest = *card_digest;
    const privilege::SignedPopupAdmission signed_value{
        .admission = value,
        .signature = bytes("signature"),
    };
    auto wrong_issuer = value.issuer_broker;
    wrong_issuer.pinned_key = bytes("other");
    const auto issuer = (*registry)->consume(signed_value, binding(value, displayed_card),
                                             wrong_issuer, value.issuer_boot_identity);
    clock.value = value.admission_open_expires_at;
    const auto expired = (*registry)->consume(signed_value, binding(value, displayed_card),
                                              value.issuer_broker, value.issuer_boot_identity);
    return check(!issuer.has_value() && issuer.error() == privilege::Error::invalid_input,
                 "issuer substitution refuses") &&
           check(!expired.has_value() && expired.error() == privilege::Error::expired,
                 "expiry boundary refuses") &&
           check(verifier.calls() == 0U, "invalid issuer and expiry do not reach verifier");
}

[[nodiscard]] auto rejects_expiry_during_signature_verification() -> bool {
    FixtureClock clock;
    FixtureVerifier verifier;
    FixtureKeyResolver key_resolver;
    const auto registry =
        privilege::PopupAdmissionUseRegistry::create(2U, verifier, key_resolver, clock);
    if (!registry.has_value()) {
        return false;
    }
    auto value = admission();
    const auto displayed_card = card();
    const auto card_digest = privilege::popup_admission_card_digest(displayed_card);
    if (!card_digest.has_value()) {
        return false;
    }
    value.displayed_card_digest = *card_digest;
    verifier.advance_clock_on_verify(clock, std::chrono::seconds{2});
    const privilege::SignedPopupAdmission signed_value{
        .admission = value,
        .signature = bytes("signature"),
    };
    const auto expired = (*registry)->consume(signed_value, binding(value, displayed_card),
                                              value.issuer_broker, value.issuer_boot_identity);
    return check(!expired.has_value() && expired.error() == privilege::Error::expired,
                 "signature verification cannot cross admission expiry") &&
           check(verifier.calls() == 1U, "verification happened before post-check expiry");
}

} // namespace

auto main() -> int {
    return canonical_card_accepts_0408_and_refuses_0409() &&
                   canonical_record_refuses_changed_bindings() &&
                   canonical_admission_record_matches_cross_language_vector() &&
                   canonical_card_binds_displayed_context() &&
                   root_signed_record_refuses_key_not_shown_on_card() &&
                   root_signed_record_refuses_key_label_not_in_root_enrollment() &&
                   root_signed_record_refuses_changed_target_challenge() &&
                   root_signed_record_refuses_card_for_another_request() &&
                   root_signed_record_enforces_target_reply_lifetime() &&
                   admission_open_window_expires_before_reply_window() &&
                   root_signed_record_consumes_once() && rejects_expiry_and_issuer_changes() &&
                   rejects_expiry_during_signature_verification()
               ? 0
               : 1;
}
