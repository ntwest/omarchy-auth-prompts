#include "popup_admission.hpp"
#include "protocol.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <limits>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

#include <openssl/evp.h>

namespace omarchy::privilege {
namespace {

constexpr std::array record_magic{
    std::byte{'P'},
    std::byte{'U'},
    std::byte{'A'},
    std::byte{1},
};
constexpr std::array card_magic{
    std::byte{'P'},
    std::byte{'U'},
    std::byte{'C'},
    std::byte{1},
};
constexpr std::array card_v2_magic{
    std::byte{'P'},
    std::byte{'U'},
    std::byte{'C'},
    std::byte{2},
};
constexpr std::size_t digest_bytes{32U};
constexpr std::size_t boot_identity_bytes{32U};
constexpr std::size_t maximum_machine_identity_bytes{512U};
constexpr std::size_t maximum_socket_address_bytes{108U};
constexpr std::size_t maximum_request_key_bytes{64U};
constexpr auto maximum_admission_open_lifetime = std::chrono::seconds{2};
constexpr UserId root_uid{0U};
constexpr std::size_t maximum_card_label_bytes{80U};
constexpr std::size_t maximum_key_fingerprint_bytes{50U};
constexpr std::size_t maximum_key_label_bytes{16U};

[[nodiscard]] auto valid_fingerprint(ByteView value) noexcept -> bool;

class Writer final {
  public:
    [[nodiscard]] auto byte(const std::byte value) -> bool {
        if (contents_.size() == Limits::maximum_frame_bytes) {
            return false;
        }
        contents_.push_back(value);
        return true;
    }

    [[nodiscard]] auto bytes(const ByteView value) -> bool {
        if (value.size() > Limits::maximum_frame_bytes - contents_.size()) {
            return false;
        }
        contents_.insert(contents_.end(), value.begin(), value.end());
        return true;
    }

    [[nodiscard]] auto u32(const std::uint32_t value) -> bool {
        for (int shift{24}; shift >= 0; shift -= 8) {
            if (!byte(static_cast<std::byte>(value >> static_cast<unsigned int>(shift)))) {
                return false;
            }
        }
        return true;
    }

    [[nodiscard]] auto u64(const std::uint64_t value) -> bool {
        for (int shift{56}; shift >= 0; shift -= 8) {
            if (!byte(static_cast<std::byte>(value >> static_cast<unsigned int>(shift)))) {
                return false;
            }
        }
        return true;
    }

    [[nodiscard]] auto blob(const ByteView value, const std::size_t maximum) -> bool {
        if (value.empty() || value.size() > maximum ||
            value.size() > std::numeric_limits<std::uint32_t>::max()) {
            return false;
        }
        return u32(static_cast<std::uint32_t>(value.size())) && bytes(value);
    }

    [[nodiscard]] auto field(const ByteView value, const std::size_t maximum) -> bool {
        if (value.size() > maximum || value.size() > std::numeric_limits<std::uint32_t>::max()) {
            return false;
        }
        return u32(static_cast<std::uint32_t>(value.size())) && bytes(value);
    }

    [[nodiscard]] auto release() && -> Bytes { return std::move(contents_); }

  private:
    Bytes contents_;
};

class Reader final {
  public:
    explicit Reader(const ByteView input) : input_{input} {}

    [[nodiscard]] auto at_end() const noexcept -> bool { return offset_ == input_.size(); }

    [[nodiscard]] auto byte() -> Result<std::byte> {
        if (offset_ == input_.size()) {
            return std::unexpected{Error::invalid_input};
        }
        return input_[offset_++];
    }

    [[nodiscard]] auto u32() -> Result<std::uint32_t> {
        std::uint32_t value{};
        for (unsigned int index{}; index < 4U; ++index) {
            const auto item = byte();
            if (!item.has_value()) {
                return std::unexpected{item.error()};
            }
            value = (value << 8U) | std::to_integer<std::uint8_t>(*item);
        }
        return value;
    }

    [[nodiscard]] auto u64() -> Result<std::uint64_t> {
        std::uint64_t value{};
        for (unsigned int index{}; index < 8U; ++index) {
            const auto item = byte();
            if (!item.has_value()) {
                return std::unexpected{item.error()};
            }
            value = (value << 8U) | std::to_integer<std::uint8_t>(*item);
        }
        return value;
    }

    [[nodiscard]] auto fixed(const std::size_t size) -> Result<Bytes> {
        if (size > input_.size() - offset_) {
            return std::unexpected{Error::invalid_input};
        }
        const ByteView result = input_.subspan(offset_, size);
        offset_ += size;
        return Bytes{result.begin(), result.end()};
    }

    [[nodiscard]] auto blob(const std::size_t maximum) -> Result<Bytes> {
        const auto size = u32();
        if (!size.has_value() || *size == 0U || *size > maximum ||
            *size > input_.size() - offset_) {
            return std::unexpected{Error::invalid_input};
        }
        return fixed(static_cast<std::size_t>(*size));
    }

    [[nodiscard]] auto field(const std::size_t maximum) -> Result<Bytes> {
        const auto size = u32();
        if (!size.has_value() || *size > maximum || *size > input_.size() - offset_) {
            return std::unexpected{Error::invalid_input};
        }
        return fixed(static_cast<std::size_t>(*size));
    }

  private:
    ByteView input_;
    std::size_t offset_{};
};

template <std::size_t Size>
[[nodiscard]] auto nonzero(const std::array<std::byte, Size> &value) noexcept -> bool {
    return std::ranges::any_of(value, [](const std::byte byte) { return byte != std::byte{}; });
}

[[nodiscard]] auto valid_abstract_socket_address(const ByteView value) noexcept -> bool {
    return !value.empty() && value.front() == std::byte{} &&
           value.size() <= maximum_socket_address_bytes &&
           std::ranges::any_of(value.subspan(1U),
                               [](const std::byte byte) { return byte != std::byte{}; });
}

[[nodiscard]] auto valid_admission(const PopupAdmission &admission) noexcept -> bool {
    if (!nonzero(admission.request_id.value) || admission.request_key.empty() ||
        admission.request_key.size() > maximum_request_key_bytes ||
        admission.target_challenge_digest.value.size() != digest_bytes ||
        admission.displayed_card_digest.value.size() != digest_bytes ||
        !valid_abstract_socket_address(admission.reply_socket_address) ||
        admission.reply_server_uid != root_uid || admission.reply_server_pid <= 0 ||
        admission.reply_server_start == 0U || admission.issued_at.count() < 0 ||
        admission.admission_open_expires_at.count() <= admission.issued_at.count() ||
        admission.reply_expires_at <= admission.admission_open_expires_at ||
        admission.issuer_broker.pinned_key.empty() ||
        admission.issuer_broker.pinned_key.size() > maximum_machine_identity_bytes ||
        admission.issuer_boot_identity.value.size() != boot_identity_bytes ||
        admission.approval_seat.pinned_key.empty() ||
        admission.approval_seat.pinned_key.size() > maximum_machine_identity_bytes ||
        !valid_fingerprint(admission.selected_key.value) ||
        !nonzero(admission.one_use_nonce.value)) {
        return false;
    }
    const auto admission_open_lifetime = admission.admission_open_expires_at - admission.issued_at;
    const auto reply_lifetime = admission.reply_expires_at - admission.issued_at;
    return admission_open_lifetime <= maximum_admission_open_lifetime &&
           reply_lifetime <= Limits::maximum_approval_duration;
}

[[nodiscard]] auto matches(const PopupAdmission &admission, const PopupAdmissionBinding &expected,
                           const PopupCardDigest &card_digest) noexcept -> bool {
    const auto reply_lifetime = admission.reply_expires_at - admission.issued_at;
    return admission.request_id.value == expected.request_id.value &&
           admission.request_key == expected.request_key &&
           admission.target_challenge_digest.value == expected.target_challenge_digest.value &&
           admission.displayed_card_digest.value == card_digest.value &&
           admission.reply_socket_address == expected.reply_socket_address &&
           admission.reply_server_uid == expected.reply_server_uid &&
           admission.reply_server_pid == expected.reply_server_pid &&
           admission.reply_server_start == expected.reply_server_start &&
           reply_lifetime > std::chrono::nanoseconds{} &&
           reply_lifetime <= expected.displayed_card.target_remaining_lifetime &&
           admission.approval_seat.pinned_key == expected.approval_seat.pinned_key &&
           admission.selected_key.value == expected.selected_key.value;
}

[[nodiscard]] auto valid_card(const PopupAdmissionCard &card) noexcept -> bool;

[[nodiscard]] auto valid_binding(const PopupAdmissionBinding &binding) noexcept -> bool {
    return nonzero(binding.request_id.value) && !binding.request_key.empty() &&
           binding.request_key.size() <= maximum_request_key_bytes &&
           binding.target_challenge_digest.value.size() == digest_bytes &&
           binding.displayed_card.request_id.value == binding.request_id.value &&
           valid_card(binding.displayed_card) &&
           valid_abstract_socket_address(binding.reply_socket_address) &&
           binding.reply_server_uid == root_uid && binding.reply_server_pid > 0 &&
           binding.reply_server_start != 0U && !binding.approval_seat.pinned_key.empty() &&
           binding.approval_seat.pinned_key.size() <= maximum_machine_identity_bytes &&
           valid_fingerprint(binding.selected_key.value);
}

[[nodiscard]] auto safe_label(const ByteView value) noexcept -> bool {
    if (value.empty() || value.size() > maximum_card_label_bytes ||
        value.front() == std::byte{' '} || value.back() == std::byte{' '}) {
        return false;
    }
    bool unknown{};
    constexpr std::array unknown_text{
        std::byte{'u'}, std::byte{'n'}, std::byte{'k'}, std::byte{'n'},
        std::byte{'o'}, std::byte{'w'}, std::byte{'n'},
    };
    for (const std::byte byte : value) {
        const auto character = std::to_integer<unsigned char>(byte);
        if (character < 32U || character > 126U) {
            return false;
        }
    }
    for (std::size_t start{}; start + unknown_text.size() <= value.size(); ++start) {
        bool match{true};
        for (std::size_t index{}; index < unknown_text.size(); ++index) {
            const auto character = std::to_integer<unsigned char>(value[start + index]);
            const auto lower = character >= static_cast<unsigned char>('A') &&
                                       character <= static_cast<unsigned char>('Z')
                                   ? static_cast<unsigned char>(character + 32U)
                                   : character;
            if (static_cast<std::byte>(lower) != unknown_text[index]) {
                match = false;
                break;
            }
        }
        unknown = unknown || match;
    }
    return !unknown;
}

[[nodiscard]] auto bytes_are(const ByteView value, const std::string_view expected) noexcept
    -> bool {
    return value.size() == expected.size() &&
           std::ranges::equal(value, expected, [](const std::byte byte, const char character) {
               return std::to_integer<unsigned char>(byte) == static_cast<unsigned char>(character);
           });
}

[[nodiscard]] auto valid_fingerprint(const ByteView value) noexcept -> bool {
    return value.size() == maximum_key_fingerprint_bytes && bytes_are(value.first(7U), "SHA256:") &&
           std::ranges::all_of(value.subspan(7U), [](const std::byte byte) {
               const auto character = std::to_integer<unsigned char>(byte);
               return (character >= static_cast<unsigned char>('A') &&
                       character <= static_cast<unsigned char>('Z')) ||
                      (character >= static_cast<unsigned char>('a') &&
                       character <= static_cast<unsigned char>('z')) ||
                      (character >= static_cast<unsigned char>('0') &&
                       character <= static_cast<unsigned char>('9')) ||
                      character == static_cast<unsigned char>('+') ||
                      character == static_cast<unsigned char>('/');
           });
}

struct Utf8Sequence final {
    std::size_t continuation_count{};
    std::uint32_t code_point{};
    std::uint32_t minimum_code_point{};
};

[[nodiscard]] auto classify_utf8_lead(const unsigned char first) noexcept
    -> std::optional<Utf8Sequence> {
    if (first >= 0xC2U && first <= 0xDFU) {
        return Utf8Sequence{
            .continuation_count = 1U,
            .code_point = first & 0x1FU,
            .minimum_code_point = 0x80U,
        };
    }
    if (first >= 0xE0U && first <= 0xEFU) {
        return Utf8Sequence{
            .continuation_count = 2U,
            .code_point = first & 0x0FU,
            .minimum_code_point = 0x800U,
        };
    }
    if (first >= 0xF0U && first <= 0xF4U) {
        return Utf8Sequence{
            .continuation_count = 3U,
            .code_point = first & 0x07U,
            .minimum_code_point = 0x10'000U,
        };
    }
    return std::nullopt;
}

[[nodiscard]] auto valid_display_code_point(const std::uint32_t code_point,
                                            const std::uint32_t minimum_code_point) noexcept
    -> bool {
    return code_point >= minimum_code_point && (code_point < 0x7FU || code_point > 0x9FU) &&
           (code_point < 0xD800U || code_point > 0xDFFFU) && code_point <= 0x10'FFFFU;
}

[[nodiscard]] auto valid_utf8(const ByteView value) noexcept -> bool {
    std::size_t offset{};
    while (offset < value.size()) {
        const auto first = std::to_integer<unsigned char>(value[offset]);
        if (first <= 0x7FU) {
            if (first < 0x20U || first == 0x7FU) {
                return false;
            }
            ++offset;
            continue;
        }
        const auto sequence = classify_utf8_lead(first);
        if (!sequence.has_value() || sequence->continuation_count > value.size() - offset - 1U) {
            return false;
        }
        auto code_point = sequence->code_point;
        for (std::size_t continuation{}; continuation < sequence->continuation_count;
             ++continuation) {
            const auto next = std::to_integer<unsigned char>(value[offset + continuation + 1U]);
            if ((next & 0xC0U) != 0x80U) {
                return false;
            }
            code_point = (code_point << 6U) | (next & 0x3FU);
        }
        if (!valid_display_code_point(code_point, sequence->minimum_code_point)) {
            return false;
        }
        offset += sequence->continuation_count + 1U;
    }
    return true;
}

[[nodiscard]] auto valid_argv(const Argv &argv) noexcept -> bool {
    if (argv.empty() || argv.size() > Limits::maximum_arguments || argv.front().empty()) {
        return false;
    }
    std::size_t total{};
    for (const Bytes &argument : argv) {
        if (argument.size() > Limits::maximum_argument_bytes ||
            std::ranges::contains(argument, std::byte{}) || !valid_utf8(argument)) {
            return false;
        }
        if (argument.size() > Limits::maximum_aggregate_argument_bytes - total) {
            return false;
        }
        total += argument.size();
    }
    return true;
}

// A PUC\x01 card names its one key label; a PUC\x02 card names none and lists the labels.
[[nodiscard]] auto valid_card_keys(const PopupAdmissionCard &card) noexcept -> bool {
    if (!card.allowed_key_labels.empty()) {
        return card.selected_key_label.empty() && valid_allowed_key_labels(card.allowed_key_labels);
    }
    return bytes_are(card.selected_key_label, "0406") ||
           bytes_are(card.selected_key_label, "0407") || bytes_are(card.selected_key_label, "0408");
}

[[nodiscard]] auto valid_card(const PopupAdmissionCard &card) noexcept -> bool {
    return nonzero(card.request_id.value) &&
           card.target_boot_identity.value.size() == boot_identity_bytes &&
           card.target_remaining_lifetime.count() > 0 &&
           card.target_remaining_lifetime <= Limits::maximum_approval_duration &&
           safe_label(card.requester_label) && safe_label(card.target_label) &&
           safe_label(card.seat_label) && bytes_are(card.requesting_account, "ntw") &&
           bytes_are(card.execution_account, "root") && valid_card_keys(card) &&
           valid_fingerprint(card.key_fingerprint.value) && valid_argv(card.argv);
}

template <std::size_t Size>
[[nodiscard]] auto frame_has_header(const ByteView frame,
                                    const std::array<std::byte, Size> &magic) noexcept -> bool {
    return frame.size() >= magic.size() && frame.size() <= Limits::maximum_frame_bytes &&
           std::ranges::equal(frame.first(magic.size()), magic);
}

[[nodiscard]] auto write_time(Writer &writer, const std::chrono::nanoseconds value) -> bool {
    return value.count() >= 0 && writer.u64(static_cast<std::uint64_t>(value.count()));
}

[[nodiscard]] auto read_time(Reader &reader) -> Result<std::chrono::nanoseconds> {
    const auto value = reader.u64();
    if (!value.has_value() ||
        *value > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) {
        return std::unexpected{Error::invalid_input};
    }
    return std::chrono::nanoseconds{static_cast<std::int64_t>(*value)};
}

[[nodiscard]] auto write_pid(Writer &writer, const ProcessId pid) -> bool {
    return pid > 0 && writer.u64(static_cast<std::uint64_t>(pid));
}

[[nodiscard]] auto write_uid(Writer &writer, const UserId uid) -> bool {
    return uid == root_uid && writer.u32(uid);
}

[[nodiscard]] auto read_uid(Reader &reader) -> Result<UserId> {
    const auto value = reader.u32();
    return value.has_value() && *value == root_uid
               ? Result<UserId>{*value}
               : Result<UserId>{std::unexpected{Error::invalid_input}};
}

[[nodiscard]] auto read_pid(Reader &reader) -> Result<ProcessId> {
    const auto value = reader.u64();
    if (!value.has_value() || *value == 0U ||
        *value > static_cast<std::uint64_t>(std::numeric_limits<ProcessId>::max())) {
        return std::unexpected{Error::invalid_input};
    }
    return static_cast<ProcessId>(*value);
}

// Reads the PUC\x02 u8 count and that many label blobs. Label rules are left to valid_card.
[[nodiscard]] auto read_card_key_labels(Reader &reader) -> Result<std::vector<Bytes>> {
    const auto count = reader.byte();
    if (!count.has_value() || *count == std::byte{} ||
        std::to_integer<std::size_t>(*count) > Limits::maximum_allowed_keys) {
        return std::unexpected{Error::invalid_input};
    }
    std::vector<Bytes> labels;
    labels.reserve(std::to_integer<std::size_t>(*count));
    for (std::size_t index{}; index < std::to_integer<std::size_t>(*count); ++index) {
        auto label = reader.blob(maximum_key_label_bytes);
        if (!label.has_value()) {
            return std::unexpected{label.error()};
        }
        labels.push_back(std::move(*label));
    }
    return labels;
}

} // namespace

auto valid_allowed_key_labels(const std::vector<Bytes> &labels) noexcept -> bool {
    if (labels.empty() || labels.size() > Limits::maximum_allowed_keys) {
        return false;
    }
    for (std::size_t index{}; index < labels.size(); ++index) {
        if (!valid_key_label(labels[index]) ||
            std::ranges::find(labels.begin() + static_cast<std::ptrdiff_t>(index) + 1, labels.end(),
                              labels[index]) != labels.end()) {
            return false;
        }
    }
    return true;
}

auto resolve_card_keys(const PopupAdmissionCard &card, PopupAdmissionKeyResolver &resolver)
    -> Result<std::vector<HardwareKeyFingerprint>> {
    if (!valid_card_keys(card) || !valid_fingerprint(card.key_fingerprint.value)) {
        return std::unexpected{Error::denied};
    }
    if (card.allowed_key_labels.empty()) {
        auto key = resolver.resolve_displayed_key(card.selected_key_label);
        if (!key.has_value() || !valid_fingerprint(key->value) ||
            key->value != card.key_fingerprint.value) {
            return std::unexpected{Error::denied};
        }
        return std::vector<HardwareKeyFingerprint>{std::move(*key)};
    }
    std::vector<HardwareKeyFingerprint> keys;
    keys.reserve(card.allowed_key_labels.size());
    for (const Bytes &label : card.allowed_key_labels) {
        auto key = resolver.resolve_displayed_key(label);
        if (!key.has_value()) {
            return std::unexpected{Error::denied};
        }
        keys.push_back(std::move(*key));
    }
    const auto fingerprint = key_set_fingerprint(keys);
    if (!fingerprint.has_value() || fingerprint->value != card.key_fingerprint.value) {
        return std::unexpected{Error::denied};
    }
    return keys;
}

auto PopupAdmissionUseRegistry::create(const std::size_t maximum_consumed,
                                       PopupAdmissionVerifier &verifier,
                                       PopupAdmissionKeyResolver &key_resolver,
                                       const PopupAdmissionClock &clock)
    -> Result<std::unique_ptr<PopupAdmissionUseRegistry>> {
    if (maximum_consumed == 0U || maximum_consumed > Limits::maximum_pending_jobs_per_uid * 64U) {
        return std::unexpected{Error::invalid_input};
    }
    return std::make_unique<PopupAdmissionUseRegistry>(maximum_consumed, verifier, key_resolver,
                                                       clock);
}

auto PopupAdmissionUseRegistry::consume(const SignedPopupAdmission &submission,
                                        const PopupAdmissionBinding &expected,
                                        const MachineIdentity &expected_issuer,
                                        const BootIdentity &expected_issuer_boot) -> Result<void> {
    if (submission.signature.empty() || submission.signature.size() > Limits::maximum_frame_bytes ||
        !valid_admission(submission.admission) || !valid_binding(expected) ||
        expected_issuer.pinned_key.empty() ||
        expected_issuer.pinned_key.size() > maximum_machine_identity_bytes ||
        expected_issuer_boot.value.size() != boot_identity_bytes ||
        submission.admission.issuer_broker.pinned_key != expected_issuer.pinned_key ||
        submission.admission.issuer_boot_identity.value != expected_issuer_boot.value) {
        return std::unexpected{Error::invalid_input};
    }
    const auto card_digest = popup_admission_card_digest(expected.displayed_card);
    if (!card_digest.has_value() || !matches(submission.admission, expected, *card_digest)) {
        return std::unexpected{Error::invalid_input};
    }
    const auto enrolled_keys = resolve_card_keys(expected.displayed_card, key_resolver_);
    if (!enrolled_keys.has_value() ||
        expected.selected_key.value != expected.displayed_card.key_fingerprint.value) {
        return std::unexpected{Error::invalid_input};
    }
    const std::scoped_lock lock{mutex_};
    const auto now = clock_.now();
    if (now < submission.admission.issued_at ||
        now >= submission.admission.admission_open_expires_at ||
        consumed_nonces_.contains(submission.admission.one_use_nonce.value)) {
        return std::unexpected{Error::expired};
    }
    const auto record = encode_popup_admission_record(submission.admission);
    if (!record.has_value()) {
        return std::unexpected{record.error()};
    }
    const auto verified =
        verifier_.verify_popup_admission(PopupAdmissionSignaturePurpose::popup_admission_v1,
                                         expected_issuer, *record, submission.signature);
    if (!verified.has_value()) {
        return std::unexpected{verified.error()};
    }
    const auto verified_at = clock_.now();
    if (verified_at < submission.admission.issued_at ||
        verified_at >= submission.admission.admission_open_expires_at) {
        return std::unexpected{Error::expired};
    }
    if (consumed_nonces_.size() == maximum_consumed_) {
        return std::unexpected{Error::unavailable};
    }
    const auto inserted = consumed_nonces_.insert(submission.admission.one_use_nonce.value);
    return inserted.second ? Result<void>{} : Result<void>{std::unexpected{Error::expired}};
}

auto encode_popup_admission_record(const PopupAdmission &admission) -> Result<Bytes> {
    Writer writer;
    const auto purpose = static_cast<std::byte>(
        static_cast<std::uint8_t>(PopupAdmissionSignaturePurpose::popup_admission_v1));
    if (!valid_admission(admission) || !writer.bytes(record_magic) || !writer.byte(purpose) ||
        !writer.bytes(admission.request_id.value) ||
        !writer.blob(admission.request_key, maximum_request_key_bytes) ||
        !writer.blob(admission.target_challenge_digest.value, digest_bytes) ||
        !writer.blob(admission.displayed_card_digest.value, digest_bytes) ||
        !writer.blob(admission.reply_socket_address, maximum_socket_address_bytes) ||
        !write_uid(writer, admission.reply_server_uid) ||
        !write_pid(writer, admission.reply_server_pid) ||
        !writer.u64(admission.reply_server_start) || !write_time(writer, admission.issued_at) ||
        !write_time(writer, admission.admission_open_expires_at) ||
        !write_time(writer, admission.reply_expires_at) ||
        !writer.blob(admission.issuer_broker.pinned_key, maximum_machine_identity_bytes) ||
        !writer.blob(admission.issuer_boot_identity.value, boot_identity_bytes) ||
        !writer.blob(admission.approval_seat.pinned_key, maximum_machine_identity_bytes) ||
        !writer.blob(admission.selected_key.value, maximum_key_fingerprint_bytes) ||
        !writer.bytes(admission.one_use_nonce.value)) {
        return std::unexpected{Error::invalid_input};
    }
    return std::move(writer).release();
}

auto decode_popup_admission_record(const ByteView record) -> Result<PopupAdmission> {
    if (!frame_has_header(record, record_magic)) {
        return std::unexpected{Error::invalid_input};
    }
    Reader reader{record.subspan(record_magic.size())};
    const auto purpose = reader.byte();
    const auto request =
        purpose.has_value() ? reader.fixed(16U) : Result<Bytes>{std::unexpected{purpose.error()}};
    const auto request_key = request.has_value() ? reader.blob(maximum_request_key_bytes)
                                                 : Result<Bytes>{std::unexpected{request.error()}};
    const auto target_digest = request_key.has_value()
                                   ? reader.blob(digest_bytes)
                                   : Result<Bytes>{std::unexpected{request_key.error()}};
    const auto digest = target_digest.has_value()
                            ? reader.blob(digest_bytes)
                            : Result<Bytes>{std::unexpected{target_digest.error()}};
    const auto socket = digest.has_value() ? reader.blob(maximum_socket_address_bytes)
                                           : Result<Bytes>{std::unexpected{digest.error()}};
    const auto uid =
        socket.has_value() ? read_uid(reader) : Result<UserId>{std::unexpected{socket.error()}};
    const auto pid =
        uid.has_value() ? read_pid(reader) : Result<ProcessId>{std::unexpected{uid.error()}};
    const auto start =
        pid.has_value() ? reader.u64() : Result<std::uint64_t>{std::unexpected{pid.error()}};
    const auto issued = start.has_value()
                            ? read_time(reader)
                            : Result<std::chrono::nanoseconds>{std::unexpected{start.error()}};
    const auto admission_open_expires =
        issued.has_value() ? read_time(reader)
                           : Result<std::chrono::nanoseconds>{std::unexpected{issued.error()}};
    const auto reply_expires =
        admission_open_expires.has_value()
            ? read_time(reader)
            : Result<std::chrono::nanoseconds>{std::unexpected{admission_open_expires.error()}};
    const auto issuer = reply_expires.has_value()
                            ? reader.blob(maximum_machine_identity_bytes)
                            : Result<Bytes>{std::unexpected{reply_expires.error()}};
    const auto boot = issuer.has_value() ? reader.blob(boot_identity_bytes)
                                         : Result<Bytes>{std::unexpected{issuer.error()}};
    const auto seat = boot.has_value() ? reader.blob(maximum_machine_identity_bytes)
                                       : Result<Bytes>{std::unexpected{boot.error()}};
    const auto key = seat.has_value() ? reader.blob(maximum_key_fingerprint_bytes)
                                      : Result<Bytes>{std::unexpected{seat.error()}};
    const auto nonce =
        key.has_value() ? reader.fixed(32U) : Result<Bytes>{std::unexpected{key.error()}};
    const auto expected_purpose = static_cast<std::byte>(
        static_cast<std::uint8_t>(PopupAdmissionSignaturePurpose::popup_admission_v1));
    if (!purpose.has_value() || *purpose != expected_purpose || !request.has_value() ||
        !request_key.has_value() || !target_digest.has_value() || !digest.has_value() ||
        !socket.has_value() || !uid.has_value() || !pid.has_value() || !start.has_value() ||
        !issued.has_value() || !admission_open_expires.has_value() || !reply_expires.has_value() ||
        !issuer.has_value() || !boot.has_value() || !seat.has_value() || !key.has_value() ||
        !nonce.has_value() || !reader.at_end()) {
        return std::unexpected{Error::invalid_input};
    }
    PopupAdmission admission{};
    admission.request_key = *request_key;
    admission.target_challenge_digest.value = *target_digest;
    admission.displayed_card_digest.value = *digest;
    admission.reply_socket_address = *socket;
    admission.reply_server_uid = *uid;
    admission.reply_server_pid = *pid;
    admission.reply_server_start = *start;
    admission.issued_at = *issued;
    admission.admission_open_expires_at = *admission_open_expires;
    admission.reply_expires_at = *reply_expires;
    admission.issuer_broker.pinned_key = *issuer;
    admission.issuer_boot_identity.value = *boot;
    admission.approval_seat.pinned_key = *seat;
    admission.selected_key.value = *key;
    std::ranges::copy(*request, admission.request_id.value.begin());
    std::ranges::copy(*nonce, admission.one_use_nonce.value.begin());
    if (!valid_admission(admission)) {
        return std::unexpected{Error::invalid_input};
    }
    const auto canonical = encode_popup_admission_record(admission);
    return canonical.has_value() && std::ranges::equal(*canonical, record)
               ? Result<PopupAdmission>{std::move(admission)}
               : Result<PopupAdmission>{std::unexpected{Error::invalid_input}};
}

auto encode_popup_admission_card(const PopupAdmissionCard &card) -> Result<Bytes> {
    Writer writer;
    const bool key_set = !card.allowed_key_labels.empty();
    if (!valid_card(card) || !writer.bytes(key_set ? card_v2_magic : card_magic) ||
        !writer.bytes(card.request_id.value) ||
        !writer.blob(card.target_boot_identity.value, boot_identity_bytes) ||
        !write_time(writer, card.target_remaining_lifetime) ||
        !writer.blob(card.requester_label, maximum_card_label_bytes) ||
        !writer.blob(card.target_label, maximum_card_label_bytes) ||
        !writer.blob(card.seat_label, maximum_card_label_bytes) ||
        !writer.blob(card.requesting_account, maximum_card_label_bytes) ||
        !writer.blob(card.execution_account, maximum_card_label_bytes)) {
        return std::unexpected{Error::invalid_input};
    }
    if (key_set) {
        // valid_card bounded the count to 1..8 and each label to 1..16 bytes.
        if (!writer.field(card.selected_key_label, 0U) ||
            !writer.byte(static_cast<std::byte>(card.allowed_key_labels.size()))) {
            return std::unexpected{Error::invalid_input};
        }
        for (const Bytes &label : card.allowed_key_labels) {
            if (!writer.blob(label, maximum_key_label_bytes)) {
                return std::unexpected{Error::invalid_input};
            }
        }
    } else if (!writer.blob(card.selected_key_label, maximum_card_label_bytes)) {
        return std::unexpected{Error::invalid_input};
    }
    if (!writer.blob(card.key_fingerprint.value, maximum_key_fingerprint_bytes) ||
        !writer.u32(static_cast<std::uint32_t>(card.argv.size()))) {
        return std::unexpected{Error::invalid_input};
    }
    for (const Bytes &argument : card.argv) {
        if (!writer.field(argument, Limits::maximum_argument_bytes)) {
            return std::unexpected{Error::invalid_input};
        }
    }
    return std::move(writer).release();
}

auto decode_popup_admission_card(const ByteView record) -> Result<PopupAdmissionCard> {
    const bool key_set = frame_has_header(record, card_v2_magic);
    if (!key_set && !frame_has_header(record, card_magic)) {
        return std::unexpected{Error::invalid_input};
    }
    Reader reader{record.subspan(card_magic.size())};
    const auto request = reader.fixed(16U);
    const auto boot = request.has_value() ? reader.blob(boot_identity_bytes)
                                          : Result<Bytes>{std::unexpected{request.error()}};
    const auto lifetime = boot.has_value()
                              ? read_time(reader)
                              : Result<std::chrono::nanoseconds>{std::unexpected{boot.error()}};
    const auto requester = lifetime.has_value() ? reader.blob(maximum_card_label_bytes)
                                                : Result<Bytes>{std::unexpected{lifetime.error()}};
    const auto target = requester.has_value() ? reader.blob(maximum_card_label_bytes)
                                              : Result<Bytes>{std::unexpected{requester.error()}};
    const auto seat = target.has_value() ? reader.blob(maximum_card_label_bytes)
                                         : Result<Bytes>{std::unexpected{target.error()}};
    const auto requester_user = seat.has_value() ? reader.blob(maximum_card_label_bytes)
                                                 : Result<Bytes>{std::unexpected{seat.error()}};
    const auto execution_user = requester_user.has_value()
                                    ? reader.blob(maximum_card_label_bytes)
                                    : Result<Bytes>{std::unexpected{requester_user.error()}};
    // PUC\x02 carries an empty selected-key label and then the label list.
    const auto selected_key_maximum = key_set ? 0U : maximum_card_label_bytes;
    const auto selected_key = execution_user.has_value()
                                  ? reader.field(selected_key_maximum)
                                  : Result<Bytes>{std::unexpected{execution_user.error()}};
    auto labels = selected_key.has_value()
                      ? Result<std::vector<Bytes>>{std::vector<Bytes>{}}
                      : Result<std::vector<Bytes>>{std::unexpected{selected_key.error()}};
    if (labels.has_value() && key_set) {
        labels = read_card_key_labels(reader);
    }
    const auto fingerprint = labels.has_value() ? reader.blob(maximum_key_fingerprint_bytes)
                                                : Result<Bytes>{std::unexpected{labels.error()}};
    const auto argc = fingerprint.has_value()
                          ? reader.u32()
                          : Result<std::uint32_t>{std::unexpected{fingerprint.error()}};
    if (!request.has_value() || !boot.has_value() || !lifetime.has_value() ||
        !requester.has_value() || !target.has_value() || !seat.has_value() ||
        !requester_user.has_value() || !execution_user.has_value() || !selected_key.has_value() ||
        !labels.has_value() || !fingerprint.has_value() || !argc.has_value() || *argc == 0U ||
        *argc > Limits::maximum_arguments) {
        return std::unexpected{Error::invalid_input};
    }
    Argv argv;
    argv.reserve(*argc);
    for (std::uint32_t index{}; index < *argc; ++index) {
        const auto argument = reader.field(Limits::maximum_argument_bytes);
        if (!argument.has_value()) {
            return std::unexpected{argument.error()};
        }
        argv.push_back(*argument);
    }
    if (!reader.at_end()) {
        return std::unexpected{Error::invalid_input};
    }
    PopupAdmissionCard card{};
    card.target_boot_identity.value = *boot;
    card.target_remaining_lifetime = *lifetime;
    card.requester_label = *requester;
    card.target_label = *target;
    card.seat_label = *seat;
    card.requesting_account = *requester_user;
    card.execution_account = *execution_user;
    card.selected_key_label = *selected_key;
    card.allowed_key_labels = *labels;
    card.key_fingerprint.value = *fingerprint;
    card.argv = std::move(argv);
    std::ranges::copy(*request, card.request_id.value.begin());
    if (!valid_card(card)) {
        return std::unexpected{Error::invalid_input};
    }
    const auto canonical = encode_popup_admission_card(card);
    return canonical.has_value() && std::ranges::equal(*canonical, record)
               ? Result<PopupAdmissionCard>{std::move(card)}
               : Result<PopupAdmissionCard>{std::unexpected{Error::invalid_input}};
}

auto popup_admission_card_digest(const PopupAdmissionCard &card) -> Result<PopupCardDigest> {
    const auto record = encode_popup_admission_card(card);
    if (!record.has_value()) {
        return std::unexpected{record.error()};
    }
    std::array<unsigned char, EVP_MAX_MD_SIZE> digest{};
    unsigned int digest_size{};
    if (EVP_Digest(record->data(), record->size(), digest.data(), &digest_size, EVP_sha256(),
                   nullptr) != 1 ||
        digest_size != digest_bytes) {
        return std::unexpected{Error::unavailable};
    }
    PopupCardDigest result{};
    result.value.reserve(digest_size);
    for (std::size_t index{}; index < digest_size; ++index) {
        result.value.push_back(static_cast<std::byte>(digest[index]));
    }
    return result;
}

} // namespace omarchy::privilege
