#include "protocol.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <limits>
#include <optional>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

#include <openssl/evp.h>

namespace omarchy::privilege {
namespace {

constexpr ProtocolVersion version{1U};
constexpr ProtocolVersion version_v2{2U};
constexpr ProtocolVersion version_v4{4U};
constexpr std::array approval_magic{
    std::byte{'P'},
    std::byte{'A'},
    std::byte{'P'},
    std::byte{0x01},
};
constexpr std::array approval_v2_magic{
    std::byte{'P'},
    std::byte{'A'},
    std::byte{'P'},
    std::byte{0x02},
};
constexpr std::array approval_v4_magic{
    std::byte{'P'},
    std::byte{'A'},
    std::byte{'P'},
    std::byte{0x04},
};
constexpr std::array invocation_magic{
    std::byte{'P'},
    std::byte{'I'},
    std::byte{'V'},
    std::byte{0x01},
};
constexpr std::array origin_proof_binding_magic{
    std::byte{'P'},
    std::byte{'O'},
    std::byte{'B'},
    std::byte{0x02},
};
constexpr std::uint8_t challenge_v2_wire_purpose{
    static_cast<std::uint8_t>(SignedPurpose::challenge_v2) + 1U,
};
constexpr std::uint8_t challenge_v4_wire_purpose{
    static_cast<std::uint8_t>(SignedPurpose::challenge_v4) + 1U,
};
constexpr std::array key_set_domain{
    std::byte{'o'}, std::byte{'m'}, std::byte{'a'}, std::byte{'r'}, std::byte{'c'}, std::byte{'h'},
    std::byte{'y'}, std::byte{'-'}, std::byte{'p'}, std::byte{'r'}, std::byte{'i'}, std::byte{'v'},
    std::byte{'i'}, std::byte{'l'}, std::byte{'e'}, std::byte{'g'}, std::byte{'e'}, std::byte{'-'},
    std::byte{'k'}, std::byte{'e'}, std::byte{'y'}, std::byte{'-'}, std::byte{'s'}, std::byte{'e'},
    std::byte{'t'}, std::byte{'-'}, std::byte{'v'}, std::byte{'1'},
};

class Reader final {
  public:
    explicit Reader(ByteView bytes) : bytes_{bytes} {}

    [[nodiscard]] auto take(std::size_t size) -> std::optional<ByteView> {
        if (size > bytes_.size() - position_) {
            return std::nullopt;
        }
        const auto result = bytes_.subspan(position_, size);
        position_ += size;
        return result;
    }

    [[nodiscard]] auto u8() -> std::optional<std::uint8_t> {
        const auto value = take(1U);
        if (!value.has_value()) {
            return std::nullopt;
        }
        return std::to_integer<std::uint8_t>((*value)[0]);
    }

    [[nodiscard]] auto u32() -> std::optional<std::uint32_t> {
        const auto value = take(4U);
        if (!value.has_value()) {
            return std::nullopt;
        }
        std::uint32_t result{0U};
        for (const auto byte : *value) {
            result = (result << 8U) | std::to_integer<std::uint32_t>(byte);
        }
        return result;
    }

    [[nodiscard]] auto i32() -> std::optional<std::int32_t> {
        const auto value = u32();
        if (!value.has_value()) {
            return std::nullopt;
        }
        const auto signed_value = static_cast<std::int64_t>(*value);
        return signed_value <= std::numeric_limits<std::int32_t>::max()
                   ? static_cast<std::int32_t>(signed_value)
                   : static_cast<std::int32_t>(signed_value - 4'294'967'296LL);
    }

    [[nodiscard]] auto u64() -> std::optional<std::uint64_t> {
        const auto value = take(8U);
        if (!value.has_value()) {
            return std::nullopt;
        }
        std::uint64_t result{0U};
        for (const auto byte : *value) {
            result = (result << 8U) | std::to_integer<std::uint64_t>(byte);
        }
        return result;
    }

    [[nodiscard]] auto field() -> std::optional<Bytes> {
        const auto size = u32();
        if (!size.has_value()) {
            return std::nullopt;
        }
        const auto value = take(*size);
        if (!value.has_value()) {
            return std::nullopt;
        }
        return Bytes{value->begin(), value->end()};
    }

    [[nodiscard]] auto finished() const noexcept -> bool { return position_ == bytes_.size(); }

  private:
    ByteView bytes_;
    std::size_t position_{0U};
};

void append_u8(Bytes &output, std::uint8_t value) {
    output.push_back(static_cast<std::byte>(value));
}

void append_u32(Bytes &output, std::uint32_t value) {
    for (int shift = 24; shift >= 0; shift -= 8) {
        append_u8(output, static_cast<std::uint8_t>(value >> static_cast<unsigned int>(shift)));
    }
}

void append_u64(Bytes &output, std::uint64_t value) {
    for (int shift = 56; shift >= 0; shift -= 8) {
        append_u8(output, static_cast<std::uint8_t>(value >> static_cast<unsigned int>(shift)));
    }
}

[[nodiscard]] auto fits_u32(std::size_t value) -> bool {
    return value <= std::numeric_limits<std::uint32_t>::max();
}

[[nodiscard]] auto has_nul(ByteView bytes) -> bool {
    return std::ranges::find(bytes, std::byte{0}) != bytes.end();
}

[[nodiscard]] auto nonempty_without_nul(ByteView bytes) -> bool {
    return !bytes.empty() && !has_nul(bytes);
}

[[nodiscard]] auto field_is_valid(ByteView bytes) -> bool {
    return nonempty_without_nul(bytes) && bytes.size() <= Limits::maximum_frame_bytes &&
           fits_u32(bytes.size());
}

[[nodiscard]] auto environment_policy_digest_is_valid(const ByteView digest) -> bool {
    // This opaque field is binary, unlike the adjacent textual invocation fields. Length and
    // presence remain framed here; the Launcher separately requires its SHA-256-sized value.
    return !digest.empty() && digest.size() <= Limits::maximum_frame_bytes &&
           fits_u32(digest.size());
}

[[nodiscard]] auto v1_purpose_is_valid(SignedPurpose purpose) -> bool {
    switch (purpose) {
    case SignedPurpose::challenge:
    case SignedPurpose::origin:
    case SignedPurpose::route:
    case SignedPurpose::approval:
        return true;
    case SignedPurpose::challenge_v2:
    case SignedPurpose::approval_v2:
    case SignedPurpose::challenge_v4:
    case SignedPurpose::approval_v4:
        return false;
    }
}

[[nodiscard]] auto is_v4_challenge_header(const ProtocolVersion protocol_version,
                                          const SignedPurpose purpose) -> bool {
    return protocol_version == version_v4 && purpose == SignedPurpose::challenge_v4;
}

[[nodiscard]] auto is_v2_challenge_header(const ProtocolVersion protocol_version,
                                          const SignedPurpose purpose) -> bool {
    return protocol_version == version_v2 && purpose == SignedPurpose::challenge_v2;
}

[[nodiscard]] auto allowed_key_is_valid(const ByteView key) -> bool {
    return nonempty_without_nul(key) && key.size() <= Limits::maximum_allowed_key_bytes;
}

[[nodiscard]] auto invocation_is_valid(const Invocation &invocation) -> bool {
    if (invocation.stdin_policy != StdinPolicy::closed || invocation.argv.empty() ||
        invocation.argv.size() > Limits::maximum_arguments ||
        !field_is_valid(invocation.executable.path) ||
        !field_is_valid(invocation.executable.file_identity) ||
        !field_is_valid(invocation.working_directory) ||
        !environment_policy_digest_is_valid(invocation.environment_policy.digest) ||
        !field_is_valid(invocation.output_recipient.machine.pinned_key)) {
        return false;
    }
    std::size_t aggregate{0U};
    for (const auto &argument : invocation.argv) {
        if (std::ranges::find(argument, std::byte{0}) != argument.end() ||
            argument.size() > Limits::maximum_argument_bytes) {
            return false;
        }
        aggregate += argument.size();
        if (aggregate > Limits::maximum_aggregate_argument_bytes) {
            return false;
        }
    }
    return true;
}

[[nodiscard]] auto challenge_is_valid(const Challenge &challenge) -> bool {
    if (challenge.protocol_version != version || !v1_purpose_is_valid(challenge.purpose) ||
        challenge.caller.pid <= 0 || challenge.approval_deadline.count() < 0) {
        return false;
    }
    const auto deadline = static_cast<std::uint64_t>(challenge.approval_deadline.count());
    return deadline <= static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()) &&
           field_is_valid(challenge.broker_boot_identity.value) &&
           field_is_valid(challenge.requester.pinned_key) &&
           field_is_valid(challenge.target.pinned_key) &&
           field_is_valid(challenge.seat.pinned_key) &&
           field_is_valid(challenge.selected_key.value) &&
           field_is_valid(challenge.administrator_policy.digest) &&
           invocation_is_valid(challenge.invocation);
}

void append_view(Bytes &output, ByteView value) {
    output.insert(output.end(), value.begin(), value.end());
}

void append_field(Bytes &output, ByteView value) {
    append_u32(output, static_cast<std::uint32_t>(value.size()));
    append_view(output, value);
}

template <std::size_t Size>
void append_array(Bytes &output, const std::array<std::byte, Size> &value) {
    append_view(output, ByteView{value});
}

[[nodiscard]] auto read_identifier(Reader &reader) -> std::optional<std::array<std::byte, 16>> {
    const auto source = reader.take(16U);
    if (!source.has_value()) {
        return std::nullopt;
    }
    std::array<std::byte, 16> result{};
    std::ranges::copy(*source, result.begin());
    return result;
}

[[nodiscard]] auto read_nonce(Reader &reader) -> std::optional<std::array<std::byte, 32>> {
    const auto source = reader.take(32U);
    if (!source.has_value()) {
        return std::nullopt;
    }
    std::array<std::byte, 32> result{};
    std::ranges::copy(*source, result.begin());
    return result;
}

[[nodiscard]] auto read_purpose(Reader &reader) -> std::optional<SignedPurpose> {
    const auto raw = reader.u8();
    if (!raw.has_value() || *raw < 1U || *raw > 4U) {
        return std::nullopt;
    }
    return static_cast<SignedPurpose>(*raw - 1U);
}

// Accepts the v2 or the v4 challenge byte; the caller still pairs it with the protocol version.
[[nodiscard]] auto read_onward_purpose(Reader &reader) -> std::optional<SignedPurpose> {
    const auto raw = reader.u8();
    if (!raw.has_value()) {
        return std::nullopt;
    }
    if (*raw == challenge_v2_wire_purpose) {
        return SignedPurpose::challenge_v2;
    }
    return *raw == challenge_v4_wire_purpose
               ? std::optional<SignedPurpose>{SignedPurpose::challenge_v4}
               : std::nullopt;
}

[[nodiscard]] auto fail() -> Result<Challenge> { return std::unexpected{Error::invalid_input}; }

[[nodiscard]] auto approval_record_is_valid(const ApprovalRecord &record) -> bool {
    return record.protocol_version == version && field_is_valid(record.selected_key.value) &&
           record.challenge_digest.value.size() == 32U;
}

[[nodiscard]] auto valid_digest(ByteView digest) -> bool { return digest.size() == 32U; }

template <std::size_t Size>
[[nodiscard]] auto nonzero_identifier(const std::array<std::byte, Size> &value) -> bool {
    return std::ranges::any_of(value, [](const std::byte byte) { return byte != std::byte{}; });
}

[[nodiscard]] auto binary_field_is_valid(ByteView value) -> bool {
    return !value.empty() && value.size() <= Limits::maximum_frame_bytes && fits_u32(value.size());
}

[[nodiscard]] auto add_with_frame_limit(std::size_t &size, const std::size_t increment) -> bool {
    if (increment > Limits::maximum_frame_bytes - size) {
        return false;
    }
    size += increment;
    return true;
}

[[nodiscard]] auto add_field_with_frame_limit(std::size_t &size, const ByteView field) -> bool {
    return add_with_frame_limit(size, sizeof(std::uint32_t)) &&
           add_with_frame_limit(size, field.size());
}

[[nodiscard]] auto add_key_selection_with_frame_limit(std::size_t &size,
                                                      const ChallengeV2 &challenge) -> bool {
    if (challenge.protocol_version != version_v4) {
        return add_field_with_frame_limit(size, challenge.selected_key.value);
    }
    if (!add_with_frame_limit(size, sizeof(std::uint32_t))) {
        return false;
    }
    for (const auto &key : challenge.allowed_keys) {
        if (!add_field_with_frame_limit(size, key.value)) {
            return false;
        }
    }
    return add_field_with_frame_limit(size, challenge.hint_key.value);
}

[[nodiscard]] auto challenge_v2_payload_size(const ChallengeV2 &challenge)
    -> std::optional<std::size_t> {
    const Invocation &invocation = challenge.invocation;
    std::size_t size{};
    if (!add_with_frame_limit(size, sizeof(std::uint32_t)) ||
        !add_with_frame_limit(size, sizeof(std::uint8_t)) || !add_with_frame_limit(size, 16U) ||
        !add_with_frame_limit(size, 32U) ||
        !add_field_with_frame_limit(size, challenge.broker_boot_identity.value) ||
        !add_with_frame_limit(size, sizeof(std::uint64_t)) || !add_with_frame_limit(size, 16U) ||
        !add_with_frame_limit(size, sizeof(std::uint64_t)) ||
        !add_field_with_frame_limit(size, challenge.requester.pinned_key) ||
        !add_field_with_frame_limit(size, challenge.target.pinned_key) ||
        !add_field_with_frame_limit(size, challenge.seat.pinned_key) ||
        !add_with_frame_limit(size, sizeof(std::uint32_t)) ||
        !add_with_frame_limit(size, sizeof(std::int32_t)) ||
        !add_with_frame_limit(size, sizeof(std::uint64_t)) ||
        !add_with_frame_limit(size, sizeof(std::uint32_t)) ||
        !add_key_selection_with_frame_limit(size, challenge) ||
        !add_field_with_frame_limit(size, challenge.administrator_policy.digest) ||
        !add_with_frame_limit(size, 32U) || !add_with_frame_limit(size, sizeof(std::uint32_t))) {
        return std::nullopt;
    }
    for (const Bytes &argument : invocation.argv) {
        if (!add_field_with_frame_limit(size, argument)) {
            return std::nullopt;
        }
    }
    if (!add_field_with_frame_limit(size, invocation.executable.path) ||
        !add_field_with_frame_limit(size, invocation.executable.file_identity) ||
        !add_field_with_frame_limit(size, invocation.working_directory) ||
        !add_field_with_frame_limit(size, invocation.environment_policy.digest) ||
        !add_with_frame_limit(size, sizeof(std::uint8_t)) ||
        !add_field_with_frame_limit(size, invocation.output_recipient.machine.pinned_key) ||
        !add_with_frame_limit(size, sizeof(std::uint32_t))) {
        return std::nullopt;
    }
    return size;
}

// A v2 challenge fixes one selected key and carries no list. A v4 challenge carries no selected
// key; its hint must be one of the listed keys.
[[nodiscard]] auto key_selection_is_valid(const ChallengeV2 &challenge, const bool v4) -> bool {
    if (!v4) {
        return challenge.allowed_keys.empty() && challenge.hint_key.value.empty() &&
               field_is_valid(challenge.selected_key.value);
    }
    return challenge.selected_key.value.empty() && valid_allowed_keys(challenge.allowed_keys) &&
           std::ranges::any_of(challenge.allowed_keys, [&challenge](const auto &key) {
               return key.value == challenge.hint_key.value;
           });
}

[[nodiscard]] auto challenge_v2_is_valid(const ChallengeV2 &challenge) -> bool {
    const bool v4 = is_v4_challenge_header(challenge.protocol_version, challenge.purpose);
    if ((!v4 && !is_v2_challenge_header(challenge.protocol_version, challenge.purpose)) ||
        !key_selection_is_valid(challenge, v4) || !nonzero_identifier(challenge.request_id.value) ||
        !nonzero_identifier(challenge.route_id.value) ||
        !nonzero_identifier(challenge.target_nonce.value) ||
        challenge.attested_original_caller.uid == 0U ||
        challenge.attested_original_caller.pid <= 0 ||
        challenge.attested_original_caller.start_identity == 0U ||
        challenge.approval_deadline.count() < 0 ||
        !valid_digest(challenge.origin_proof_binding.value)) {
        return false;
    }
    const auto deadline = static_cast<std::uint64_t>(challenge.approval_deadline.count());
    return deadline <= static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()) &&
           binary_field_is_valid(challenge.broker_boot_identity.value) &&
           field_is_valid(challenge.requester.pinned_key) &&
           field_is_valid(challenge.target.pinned_key) &&
           field_is_valid(challenge.seat.pinned_key) &&
           field_is_valid(challenge.administrator_policy.digest) &&
           invocation_is_valid(challenge.invocation);
}

[[nodiscard]] auto approval_record_v2_is_valid(const ApprovalRecordV2 &record) -> bool {
    const bool v4 = record.protocol_version == version_v4;
    return (v4 || record.protocol_version == version_v2) &&
           nonzero_identifier(record.request_id.value) &&
           nonzero_identifier(record.route_id.value) &&
           nonzero_identifier(record.target_nonce.value) &&
           field_is_valid(record.selected_key.value) &&
           (!v4 || record.selected_key.value.size() <= Limits::maximum_allowed_key_bytes) &&
           valid_digest(record.challenge_digest.value);
}

void append_unpadded_base64(Bytes &output, const ByteView input) {
    constexpr std::string_view alphabet{
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"};
    std::size_t index{};
    for (; index + 3U <= input.size(); index += 3U) {
        const auto group = (std::to_integer<std::uint32_t>(input[index]) << 16U) |
                           (std::to_integer<std::uint32_t>(input[index + 1U]) << 8U) |
                           std::to_integer<std::uint32_t>(input[index + 2U]);
        for (const unsigned int shift : {18U, 12U, 6U, 0U}) {
            output.push_back(static_cast<std::byte>(alphabet[(group >> shift) & 0x3FU]));
        }
    }
    const std::size_t remaining = input.size() - index;
    if (remaining == 0U) {
        return;
    }
    auto group = std::to_integer<std::uint32_t>(input[index]) << 16U;
    if (remaining == 2U) {
        group |= std::to_integer<std::uint32_t>(input[index + 1U]) << 8U;
    }
    output.push_back(static_cast<std::byte>(alphabet[(group >> 18U) & 0x3FU]));
    output.push_back(static_cast<std::byte>(alphabet[(group >> 12U) & 0x3FU]));
    if (remaining == 2U) {
        output.push_back(static_cast<std::byte>(alphabet[(group >> 6U) & 0x3FU]));
    }
}

[[nodiscard]] auto sha256(ByteView input) -> Result<Bytes> {
    std::array<unsigned char, EVP_MAX_MD_SIZE> digest{};
    unsigned int digest_size{};
    if (EVP_Digest(input.data(), input.size(), digest.data(), &digest_size, EVP_sha256(),
                   nullptr) != 1 ||
        digest_size != 32U) {
        return std::unexpected{Error::unavailable};
    }
    Bytes result;
    result.reserve(digest_size);
    for (std::size_t index{}; index < digest_size; ++index) {
        result.push_back(static_cast<std::byte>(digest[index]));
    }
    return result;
}

} // namespace

auto encode_challenge(const Challenge &challenge) -> Result<Bytes> {
    if (!challenge_is_valid(challenge)) {
        return std::unexpected{Error::invalid_input};
    }
    const auto &invocation = challenge.invocation;
    Bytes payload;
    payload.reserve(Limits::maximum_frame_bytes);
    append_u32(payload, challenge.protocol_version);
    append_u8(payload, static_cast<std::uint8_t>(challenge.purpose) + 1U);
    append_array(payload, challenge.request_id.value);
    append_array(payload, challenge.nonce.value);
    append_field(payload, challenge.broker_boot_identity.value);
    append_u64(payload, challenge.policy_generation);
    append_array(payload, challenge.route_id.value);
    append_u64(payload, static_cast<std::uint64_t>(challenge.approval_deadline.count()));
    append_field(payload, challenge.requester.pinned_key);
    append_field(payload, challenge.target.pinned_key);
    append_field(payload, challenge.seat.pinned_key);
    append_u32(payload, challenge.caller.uid);
    append_u32(payload, static_cast<std::uint32_t>(challenge.caller.pid));
    append_u64(payload, challenge.caller.start_identity);
    append_u32(payload, challenge.execution_uid);
    append_field(payload, challenge.selected_key.value);
    append_field(payload, challenge.administrator_policy.digest);
    append_u32(payload, static_cast<std::uint32_t>(invocation.argv.size()));
    for (const auto &argument : invocation.argv) {
        append_field(payload, argument);
    }
    append_field(payload, invocation.executable.path);
    append_field(payload, invocation.executable.file_identity);
    append_field(payload, invocation.working_directory);
    append_field(payload, invocation.environment_policy.digest);
    append_u8(payload, 0U);
    append_field(payload, invocation.output_recipient.machine.pinned_key);
    append_u32(payload, invocation.output_recipient.uid);
    if (payload.size() > Limits::maximum_frame_bytes) {
        return std::unexpected{Error::invalid_input};
    }
    Bytes frame;
    frame.reserve(payload.size() + 4U);
    append_u32(frame, static_cast<std::uint32_t>(payload.size()));
    append_view(frame, payload);
    return frame;
}

auto decode_challenge(ByteView frame) -> Result<Challenge> {
    Reader outer{frame};
    const auto payload_size = outer.u32();
    if (!payload_size.has_value() || *payload_size > Limits::maximum_frame_bytes ||
        *payload_size != frame.size() - 4U) {
        return fail();
    }
    const auto payload_bytes = outer.take(*payload_size);
    if (!payload_bytes.has_value() || !outer.finished()) {
        return fail();
    }
    Reader reader{*payload_bytes};
    const auto decoded_version = reader.u32();
    const auto purpose = read_purpose(reader);
    const auto request_id = read_identifier(reader);
    const auto nonce = read_nonce(reader);
    const auto boot = reader.field();
    const auto policy_generation = reader.u64();
    const auto route_id = read_identifier(reader);
    const auto deadline = reader.u64();
    const auto requester = reader.field();
    const auto target = reader.field();
    const auto seat = reader.field();
    const auto caller_uid = reader.u32();
    const auto caller_pid = reader.i32();
    const auto caller_start = reader.u64();
    const auto execution_uid = reader.u32();
    const auto selected_key = reader.field();
    const auto administrator_policy = reader.field();
    const auto argument_count = reader.u32();
    if (!decoded_version.has_value() || !purpose.has_value() || !request_id.has_value() ||
        !nonce.has_value() || !boot.has_value() || !policy_generation.has_value() ||
        !route_id.has_value() || !deadline.has_value() || !requester.has_value() ||
        !target.has_value() || !seat.has_value() || !caller_uid.has_value() ||
        !caller_pid.has_value() || !caller_start.has_value() || !execution_uid.has_value() ||
        !selected_key.has_value() || !administrator_policy.has_value() ||
        !argument_count.has_value() || *argument_count > Limits::maximum_arguments ||
        *deadline > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) {
        return fail();
    }
    Argv argv;
    argv.reserve(*argument_count);
    for (std::uint32_t index{0U}; index < *argument_count; ++index) {
        const auto argument = reader.field();
        if (!argument.has_value()) {
            return fail();
        }
        argv.push_back(*argument);
    }
    const auto executable_path = reader.field();
    const auto executable_identity = reader.field();
    const auto working_directory = reader.field();
    const auto environment_policy = reader.field();
    const auto stdin_policy = reader.u8();
    const auto output_machine = reader.field();
    const auto output_uid = reader.u32();
    if (!executable_path.has_value() || !executable_identity.has_value() ||
        !working_directory.has_value() || !stdin_policy.has_value() || *stdin_policy != 0U ||
        !environment_policy.has_value() || !output_machine.has_value() || !output_uid.has_value() ||
        !reader.finished()) {
        return fail();
    }
    Challenge challenge{
        .protocol_version = *decoded_version,
        .purpose = *purpose,
        .request_id = {*request_id},
        .nonce = {*nonce},
        .broker_boot_identity = {*boot},
        .policy_generation = *policy_generation,
        .route_id = {*route_id},
        .approval_deadline = std::chrono::nanoseconds{static_cast<std::int64_t>(*deadline)},
        .requester = {*requester},
        .target = {*target},
        .seat = {*seat},
        .caller =
            {
                .uid = *caller_uid,
                .pid = *caller_pid,
                .start_identity = *caller_start,
            },
        .execution_uid = *execution_uid,
        .selected_key = {*selected_key},
        .administrator_policy = {*administrator_policy},
        .invocation =
            {
                .argv = std::move(argv),
                .executable =
                    {
                        .path = *executable_path,
                        .file_identity = *executable_identity,
                    },
                .working_directory = *working_directory,
                .environment_policy = {*environment_policy},
                .stdin_policy = StdinPolicy::closed,
                .output_recipient =
                    {
                        .machine = {*output_machine},
                        .uid = *output_uid,
                    },
            },
    };
    if (!challenge_is_valid(challenge)) {
        return fail();
    }
    return challenge;
}

auto encode_approval_record(const ApprovalRecord &record) -> Result<Bytes> {
    if (!approval_record_is_valid(record)) {
        return std::unexpected{Error::invalid_input};
    }
    Bytes result;
    result.reserve(4U + 4U + 16U + 16U + 32U + 4U + record.selected_key.value.size() + 32U);
    append_array(result, approval_magic);
    append_u32(result, record.protocol_version);
    append_array(result, record.request_id.value);
    append_array(result, record.route_id.value);
    append_array(result, record.nonce.value);
    append_field(result, record.selected_key.value);
    append_view(result, record.challenge_digest.value);
    if (result.size() > Limits::maximum_frame_bytes) {
        return std::unexpected{Error::invalid_input};
    }
    return result;
}

auto decode_approval_record(ByteView record) -> Result<ApprovalRecord> {
    if (record.size() > Limits::maximum_frame_bytes) {
        return std::unexpected{Error::invalid_input};
    }
    Reader reader{record};
    const auto magic = reader.take(4U);
    if (!magic.has_value() || !std::ranges::equal(*magic, approval_magic)) {
        return std::unexpected{Error::invalid_input};
    }
    const auto decoded_version = reader.u32();
    const auto request_id = read_identifier(reader);
    const auto route_id = read_identifier(reader);
    const auto nonce = read_nonce(reader);
    const auto selected_key = reader.field();
    const auto digest = reader.take(32U);
    if (!decoded_version.has_value() || !request_id.has_value() || !route_id.has_value() ||
        !nonce.has_value() || !selected_key.has_value() || !digest.has_value() ||
        !reader.finished()) {
        return std::unexpected{Error::invalid_input};
    }
    ApprovalRecord decoded{
        .protocol_version = *decoded_version,
        .request_id = {*request_id},
        .route_id = {*route_id},
        .nonce = {*nonce},
        .selected_key = {*selected_key},
        .challenge_digest = {Bytes{digest->begin(), digest->end()}},
    };
    if (!approval_record_is_valid(decoded)) {
        return std::unexpected{Error::invalid_input};
    }
    return decoded;
}

auto approval_record_for_challenge(const Challenge &challenge) -> Result<ApprovalRecord> {
    if (challenge.purpose != SignedPurpose::challenge) {
        return std::unexpected{Error::invalid_input};
    }
    const auto frame = encode_challenge(challenge);
    if (!frame.has_value()) {
        return std::unexpected{frame.error()};
    }
    std::vector<unsigned char> input;
    input.reserve(frame->size());
    for (const auto byte : *frame) {
        input.push_back(std::to_integer<unsigned char>(byte));
    }
    std::array<unsigned char, EVP_MAX_MD_SIZE> digest{};
    unsigned int digest_size{};
    if (EVP_Digest(input.data(), input.size(), digest.data(), &digest_size, EVP_sha256(),
                   nullptr) != 1 ||
        digest_size != 32U) {
        return std::unexpected{Error::unavailable};
    }
    ApprovalRecord record{};
    record.protocol_version = version;
    record.request_id = challenge.request_id;
    record.route_id = challenge.route_id;
    record.nonce = challenge.nonce;
    record.selected_key = challenge.selected_key;
    record.challenge_digest.value.reserve(digest_size);
    for (std::size_t index{0U}; index < digest_size; ++index) {
        record.challenge_digest.value.push_back(static_cast<std::byte>(digest[index]));
    }
    return record;
}

auto encode_invocation_record(const Invocation &invocation) -> Result<Bytes> {
    if (!invocation_is_valid(invocation)) {
        return std::unexpected{Error::invalid_input};
    }
    Bytes record;
    record.reserve(Limits::maximum_frame_bytes);
    append_view(record, ByteView{invocation_magic});
    append_u32(record, static_cast<std::uint32_t>(invocation.argv.size()));
    for (const Bytes &argument : invocation.argv) {
        append_field(record, argument);
    }
    append_field(record, invocation.executable.path);
    append_field(record, invocation.executable.file_identity);
    append_field(record, invocation.working_directory);
    append_field(record, invocation.environment_policy.digest);
    append_u8(record, static_cast<std::uint8_t>(invocation.stdin_policy));
    append_field(record, invocation.output_recipient.machine.pinned_key);
    append_u32(record, invocation.output_recipient.uid);
    if (record.size() > Limits::maximum_frame_bytes) {
        return std::unexpected{Error::invalid_input};
    }
    return record;
}

auto decode_invocation_record(const ByteView record) -> Result<Invocation> {
    if (record.size() > Limits::maximum_frame_bytes) {
        return std::unexpected{Error::invalid_input};
    }
    Reader reader{record};
    const auto magic = reader.take(invocation_magic.size());
    const auto argument_count = reader.u32();
    if (!magic.has_value() || !std::ranges::equal(*magic, invocation_magic) ||
        !argument_count.has_value() || *argument_count == 0U ||
        *argument_count > Limits::maximum_arguments) {
        return std::unexpected{Error::invalid_input};
    }
    Argv argv;
    argv.reserve(*argument_count);
    for (std::uint32_t index{}; index < *argument_count; ++index) {
        const auto argument = reader.field();
        if (!argument.has_value()) {
            return std::unexpected{Error::invalid_input};
        }
        argv.push_back(*argument);
    }
    const auto executable_path = reader.field();
    const auto executable_identity = reader.field();
    const auto working_directory = reader.field();
    const auto environment_policy = reader.field();
    const auto stdin_policy = reader.u8();
    const auto output_machine = reader.field();
    const auto output_uid = reader.u32();
    if (!executable_path.has_value() || !executable_identity.has_value() ||
        !working_directory.has_value() || !environment_policy.has_value() ||
        !stdin_policy.has_value() ||
        *stdin_policy != static_cast<std::uint8_t>(StdinPolicy::closed) ||
        !output_machine.has_value() || !output_uid.has_value() || !reader.finished()) {
        return std::unexpected{Error::invalid_input};
    }
    Invocation invocation{
        .argv = std::move(argv),
        .executable =
            {
                .path = *executable_path,
                .file_identity = *executable_identity,
            },
        .working_directory = *working_directory,
        .environment_policy = {*environment_policy},
        .stdin_policy = StdinPolicy::closed,
        .output_recipient =
            {
                .machine = {*output_machine},
                .uid = *output_uid,
            },
    };
    if (!invocation_is_valid(invocation)) {
        return std::unexpected{Error::invalid_input};
    }
    const auto canonical = encode_invocation_record(invocation);
    if (!canonical.has_value() || !std::ranges::equal(*canonical, record)) {
        return std::unexpected{Error::invalid_input};
    }
    return invocation;
}

auto invocation_digest(const Invocation &invocation) -> Result<ChallengeDigest> {
    const auto record = encode_invocation_record(invocation);
    if (!record.has_value()) {
        return std::unexpected{record.error()};
    }
    std::array<unsigned char, EVP_MAX_MD_SIZE> digest{};
    unsigned int digest_size{};
    if (EVP_Digest(record->data(), record->size(), digest.data(), &digest_size, EVP_sha256(),
                   nullptr) != 1 ||
        digest_size != 32U) {
        return std::unexpected{Error::unavailable};
    }
    ChallengeDigest result{};
    result.value.reserve(digest_size);
    for (std::size_t index{}; index < digest_size; ++index) {
        result.value.push_back(static_cast<std::byte>(digest[index]));
    }
    return result;
}

auto origin_proof_binding_digest(const ByteView origin_record, const ByteView origin_signature)
    -> Result<OriginProofBindingDigest> {
    if (!binary_field_is_valid(origin_record) || !binary_field_is_valid(origin_signature)) {
        return std::unexpected{Error::invalid_input};
    }
    std::size_t record_size{};
    if (!add_with_frame_limit(record_size, origin_proof_binding_magic.size()) ||
        !add_field_with_frame_limit(record_size, origin_record) ||
        !add_field_with_frame_limit(record_size, origin_signature)) {
        return std::unexpected{Error::invalid_input};
    }
    Bytes record;
    record.reserve(record_size);
    append_array(record, origin_proof_binding_magic);
    append_field(record, origin_record);
    append_field(record, origin_signature);
    if (record.size() != record_size) {
        return std::unexpected{Error::invalid_input};
    }
    const auto digest = sha256(ByteView{record});
    return digest.has_value() ? Result<OriginProofBindingDigest>{OriginProofBindingDigest{*digest}}
                              : Result<OriginProofBindingDigest>{std::unexpected{digest.error()}};
}

auto encode_challenge_v2(const ChallengeV2 &challenge) -> Result<Bytes> {
    if (!challenge_v2_is_valid(challenge)) {
        return std::unexpected{Error::invalid_input};
    }
    const auto payload_size = challenge_v2_payload_size(challenge);
    if (!payload_size.has_value()) {
        return std::unexpected{Error::invalid_input};
    }
    const Invocation &invocation = challenge.invocation;
    Bytes payload;
    payload.reserve(*payload_size);
    const bool v4 = challenge.protocol_version == version_v4;
    append_u32(payload, challenge.protocol_version);
    append_u8(payload, v4 ? challenge_v4_wire_purpose : challenge_v2_wire_purpose);
    append_array(payload, challenge.request_id.value);
    append_array(payload, challenge.target_nonce.value);
    append_field(payload, challenge.broker_boot_identity.value);
    append_u64(payload, challenge.policy_generation);
    append_array(payload, challenge.route_id.value);
    append_u64(payload, static_cast<std::uint64_t>(challenge.approval_deadline.count()));
    append_field(payload, challenge.requester.pinned_key);
    append_field(payload, challenge.target.pinned_key);
    append_field(payload, challenge.seat.pinned_key);
    append_u32(payload, challenge.attested_original_caller.uid);
    append_u32(payload, static_cast<std::uint32_t>(challenge.attested_original_caller.pid));
    append_u64(payload, challenge.attested_original_caller.start_identity);
    append_u32(payload, challenge.execution_uid);
    if (v4) {
        append_u32(payload, static_cast<std::uint32_t>(challenge.allowed_keys.size()));
        for (const auto &key : challenge.allowed_keys) {
            append_field(payload, key.value);
        }
        append_field(payload, challenge.hint_key.value);
    } else {
        append_field(payload, challenge.selected_key.value);
    }
    append_field(payload, challenge.administrator_policy.digest);
    append_view(payload, challenge.origin_proof_binding.value);
    append_u32(payload, static_cast<std::uint32_t>(invocation.argv.size()));
    for (const Bytes &argument : invocation.argv) {
        append_field(payload, argument);
    }
    append_field(payload, invocation.executable.path);
    append_field(payload, invocation.executable.file_identity);
    append_field(payload, invocation.working_directory);
    append_field(payload, invocation.environment_policy.digest);
    append_u8(payload, 0U);
    append_field(payload, invocation.output_recipient.machine.pinned_key);
    append_u32(payload, invocation.output_recipient.uid);
    if (payload.size() != *payload_size) {
        return std::unexpected{Error::invalid_input};
    }
    Bytes frame;
    frame.reserve(payload.size() + sizeof(std::uint32_t));
    append_u32(frame, static_cast<std::uint32_t>(payload.size()));
    append_view(frame, payload);
    return frame;
}

auto decode_challenge_v2(const ByteView frame) -> Result<ChallengeV2> {
    Reader outer{frame};
    const auto payload_size = outer.u32();
    if (!payload_size.has_value() || *payload_size > Limits::maximum_frame_bytes ||
        *payload_size != frame.size() - sizeof(std::uint32_t)) {
        return std::unexpected{Error::invalid_input};
    }
    const auto payload_bytes = outer.take(*payload_size);
    if (!payload_bytes.has_value() || !outer.finished()) {
        return std::unexpected{Error::invalid_input};
    }
    Reader reader{*payload_bytes};
    const auto decoded_version = reader.u32();
    const auto purpose = read_onward_purpose(reader);
    const auto request_id = read_identifier(reader);
    const auto target_nonce = read_nonce(reader);
    const auto boot = reader.field();
    const auto policy_generation = reader.u64();
    const auto route_id = read_identifier(reader);
    const auto deadline = reader.u64();
    const auto requester = reader.field();
    const auto target = reader.field();
    const auto seat = reader.field();
    const auto caller_uid = reader.u32();
    const auto caller_pid = reader.i32();
    const auto caller_start = reader.u64();
    const auto execution_uid = reader.u32();
    const bool v4 = purpose.has_value() && *purpose == SignedPurpose::challenge_v4;
    std::optional<Bytes> selected_key;
    std::vector<HardwareKeyFingerprint> allowed_keys;
    std::optional<Bytes> hint_key;
    if (v4) {
        const auto key_count = reader.u32();
        if (!key_count.has_value() || *key_count < 1U ||
            *key_count > Limits::maximum_allowed_keys) {
            return std::unexpected{Error::invalid_input};
        }
        allowed_keys.reserve(*key_count);
        for (std::uint32_t index{}; index < *key_count; ++index) {
            auto key = reader.field();
            if (!key.has_value()) {
                return std::unexpected{Error::invalid_input};
            }
            allowed_keys.push_back({std::move(*key)});
        }
        hint_key = reader.field();
        selected_key = Bytes{};
    } else {
        selected_key = reader.field();
        hint_key = Bytes{};
    }
    const auto administrator_policy = reader.field();
    const auto origin_binding = reader.take(32U);
    const auto argument_count = reader.u32();
    if (!decoded_version.has_value() || !purpose.has_value() || !hint_key.has_value() ||
        !request_id.has_value() || !target_nonce.has_value() || !boot.has_value() ||
        !policy_generation.has_value() || !route_id.has_value() || !deadline.has_value() ||
        !requester.has_value() || !target.has_value() || !seat.has_value() ||
        !caller_uid.has_value() || !caller_pid.has_value() || !caller_start.has_value() ||
        !execution_uid.has_value() || !selected_key.has_value() ||
        !administrator_policy.has_value() || !origin_binding.has_value() ||
        !argument_count.has_value() || *argument_count > Limits::maximum_arguments ||
        *deadline > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) {
        return std::unexpected{Error::invalid_input};
    }
    Argv argv;
    argv.reserve(*argument_count);
    for (std::uint32_t index{}; index < *argument_count; ++index) {
        const auto argument = reader.field();
        if (!argument.has_value()) {
            return std::unexpected{Error::invalid_input};
        }
        argv.push_back(*argument);
    }
    const auto executable_path = reader.field();
    const auto executable_identity = reader.field();
    const auto working_directory = reader.field();
    const auto environment_policy = reader.field();
    const auto stdin_policy = reader.u8();
    const auto output_machine = reader.field();
    const auto output_uid = reader.u32();
    if (!executable_path.has_value() || !executable_identity.has_value() ||
        !working_directory.has_value() || !environment_policy.has_value() ||
        !stdin_policy.has_value() || *stdin_policy != 0U || !output_machine.has_value() ||
        !output_uid.has_value() || !reader.finished()) {
        return std::unexpected{Error::invalid_input};
    }
    ChallengeV2 challenge{
        .protocol_version = *decoded_version,
        .purpose = *purpose,
        .request_id = {*request_id},
        .target_nonce = {*target_nonce},
        .broker_boot_identity = {*boot},
        .policy_generation = *policy_generation,
        .route_id = {*route_id},
        .approval_deadline = std::chrono::nanoseconds{static_cast<std::int64_t>(*deadline)},
        .requester = {*requester},
        .target = {*target},
        .seat = {*seat},
        .attested_original_caller =
            {
                .uid = *caller_uid,
                .pid = *caller_pid,
                .start_identity = *caller_start,
            },
        .execution_uid = *execution_uid,
        .selected_key = {std::move(*selected_key)},
        .allowed_keys = std::move(allowed_keys),
        .hint_key = {std::move(*hint_key)},
        .administrator_policy = {*administrator_policy},
        .origin_proof_binding = {Bytes{origin_binding->begin(), origin_binding->end()}},
        .invocation =
            {
                .argv = std::move(argv),
                .executable =
                    {
                        .path = *executable_path,
                        .file_identity = *executable_identity,
                    },
                .working_directory = *working_directory,
                .environment_policy = {*environment_policy},
                .stdin_policy = StdinPolicy::closed,
                .output_recipient =
                    {
                        .machine = {*output_machine},
                        .uid = *output_uid,
                    },
            },
    };
    return challenge_v2_is_valid(challenge)
               ? Result<ChallengeV2>{std::move(challenge)}
               : Result<ChallengeV2>{std::unexpected{Error::invalid_input}};
}

auto encode_approval_record_v2(const ApprovalRecordV2 &record) -> Result<Bytes> {
    if (!approval_record_v2_is_valid(record)) {
        return std::unexpected{Error::invalid_input};
    }
    const bool v4 = record.protocol_version == version_v4;
    std::size_t record_size{};
    if (!add_with_frame_limit(record_size, approval_v2_magic.size()) ||
        !add_with_frame_limit(record_size, sizeof(std::uint32_t)) ||
        !add_with_frame_limit(record_size, 16U) || !add_with_frame_limit(record_size, 16U) ||
        !add_with_frame_limit(record_size, 32U) ||
        !add_field_with_frame_limit(record_size, record.selected_key.value) ||
        !add_with_frame_limit(record_size, 32U)) {
        return std::unexpected{Error::invalid_input};
    }
    Bytes result;
    result.reserve(record_size);
    if (v4) {
        append_array(result, approval_v4_magic);
    } else {
        append_array(result, approval_v2_magic);
    }
    append_u32(result, record.protocol_version);
    append_array(result, record.request_id.value);
    append_array(result, record.route_id.value);
    append_array(result, record.target_nonce.value);
    append_field(result, record.selected_key.value);
    append_view(result, record.challenge_digest.value);
    return result.size() == record_size ? Result<Bytes>{std::move(result)}
                                        : Result<Bytes>{std::unexpected{Error::invalid_input}};
}

auto decode_approval_record_v2(const ByteView record) -> Result<ApprovalRecordV2> {
    if (record.size() > Limits::maximum_frame_bytes) {
        return std::unexpected{Error::invalid_input};
    }
    Reader reader{record};
    const auto magic = reader.take(4U);
    if (!magic.has_value()) {
        return std::unexpected{Error::invalid_input};
    }
    const bool v4 = std::ranges::equal(*magic, approval_v4_magic);
    if (!v4 && !std::ranges::equal(*magic, approval_v2_magic)) {
        return std::unexpected{Error::invalid_input};
    }
    const auto decoded_version = reader.u32();
    const auto request_id = read_identifier(reader);
    const auto route_id = read_identifier(reader);
    const auto target_nonce = read_nonce(reader);
    const auto selected_key = reader.field();
    const auto digest = reader.take(32U);
    if (!decoded_version.has_value() || *decoded_version != (v4 ? version_v4 : version_v2) ||
        !request_id.has_value() || !route_id.has_value() || !target_nonce.has_value() ||
        !selected_key.has_value() || !digest.has_value() || !reader.finished()) {
        return std::unexpected{Error::invalid_input};
    }
    ApprovalRecordV2 decoded{
        .protocol_version = *decoded_version,
        .request_id = {*request_id},
        .route_id = {*route_id},
        .target_nonce = {*target_nonce},
        .selected_key = {*selected_key},
        .challenge_digest = {Bytes{digest->begin(), digest->end()}},
    };
    return approval_record_v2_is_valid(decoded)
               ? Result<ApprovalRecordV2>{std::move(decoded)}
               : Result<ApprovalRecordV2>{std::unexpected{Error::invalid_input}};
}

auto is_challenge_v4(const ChallengeV2 &challenge) noexcept -> bool {
    return challenge.protocol_version == version_v4;
}

auto onward_challenge_helper_purpose(const ChallengeV2 &challenge) noexcept -> const char * {
    return is_challenge_v4(challenge) ? "challenge-v4" : "challenge-v2";
}

auto onward_approval_helper_purpose(const ApprovalRecordV2 &record) noexcept -> const char * {
    return record.protocol_version == version_v4 ? "approval-v4" : "approval-v2";
}

auto onward_challenge_signed_purpose(const ChallengeV2 &challenge) noexcept -> SignedPurpose {
    return is_challenge_v4(challenge) ? SignedPurpose::challenge_v4 : SignedPurpose::challenge_v2;
}

auto onward_challenge_wire_purpose(const ChallengeV2 &challenge) noexcept -> std::byte {
    const std::uint8_t purpose =
        is_challenge_v4(challenge) ? challenge_v4_wire_purpose : challenge_v2_wire_purpose;
    return std::byte{purpose};
}

auto valid_allowed_keys(const std::span<const HardwareKeyFingerprint> keys) noexcept -> bool {
    if (keys.empty() || keys.size() > Limits::maximum_allowed_keys) {
        return false;
    }
    const auto bytewise_less = [](const HardwareKeyFingerprint &left,
                                  const HardwareKeyFingerprint &right) {
        return std::ranges::lexicographical_compare(left.value, right.value);
    };
    return std::ranges::all_of(keys,
                               [](const auto &key) { return allowed_key_is_valid(key.value); }) &&
           std::ranges::adjacent_find(keys, std::not_fn(bytewise_less)) == keys.end();
}

auto valid_key_label(const ByteView label) noexcept -> bool {
    constexpr std::size_t maximum_label_bytes{16U};
    return !label.empty() && label.size() <= maximum_label_bytes &&
           std::ranges::all_of(label, [](const std::byte byte) {
               const auto character = std::to_integer<unsigned int>(byte);
               return (character >= '0' && character <= '9') ||
                      (character >= 'A' && character <= 'Z') ||
                      (character >= 'a' && character <= 'z') || character == '_' ||
                      character == '-';
           });
}

auto key_set_fingerprint(const std::span<const HardwareKeyFingerprint> keys)
    -> Result<HardwareKeyFingerprint> {
    if (!valid_allowed_keys(keys)) {
        return std::unexpected{Error::invalid_input};
    }
    Bytes preimage;
    append_array(preimage, key_set_domain);
    append_u8(preimage, 0U);
    append_u32(preimage, static_cast<std::uint32_t>(keys.size()));
    for (const auto &key : keys) {
        append_field(preimage, key.value);
    }
    const auto digest = sha256(ByteView{preimage});
    if (!digest.has_value()) {
        return std::unexpected{digest.error()};
    }
    Bytes fingerprint;
    for (const char character : std::string_view{"SHA256:"}) {
        fingerprint.push_back(static_cast<std::byte>(character));
    }
    append_unpadded_base64(fingerprint, *digest);
    return HardwareKeyFingerprint{std::move(fingerprint)};
}

auto onward_challenge_digest(const ChallengeV2 &challenge) -> Result<ChallengeDigest> {
    const auto frame = encode_challenge_v2(challenge);
    if (!frame.has_value()) {
        return std::unexpected{frame.error()};
    }
    const auto digest = sha256(ByteView{*frame});
    if (!digest.has_value()) {
        return std::unexpected{digest.error()};
    }
    return ChallengeDigest{*digest};
}

auto approval_record_for_onward_challenge(const ChallengeV2 &challenge,
                                          const HardwareKeyFingerprint &key)
    -> Result<ApprovalRecordV2> {
    const bool v4 = is_challenge_v4(challenge);
    const bool key_matches =
        v4 ? std::ranges::any_of(challenge.allowed_keys,
                                 [&key](const auto &allowed) { return allowed.value == key.value; })
           : key.value == challenge.selected_key.value;
    if (!key_matches) {
        return std::unexpected{Error::invalid_input};
    }
    const auto digest = onward_challenge_digest(challenge);
    if (!digest.has_value()) {
        return std::unexpected{digest.error()};
    }
    return ApprovalRecordV2{
        .protocol_version = challenge.protocol_version,
        .request_id = challenge.request_id,
        .route_id = challenge.route_id,
        .target_nonce = challenge.target_nonce,
        .selected_key = key,
        .challenge_digest = *digest,
    };
}

auto approval_record_v2_for_challenge(const ChallengeV2 &challenge) -> Result<ApprovalRecordV2> {
    if (is_challenge_v4(challenge)) {
        return std::unexpected{Error::invalid_input};
    }
    return approval_record_for_onward_challenge(challenge, challenge.selected_key);
}

} // namespace omarchy::privilege
