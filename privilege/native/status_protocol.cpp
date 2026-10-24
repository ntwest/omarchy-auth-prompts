#include "status_protocol.hpp"

#include "types.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <span>
#include <utility>
#include <variant>

#include <openssl/evp.h>

namespace omarchy::privilege {
namespace {

// These are record bytes for a future dedicated SSH signature namespace, not an RPC frame.
constexpr std::array magic{std::byte{'P'}, std::byte{'S'}, std::byte{'T'}, std::byte{1}};
constexpr std::size_t maximum_record_bytes{2'048U};
constexpr std::size_t maximum_boot_bytes{128U};
constexpr std::size_t maximum_broker_bytes{512U};
constexpr std::size_t digest_bytes{32U};
constexpr auto maximum_deadline = std::chrono::seconds{600};

enum class RecordTag : std::uint8_t { challenge = 1U, proof = 2U, outcome = 3U };

template <std::size_t Size>
[[nodiscard]] auto nonzero(const std::array<std::byte, Size> &value) -> bool {
    return std::ranges::any_of(value, [](const std::byte byte) { return byte != std::byte{}; });
}

[[nodiscard]] auto valid_identity(const MachineIdentity &identity) -> bool {
    return !identity.pinned_key.empty() && identity.pinned_key.size() <= maximum_broker_bytes;
}

[[nodiscard]] auto valid_boot(const BootIdentity &identity) -> bool {
    return !identity.value.empty() && identity.value.size() <= maximum_boot_bytes &&
           std::ranges::find(identity.value, std::byte{}) == identity.value.end();
}

[[nodiscard]] auto valid_digest(const ChallengeDigest &digest) -> bool {
    return digest.value.size() == digest_bytes;
}

[[nodiscard]] auto valid_binding(const RequestId &request, const RouteId &route, const Nonce &nonce)
    -> bool {
    return nonzero(request.value) && nonzero(route.value) && nonzero(nonce.value);
}

auto append_u8(Bytes &output, const std::uint8_t value) -> void {
    output.push_back(static_cast<std::byte>(value));
}

auto append_u32(Bytes &output, const std::uint32_t value) -> void {
    for (int shift = 24; shift >= 0; shift -= 8) {
        append_u8(output, static_cast<std::uint8_t>(value >> static_cast<unsigned int>(shift)));
    }
}

auto append_u64(Bytes &output, const std::uint64_t value) -> void {
    for (int shift = 56; shift >= 0; shift -= 8) {
        append_u8(output, static_cast<std::uint8_t>(value >> static_cast<unsigned int>(shift)));
    }
}

auto append_view(Bytes &output, const ByteView value) -> void {
    output.insert(output.end(), value.begin(), value.end());
}

template <std::size_t Size>
auto append_array(Bytes &output, const std::array<std::byte, Size> &value) -> void {
    append_view(output, ByteView{value});
}

auto append_field(Bytes &output, const ByteView value) -> void {
    append_u32(output, static_cast<std::uint32_t>(value.size()));
    append_view(output, value);
}

auto begin_record(const RecordTag tag) -> Bytes {
    Bytes result{magic.begin(), magic.end()};
    append_u8(result, static_cast<std::uint8_t>(tag));
    return result;
}

auto append_binding(Bytes &output, const RequestId &request, const RouteId &route,
                    const Nonce &nonce) -> void {
    append_array(output, request.value);
    append_array(output, route.value);
    append_array(output, nonce.value);
}

class Reader final {
  public:
    explicit Reader(const ByteView input) : input_{input} {}

    [[nodiscard]] auto take(const std::size_t count) -> std::optional<ByteView> {
        if (count > input_.size() - offset_) {
            return std::nullopt;
        }
        const auto result = input_.subspan(offset_, count);
        offset_ += count;
        return result;
    }

    [[nodiscard]] auto u8() -> std::optional<std::uint8_t> {
        const auto value = take(1U);
        return value.has_value()
                   ? std::optional<std::uint8_t>{std::to_integer<std::uint8_t>((*value)[0])}
                   : std::nullopt;
    }

    [[nodiscard]] auto u32() -> std::optional<std::uint32_t> {
        const auto value = take(4U);
        if (!value.has_value()) {
            return std::nullopt;
        }
        std::uint32_t result{};
        for (const std::byte byte : *value) {
            result = (result << 8U) | std::to_integer<std::uint32_t>(byte);
        }
        return result;
    }

    [[nodiscard]] auto u64() -> std::optional<std::uint64_t> {
        const auto value = take(8U);
        if (!value.has_value()) {
            return std::nullopt;
        }
        std::uint64_t result{};
        for (const std::byte byte : *value) {
            result = (result << 8U) | std::to_integer<std::uint64_t>(byte);
        }
        return result;
    }

    template <std::size_t Size>
    [[nodiscard]] auto array() -> std::optional<std::array<std::byte, Size>> {
        const auto value = take(Size);
        if (!value.has_value()) {
            return std::nullopt;
        }
        std::array<std::byte, Size> result{};
        std::ranges::copy(*value, result.begin());
        return result;
    }

    [[nodiscard]] auto field(const std::size_t maximum) -> std::optional<Bytes> {
        const auto size = u32();
        if (!size.has_value() || *size == 0U || *size > maximum) {
            return std::nullopt;
        }
        const auto value = take(*size);
        return value.has_value() ? std::optional<Bytes>{Bytes{value->begin(), value->end()}}
                                 : std::nullopt;
    }

    [[nodiscard]] auto done() const noexcept -> bool { return offset_ == input_.size(); }

  private:
    ByteView input_;
    std::size_t offset_{};
};

struct Binding final {
    RequestId request;
    RouteId route;
    Nonce nonce;
};

[[nodiscard]] auto read_binding(Reader &reader) -> std::optional<Binding> {
    const auto request = reader.array<16U>();
    const auto route = reader.array<16U>();
    const auto nonce = reader.array<32U>();
    if (!request.has_value() || !route.has_value() || !nonce.has_value()) {
        return std::nullopt;
    }
    Binding result{.request = {*request}, .route = {*route}, .nonce = {*nonce}};
    return valid_binding(result.request, result.route, result.nonce)
               ? std::optional<Binding>{result}
               : std::nullopt;
}

[[nodiscard]] auto payload_reader(const ByteView bytes, const RecordTag tag)
    -> std::optional<Reader> {
    if (bytes.size() < magic.size() + 1U || bytes.size() > maximum_record_bytes ||
        !std::ranges::equal(bytes.first(magic.size()), magic) ||
        bytes[magic.size()] != static_cast<std::byte>(tag)) {
        return std::nullopt;
    }
    return Reader{bytes.subspan(magic.size() + 1U)};
}

[[nodiscard]] auto invalid() -> std::unexpected<Error> {
    return std::unexpected{Error::invalid_input};
}

} // namespace

auto encode_status_challenge(const StatusChallenge &record) -> Result<Bytes> {
    if (!valid_binding(record.request_id, record.route_id, record.target_nonce) ||
        !valid_boot(record.target_boot_identity) || !valid_identity(record.target_broker) ||
        !valid_identity(record.requester_broker) || record.requester_uid == 0U ||
        record.response_deadline <= std::chrono::nanoseconds{0} ||
        record.response_deadline > maximum_deadline) {
        return invalid();
    }
    Bytes result = begin_record(RecordTag::challenge);
    append_binding(result, record.request_id, record.route_id, record.target_nonce);
    append_field(result, record.target_boot_identity.value);
    append_u64(result, record.policy_generation);
    append_field(result, record.target_broker.pinned_key);
    append_field(result, record.requester_broker.pinned_key);
    append_u32(result, record.requester_uid);
    append_u64(result, static_cast<std::uint64_t>(record.response_deadline.count()));
    return result.size() <= maximum_record_bytes ? Result<Bytes>{std::move(result)} : invalid();
}
auto decode_status_challenge(const ByteView bytes) -> Result<StatusChallenge> {
    auto reader = payload_reader(bytes, RecordTag::challenge);
    if (!reader.has_value()) {
        return invalid();
    }
    const auto binding = read_binding(*reader);
    const auto boot = reader->field(maximum_boot_bytes);
    const auto generation = reader->u64();
    const auto target = reader->field(maximum_broker_bytes);
    const auto requester = reader->field(maximum_broker_bytes);
    const auto uid = reader->u32();
    const auto deadline = reader->u64();
    if (!binding.has_value() || !boot.has_value() || !generation.has_value() ||
        !target.has_value() || !requester.has_value() || !uid.has_value() ||
        !deadline.has_value() || !reader->done() ||
        *deadline >
            static_cast<std::uint64_t>(
                std::chrono::duration_cast<std::chrono::nanoseconds>(maximum_deadline).count())) {
        return invalid();
    }
    StatusChallenge record{
        .request_id = binding->request,
        .route_id = binding->route,
        .target_nonce = binding->nonce,
        .target_boot_identity = {*boot},
        .policy_generation = *generation,
        .target_broker = {*target},
        .requester_broker = {*requester},
        .requester_uid = *uid,
        .response_deadline = std::chrono::nanoseconds{static_cast<std::int64_t>(*deadline)},
    };
    return encode_status_challenge(record).has_value() ? Result<StatusChallenge>{std::move(record)}
                                                       : Result<StatusChallenge>{invalid()};
}
auto status_challenge_digest(const StatusChallenge &record) -> Result<ChallengeDigest> {
    const auto encoded = encode_status_challenge(record);
    if (!encoded.has_value()) {
        return std::unexpected{encoded.error()};
    }
    std::array<unsigned char, digest_bytes> digest{};
    unsigned int length{};
    if (EVP_Digest(encoded->data(), encoded->size(), digest.data(), &length, EVP_sha256(),
                   nullptr) != 1 ||
        length != digest_bytes) {
        return std::unexpected{Error::unavailable};
    }
    ChallengeDigest result;
    result.value.reserve(digest_bytes);
    for (const auto byte : digest) {
        result.value.push_back(static_cast<std::byte>(byte));
    }
    return result;
}
auto encode_status_proof(const StatusProof &record) -> Result<Bytes> {
    if (!valid_binding(record.request_id, record.route_id, record.target_nonce) ||
        !valid_digest(record.challenge_digest) || !valid_identity(record.requester_broker) ||
        record.requester_uid == 0U) {
        return invalid();
    }
    Bytes result = begin_record(RecordTag::proof);
    append_binding(result, record.request_id, record.route_id, record.target_nonce);
    append_view(result, record.challenge_digest.value);
    append_field(result, record.requester_broker.pinned_key);
    append_u32(result, record.requester_uid);
    return result.size() <= maximum_record_bytes ? Result<Bytes>{std::move(result)} : invalid();
}
auto decode_status_proof(const ByteView bytes) -> Result<StatusProof> {
    auto reader = payload_reader(bytes, RecordTag::proof);
    if (!reader.has_value()) {
        return invalid();
    }
    const auto binding = read_binding(*reader);
    const auto digest = reader->array<digest_bytes>();
    const auto requester = reader->field(maximum_broker_bytes);
    const auto uid = reader->u32();
    if (!binding.has_value() || !digest.has_value() || !requester.has_value() || !uid.has_value() ||
        !reader->done()) {
        return invalid();
    }
    StatusProof record{
        .request_id = binding->request,
        .route_id = binding->route,
        .target_nonce = binding->nonce,
        .challenge_digest = {Bytes{digest->begin(), digest->end()}},
        .requester_broker = {*requester},
        .requester_uid = *uid,
    };
    return encode_status_proof(record).has_value() ? Result<StatusProof>{std::move(record)}
                                                   : Result<StatusProof>{invalid()};
}
auto encode_status_outcome(const StatusOutcome &record) -> Result<Bytes> {
    if (!valid_binding(record.request_id, record.route_id, record.target_nonce) ||
        !valid_digest(record.challenge_digest)) {
        return invalid();
    }
    Bytes result = begin_record(RecordTag::outcome);
    append_binding(result, record.request_id, record.route_id, record.target_nonce);
    append_view(result, record.challenge_digest.value);
    if (std::holds_alternative<Unknown>(record.outcome)) {
        append_u8(result, 0U);
    } else if (std::holds_alternative<NotStarted>(record.outcome)) {
        append_u8(result, 1U);
    } else if (std::holds_alternative<Committed>(record.outcome)) {
        append_u8(result, 2U);
    } else if (const auto *const finished = std::get_if<Finished>(&record.outcome);
               finished != nullptr) {
        if (const auto *const exited = std::get_if<Exited>(&finished->termination());
            exited != nullptr && exited->status >= 0 && exited->status <= 255) {
            append_u8(result, 3U);
            append_u32(result, static_cast<std::uint32_t>(exited->status));
        } else if (const auto *const signaled = std::get_if<Signaled>(&finished->termination());
                   signaled != nullptr && signaled->signal >= 1 && signaled->signal <= 64) {
            append_u8(result, 4U);
            append_u32(result, static_cast<std::uint32_t>(signaled->signal));
        } else {
            return invalid();
        }
    } else {
        return invalid();
    }
    return result.size() <= maximum_record_bytes ? Result<Bytes>{std::move(result)} : invalid();
}
auto decode_status_outcome(const ByteView bytes) -> Result<StatusOutcome> {
    auto reader = payload_reader(bytes, RecordTag::outcome);
    if (!reader.has_value()) {
        return invalid();
    }
    const auto binding = read_binding(*reader);
    const auto digest = reader->array<digest_bytes>();
    const auto tag = reader->u8();
    if (!binding.has_value() || !digest.has_value() || !tag.has_value()) {
        return invalid();
    }
    ExecutionOutcome value{Unknown{}};
    switch (*tag) {
    case 0U:
        break;
    case 1U:
        value = NotStarted{};
        break;
    case 2U:
        value = Committed{};
        break;
    case 3U: {
        const auto code = reader->u32();
        if (!code.has_value() || *code > 255U) {
            return invalid();
        }
        value = Finished{Exited{.status = static_cast<std::int32_t>(*code)}};
        break;
    }
    case 4U: {
        const auto signal = reader->u32();
        if (!signal.has_value() || *signal == 0U || *signal > 64U) {
            return invalid();
        }
        value = Finished{Signaled{.signal = static_cast<std::int32_t>(*signal)}};
        break;
    }
    default:
        return invalid();
    }
    if (!reader->done()) {
        return invalid();
    }
    return StatusOutcome{
        .request_id = binding->request,
        .route_id = binding->route,
        .target_nonce = binding->nonce,
        .challenge_digest = {Bytes{digest->begin(), digest->end()}},
        .outcome = value,
    };
}

} // namespace omarchy::privilege
