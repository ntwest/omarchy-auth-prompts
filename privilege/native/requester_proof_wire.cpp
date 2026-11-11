#include "requester_proof_wire.hpp"

#include "broker.hpp"
#include "protocol.hpp"
#include "requester_origin_proof.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <limits>
#include <span>
#include <utility>
#include <variant>

namespace omarchy::privilege {
namespace {

constexpr std::array request_magic{
    std::byte{'P'}, std::byte{'R'}, std::byte{'P'}, std::byte{'Q'}, std::byte{1},
};
constexpr std::array response_magic{
    std::byte{'P'}, std::byte{'R'}, std::byte{'P'}, std::byte{'A'}, std::byte{1},
};
constexpr std::byte success_tag{0U};
constexpr std::byte refusal_tag{0xFFU};
constexpr std::size_t header_bytes{request_magic.size()};
constexpr std::size_t maximum_boot_identity_bytes{32U};
constexpr std::size_t maximum_origin_record_bytes{2'048U};

template <std::size_t Size>
[[nodiscard]] auto nonzero(const std::array<std::byte, Size> &value) noexcept -> bool {
    return std::ranges::any_of(value, [](const std::byte byte) { return byte != std::byte{}; });
}

[[nodiscard]] auto valid_error(const Error value) noexcept -> bool {
    switch (value) {
    case Error::invalid_input:
    case Error::unsupported_operation:
    case Error::denied:
    case Error::expired:
    case Error::cancelled:
    case Error::unavailable:
    case Error::unknown_execution_outcome:
        return true;
    }
    return false;
}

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

    template <std::size_t Size>
    [[nodiscard]] auto identifier() -> Result<std::array<std::byte, Size>> {
        if (Size > input_.size() - offset_) {
            return std::unexpected{Error::invalid_input};
        }
        std::array<std::byte, Size> value{};
        std::ranges::copy(input_.subspan(offset_, Size), value.begin());
        offset_ += Size;
        return value;
    }

    [[nodiscard]] auto blob(const std::size_t maximum) -> Result<Bytes> {
        const auto size = u32();
        if (!size.has_value() || *size == 0U || *size > maximum ||
            *size > input_.size() - offset_) {
            return std::unexpected{Error::invalid_input};
        }
        const auto length = static_cast<std::size_t>(*size);
        const ByteView value = input_.subspan(offset_, length);
        offset_ += length;
        return Bytes{value.begin(), value.end()};
    }

  private:
    ByteView input_;
    std::size_t offset_{};
};

[[nodiscard]] auto canonical_request(const RequesterProofWireRequest &request) -> Result<Bytes> {
    const auto record = encode_invocation_record(request.invocation);
    const auto digest = record.has_value()
                            ? invocation_digest(request.invocation)
                            : Result<ChallengeDigest>{std::unexpected{record.error()}};
    if (!record.has_value() || !digest.has_value() || !nonzero(request.notice.request_id.value) ||
        !nonzero(request.notice.route_id.value) || !nonzero(request.notice.target_nonce.value) ||
        request.notice.target_boot_identity.value.size() != maximum_boot_identity_bytes ||
        request.notice.target_policy_generation == 0U ||
        request.notice.invocation_digest.value != digest->value) {
        return std::unexpected{Error::invalid_input};
    }
    return *record;
}

[[nodiscard]] auto canonical_success(const RequesterProofWireSuccess &success) -> bool {
    const auto decoded = decode_origin_attestation_record(success.record, success.signature);
    const auto record = decoded.has_value() ? encode_origin_attestation_record(*decoded)
                                            : Result<Bytes>{std::unexpected{Error::invalid_input}};
    return decoded.has_value() && record.has_value() && *record == success.record &&
           decoded->route_id.value == success.attestation.route_id.value &&
           decoded->request_id.value == success.attestation.request_id.value &&
           decoded->target_nonce.value == success.attestation.target_nonce.value &&
           decoded->requester_caller.uid == success.attestation.requester_caller.uid &&
           decoded->requester_caller.pid == success.attestation.requester_caller.pid &&
           decoded->requester_caller.start_identity ==
               success.attestation.requester_caller.start_identity &&
           decoded->invocation_digest.value == success.attestation.invocation_digest.value &&
           decoded->requester_broker.pinned_key ==
               success.attestation.requester_broker.pinned_key &&
           decoded->signature == success.attestation.signature &&
           success.attestation.signature == success.signature && !success.signature.empty();
}

[[nodiscard]] auto frame_has_header(const ByteView frame, const ByteView magic) -> bool {
    return frame.size() >= header_bytes && frame.size() <= Limits::maximum_frame_bytes &&
           std::ranges::equal(frame.first(magic.size()), magic);
}

[[nodiscard]] auto valid_metadata(const RequesterProofPacketMetadata &metadata) noexcept -> bool {
    return !metadata.packet_truncated && !metadata.control_truncated &&
           metadata.received_file_descriptors == 0U;
}

} // namespace

auto is_requester_proof_wire_request(const ByteView frame) -> bool {
    return frame.size() >= request_magic.size() &&
           std::ranges::equal(frame.first(request_magic.size()), request_magic);
}

auto is_requester_proof_wire_response(const ByteView frame) -> bool {
    return frame.size() >= response_magic.size() &&
           std::ranges::equal(frame.first(response_magic.size()), response_magic);
}

auto encode_requester_proof_wire_request(const RequesterProofWireRequest &request)
    -> Result<Bytes> {
    const auto invocation_record = canonical_request(request);
    Writer writer;
    if (!invocation_record.has_value() || !writer.bytes(request_magic) ||
        !writer.bytes(request.notice.request_id.value) ||
        !writer.bytes(request.notice.route_id.value) ||
        !writer.bytes(request.notice.target_nonce.value) ||
        !writer.blob(request.notice.target_boot_identity.value, maximum_boot_identity_bytes) ||
        !writer.u64(request.notice.target_policy_generation) ||
        !writer.bytes(request.notice.invocation_digest.value) ||
        !writer.blob(*invocation_record, Limits::maximum_frame_bytes)) {
        return std::unexpected{Error::invalid_input};
    }
    return std::move(writer).release();
}

auto decode_requester_proof_wire_request(const ByteView frame,
                                         const RequesterProofPacketMetadata &metadata)
    -> Result<RequesterProofWireRequest> {
    if (!valid_metadata(metadata) || !frame_has_header(frame, request_magic)) {
        return std::unexpected{Error::invalid_input};
    }
    Reader reader{frame.subspan(request_magic.size())};
    const auto request_id = reader.identifier<16U>();
    const auto route_id = reader.identifier<16U>();
    const auto nonce = reader.identifier<32U>();
    const auto boot = reader.blob(maximum_boot_identity_bytes);
    const auto generation = reader.u64();
    const auto digest = reader.identifier<32U>();
    const auto invocation_record = reader.blob(Limits::maximum_frame_bytes);
    if (!request_id.has_value() || !route_id.has_value() || !nonce.has_value() ||
        !boot.has_value() || !generation.has_value() || !digest.has_value() ||
        !invocation_record.has_value() || !reader.at_end()) {
        return std::unexpected{Error::invalid_input};
    }
    const auto invocation = decode_invocation_record(*invocation_record);
    const auto canonical = invocation.has_value()
                               ? encode_invocation_record(*invocation)
                               : Result<Bytes>{std::unexpected{Error::invalid_input}};
    const auto calculated = invocation.has_value()
                                ? invocation_digest(*invocation)
                                : Result<ChallengeDigest>{std::unexpected{Error::invalid_input}};
    if (!invocation.has_value() || !canonical.has_value() || *canonical != *invocation_record ||
        !calculated.has_value()) {
        return std::unexpected{Error::invalid_input};
    }
    RequesterProofWireRequest result{
        .notice =
            {
                .request_id = {.value = *request_id},
                .route_id = {.value = *route_id},
                .target_nonce = {.value = *nonce},
                .target_boot_identity = {.value = *boot},
                .target_policy_generation = *generation,
                .invocation_digest = {.value = Bytes{digest->begin(), digest->end()}},
            },
        .invocation = *invocation,
    };
    if (!nonzero(result.notice.request_id.value) || !nonzero(result.notice.route_id.value) ||
        !nonzero(result.notice.target_nonce.value) ||
        result.notice.target_boot_identity.value.size() != maximum_boot_identity_bytes ||
        result.notice.target_policy_generation == 0U ||
        result.notice.invocation_digest.value != calculated->value) {
        return std::unexpected{Error::invalid_input};
    }
    return result;
}

auto encode_requester_proof_wire_response(const RequesterProofWireResponse &response)
    -> Result<Bytes> {
    Writer writer;
    if (!writer.bytes(response_magic)) {
        return std::unexpected{Error::invalid_input};
    }
    if (const auto *const success = std::get_if<RequesterProofWireSuccess>(&response);
        success != nullptr) {
        if (!canonical_success(*success) || !writer.byte(success_tag) ||
            !writer.blob(success->record, maximum_origin_record_bytes) ||
            !writer.blob(success->signature, Limits::maximum_frame_bytes)) {
            return std::unexpected{Error::invalid_input};
        }
        return std::move(writer).release();
    }
    const auto *const refusal = std::get_if<RequesterProofWireRefusal>(&response);
    if (refusal == nullptr || !valid_error(refusal->error) || !writer.byte(refusal_tag) ||
        !writer.byte(static_cast<std::byte>(refusal->error))) {
        return std::unexpected{Error::invalid_input};
    }
    return std::move(writer).release();
}

auto decode_requester_proof_wire_response(const ByteView frame,
                                          const RequesterProofPacketMetadata &metadata)
    -> Result<RequesterProofWireResponse> {
    if (!valid_metadata(metadata) || !frame_has_header(frame, response_magic)) {
        return std::unexpected{Error::invalid_input};
    }
    Reader reader{frame.subspan(response_magic.size())};
    const auto tag = reader.byte();
    if (!tag.has_value()) {
        return std::unexpected{tag.error()};
    }
    if (*tag == refusal_tag) {
        const auto error = reader.byte();
        if (!error.has_value() || !reader.at_end()) {
            return std::unexpected{Error::invalid_input};
        }
        const auto value = static_cast<Error>(std::to_integer<std::uint8_t>(*error));
        return valid_error(value)
                   ? Result<RequesterProofWireResponse>{RequesterProofWireRefusal{.error = value}}
                   : Result<RequesterProofWireResponse>{std::unexpected{Error::invalid_input}};
    }
    if (*tag != success_tag) {
        return std::unexpected{Error::invalid_input};
    }
    const auto record = reader.blob(maximum_origin_record_bytes);
    const auto signature = record.has_value() ? reader.blob(Limits::maximum_frame_bytes)
                                              : Result<Bytes>{std::unexpected{record.error()}};
    if (!record.has_value() || !signature.has_value() || !reader.at_end()) {
        return std::unexpected{Error::invalid_input};
    }
    const auto attestation = decode_origin_attestation_record(*record, *signature);
    if (!attestation.has_value()) {
        return std::unexpected{Error::invalid_input};
    }
    RequesterProofWireSuccess result{
        .attestation = *attestation,
        .record = *record,
        .signature = *signature,
    };
    return canonical_success(result)
               ? Result<RequesterProofWireResponse>{std::move(result)}
               : Result<RequesterProofWireResponse>{std::unexpected{Error::invalid_input}};
}

} // namespace omarchy::privilege
