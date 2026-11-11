#include "requester_status_proof_wire.hpp"

#include "requester_status_proof.hpp"
#include "status_protocol.hpp"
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
    std::byte{'P'}, std::byte{'S'}, std::byte{'P'}, std::byte{'Q'}, std::byte{1},
};
constexpr std::array response_magic{
    std::byte{'P'}, std::byte{'S'}, std::byte{'P'}, std::byte{'A'}, std::byte{1},
};
constexpr std::byte success_tag{0U};
constexpr std::byte refusal_tag{0xFFU};
constexpr std::size_t maximum_status_record_bytes{2'048U};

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

[[nodiscard]] auto valid_metadata(const RequesterStatusProofPacketMetadata &metadata) noexcept
    -> bool {
    return metadata.received_file_descriptors == 0U && !metadata.packet_truncated &&
           !metadata.control_truncated;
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

[[nodiscard]] auto error_to_byte(const Error value) -> std::byte {
    switch (value) {
    case Error::invalid_input:
        return std::byte{0U};
    case Error::unsupported_operation:
        return std::byte{1U};
    case Error::denied:
        return std::byte{2U};
    case Error::expired:
        return std::byte{3U};
    case Error::cancelled:
        return std::byte{4U};
    case Error::unavailable:
        return std::byte{5U};
    case Error::unknown_execution_outcome:
        return std::byte{6U};
    }
    return std::byte{0xFFU};
}

[[nodiscard]] auto error_from_byte(const std::byte value) -> Result<Error> {
    switch (std::to_integer<std::uint8_t>(value)) {
    case 0U:
        return Error::invalid_input;
    case 1U:
        return Error::unsupported_operation;
    case 2U:
        return Error::denied;
    case 3U:
        return Error::expired;
    case 4U:
        return Error::cancelled;
    case 5U:
        return Error::unavailable;
    case 6U:
        return Error::unknown_execution_outcome;
    default:
        return std::unexpected{Error::invalid_input};
    }
}

[[nodiscard]] auto frame_has_header(const ByteView frame, const ByteView magic) -> bool {
    return frame.size() >= magic.size() && frame.size() <= Limits::maximum_frame_bytes &&
           std::ranges::equal(frame.first(magic.size()), magic);
}

[[nodiscard]] auto canonical_challenge(const SignedTargetStatusChallenge &challenge) -> bool {
    const auto decoded = decode_status_challenge(challenge.record);
    const auto record = decoded.has_value() ? encode_status_challenge(*decoded)
                                            : Result<Bytes>{std::unexpected{Error::invalid_input}};
    return decoded.has_value() && record.has_value() && *record == challenge.record &&
           !challenge.signature.empty() &&
           challenge.signature.size() <= Limits::maximum_frame_bytes;
}

[[nodiscard]] auto canonical_proof(const SignedRequesterStatusProof &proof) -> bool {
    const auto decoded = decode_status_proof(proof.record);
    const auto record = decoded.has_value() ? encode_status_proof(*decoded)
                                            : Result<Bytes>{std::unexpected{Error::invalid_input}};
    return decoded.has_value() && record.has_value() && *record == proof.record &&
           !proof.signature.empty() && proof.signature.size() <= Limits::maximum_frame_bytes;
}

[[nodiscard]] auto decode_challenge(const Bytes &record, const Bytes &signature)
    -> Result<SignedTargetStatusChallenge> {
    const SignedTargetStatusChallenge result{.record = record, .signature = signature};
    return canonical_challenge(result)
               ? Result<SignedTargetStatusChallenge>{result}
               : Result<SignedTargetStatusChallenge>{std::unexpected{Error::invalid_input}};
}

[[nodiscard]] auto decode_proof(const Bytes &record, const Bytes &signature)
    -> Result<SignedRequesterStatusProof> {
    const SignedRequesterStatusProof result{.record = record, .signature = signature};
    return canonical_proof(result)
               ? Result<SignedRequesterStatusProof>{result}
               : Result<SignedRequesterStatusProof>{std::unexpected{Error::invalid_input}};
}

} // namespace

auto is_requester_status_proof_wire_request(const ByteView frame) -> bool {
    return frame.size() >= request_magic.size() &&
           std::ranges::equal(frame.first(request_magic.size()), request_magic);
}

auto is_requester_status_proof_wire_response(const ByteView frame) -> bool {
    return frame.size() >= response_magic.size() &&
           std::ranges::equal(frame.first(response_magic.size()), response_magic);
}

auto encode_requester_status_proof_wire_request(const RequesterStatusProofWireRequest &request)
    -> Result<Bytes> {
    Writer writer;
    if (!canonical_challenge(request.challenge) || !writer.bytes(request_magic) ||
        !writer.blob(request.challenge.record, maximum_status_record_bytes) ||
        !writer.blob(request.challenge.signature, Limits::maximum_frame_bytes)) {
        return std::unexpected{Error::invalid_input};
    }
    return std::move(writer).release();
}

auto decode_requester_status_proof_wire_request(const ByteView frame,
                                                const RequesterStatusProofPacketMetadata &metadata)
    -> Result<RequesterStatusProofWireRequest> {
    if (!valid_metadata(metadata) || !frame_has_header(frame, request_magic)) {
        return std::unexpected{Error::invalid_input};
    }
    Reader reader{frame.subspan(request_magic.size())};
    const auto record = reader.blob(maximum_status_record_bytes);
    const auto signature = record.has_value() ? reader.blob(Limits::maximum_frame_bytes)
                                              : Result<Bytes>{std::unexpected{record.error()}};
    if (!record.has_value() || !signature.has_value() || !reader.at_end()) {
        return std::unexpected{Error::invalid_input};
    }
    const auto challenge = decode_challenge(*record, *signature);
    return challenge.has_value()
               ? Result<RequesterStatusProofWireRequest>{{.challenge = *challenge}}
               : Result<RequesterStatusProofWireRequest>{std::unexpected{challenge.error()}};
}

auto encode_requester_status_proof_wire_response(const RequesterStatusProofWireResponse &response)
    -> Result<Bytes> {
    Writer writer;
    if (!writer.bytes(response_magic)) {
        return std::unexpected{Error::invalid_input};
    }
    if (const auto *const refusal = std::get_if<RequesterStatusProofWireRefusal>(&response);
        refusal != nullptr) {
        if (!valid_error(refusal->error) || !writer.byte(refusal_tag) ||
            !writer.byte(error_to_byte(refusal->error))) {
            return std::unexpected{Error::invalid_input};
        }
        return std::move(writer).release();
    }
    const auto *const success = std::get_if<RequesterStatusProofWireSuccess>(&response);
    if (success == nullptr || !canonical_proof(success->proof) || !writer.byte(success_tag) ||
        !writer.blob(success->proof.record, maximum_status_record_bytes) ||
        !writer.blob(success->proof.signature, Limits::maximum_frame_bytes)) {
        return std::unexpected{Error::invalid_input};
    }
    return std::move(writer).release();
}

auto decode_requester_status_proof_wire_response(const ByteView frame,
                                                 const RequesterStatusProofPacketMetadata &metadata)
    -> Result<RequesterStatusProofWireResponse> {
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
        const auto decoded = error.has_value() ? error_from_byte(*error)
                                               : Result<Error>{std::unexpected{error.error()}};
        if (!decoded.has_value() || !reader.at_end()) {
            return std::unexpected{Error::invalid_input};
        }
        return RequesterStatusProofWireResponse{RequesterStatusProofWireRefusal{.error = *decoded}};
    }
    if (*tag != success_tag) {
        return std::unexpected{Error::invalid_input};
    }
    const auto record = reader.blob(maximum_status_record_bytes);
    const auto signature = record.has_value() ? reader.blob(Limits::maximum_frame_bytes)
                                              : Result<Bytes>{std::unexpected{record.error()}};
    if (!record.has_value() || !signature.has_value() || !reader.at_end()) {
        return std::unexpected{Error::invalid_input};
    }
    const auto proof = decode_proof(*record, *signature);
    return proof.has_value()
               ? Result<RequesterStatusProofWireResponse>{RequesterStatusProofWireSuccess{
                     .proof = *proof,
                 }}
               : Result<RequesterStatusProofWireResponse>{std::unexpected{proof.error()}};
}

} // namespace omarchy::privilege
