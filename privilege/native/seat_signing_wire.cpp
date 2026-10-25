#include "seat_signing_wire.hpp"

#include "seat_boot_proof.hpp"
#include "seat_observation.hpp"
#include "seat_observation_wire.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <limits>
#include <utility>
#include <variant>

namespace omarchy::privilege {
namespace {

constexpr std::array request_magic{
    std::byte{'S'},
    std::byte{'S'},
    std::byte{'Q'},
    std::byte{1},
};
constexpr std::array response_magic{
    std::byte{'S'},
    std::byte{'S'},
    std::byte{'A'},
    std::byte{1},
};
constexpr std::byte success_tag{0U};
constexpr std::byte refusal_tag{0xFFU};
constexpr std::size_t maximum_target_challenge_bytes{Limits::maximum_frame_bytes};
// The root issuer and verifier use the protocol frame bound. Individual fields may reach that
// bound only when the enclosing writer can still produce one bounded packet.
constexpr std::size_t maximum_signature_bytes{Limits::maximum_frame_bytes};
constexpr std::size_t maximum_boot_proof_bytes{std::size_t{4U} * 1024U};
constexpr std::size_t maximum_observation_bytes{std::size_t{2U} * 1024U};
constexpr std::size_t maximum_freshness_frame_bytes{std::size_t{4U} * 1024U};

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
    explicit Reader(const ByteView input) noexcept : input_{input} {}

    [[nodiscard]] auto at_end() const noexcept -> bool { return offset_ == input_.size(); }

    [[nodiscard]] auto byte() -> Result<std::byte> {
        if (offset_ == input_.size()) {
            return std::unexpected{Error::invalid_input};
        }
        return input_[offset_++];
    }

    [[nodiscard]] auto u32() -> Result<std::uint32_t> {
        std::uint32_t result{};
        for (unsigned int index{}; index < 4U; ++index) {
            const auto value = byte();
            if (!value.has_value()) {
                return std::unexpected{value.error()};
            }
            result = (result << 8U) | std::to_integer<std::uint8_t>(*value);
        }
        return result;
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

[[nodiscard]] auto valid_metadata(const SeatSigningPacketMetadata &metadata) noexcept -> bool {
    return metadata.received_file_descriptors == 0U && !metadata.packet_truncated &&
           !metadata.control_truncated;
}

[[nodiscard]] auto has_header(const ByteView frame, const ByteView magic) noexcept -> bool {
    return frame.size() >= magic.size() + 1U && frame.size() <= Limits::maximum_frame_bytes &&
           std::ranges::equal(frame.first(magic.size()), magic);
}

[[nodiscard]] auto valid_operation(const std::byte value) noexcept -> bool {
    const auto operation = std::to_integer<std::uint8_t>(value);
    return operation == static_cast<std::uint8_t>(SeatSigningOperation::boot_proof) ||
           operation == static_cast<std::uint8_t>(SeatSigningOperation::observation);
}

[[nodiscard]] auto operation_from_byte(const std::byte value) -> Result<SeatSigningOperation> {
    if (!valid_operation(value)) {
        return std::unexpected{Error::invalid_input};
    }
    return static_cast<SeatSigningOperation>(value);
}

[[nodiscard]] auto valid_error(const Error error) noexcept -> bool {
    switch (error) {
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

[[nodiscard]] auto error_to_byte(const Error error) -> std::byte {
    switch (error) {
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

[[nodiscard]] auto write_boot_request(Writer &writer,
                                      const SeatSigningBootProofWireRequest &request) -> bool {
    return writer.blob(request.target_challenge_record, maximum_target_challenge_bytes) &&
           writer.blob(request.target_challenge_signature, maximum_signature_bytes);
}

[[nodiscard]] auto read_boot_request(Reader &reader) -> Result<SeatSigningBootProofWireRequest> {
    const auto record = reader.blob(maximum_target_challenge_bytes);
    const auto signature = record.has_value() ? reader.blob(maximum_signature_bytes)
                                              : Result<Bytes>{std::unexpected{record.error()}};
    if (!record.has_value() || !signature.has_value() || !reader.at_end()) {
        return std::unexpected{Error::invalid_input};
    }
    return SeatSigningBootProofWireRequest{
        .target_challenge_record = *record,
        .target_challenge_signature = *signature,
    };
}

[[nodiscard]] auto write_observation_request(Writer &writer,
                                             const SeatSigningObservationWireRequest &request)
    -> bool {
    const auto frame = encode_seat_observation_wire_request({.challenge = request.challenge});
    return frame.has_value() && writer.blob(*frame, maximum_freshness_frame_bytes);
}

[[nodiscard]] auto read_observation_request(Reader &reader)
    -> Result<SeatSigningObservationWireRequest> {
    const auto frame = reader.blob(maximum_freshness_frame_bytes);
    const auto request = frame.has_value()
                             ? decode_seat_observation_wire_request(*frame, {})
                             : Result<SeatObservationWireRequest>{std::unexpected{frame.error()}};
    if (!request.has_value() || !reader.at_end()) {
        return std::unexpected{Error::invalid_input};
    }
    return SeatSigningObservationWireRequest{.challenge = request->challenge};
}

[[nodiscard]] auto write_boot_success(Writer &writer,
                                      const SeatSigningBootProofWireSuccess &success) -> bool {
    const auto record = encode_seat_boot_proof_record(success.proof.proof);
    return record.has_value() && writer.blob(*record, maximum_boot_proof_bytes) &&
           writer.blob(success.proof.signature, maximum_signature_bytes);
}

[[nodiscard]] auto read_boot_success(Reader &reader) -> Result<SeatSigningBootProofWireSuccess> {
    const auto record = reader.blob(maximum_boot_proof_bytes);
    const auto signature = record.has_value() ? reader.blob(maximum_signature_bytes)
                                              : Result<Bytes>{std::unexpected{record.error()}};
    const auto proof = record.has_value() ? decode_seat_boot_proof_record(*record)
                                          : Result<SeatBootProof>{std::unexpected{record.error()}};
    if (!signature.has_value() || !proof.has_value() || !reader.at_end()) {
        return std::unexpected{Error::invalid_input};
    }
    return SeatSigningBootProofWireSuccess{.proof = {.proof = *proof, .signature = *signature}};
}

[[nodiscard]] auto write_observation_success(Writer &writer,
                                             const SeatSigningObservationWireSuccess &success)
    -> bool {
    const auto record = encode_seat_observation_record(success.observation.observation);
    return record.has_value() && writer.blob(*record, maximum_observation_bytes) &&
           writer.blob(success.observation.signature, maximum_signature_bytes);
}

[[nodiscard]] auto read_observation_success(Reader &reader)
    -> Result<SeatSigningObservationWireSuccess> {
    const auto record = reader.blob(maximum_observation_bytes);
    const auto signature = record.has_value() ? reader.blob(maximum_signature_bytes)
                                              : Result<Bytes>{std::unexpected{record.error()}};
    const auto observation = record.has_value()
                                 ? decode_seat_observation_record(*record)
                                 : Result<SeatObservation>{std::unexpected{record.error()}};
    if (!signature.has_value() || !observation.has_value() || !reader.at_end()) {
        return std::unexpected{Error::invalid_input};
    }
    return SeatSigningObservationWireSuccess{
        .observation = {.observation = *observation, .signature = *signature},
    };
}

} // namespace

auto is_seat_signing_wire_request(const ByteView frame) -> bool {
    return frame.size() >= request_magic.size() &&
           std::ranges::equal(frame.first(request_magic.size()), request_magic);
}

auto is_seat_signing_wire_response(const ByteView frame) -> bool {
    return frame.size() >= response_magic.size() &&
           std::ranges::equal(frame.first(response_magic.size()), response_magic);
}

auto encode_seat_signing_wire_request(const SeatSigningWireRequest &request) -> Result<Bytes> {
    Writer writer;
    if (!writer.bytes(request_magic)) {
        return std::unexpected{Error::invalid_input};
    }
    if (const auto *const boot = std::get_if<SeatSigningBootProofWireRequest>(&request);
        boot != nullptr) {
        if (!writer.byte(static_cast<std::byte>(SeatSigningOperation::boot_proof)) ||
            !write_boot_request(writer, *boot)) {
            return std::unexpected{Error::invalid_input};
        }
    } else if (const auto *const observation =
                   std::get_if<SeatSigningObservationWireRequest>(&request);
               observation != nullptr) {
        if (!writer.byte(static_cast<std::byte>(SeatSigningOperation::observation)) ||
            !write_observation_request(writer, *observation)) {
            return std::unexpected{Error::invalid_input};
        }
    } else {
        return std::unexpected{Error::invalid_input};
    }
    return std::move(writer).release();
}

auto decode_seat_signing_wire_request(const ByteView frame,
                                      const SeatSigningPacketMetadata &metadata)
    -> Result<SeatSigningWireRequest> {
    if (!valid_metadata(metadata) || !has_header(frame, request_magic)) {
        return std::unexpected{Error::invalid_input};
    }
    Reader reader{frame.subspan(request_magic.size())};
    const auto operation = reader.byte();
    const auto decoded = operation.has_value()
                             ? operation_from_byte(*operation)
                             : Result<SeatSigningOperation>{std::unexpected{operation.error()}};
    if (!decoded.has_value()) {
        return std::unexpected{Error::invalid_input};
    }
    if (*decoded == SeatSigningOperation::boot_proof) {
        auto request = read_boot_request(reader);
        return request.has_value()
                   ? Result<SeatSigningWireRequest>{std::move(*request)}
                   : Result<SeatSigningWireRequest>{std::unexpected{request.error()}};
    }
    auto request = read_observation_request(reader);
    return request.has_value() ? Result<SeatSigningWireRequest>{std::move(*request)}
                               : Result<SeatSigningWireRequest>{std::unexpected{request.error()}};
}

auto encode_seat_signing_wire_response(const SeatSigningWireResponse &response) -> Result<Bytes> {
    Writer writer;
    if (!writer.bytes(response_magic)) {
        return std::unexpected{Error::invalid_input};
    }
    if (const auto *const boot = std::get_if<SeatSigningBootProofWireSuccess>(&response);
        boot != nullptr) {
        if (!writer.byte(static_cast<std::byte>(SeatSigningOperation::boot_proof)) ||
            !writer.byte(success_tag) || !write_boot_success(writer, *boot)) {
            return std::unexpected{Error::invalid_input};
        }
    } else if (const auto *const observation =
                   std::get_if<SeatSigningObservationWireSuccess>(&response);
               observation != nullptr) {
        if (!writer.byte(static_cast<std::byte>(SeatSigningOperation::observation)) ||
            !writer.byte(success_tag) || !write_observation_success(writer, *observation)) {
            return std::unexpected{Error::invalid_input};
        }
    } else if (const auto *const refusal = std::get_if<SeatSigningWireRefusal>(&response);
               refusal != nullptr) {
        const auto operation =
            static_cast<std::byte>(static_cast<std::uint8_t>(refusal->operation));
        if (!valid_error(refusal->error) || !valid_operation(operation) ||
            !writer.byte(operation) || !writer.byte(refusal_tag) ||
            !writer.byte(error_to_byte(refusal->error))) {
            return std::unexpected{Error::invalid_input};
        }
    } else {
        return std::unexpected{Error::invalid_input};
    }
    return std::move(writer).release();
}

auto decode_seat_signing_wire_response(const ByteView frame,
                                       const SeatSigningPacketMetadata &metadata,
                                       const SeatSigningOperation expected)
    -> Result<SeatSigningWireResponse> {
    if (!valid_metadata(metadata) || !has_header(frame, response_magic)) {
        return std::unexpected{Error::invalid_input};
    }
    Reader reader{frame.subspan(response_magic.size())};
    const auto operation = reader.byte();
    const auto decoded = operation.has_value()
                             ? operation_from_byte(*operation)
                             : Result<SeatSigningOperation>{std::unexpected{operation.error()}};
    const auto tag =
        decoded.has_value() ? reader.byte() : Result<std::byte>{std::unexpected{decoded.error()}};
    if (!decoded.has_value() || !tag.has_value() || *decoded != expected) {
        return std::unexpected{Error::invalid_input};
    }
    if (*tag == refusal_tag) {
        const auto error = reader.byte();
        const auto parsed = error.has_value() ? error_from_byte(*error)
                                              : Result<Error>{std::unexpected{error.error()}};
        if (!parsed.has_value() || !reader.at_end()) {
            return std::unexpected{Error::invalid_input};
        }
        return SeatSigningWireRefusal{.operation = *decoded, .error = *parsed};
    }
    if (*tag != success_tag) {
        return std::unexpected{Error::invalid_input};
    }
    if (*decoded == SeatSigningOperation::boot_proof) {
        auto response = read_boot_success(reader);
        return response.has_value()
                   ? Result<SeatSigningWireResponse>{std::move(*response)}
                   : Result<SeatSigningWireResponse>{std::unexpected{response.error()}};
    }
    auto response = read_observation_success(reader);
    return response.has_value()
               ? Result<SeatSigningWireResponse>{std::move(*response)}
               : Result<SeatSigningWireResponse>{std::unexpected{response.error()}};
}

} // namespace omarchy::privilege
