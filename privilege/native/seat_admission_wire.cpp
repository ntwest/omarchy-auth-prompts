#include "seat_admission_wire.hpp"

#include "protocol.hpp"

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
    std::byte{'S'},
    std::byte{'A'},
    std::byte{'Q'},
    std::byte{1},
};
constexpr std::array response_magic{
    std::byte{'S'},
    std::byte{'A'},
    std::byte{'A'},
    std::byte{1},
};
constexpr std::byte success_tag{0U};
constexpr std::byte refusal_tag{0xFFU};
constexpr std::size_t maximum_record_bytes{Limits::maximum_frame_bytes};

template <std::size_t Size>
[[nodiscard]] auto nonzero(const std::array<std::byte, Size> &value) noexcept -> bool {
    return std::ranges::any_of(value, [](const std::byte byte) { return byte != std::byte{}; });
}

[[nodiscard]] auto valid_operation(const std::byte value) noexcept -> bool {
    const auto operation = std::to_integer<std::uint8_t>(value);
    return operation == static_cast<std::uint8_t>(SeatAdmissionOperation::begin) ||
           operation == static_cast<std::uint8_t>(SeatAdmissionOperation::admit) ||
           operation == static_cast<std::uint8_t>(SeatAdmissionOperation::cancel) ||
           operation == static_cast<std::uint8_t>(SeatAdmissionOperation::approval);
}

[[nodiscard]] auto canonical_approval(const ByteView record) -> bool {
    const auto decoded = decode_approval_record_v2(record);
    if (!decoded.has_value()) {
        return false;
    }
    const auto encoded = encode_approval_record_v2(*decoded);
    return encoded.has_value() && std::ranges::equal(*encoded, record);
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

    [[nodiscard]] auto blob(const ByteView value) -> bool {
        if (value.empty() || value.size() > maximum_record_bytes ||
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

    [[nodiscard]] auto blob() -> Result<Bytes> {
        const auto size = u32();
        if (!size.has_value() || *size == 0U || *size > maximum_record_bytes ||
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

[[nodiscard]] auto metadata_is_valid(const SeatAdmissionPacketMetadata &metadata) noexcept -> bool {
    return !metadata.packet_truncated && !metadata.control_truncated &&
           metadata.received_file_descriptors == 0U;
}

[[nodiscard]] auto has_header(const ByteView frame, const ByteView magic) -> bool {
    return frame.size() >= magic.size() + 1U && frame.size() <= Limits::maximum_frame_bytes &&
           std::ranges::equal(frame.first(magic.size()), magic);
}

[[nodiscard]] auto write_begin(Writer &writer, const SeatAdmissionBeginWireRequest &request)
    -> bool {
    return nonzero(request.route_id.value) && writer.bytes(request.route_id.value) &&
           writer.blob(request.target_challenge_record) &&
           writer.blob(request.target_challenge_signature) &&
           writer.blob(request.requester_origin_record) &&
           writer.blob(request.requester_origin_signature);
}

[[nodiscard]] auto read_begin(Reader &reader) -> Result<SeatAdmissionBeginWireRequest> {
    auto route = reader.identifier<16U>();
    auto challenge =
        route.has_value() ? reader.blob() : Result<Bytes>{std::unexpected{route.error()}};
    auto challenge_signature =
        challenge.has_value() ? reader.blob() : Result<Bytes>{std::unexpected{challenge.error()}};
    auto origin = challenge_signature.has_value()
                      ? reader.blob()
                      : Result<Bytes>{std::unexpected{challenge_signature.error()}};
    auto origin_signature =
        origin.has_value() ? reader.blob() : Result<Bytes>{std::unexpected{origin.error()}};
    if (!route.has_value() || !challenge.has_value() || !challenge_signature.has_value() ||
        !origin.has_value() || !origin_signature.has_value() || !nonzero(*route)) {
        return std::unexpected{Error::invalid_input};
    }
    return SeatAdmissionBeginWireRequest{
        .route_id = {.value = *route},
        .target_challenge_record = std::move(*challenge),
        .target_challenge_signature = std::move(*challenge_signature),
        .requester_origin_record = std::move(*origin),
        .requester_origin_signature = std::move(*origin_signature),
    };
}

[[nodiscard]] auto read_approval_success(Reader &reader)
    -> Result<SeatAdmissionApprovalWireSuccess> {
    auto record = reader.blob();
    auto signature =
        record.has_value() ? reader.blob() : Result<Bytes>{std::unexpected{record.error()}};
    if (!record.has_value() || !signature.has_value() || !reader.at_end() ||
        !canonical_approval(*record)) {
        return std::unexpected{Error::invalid_input};
    }
    return SeatAdmissionApprovalWireSuccess{
        .approval_record = std::move(*record),
        .signature = std::move(*signature),
    };
}

[[nodiscard]] auto read_refusal(Reader &reader, const SeatAdmissionOperation operation)
    -> Result<SeatAdmissionWireRefusal> {
    const auto error = reader.byte();
    if (!error.has_value() || !reader.at_end()) {
        return std::unexpected{Error::invalid_input};
    }
    const auto value = static_cast<Error>(std::to_integer<std::uint8_t>(*error));
    if (!valid_error(value)) {
        return std::unexpected{Error::invalid_input};
    }
    return SeatAdmissionWireRefusal{.operation = operation, .error = value};
}

} // namespace

auto is_seat_admission_wire_request(const ByteView frame) -> bool {
    return frame.size() >= request_magic.size() &&
           std::ranges::equal(frame.first(request_magic.size()), request_magic);
}

auto is_seat_admission_wire_response(const ByteView frame) -> bool {
    return frame.size() >= response_magic.size() &&
           std::ranges::equal(frame.first(response_magic.size()), response_magic);
}

auto encode_seat_admission_wire_request(const SeatAdmissionWireRequestMessage &request)
    -> Result<Bytes> {
    Writer writer;
    if (!writer.bytes(request_magic)) {
        return std::unexpected{Error::invalid_input};
    }
    if (const auto *const begin = std::get_if<SeatAdmissionBeginWireRequest>(&request);
        begin != nullptr) {
        if (!writer.byte(static_cast<std::byte>(SeatAdmissionOperation::begin)) ||
            !write_begin(writer, *begin)) {
            return std::unexpected{Error::invalid_input};
        }
    } else if (const auto *const admit = std::get_if<SeatAdmissionWireRequest>(&request);
               admit != nullptr) {
        if (!writer.byte(static_cast<std::byte>(SeatAdmissionOperation::admit)) ||
            !write_begin(writer, admit->begin) || !writer.blob(admit->target_live_proof_record) ||
            !writer.blob(admit->target_live_proof_signature)) {
            return std::unexpected{Error::invalid_input};
        }
    } else if (const auto *const cancel = std::get_if<SeatAdmissionCancelWireRequest>(&request);
               cancel != nullptr) {
        if (!nonzero(cancel->request_id.value) ||
            !writer.byte(static_cast<std::byte>(SeatAdmissionOperation::cancel)) ||
            !writer.bytes(cancel->request_id.value)) {
            return std::unexpected{Error::invalid_input};
        }
    } else if (const auto *const approval = std::get_if<SeatAdmissionApprovalWireRequest>(&request);
               approval != nullptr) {
        if (!nonzero(approval->request_id.value) ||
            !writer.byte(static_cast<std::byte>(SeatAdmissionOperation::approval)) ||
            !writer.bytes(approval->request_id.value)) {
            return std::unexpected{Error::invalid_input};
        }
    } else {
        return std::unexpected{Error::invalid_input};
    }
    return std::move(writer).release();
}

auto decode_seat_admission_wire_request(ByteView frame, const SeatAdmissionPacketMetadata &metadata)
    -> Result<SeatAdmissionWireRequestMessage> {
    if (!metadata_is_valid(metadata) || !has_header(frame, request_magic)) {
        return std::unexpected{Error::invalid_input};
    }
    Reader reader{frame.subspan(request_magic.size())};
    const auto operation = reader.byte();
    if (!operation.has_value() || !valid_operation(*operation)) {
        return std::unexpected{Error::invalid_input};
    }
    const auto type =
        static_cast<SeatAdmissionOperation>(std::to_integer<std::uint8_t>(*operation));
    if (type == SeatAdmissionOperation::begin) {
        auto begin = read_begin(reader);
        return begin.has_value() && reader.at_end()
                   ? Result<SeatAdmissionWireRequestMessage>{std::move(*begin)}
                   : Result<SeatAdmissionWireRequestMessage>{std::unexpected{Error::invalid_input}};
    }
    if (type == SeatAdmissionOperation::admit) {
        auto begin = read_begin(reader);
        auto live_proof =
            begin.has_value() ? reader.blob() : Result<Bytes>{std::unexpected{begin.error()}};
        auto live_signature = live_proof.has_value()
                                  ? reader.blob()
                                  : Result<Bytes>{std::unexpected{live_proof.error()}};
        if (!begin.has_value() || !live_proof.has_value() || !live_signature.has_value() ||
            !reader.at_end()) {
            return std::unexpected{Error::invalid_input};
        }
        return SeatAdmissionWireRequest{
            .begin = std::move(*begin),
            .target_live_proof_record = std::move(*live_proof),
            .target_live_proof_signature = std::move(*live_signature),
        };
    }
    const auto request_id = reader.identifier<16U>();
    if (!request_id.has_value() || !reader.at_end() || !nonzero(*request_id)) {
        return std::unexpected{Error::invalid_input};
    }
    if (type == SeatAdmissionOperation::approval) {
        return SeatAdmissionApprovalWireRequest{.request_id = {.value = *request_id}};
    }
    return SeatAdmissionCancelWireRequest{.request_id = {.value = *request_id}};
}

auto encode_seat_admission_wire_response(const SeatAdmissionWireResponse &response)
    -> Result<Bytes> {
    Writer writer;
    if (!writer.bytes(response_magic)) {
        return std::unexpected{Error::invalid_input};
    }
    if (const auto *const begin = std::get_if<SeatAdmissionBeginWireSuccess>(&response);
        begin != nullptr) {
        if (!nonzero(begin->nonce.value) ||
            !writer.byte(static_cast<std::byte>(SeatAdmissionOperation::begin)) ||
            !writer.byte(success_tag) || !writer.bytes(begin->nonce.value)) {
            return std::unexpected{Error::invalid_input};
        }
    } else if (const auto *const success = std::get_if<SeatAdmissionWireSuccess>(&response);
               success != nullptr) {
        if (!writer.byte(static_cast<std::byte>(SeatAdmissionOperation::admit)) ||
            !writer.byte(success_tag) || !writer.blob(success->admission_record) ||
            !writer.blob(success->admission_signature) || !writer.blob(success->card_record)) {
            return std::unexpected{Error::invalid_input};
        }
    } else if (const auto *const cancelled = std::get_if<SeatAdmissionCancelWireSuccess>(&response);
               cancelled != nullptr) {
        if (!nonzero(cancelled->request_id.value) ||
            !writer.byte(static_cast<std::byte>(SeatAdmissionOperation::cancel)) ||
            !writer.byte(success_tag) || !writer.bytes(cancelled->request_id.value)) {
            return std::unexpected{Error::invalid_input};
        }
    } else if (const auto *const approved =
                   std::get_if<SeatAdmissionApprovalWireSuccess>(&response);
               approved != nullptr) {
        if (!canonical_approval(approved->approval_record) ||
            !writer.byte(static_cast<std::byte>(SeatAdmissionOperation::approval)) ||
            !writer.byte(success_tag) || !writer.blob(approved->approval_record) ||
            !writer.blob(approved->signature)) {
            return std::unexpected{Error::invalid_input};
        }
    } else if (const auto *const refusal = std::get_if<SeatAdmissionWireRefusal>(&response);
               refusal != nullptr) {
        if (!valid_operation(static_cast<std::byte>(refusal->operation)) ||
            !valid_error(refusal->error) ||
            !writer.byte(static_cast<std::byte>(refusal->operation)) || !writer.byte(refusal_tag) ||
            !writer.byte(static_cast<std::byte>(refusal->error))) {
            return std::unexpected{Error::invalid_input};
        }
    } else {
        return std::unexpected{Error::invalid_input};
    }
    return std::move(writer).release();
}

auto decode_seat_admission_wire_response(ByteView frame,
                                         const SeatAdmissionPacketMetadata &metadata,
                                         const SeatAdmissionOperation expected)
    -> Result<SeatAdmissionWireResponse> {
    if (!metadata_is_valid(metadata) || !has_header(frame, response_magic)) {
        return std::unexpected{Error::invalid_input};
    }
    Reader reader{frame.subspan(response_magic.size())};
    const auto operation = reader.byte();
    const auto tag = operation.has_value() ? reader.byte()
                                           : Result<std::byte>{std::unexpected{operation.error()}};
    if (!operation.has_value() || !tag.has_value() || !valid_operation(*operation) ||
        std::to_integer<std::uint8_t>(*operation) != static_cast<std::uint8_t>(expected)) {
        return std::unexpected{Error::invalid_input};
    }
    if (*tag == refusal_tag) {
        const auto refusal = read_refusal(reader, expected);
        if (!refusal.has_value()) {
            return std::unexpected{refusal.error()};
        }
        return *refusal;
    }
    if (*tag != success_tag) {
        return std::unexpected{Error::invalid_input};
    }
    if (expected == SeatAdmissionOperation::begin) {
        const auto nonce = reader.identifier<32U>();
        if (!nonce.has_value() || !reader.at_end() || !nonzero(*nonce)) {
            return std::unexpected{Error::invalid_input};
        }
        return SeatAdmissionBeginWireSuccess{.nonce = {.value = *nonce}};
    }
    if (expected == SeatAdmissionOperation::cancel) {
        const auto request_id = reader.identifier<16U>();
        if (!request_id.has_value() || !reader.at_end() || !nonzero(*request_id)) {
            return std::unexpected{Error::invalid_input};
        }
        return SeatAdmissionCancelWireSuccess{.request_id = {.value = *request_id}};
    }
    if (expected == SeatAdmissionOperation::approval) {
        auto approved = read_approval_success(reader);
        if (!approved.has_value()) {
            return std::unexpected{approved.error()};
        }
        return std::move(*approved);
    }
    if (expected != SeatAdmissionOperation::admit) {
        return std::unexpected{Error::invalid_input};
    }
    auto admission = reader.blob();
    auto signature =
        admission.has_value() ? reader.blob() : Result<Bytes>{std::unexpected{admission.error()}};
    auto card =
        signature.has_value() ? reader.blob() : Result<Bytes>{std::unexpected{signature.error()}};
    if (!admission.has_value() || !signature.has_value() || !card.has_value() || !reader.at_end()) {
        return std::unexpected{Error::invalid_input};
    }
    return SeatAdmissionWireSuccess{
        .admission_record = std::move(*admission),
        .admission_signature = std::move(*signature),
        .card_record = std::move(*card),
    };
}

} // namespace omarchy::privilege
