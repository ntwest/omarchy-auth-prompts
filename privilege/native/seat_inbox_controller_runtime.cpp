#include "seat_inbox_controller_runtime.hpp"
#include "inbox_freshness_wire.hpp"
#include "protocol.hpp"
#include "seat_boot_proof.hpp"
#include "seat_inbox_management_wire.hpp"
#include "seat_inbox_runtime.hpp"
#include "seat_observation.hpp"
#include "seat_observation_wire.hpp"
#include "target_exchange_wire.hpp"
#include "types.hpp"
#include <algorithm>
#include <array>
#include <asm-generic/socket.h>
#include <bit>
#include <bits/types/struct_iovec.h>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <limits>
#include <optional>
#include <sys/socket.h>
#include <sys/syslog.h>
#include <sys/types.h>
#include <unistd.h>
#include <utility>
#include <variant>

namespace omarchy::privilege {
namespace {
namespace runtime = inbox_runtime;
[[nodiscard]] auto prefix(const ByteView input, const std::array<std::byte, 6U> &magic) -> bool {
    return input.size() >= magic.size() && std::ranges::equal(input.first(magic.size()), magic);
}
[[nodiscard]] auto same_binding(const InboxBinding &left, const InboxBinding &right) -> bool {
    return left.route_id.value == right.route_id.value &&
           left.scope_id.value == right.scope_id.value &&
           left.inbox_nonce.value == right.inbox_nonce.value &&
           left.approval_session_nonce.value == right.approval_session_nonce.value &&
           left.request_id.value == right.request_id.value &&
           left.target_preflight_nonce.value == right.target_preflight_nonce.value &&
           left.challenge_digest.value == right.challenge_digest.value;
}
[[nodiscard]] auto same_context(const SeatObservationContext &context, const InboxBinding &binding)
    -> bool {
    return context.route_id.value == binding.route_id.value &&
           context.request_id.value == binding.request_id.value &&
           context.target_preflight_nonce.value == binding.target_preflight_nonce.value;
}
// The selector names the lease key. A v2 challenge fixes that key; a v4 challenge's hint copies it.
[[nodiscard]] auto challenge_names_selector_key(const ChallengeV2 &challenge,
                                                const HardwareKeyFingerprint &selector_key)
    -> bool {
    const HardwareKeyFingerprint &named =
        is_challenge_v4(challenge) ? challenge.hint_key : challenge.selected_key;
    return !named.value.empty() && named.value == selector_key.value;
}
[[nodiscard]] auto signed_fields(const ByteView payload) -> Result<std::pair<Bytes, Bytes>> {
    std::size_t offset{};
    auto record = runtime::take_field(payload, offset);
    auto signature = runtime::take_field(payload, offset);
    if (!record || !signature || offset != payload.size()) {
        return std::unexpected{Error::invalid_input};
    }
    return std::pair{std::move(*record), std::move(*signature)};
}
} // namespace
auto decode_seat_inbox_child_context(const ByteView input) -> Result<SeatInboxChildContext> {
    constexpr std::array<std::byte, 5U> magic{
        std::byte{'S'}, std::byte{'I'}, std::byte{'R'}, std::byte{'H'}, std::byte{1},
    };
    if (input.size() < magic.size() || !std::ranges::equal(input.first(magic.size()), magic)) {
        return std::unexpected{Error::invalid_input};
    }
    std::size_t offset{magic.size()};
    const auto frame = runtime::take_field(input, offset);
    const auto selector =
        frame ? decode_seat_inbox_management_request(*frame, {})
              : Result<SeatInboxManagementRequest>{std::unexpected{Error::invalid_input}};
    if (!selector || selector->operation != SeatInboxManagementOperation::open ||
        input.size() - offset < 8U) {
        return std::unexpected{Error::invalid_input};
    }
    PolicyGeneration generation{};
    for (unsigned int index{}; index < 8U; ++index) {
        generation = (generation << 8U) | std::to_integer<unsigned int>(input[offset++]);
    }
    auto requester = runtime::take_field(input, offset);
    auto seat = runtime::take_field(input, offset);
    auto target = runtime::take_field(input, offset);
    if (!requester || !seat || !target || generation == 0U || input.size() - offset != 32U) {
        return std::unexpected{Error::invalid_input};
    }
    SeatInboxChildContext context{
        .selector = *selector,
        .generation = generation,
        .requester_broker = {.pinned_key = std::move(*requester)},
        .seat_broker = {.pinned_key = std::move(*seat)},
        .target_broker = {.pinned_key = std::move(*target)},
    };
    std::ranges::copy(input.subspan(offset), context.helper_digest.begin());
    if (std::ranges::all_of(context.helper_digest,
                            [](const auto byte) { return byte == std::byte{}; })) {
        return std::unexpected{Error::invalid_input};
    }
    return context;
}
auto build_seat_inbox_helper_context(const InboxApprovalEnvelope &envelope,
                                     const SeatInboxChildContext &context) -> Result<Bytes> {
    const auto challenge =
        decode_target_prepare_success_tuple(envelope.canonical_signed_target_challenge);
    if (!challenge || envelope.binding.route_id.value != context.selector.route_id.value ||
        challenge->challenge.policy_generation != context.generation ||
        !challenge_names_selector_key(challenge->challenge, context.selector.selected_key) ||
        challenge->signer.pinned_key != context.target_broker.pinned_key ||
        challenge->origin_signer.pinned_key != context.requester_broker.pinned_key ||
        envelope.requester_broker_pin != context.requester_broker.pinned_key) {
        return std::unexpected{Error::denied};
    }
    Bytes result{
        std::byte{'S'}, std::byte{'I'}, std::byte{'H'}, std::byte{'Q'}, std::byte{1}, std::byte{1},
    };
    result.insert(result.end(), envelope.binding.approval_session_nonce.value.begin(),
                  envelope.binding.approval_session_nonce.value.end());
    for (const auto &field : {
             challenge->frame,
             challenge->signature,
             envelope.origin_sidecar_record,
             envelope.origin_sidecar_signature,
         }) {
        if (!runtime::append_field(result, field)) {
            return std::unexpected{Error::invalid_input};
        }
    }
    const auto append = [&result](const auto &value) {
        result.insert(result.end(), value.begin(), value.end());
    };
    append(envelope.binding.route_id.value);
    append(envelope.binding.scope_id.value);
    append(envelope.binding.inbox_nonce.value);
    append(envelope.binding.request_id.value);
    append(envelope.binding.target_preflight_nonce.value);
    append(envelope.binding.challenge_digest.value);
    for (const auto &pin : {
             context.target_broker.pinned_key,
             context.requester_broker.pinned_key,
             context.seat_broker.pinned_key,
         }) {
        if (!runtime::append_field(result, pin)) {
            return std::unexpected{Error::invalid_input};
        }
    }
    return result;
}
SeatInboxHelperSession::SeatInboxHelperSession(InboxApprovalEnvelope envelope)
    : envelope_{std::move(envelope)} {}
auto SeatInboxHelperSession::request(const ByteView call) -> Result<Bytes> {
    constexpr std::array<std::byte, 6U> magic{
        std::byte{'S'}, std::byte{'I'}, std::byte{'H'}, std::byte{'A'}, std::byte{1}, std::byte{1},
    };
    if (complete_ || outstanding_ || !prefix(call, magic) || call.size() < 43U ||
        call.size() > Limits::maximum_frame_bytes ||
        !std::ranges::equal(call.subspan(6U, 32U),
                            envelope_.binding.approval_session_nonce.value)) {
        return std::unexpected{Error::denied};
    }
    const auto operation = std::to_integer<std::uint8_t>(call[38U]);
    std::size_t offset{39U};
    const auto payload = runtime::take_field(call, offset);
    if (!payload || offset != call.size()) {
        return std::unexpected{Error::invalid_input};
    }
    auto frame = emit_request(operation, *payload);
    if (frame) {
        outstanding_ = operation;
    }
    return frame;
}
auto SeatInboxHelperSession::emit_request(const std::uint8_t operation, const ByteView payload)
    -> Result<Bytes> {
    const auto &binding = envelope_.binding;
    if (operation == 5U) {
        if (approval_ || !std::ranges::equal(payload, binding.request_id.value)) {
            return std::unexpected{Error::denied};
        }
        return encode_inbox_cancel_request(binding);
    }
    if (operation != 3U) {
        return signed_request(operation, payload);
    }
    if (!boot_ || admission_ || payload.size() != 32U ||
        std::ranges::all_of(payload, [](const auto byte) { return byte == std::byte{}; })) {
        return std::unexpected{Error::denied};
    }
    Nonce nonce{};
    std::ranges::copy(payload, nonce.value.begin());
    const auto target = encode_target_exchange_wire_request(TargetAdmissionProbeWireRequest{
        .request_id = binding.request_id,
        .route_id = binding.route_id,
        .seat_nonce = nonce,
    });
    if (!target) {
        return std::unexpected{target.error()};
    }
    auto frame = encode_inbox_admission_request({
        .binding = binding,
        .operation = TargetExchangeOperation::admission_probe,
        .canonical_target_request = *target,
    });
    if (frame) {
        admission_ = true;
        admission_nonce_ = nonce;
    }
    return frame;
}
auto SeatInboxHelperSession::signed_request(const std::uint8_t operation, const ByteView payload)
    -> Result<Bytes> {
    const auto fields = signed_fields(payload);
    if (!fields) {
        return std::unexpected{fields.error()};
    }
    switch (operation) {
    case 1U:
        return boot_request(fields->first, fields->second);
    case 2U:
        return observation_request(fields->first, fields->second);
    case 4U:
        return approval_request(fields->first, fields->second);
    default:
        return std::unexpected{Error::denied};
    }
}
auto SeatInboxHelperSession::boot_request(const ByteView record, const Bytes &signature)
    -> Result<Bytes> {
    const auto proof = decode_seat_boot_proof_record(record);
    if (boot_ || !proof) {
        return std::unexpected{Error::denied};
    }
    const auto target = encode_target_exchange_wire_request(
        TargetSeatBootProofWireRequest{.proof = {.proof = *proof, .signature = signature}});
    if (!target) {
        return std::unexpected{target.error()};
    }
    auto frame = encode_inbox_target_request({
        .binding = envelope_.binding,
        .operation = TargetExchangeOperation::seat_boot_proof,
        .canonical_target_request = *target,
    });
    if (frame) {
        boot_ = true;
    }
    return frame;
}
auto SeatInboxHelperSession::observation_request(const ByteView record, const Bytes &signature)
    -> Result<Bytes> {
    const auto observation = decode_seat_observation_record(record);
    if (!boot_ || !freshness_ || !observation || observation->sequence != freshness_->sequence ||
        observation->freshness_nonce.value != freshness_->freshness_nonce.value ||
        observation->context.seat_broker.pinned_key != freshness_->context.seat_broker.pinned_key ||
        observation->context.seat_boot_identity.value !=
            freshness_->context.seat_boot_identity.value) {
        return std::unexpected{Error::denied};
    }
    const auto target = encode_target_exchange_wire_request(TargetSeatObservationWireRequest{
        .observation = {.observation = *observation, .signature = signature},
    });
    if (!target) {
        return std::unexpected{target.error()};
    }
    return encode_inbox_target_request({
        .binding = envelope_.binding,
        .operation = TargetExchangeOperation::seat_observation,
        .canonical_target_request = *target,
    });
}
auto SeatInboxHelperSession::approval_request(const ByteView bytes, const Bytes &signature)
    -> Result<Bytes> {
    const auto record = decode_approval_record_v2(bytes);
    const auto challenge =
        decode_target_prepare_success_tuple(envelope_.canonical_signed_target_challenge);
    // A v2 record must carry the challenge's fixed key and a v4 record any listed key; the
    // expected record also fixes the record's version to the challenge's.
    const auto expected =
        record && challenge
            ? approval_record_for_onward_challenge(challenge->challenge, record->selected_key)
            : Result<ApprovalRecordV2>{std::unexpected{Error::denied}};
    const auto &binding = envelope_.binding;
    if (!boot_ || !freshness_ || !admission_ || approval_ || !record || !challenge || !expected ||
        record->protocol_version != expected->protocol_version ||
        record->request_id.value != binding.request_id.value ||
        record->route_id.value != binding.route_id.value ||
        record->target_nonce.value != binding.target_preflight_nonce.value ||
        record->challenge_digest.value != binding.challenge_digest.value ||
        record->challenge_digest.value != expected->challenge_digest.value) {
        return std::unexpected{Error::denied};
    }
    auto frame = encode_inbox_approval_reply({
        .binding = binding,
        .canonical_approval_record = Bytes{bytes.begin(), bytes.end()},
        .approval_signature = signature,
    });
    if (frame) {
        approval_ = true;
    }
    return frame;
}
auto SeatInboxHelperSession::response(const ByteView frame) -> Result<Bytes> {
    if (!outstanding_ || complete_) {
        return std::unexpected{Error::denied};
    }
    const auto operation = *outstanding_;
    const auto response = operation == 4U ? decode_inbox_approval_result(frame, {})
                                          : decode_inbox_target_response(frame, {});
    if (!response || !same_binding(response->binding, envelope_.binding)) {
        return std::unexpected{Error::denied};
    }
    const auto expected = operation == 1U   ? TargetExchangeOperation::seat_boot_proof
                          : operation == 2U ? TargetExchangeOperation::seat_observation
                          : operation == 3U ? TargetExchangeOperation::admission_probe
                          : operation == 4U ? TargetExchangeOperation::approve
                                            : TargetExchangeOperation::cancel;
    if (response->operation != expected) {
        return std::unexpected{Error::denied};
    }
    const TargetExchangePacketMetadata metadata{};
    const auto decoded = decode_target_exchange_wire_response(response->canonical_target_response,
                                                              metadata, expected);
    if (!decoded || std::holds_alternative<TargetExchangeWireRefusal>(*decoded)) {
        return std::unexpected{Error::denied};
    }
    const auto fresh = update_freshness(*decoded);
    if (!fresh) {
        return std::unexpected{fresh.error()};
    }
    Bytes result{
        std::byte{'S'}, std::byte{'I'}, std::byte{'H'}, std::byte{'Q'}, std::byte{1}, std::byte{2},
    };
    result.insert(result.end(), envelope_.binding.approval_session_nonce.value.begin(),
                  envelope_.binding.approval_session_nonce.value.end());
    // INVARIANT: operation is the retained SIHA byte, restricted to values 1 through 5 by
    // request().
    result.push_back(static_cast<std::byte>(operation));
    if (!runtime::append_field(result, response->canonical_target_response)) {
        return std::unexpected{Error::invalid_input};
    }
    outstanding_.reset();
    complete_ = operation == 4U || operation == 5U;
    return result;
}
auto SeatInboxHelperSession::update_freshness(const TargetExchangeWireResponse &decoded)
    -> Result<void> {
    if (const auto *admission = std::get_if<TargetAdmissionProbeWireSuccess>(&decoded)) {
        if (!admission_nonce_ ||
            admission->proof.probe.seat_nonce.value != admission_nonce_->value ||
            admission->proof.probe.request_id.value != envelope_.binding.request_id.value ||
            admission->proof.probe.route_id.value != envelope_.binding.route_id.value ||
            admission->proof.probe.challenge_digest.value !=
                envelope_.binding.challenge_digest.value) {
            return std::unexpected{Error::denied};
        }
    }
    std::optional<SeatFreshnessChallenge> next;
    if (const auto *boot = std::get_if<TargetSeatBootProofWireSuccess>(&decoded)) {
        next = boot->challenge;
    }
    if (const auto *observation = std::get_if<TargetSeatObservationWireSuccess>(&decoded)) {
        next = observation->next_challenge;
    }
    if (next) {
        if (!same_context(next->context, envelope_.binding) ||
            (freshness_ &&
             (freshness_->sequence == std::numeric_limits<std::uint64_t>::max() ||
              next->sequence != freshness_->sequence + 1U ||
              next->freshness_nonce.value == freshness_->freshness_nonce.value ||
              next->context.seat_broker.pinned_key != freshness_->context.seat_broker.pinned_key ||
              next->context.seat_boot_identity.value !=
                  freshness_->context.seat_boot_identity.value))) {
            return std::unexpected{Error::denied};
        }
        freshness_ = *next;
    }
    return {};
}
auto SeatInboxHelperSession::complete() const noexcept -> bool { return complete_; }

namespace {
struct PendingChannelRecord final {
    int queued{-1};
    int declared{-1};
    int extra{};
    int complete{};
    const char *kind{"unrecognized"};
    const char *operation{"none"};
    int decoded{};
    int read_error{};
};

[[nodiscard]] auto bounded_count(const std::size_t value) noexcept -> int {
    return value > static_cast<std::size_t>(std::numeric_limits<int>::max())
               ? -1
               : static_cast<int>(value);
}

[[nodiscard]] auto bounded_count(const ssize_t value) noexcept -> int {
    if (value < 0 || std::cmp_greater(value, std::numeric_limits<int>::max())) {
        return -1;
    }
    return static_cast<int>(value);
}

[[nodiscard]] auto bounded_u32(const std::uint32_t value) noexcept -> int {
    return value > static_cast<std::uint32_t>(std::numeric_limits<int>::max())
               ? -1
               : static_cast<int>(value);
}

[[nodiscard]] auto read_failed(const int error) noexcept -> PendingChannelRecord {
    return {.kind = "read_failed", .read_error = error};
}

auto close_received_rights(msghdr &message) -> void {
    for (cmsghdr *header = CMSG_FIRSTHDR(&message); header != nullptr;
         header = CMSG_NXTHDR(&message, header)) {
        if (header->cmsg_level != SOL_SOCKET || header->cmsg_type != SCM_RIGHTS ||
            header->cmsg_len < CMSG_LEN(0U)) {
            continue;
        }
        const std::size_t payload = header->cmsg_len - CMSG_LEN(0U);
        for (std::size_t offset{}; offset + sizeof(int) <= payload; offset += sizeof(int)) {
            std::array<unsigned char, sizeof(int)> encoded{};
            std::ranges::copy_n(CMSG_DATA(header) + offset, sizeof(int), encoded.begin());
            // INVARIANT: encoded holds one complete int descriptor copied from SCM_RIGHTS.
            const int descriptor = std::bit_cast<int>(encoded);
            static_cast<void>(::close(descriptor));
        }
    }
}

auto apply_description(PendingChannelRecord &record, const PendingInboxFrame &described) -> void {
    record.kind = described.kind == nullptr ? "unrecognized" : described.kind;
    record.operation = described.operation == nullptr ? "none" : described.operation;
    record.decoded = described.decoded ? 1 : 0;
}

[[nodiscard]] auto stream_record(const ByteView queued) -> PendingChannelRecord {
    PendingChannelRecord record{.queued = bounded_count(queued.size())};
    if (queued.size() < 4U) {
        record.kind = "short";
        return record;
    }
    std::uint32_t length{};
    for (const std::byte byte : queued.first(4U)) {
        length = (length << 8U) | std::to_integer<std::uint32_t>(byte);
    }
    record.declared = bounded_u32(length);
    if (length == 0U || length > Limits::maximum_frame_bytes) {
        record.kind = "bad_length";
        return record;
    }
    const std::size_t available = queued.size() - 4U;
    const std::size_t body = std::min(available, static_cast<std::size_t>(length));
    record.extra = available > length ? bounded_count(available - length) : 0;
    record.complete = available >= length ? 1 : 0;
    apply_description(record, describe_pending_inbox_frame(queued.subspan(4U, body)));
    return record;
}

[[nodiscard]] auto read_pending_stream(const int fd) -> PendingChannelRecord {
    Bytes bytes(Limits::maximum_frame_bytes + 4U);
    const ssize_t count = ::read(fd, bytes.data(), bytes.size());
    if (count < 0) {
        return read_failed(errno);
    }
    if (std::cmp_greater(count, bytes.size())) {
        return {.queued = -1, .kind = "truncated"};
    }
    bytes.resize(static_cast<std::size_t>(count));
    return stream_record(bytes);
}

[[nodiscard]] auto datagram_record(const int fd) -> PendingChannelRecord {
    Bytes bytes(Limits::maximum_frame_bytes);
    alignas(cmsghdr) std::array<std::byte, CMSG_SPACE(sizeof(int) * 16U)> control{};
    iovec body{.iov_base = bytes.data(), .iov_len = bytes.size()};
    msghdr message{};
    message.msg_iov = &body;
    message.msg_iovlen = 1U;
    message.msg_control = control.data();
    message.msg_controllen = control.size();
    const ssize_t count = ::recvmsg(fd, &message, MSG_CMSG_CLOEXEC | MSG_DONTWAIT);
    if (count < 0) {
        return read_failed(errno);
    }
    close_received_rights(message);
    constexpr unsigned int truncated_flags{MSG_TRUNC | MSG_CTRUNC};
    // INVARIANT: conversion preserves the kernel flag bits; only the unsigned mask is inspected.
    const auto flags = static_cast<unsigned int>(message.msg_flags);
    if ((flags & truncated_flags) != 0U || std::cmp_greater_equal(count, bytes.size())) {
        return {.queued = bounded_count(count), .kind = "truncated"};
    }
    if (count == 0) {
        return {.queued = 0, .declared = 0, .kind = "empty"};
    }
    bytes.resize(static_cast<std::size_t>(count));
    PendingChannelRecord record{
        .queued = bounded_count(count),
        .declared = bounded_count(count),
        .complete = 1,
    };
    apply_description(record, describe_pending_inbox_frame(bytes));
    return record;
}

auto log_pending_line(const char *const event, const char *const endpoint,
                      const PendingChannelRecord &record) -> void {
    ::syslog(LOG_INFO,
             "event=%s endpoint=%s queued=%d declared=%d extra=%d complete=%d kind=%s "
             "operation=%s decoded=%d read_error=%d",
             event == nullptr ? "unknown" : event, endpoint == nullptr ? "unknown" : endpoint,
             record.queued, record.declared, record.extra, record.complete, record.kind,
             record.operation, record.decoded, record.read_error);
}
} // namespace

auto log_pending_channel_close(const int fd, const bool datagram, const char *const event,
                               const char *const endpoint) -> void {
    log_pending_line(event, endpoint, datagram ? datagram_record(fd) : read_pending_stream(fd));
}
} // namespace omarchy::privilege
