#include "panel_ipc.hpp"

#include <cstddef>
#include <iostream>
#include <span>
#include <vector>

namespace ipc = omarchy::panel_ipc;

auto main() -> int {
    ipc::Request request{};
    request.request_id.fill(std::byte{0x42});
    request.deadline_ns = 123456789U;
    request.phase = ipc::Phase::pin;
    request.context = {std::byte{'{'}, std::byte{'}'}};
    const auto encoded = ipc::encode_request(request);
    if (!encoded.has_value()) {
        std::cerr << "request encoding failed\n";
        return 1;
    }
    const auto decoded = ipc::decode_request(*encoded);
    if (!decoded.has_value() || decoded->request_id != request.request_id ||
        decoded->deadline_ns != request.deadline_ns || decoded->phase != request.phase ||
        decoded->context != request.context) {
        std::cerr << "request roundtrip failed\n";
        return 1;
    }
    auto trailing = *encoded;
    trailing.push_back(std::byte{1});
    auto wrong_magic = *encoded;
    wrong_magic.front() = std::byte{'X'};
    auto zero_id = request;
    zero_id.request_id.fill(std::byte{});
    auto invalid_phase = *encoded;
    invalid_phase[30] = std::byte{77};
    if (ipc::decode_request(trailing).has_value() || ipc::decode_request(wrong_magic).has_value() ||
        ipc::encode_request(zero_id).has_value() ||
        ipc::decode_request(invalid_phase).has_value()) {
        std::cerr << "request accepted malformed bytes\n";
        return 1;
    }

    ipc::Reply reply{};
    reply.request_id = request.request_id;
    reply.kind = ipc::ReplyKind::pin;
    reply.pin = {std::byte{'1'}, std::byte{'2'}, std::byte{'3'}};
    const auto reply_frame = ipc::encode_reply(reply);
    if (!reply_frame.has_value()) {
        std::cerr << "reply encoding failed\n";
        return 1;
    }
    const auto decoded_reply = ipc::decode_reply(*reply_frame);
    if (!decoded_reply.has_value() || decoded_reply->request_id != request.request_id ||
        decoded_reply->kind != reply.kind || decoded_reply->pin != reply.pin) {
        std::cerr << "reply roundtrip failed\n";
        return 1;
    }
    auto cancel_with_pin = reply;
    cancel_with_pin.kind = ipc::ReplyKind::cancel;
    auto zero_byte_pin = reply;
    zero_byte_pin.pin.push_back(std::byte{});
    auto oversized_pin = reply;
    oversized_pin.pin.resize(1'025U, std::byte{'1'});
    auto extra_reply = *reply_frame;
    extra_reply.push_back(std::byte{1});
    if (ipc::encode_reply(cancel_with_pin).has_value() ||
        ipc::encode_reply(zero_byte_pin).has_value() ||
        ipc::encode_reply(oversized_pin).has_value() ||
        ipc::decode_reply(extra_reply).has_value()) {
        std::cerr << "reply accepted malformed bytes\n";
        return 1;
    }
    return 0;
}
