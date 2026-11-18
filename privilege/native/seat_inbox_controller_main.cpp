#include "inbox_freshness_wire.hpp"
#include "interactive_command_wire.hpp"
#include "protocol.hpp"
#include "seat_inbox_controller_runtime.hpp"
#include "seat_inbox_issuer.hpp"
#include "seat_inbox_management_wire.hpp"
#include "seat_inbox_runtime.hpp"
#include "seat_inbox_signing_wire.hpp"
#include "target_exchange_wire.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <csignal>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <poll.h>
#include <set>
#include <string>
#include <sys/poll.h>
#include <sys/socket.h>
#include <sys/syslog.h>
#include <unistd.h>
#include <variant>

namespace privilege = omarchy::privilege;
namespace runtime = privilege::inbox_runtime;
namespace {
constexpr char verify_helper[]{"/usr/libexec/omarchy-privilege/privilege-verify"};
constexpr char approval_helper[]{"/usr/libexec/omarchy-privilege/privilege-inbox-approval"};

// Controller diagnostics identify only the failed boundary. They never include frames, request
// data, keys, identities, PINs, socket addresses or helper output. revents is the poll mask.
auto log_controller_event(const char *const event) -> void {
    ::syslog(LOG_INFO, "event=%s", event);
}
auto log_channel_closed(const char *const endpoint, const short revents) -> void {
    const int input_pending = runtime::events_contain(revents, POLLIN) ? 1 : 0;
    ::syslog(LOG_INFO, "event=session_channel_closed_flags endpoint=%s revents=%d input_pending=%d",
             endpoint, static_cast<int>(revents), input_pending);
}
auto log_session_hangup(const pollfd &channel, const char *const closed_event,
                        const char *const endpoint, const bool datagram) -> void {
    log_controller_event(closed_event);
    log_channel_closed(endpoint, channel.revents);
    if (runtime::events_contain(channel.revents, POLLIN)) {
        privilege::log_pending_channel_close(channel.fd, datagram, "session_channel_pending",
                                             endpoint);
    }
}
[[nodiscard]] auto verify(const privilege::MachineIdentity &identity,
                          const privilege::ByteView record, const privilege::ByteView signature,
                          const std::string &purpose, const std::byte domain) -> bool {
    if (!runtime::executable_digest(verify_helper, true)) {
        return false;
    }
    privilege::Bytes request{
        std::byte{'P'}, std::byte{'V'}, std::byte{'R'}, std::byte{'Q'}, std::byte{1}, domain,
    };
    if (!runtime::append_field(request, identity.pinned_key) ||
        !runtime::append_field(request, record) || !runtime::append_field(request, signature)) {
        return false;
    }
    const auto response = runtime::helper_exchange(
        verify_helper, {verify_helper, "--role", "broker", "--purpose", purpose}, request);
    if (!response || response->size() < 6U || (*response)[0] != std::byte{'P'} ||
        (*response)[1] != std::byte{'V'} || (*response)[2] != std::byte{'F'} ||
        (*response)[3] != std::byte{'Y'} || (*response)[4] != std::byte{1} ||
        (*response)[5] != domain) {
        return false;
    }
    std::size_t offset{6U};
    const auto pin = runtime::take_field(*response, offset);
    const auto verified = runtime::take_field(*response, offset);
    return pin && verified && *pin == identity.pinned_key &&
           std::ranges::equal(*verified, record) && offset == response->size();
}
[[nodiscard]] auto root_alive() -> bool {
    pollfd channel{.fd = 3, .events = POLLIN, .revents = 0};
    return ::poll(&channel, 1U, 0) == 0;
}
struct PassengerPoll {
    enum class Kind : std::uint8_t { frame, finished, failed };
    Kind kind{Kind::failed};
    short revents{};
};
[[nodiscard]] auto wait_passenger() -> PassengerPoll {
    while (root_alive()) {
        pollfd channel{.fd = 4, .events = POLLIN, .revents = 0};
        const int count = ::poll(&channel, 1U, 25);
        if (count < 0) {
            log_controller_event("passenger_wait_failed");
            return {.kind = PassengerPoll::Kind::failed};
        }
        const auto closed = runtime::poll_close(channel.revents);
        if (closed == runtime::PollClose::close) {
            log_session_hangup(channel, "passenger_wait_closed", "relay", false);
            return {.kind = PassengerPoll::Kind::finished, .revents = channel.revents};
        }
        if (runtime::events_contain(channel.revents, POLLIN)) {
            if (closed == runtime::PollClose::deliver_then_close) {
                log_controller_event("passenger_wait_closed");
                log_channel_closed("relay", channel.revents);
            }
            return {.kind = PassengerPoll::Kind::frame, .revents = channel.revents};
        }
    }
    log_controller_event("passenger_wait_root_closed");
    return {.kind = PassengerPoll::Kind::failed};
}
[[nodiscard]] auto verify_target_response(const privilege::ByteView frame,
                                          const privilege::SeatInboxChildContext &context) -> bool {
    auto response = privilege::decode_inbox_target_response(frame, {});
    if (!response) {
        response = privilege::decode_inbox_approval_result(frame, {});
    }
    if (!response) {
        return false;
    }
    const privilege::TargetExchangePacketMetadata metadata{};
    const auto decoded = privilege::decode_target_exchange_wire_response(
        response->canonical_target_response, metadata, response->operation);
    if (!decoded) {
        return false;
    }
    if (const auto *admission =
            std::get_if<privilege::TargetAdmissionProbeWireSuccess>(&*decoded)) {
        return admission->proof.signer.pinned_key == context.target_broker.pinned_key &&
               verify(context.target_broker, admission->proof.record, admission->proof.signature,
                      "target-admission-probe-v1", std::byte{0xBA});
    }
    if (const auto *approval = std::get_if<privilege::TargetApproveWireSuccess>(&*decoded)) {
        return approval->result.signer.pinned_key == context.target_broker.pinned_key &&
               verify(context.target_broker, approval->result.record, approval->result.signature,
                      "target-exchange-result-v1", std::byte{0xB8});
    }
    if (const auto *cancel = std::get_if<privilege::TargetCancelWireSuccess>(&*decoded)) {
        return cancel->result.signer.pinned_key == context.target_broker.pinned_key &&
               verify(context.target_broker, cancel->result.record, cancel->result.signature,
                      "target-exchange-result-v1", std::byte{0xB8});
    }
    return !std::holds_alternative<privilege::TargetExchangeWireRefusal>(*decoded);
}
[[nodiscard]] auto progress_session(privilege::SeatInboxHelperSession &session, const int helper_fd,
                                    const privilege::SeatInboxChildContext &context) -> bool {
    constexpr std::array channel_closed_events{
        "session_helper_channel_closed",
        "session_relay_channel_closed",
    };
    constexpr std::array input_unavailable_events{
        "session_helper_packet_unavailable",
        "session_target_frame_unavailable",
    };
    constexpr std::array output_refused_events{
        "session_helper_request_refused",
        "session_target_response_refused",
    };
    constexpr std::array output_write_failed_events{
        "session_relay_write_failed",
        "session_helper_write_failed",
    };
    std::array<pollfd, 2U> ready{
        {
            {.fd = helper_fd, .events = POLLIN, .revents = 0},
            {.fd = 4, .events = POLLIN, .revents = 0},
        },
    };
    if (::poll(ready.data(), ready.size(), 25) < 0) {
        log_controller_event("session_poll_failed");
        return false;
    }
    for (std::size_t index{}; index < ready.size(); ++index) {
        const auto closed = runtime::poll_close(ready[index].revents);
        const char *const endpoint = index == 0U ? "helper" : "relay";
        if (closed == runtime::PollClose::close) {
            log_session_hangup(ready[index], channel_closed_events[index], endpoint, index == 0U);
            return false;
        }
        // The relay can exit in the same poll that carries its last frame. Read that frame
        // before the next poll observes the hangup with nothing left queued.
        if (closed == runtime::PollClose::deliver_then_close) {
            log_controller_event(channel_closed_events[index]);
            log_channel_closed(endpoint, ready[index].revents);
        }
        if (!runtime::events_contain(ready[index].revents, POLLIN)) {
            continue;
        }
        const auto input =
            index == 0U ? runtime::receive_packet(helper_fd) : runtime::read_frame(4);
        if (!input) {
            log_controller_event(input_unavailable_events[index]);
            return false;
        }
        if (index == 1U && !verify_target_response(*input, context)) {
            log_controller_event("session_target_response_refused");
            return false;
        }
        const auto output = index == 0U ? session.request(*input) : session.response(*input);
        if (!output) {
            log_controller_event(output_refused_events[index]);
            return false;
        }
        if (!(index == 0U ? runtime::write_frame(4, *output)
                          : runtime::send_packet(helper_fd, *output))) {
            log_controller_event(output_write_failed_events[index]);
            return false;
        }
    }
    return true;
}
[[nodiscard]] auto run_session(const privilege::InboxApprovalEnvelope &envelope,
                               const privilege::SeatInboxChildContext &context) -> bool {
    const auto initialization = privilege::build_seat_inbox_helper_context(envelope, context);
    const auto challenge =
        privilege::decode_target_prepare_success_tuple(envelope.canonical_signed_target_challenge);
    const auto helper_digest = runtime::executable_digest(approval_helper, true);
    if (!initialization || !challenge || !helper_digest ||
        *helper_digest != context.helper_digest ||
        !verify(context.target_broker, challenge->frame, challenge->signature,
                privilege::onward_challenge_helper_purpose(challenge->challenge),
                privilege::onward_challenge_wire_purpose(challenge->challenge)) ||
        !verify(context.requester_broker, envelope.origin_sidecar_record,
                envelope.origin_sidecar_signature, "origin", std::byte{2})) {
        log_controller_event("session_validation_failed");
        return false;
    }
    const auto deadline = std::chrono::steady_clock::now() + challenge->challenge.approval_deadline;
    std::array<int, 2U> channels{-1, -1};
    if (::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, channels.data()) != 0) {
        log_controller_event("session_socketpair_failed");
        return false;
    }
    runtime::Descriptor const channel{channels[0]};
    runtime::Descriptor child_endpoint{channels[1]};
    auto helper = runtime::spawn("/usr/bin/python3", {"/usr/bin/python3", "-I", approval_helper},
                                 {{child_endpoint.get(), 3}}, 1000U);
    if (!helper) {
        log_controller_event("session_helper_start_failed");
        return false;
    }
    log_controller_event("session_helper_started");
    child_endpoint = runtime::Descriptor{};
    if (!runtime::send_packet(channel.get(), *initialization)) {
        log_controller_event("session_helper_initialization_failed");
        return false;
    }
    privilege::SeatInboxHelperSession session{envelope};
    while (!session.complete() && root_alive() && helper->live() &&
           std::chrono::steady_clock::now() < deadline) {
        if (!progress_session(session, channel.get(), context)) {
            return false;
        }
    }
    if (!session.complete()) {
        if (!root_alive()) {
            log_controller_event("session_root_unavailable");
        } else if (!helper->live()) {
            log_controller_event("session_helper_exited");
        } else {
            log_controller_event("session_deadline_reached");
        }
        return false;
    }
    if (!helper->finish(std::chrono::milliseconds{1'000}).has_value()) {
        log_controller_event("session_helper_finish_failed");
        return false;
    }
    log_controller_event("session_completed");
    return true;
}
[[nodiscard]] auto register_controller(const privilege::SeatInboxChildContext &context)
    -> privilege::Result<privilege::InboxRelayDiscovery> {
    if (wait_passenger().kind != PassengerPoll::Kind::frame) {
        return std::unexpected{privilege::Error::unavailable};
    }
    const auto frame = runtime::read_frame(4);
    const auto reply = frame ? privilege::decode_inbox_relay_discovery_reply(*frame, {})
                             : privilege::Result<privilege::InboxRelayDiscoveryReply>{
                                   std::unexpected{privilege::Error::denied}};
    const auto *const discovery =
        reply ? std::get_if<privilege::InboxRelayDiscovery>(&*reply) : nullptr;
    if (discovery == nullptr || discovery->route_id.value != context.selector.route_id.value ||
        discovery->selected_key.value != context.selector.selected_key.value ||
        discovery->common_generation != context.generation ||
        discovery->requester_broker.pinned_key != context.requester_broker.pinned_key ||
        discovery->seat_broker.pinned_key != context.seat_broker.pinned_key) {
        return std::unexpected{privilege::Error::denied};
    }
    auto signer = runtime::connect_root_socket("/run/omarchy-privilege-seat/inbox-signing.sock");
    const auto request = privilege::encode_seat_inbox_sign_request({.discovery = *discovery});
    if (!signer || !request || !runtime::send_packet(signer->get(), *request)) {
        return std::unexpected{privilege::Error::unavailable};
    }
    const auto response = runtime::receive_packet(signer->get());
    const auto signed_reply =
        response
            ? privilege::decode_seat_inbox_sign_response(*response, {})
            : privilege::Result<
                  std::variant<privilege::SeatInboxSignSuccess, privilege::SeatInboxSignRefusal>>{
                  std::unexpected{privilege::Error::denied}};
    const auto *const signed_claim =
        signed_reply ? std::get_if<privilege::SeatInboxSignSuccess>(&*signed_reply) : nullptr;
    if (signed_claim == nullptr) {
        return std::unexpected{privilege::Error::denied};
    }
    const auto claim = privilege::encode_inbox_claim_submission(
        {.claim_record = signed_claim->claim_record, .signature = signed_claim->signature});
    if (!claim || !runtime::write_frame(4, *claim)) {
        return std::unexpected{privilege::Error::unavailable};
    }
    return *discovery;
}
enum class DeliveryStep : std::uint8_t { again, finished, failed };
[[nodiscard]] auto accept_delivery(const privilege::InboxRelayDiscovery &discovery,
                                   const privilege::SeatInboxChildContext &context,
                                   std::set<std::array<std::byte, 32U>> &used_nonces,
                                   const bool completed) -> DeliveryStep {
    const auto waited = wait_passenger();
    if (waited.kind == PassengerPoll::Kind::failed) {
        return DeliveryStep::failed;
    }
    const auto outcome =
        waited.kind == PassengerPoll::Kind::frame
            ? runtime::read_frame_outcome(4)
            : runtime::FrameOutcome{.kind = runtime::FrameRead::closed, .bytes = {}};
    const auto read = outcome.kind == runtime::FrameRead::frame    ? runtime::CloseRead::bytes
                      : outcome.kind == runtime::FrameRead::closed ? runtime::CloseRead::empty
                                                                   : runtime::CloseRead::io_error;
    const auto observed =
        waited.kind == PassengerPoll::Kind::finished ? runtime::CloseRead::not_read : read;
    const auto stop = runtime::channel_stop(waited.revents, observed, completed);
    if (stop == runtime::ChannelStop::finished) {
        return DeliveryStep::finished;
    }
    if (stop == runtime::ChannelStop::failed || outcome.kind != runtime::FrameRead::frame) {
        return DeliveryStep::failed;
    }
    const auto envelope = privilege::decode_inbox_approval_delivery(outcome.bytes, {});
    if (!envelope || envelope->binding.route_id.value != discovery.route_id.value ||
        envelope->binding.scope_id.value != discovery.scope_id.value ||
        envelope->binding.inbox_nonce.value != discovery.inbox_nonce.value ||
        !used_nonces.insert(envelope->binding.approval_session_nonce.value).second ||
        !run_session(*envelope, context)) {
        return DeliveryStep::failed;
    }
    return DeliveryStep::again;
}
[[nodiscard]] auto run() -> int {
    const auto initialization = runtime::receive_packet(3);
    const auto context = initialization
                             ? privilege::decode_seat_inbox_child_context(*initialization)
                             : privilege::Result<privilege::SeatInboxChildContext>{
                                   std::unexpected{privilege::Error::denied}};
    if (!context) {
        return 1;
    }
    const auto remote_ready = runtime::read_frame(4);
    constexpr std::array<std::byte, 5U> expected{
        std::byte{'S'}, std::byte{'I'}, std::byte{'R'}, std::byte{'R'}, std::byte{1},
    };
    const auto selector = privilege::encode_seat_inbox_management_request(context->selector);
    if (!remote_ready || !std::ranges::equal(*remote_ready, expected) || !selector ||
        !runtime::write_frame(4, *selector) || !runtime::send_packet(3, *initialization)) {
        return 1;
    }
    const auto discovery = register_controller(*context);
    if (!discovery) {
        return 1;
    }
    std::set<std::array<std::byte, 32U>> used_nonces;
    bool completed{false};
    while (used_nonces.size() < 16U) {
        const auto step = accept_delivery(*discovery, *context, used_nonces, completed);
        if (step == DeliveryStep::finished) {
            return 0;
        }
        if (step == DeliveryStep::failed) {
            return 1;
        }
        completed = true;
    }
    return completed ? 0 : 1;
}
} // namespace

auto main() -> int {
    if (::geteuid() != 1000U || std::signal(13, SIG_IGN) == SIG_ERR) {
        return 1;
    }
    ::openlog("omarchy-privilege-seat-inbox-controller", LOG_PID, LOG_AUTHPRIV);
    const int result = run();
    log_controller_event(result == 0 ? "controller_exit_success" : "controller_exit_failure");
    ::closelog();
    return result;
}
