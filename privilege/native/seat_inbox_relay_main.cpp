#include "inbox_freshness_wire.hpp"
#include "interactive_command_wire.hpp"
#include "seat_inbox_controller_runtime.hpp"
#include "seat_inbox_management_wire.hpp"
#include "seat_inbox_runtime.hpp"
#include "types.hpp"

#include <array>
#include <cerrno>
#include <csignal>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <poll.h>
#include <sys/poll.h>
#include <sys/syslog.h>
#include <unistd.h>
#include <utility>
#include <variant>

namespace privilege = omarchy::privilege;
namespace runtime = privilege::inbox_runtime;
namespace {
// Relay diagnostics name only the failed boundary. They never include frames, request data,
// keys, identities, PINs, socket addresses or broker output. The relay's own stderr is the
// session channel, so these lines go to syslog.
auto log_relay(const char *const event) -> void { ::syslog(LOG_INFO, "event=%s", event); }
auto log_relay_detail(const char *const event, const char *const endpoint) -> void {
    ::syslog(LOG_INFO, "event=%s endpoint=%s", event, endpoint);
}
auto log_relay_closed(const char *const endpoint, const short revents) -> void {
    const int input_pending = runtime::events_contain(revents, POLLIN) ? 1 : 0;
    ::syslog(LOG_INFO, "event=relay_channel_closed endpoint=%s revents=%d input_pending=%d",
             endpoint, static_cast<int>(revents), input_pending);
}
enum class ForwardFailure { none, ended, read_failed, rejected, write_failed };
enum class RelayStep : std::uint8_t { cont, done, fail };
[[nodiscard]] auto allowed_from_broker(const privilege::ByteView frame) -> bool {
    return privilege::decode_inbox_approval_delivery(frame, {}).has_value() ||
           privilege::decode_inbox_target_response(frame, {}).has_value() ||
           privilege::decode_inbox_approval_result(frame, {}).has_value() ||
           privilege::decode_inbox_cancel_request(frame, {}).has_value();
}
[[nodiscard]] auto allowed_from_controller(const privilege::ByteView frame) -> bool {
    return privilege::decode_inbox_target_request(frame, {}).has_value() ||
           privilege::decode_inbox_approval_reply(frame, {}).has_value() ||
           privilege::decode_inbox_cancel_request(frame, {}).has_value();
}
[[nodiscard]] auto discover(runtime::Descriptor &broker, const privilege::Bytes &query) -> bool {
    for (;;) {
        if (!runtime::send_packet(broker.get(), query)) {
            return false;
        }
        const auto response = runtime::receive_packet(broker.get());
        const auto discovery = response
                                   ? privilege::decode_inbox_relay_discovery_reply(*response, {})
                                   : privilege::Result<privilege::InboxRelayDiscoveryReply>{
                                         std::unexpected{privilege::Error::denied}};
        if (!discovery) {
            return false;
        }
        if (std::holds_alternative<privilege::InboxRelayDiscovery>(*discovery)) {
            return static_cast<bool>(runtime::write_frame(STDOUT_FILENO, *response));
        }
        pollfd carrier{.fd = STDIN_FILENO, .events = POLLIN, .revents = 0};
        if (::poll(&carrier, 1U, 25) != 0) {
            return false;
        }
        // An unsuccessful discovery is a one-shot broker request; its socket is closed.
        auto next = runtime::connect_root_socket("/run/omarchy-privilege-broker/broker.sock");
        if (!next) {
            return false;
        }
        broker = std::move(*next);
    }
}
[[nodiscard]] auto forward_packet(const int broker, const std::size_t index) -> ForwardFailure {
    const auto outcome = index == 0U ? runtime::read_frame_outcome(STDIN_FILENO)
                                     : runtime::read_datagram_outcome(broker);
    if (outcome.kind == runtime::FrameRead::closed) {
        return ForwardFailure::ended;
    }
    if (outcome.kind != runtime::FrameRead::frame) {
        return ForwardFailure::read_failed;
    }
    const auto allowed =
        index == 0U ? allowed_from_controller(outcome.bytes) : allowed_from_broker(outcome.bytes);
    if (!allowed) {
        return ForwardFailure::rejected;
    }
    if (!(index == 0U ? runtime::send_packet(broker, outcome.bytes)
                      : runtime::write_frame(STDOUT_FILENO, outcome.bytes))) {
        return ForwardFailure::write_failed;
    }
    return ForwardFailure::none;
}
[[nodiscard]] auto report_forward(const ForwardFailure failure, const char *const endpoint)
    -> RelayStep {
    switch (failure) {
    case ForwardFailure::none:
        return RelayStep::cont;
    case ForwardFailure::ended:
        return RelayStep::done;
    case ForwardFailure::read_failed:
        log_relay_detail("relay_read_failed", endpoint);
        return RelayStep::fail;
    case ForwardFailure::rejected:
        log_relay_detail("relay_frame_rejected", endpoint);
        return RelayStep::fail;
    case ForwardFailure::write_failed:
        log_relay_detail("relay_forward_failed", endpoint);
        return RelayStep::fail;
    }
    return RelayStep::fail;
}
// After the frame that shared a poll with hangup, read the rest without blocking. A zero-length
// read or a poll with nothing queued is the peer closing. An error is not delivered.
[[nodiscard]] auto drain_after_hangup(const int broker, const std::size_t index, const int fd,
                                      const char *const endpoint) -> RelayStep {
    for (;;) {
        pollfd again{.fd = fd, .events = POLLIN, .revents = 0};
        const int ready = ::poll(&again, 1, 0);
        if (ready < 0) {
            if (errno == EINTR) {
                continue;
            }
            log_relay("relay_poll_failed");
            return RelayStep::fail;
        }
        if (runtime::events_contain(again.revents, static_cast<unsigned int>(POLLERR) |
                                                       static_cast<unsigned int>(POLLNVAL))) {
            log_relay_closed(endpoint, again.revents);
            return RelayStep::fail;
        }
        if (!runtime::events_contain(again.revents, POLLIN)) {
            return RelayStep::done;
        }
        const auto step = report_forward(forward_packet(broker, index), endpoint);
        if (step != RelayStep::cont) {
            return step;
        }
    }
}
// A hangup can arrive in the same poll as the last frames. Deliver every complete frame already
// queued on both descriptors, then exit 0. An empty read is the peer closing, not a lost frame.
// An error, a rejected frame, or a failed write exits 1 after the other descriptor is serviced.
[[nodiscard]] auto service_ready(const int broker, const std::size_t index,
                                 const pollfd &descriptor) -> RelayStep {
    const char *const endpoint = index == 0U ? "controller" : "broker";
    const auto closed = runtime::poll_close(descriptor.revents);
    if (closed == runtime::PollClose::close) {
        log_relay_closed(endpoint, descriptor.revents);
        if (runtime::events_contain(descriptor.revents, POLLIN)) {
            privilege::log_pending_channel_close(descriptor.fd, index == 1U,
                                                 "relay_channel_pending", endpoint);
        }
        return runtime::channel_stop(descriptor.revents, runtime::CloseRead::not_read, true) ==
                       runtime::ChannelStop::finished
                   ? RelayStep::done
                   : RelayStep::fail;
    }
    if (!runtime::events_contain(descriptor.revents, POLLIN)) {
        return RelayStep::cont;
    }
    const auto forwarded = report_forward(forward_packet(broker, index), endpoint);
    if (closed != runtime::PollClose::deliver_then_close || forwarded != RelayStep::cont) {
        return forwarded;
    }
    return drain_after_hangup(broker, index, descriptor.fd, endpoint);
}
[[nodiscard]] auto relay_loop(const int broker) -> int {
    for (;;) {
        std::array<pollfd, 2U> descriptors{
            {
                {.fd = STDIN_FILENO, .events = POLLIN, .revents = 0},
                {.fd = broker, .events = POLLIN, .revents = 0},
            },
        };
        const int polled = ::poll(descriptors.data(), descriptors.size(), -1);
        if (polled < 0) {
            log_relay("relay_poll_failed");
            return 1;
        }
        // Service both descriptors before exiting. A clean close also drains every frame still
        // readable on either one. Any failure still exits 1.
        bool finished{false};
        bool failed{false};
        for (std::size_t index{}; index < descriptors.size(); ++index) {
            const auto step = service_ready(broker, index, descriptors[index]);
            if (step == RelayStep::fail) {
                failed = true;
            } else if (step == RelayStep::done) {
                finished = true;
            }
        }
        if (failed) {
            return 1;
        }
        if (finished) {
            for (std::size_t index{}; index < descriptors.size(); ++index) {
                const auto extra = drain_after_hangup(broker, index, descriptors[index].fd,
                                                      index == 0U ? "controller" : "broker");
                if (extra == RelayStep::fail) {
                    return 1;
                }
            }
            return 0;
        }
    }
}
[[nodiscard]] auto run() -> int {
    auto broker = runtime::connect_root_socket("/run/omarchy-privilege-broker/broker.sock");
    if (!broker) {
        log_relay("relay_broker_connect_failed");
        return 1;
    }
    const std::array<std::byte, 5U> ready{
        std::byte{'S'}, std::byte{'I'}, std::byte{'R'}, std::byte{'R'}, std::byte{1},
    };
    if (!runtime::write_frame(STDOUT_FILENO, ready)) {
        log_relay("relay_ready_write_failed");
        return 1;
    }
    const auto init = runtime::read_frame(STDIN_FILENO);
    const auto selector = init ? privilege::decode_seat_inbox_management_request(*init, {})
                               : privilege::Result<privilege::SeatInboxManagementRequest>{
                                     std::unexpected{privilege::Error::denied}};
    if (!selector || selector->operation != privilege::SeatInboxManagementOperation::open) {
        log_relay("relay_init_rejected");
        return 1;
    }
    const auto query = privilege::encode_inbox_relay_query({.route_id = selector->route_id});
    if (!query) {
        log_relay("relay_query_failed");
        return 1;
    }
    if (!discover(*broker, *query)) {
        log_relay("relay_discover_failed");
        return 1;
    }
    const auto claim = runtime::read_frame(STDIN_FILENO);
    if (!claim || !privilege::decode_inbox_claim_submission(*claim, {}) ||
        !runtime::send_packet(broker->get(), *claim)) {
        log_relay("relay_claim_rejected");
        return 1;
    }
    return relay_loop(broker->get());
}
} // namespace
auto main() -> int {
    if (::geteuid() != 1000U || std::signal(13, SIG_IGN) == SIG_ERR) {
        return 1;
    }
    ::openlog("omarchy-privilege-seat-inbox-relay", LOG_PID, LOG_AUTHPRIV);
    for (const int fd : {STDIN_FILENO, STDOUT_FILENO}) {
        if (!runtime::set_nonblocking(fd)) {
            log_relay("relay_stdio_rejected");
            ::closelog();
            return 1;
        }
    }
    const int result = run();
    log_relay(result == 0 ? "relay_exit_success" : "relay_exit_failure");
    ::closelog();
    return result;
}
