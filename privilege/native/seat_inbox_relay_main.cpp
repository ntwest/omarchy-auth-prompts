#include "inbox_freshness_wire.hpp"
#include "interactive_command_wire.hpp"
#include "seat_inbox_management_wire.hpp"
#include "seat_inbox_runtime.hpp"
#include "types.hpp"

#include <array>
#include <csignal>
#include <cstddef>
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
enum class ForwardFailure { none, read_failed, rejected, write_failed };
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
    const auto packet =
        index == 0U ? runtime::read_frame(STDIN_FILENO) : runtime::receive_packet(broker);
    if (!packet) {
        return ForwardFailure::read_failed;
    }
    if (!(index == 0U ? allowed_from_controller(*packet) : allowed_from_broker(*packet))) {
        return ForwardFailure::rejected;
    }
    if (!(index == 0U ? runtime::send_packet(broker, *packet)
                      : runtime::write_frame(STDOUT_FILENO, *packet))) {
        return ForwardFailure::write_failed;
    }
    return ForwardFailure::none;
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
        for (std::size_t index{}; index < descriptors.size(); ++index) {
            const char *const endpoint = index == 0U ? "controller" : "broker";
            if (runtime::events_contain(descriptors[index].revents, POLLHUP | POLLERR | POLLNVAL)) {
                log_relay_closed(endpoint, descriptors[index].revents);
                return 1;
            }
            if (!runtime::events_contain(descriptors[index].revents, POLLIN)) {
                continue;
            }
            switch (forward_packet(broker, index)) {
            case ForwardFailure::none:
                break;
            case ForwardFailure::read_failed:
                log_relay_detail("relay_read_failed", endpoint);
                return 1;
            case ForwardFailure::rejected:
                log_relay_detail("relay_frame_rejected", endpoint);
                return 1;
            case ForwardFailure::write_failed:
                log_relay_detail("relay_forward_failed", endpoint);
                return 1;
            }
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
