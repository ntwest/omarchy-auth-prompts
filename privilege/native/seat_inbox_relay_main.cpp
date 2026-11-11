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
#include <unistd.h>
#include <utility>
#include <variant>

namespace privilege = omarchy::privilege;
namespace runtime = privilege::inbox_runtime;
namespace {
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
[[nodiscard]] auto forward_packet(const int broker, const std::size_t index) -> bool {
    const auto packet =
        index == 0U ? runtime::read_frame(STDIN_FILENO) : runtime::receive_packet(broker);
    if (!packet ||
        !(index == 0U ? allowed_from_controller(*packet) : allowed_from_broker(*packet))) {
        return false;
    }
    if (!(index == 0U ? runtime::send_packet(broker, *packet)
                      : runtime::write_frame(STDOUT_FILENO, *packet))) {
        return false;
    }
    return true;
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
            return 1;
        }
        for (std::size_t index{}; index < descriptors.size(); ++index) {
            if (runtime::events_contain(descriptors[index].revents, POLLHUP | POLLERR | POLLNVAL)) {
                return 1;
            }
            if (!runtime::events_contain(descriptors[index].revents, POLLIN)) {
                continue;
            }
            if (!forward_packet(broker, index)) {
                return 1;
            }
        }
    }
}
[[nodiscard]] auto run() -> int {
    auto broker = runtime::connect_root_socket("/run/omarchy-privilege-broker/broker.sock");
    if (!broker) {
        return 1;
    }
    const std::array<std::byte, 5U> ready{
        std::byte{'S'}, std::byte{'I'}, std::byte{'R'}, std::byte{'R'}, std::byte{1},
    };
    if (!runtime::write_frame(STDOUT_FILENO, ready)) {
        return 1;
    }
    const auto init = runtime::read_frame(STDIN_FILENO);
    const auto selector = init ? privilege::decode_seat_inbox_management_request(*init, {})
                               : privilege::Result<privilege::SeatInboxManagementRequest>{
                                     std::unexpected{privilege::Error::denied}};
    if (!selector || selector->operation != privilege::SeatInboxManagementOperation::open) {
        return 1;
    }
    const auto query = privilege::encode_inbox_relay_query({.route_id = selector->route_id});
    if (!query) {
        return 1;
    }
    if (!discover(*broker, *query)) {
        return 1;
    }
    const auto claim = runtime::read_frame(STDIN_FILENO);
    if (!claim || !privilege::decode_inbox_claim_submission(*claim, {}) ||
        !runtime::send_packet(broker->get(), *claim)) {
        return 1;
    }
    return relay_loop(broker->get());
}
} // namespace
auto main() -> int {
    if (::geteuid() != 1000U || std::signal(13, SIG_IGN) == SIG_ERR) {
        return 1;
    }
    for (const int fd : {STDIN_FILENO, STDOUT_FILENO}) {
        if (!runtime::set_nonblocking(fd)) {
            return 1;
        }
    }
    return run();
}
