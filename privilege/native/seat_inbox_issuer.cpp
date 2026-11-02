#include "seat_inbox_issuer.hpp"
#include "interactive_command_wire.hpp"
#include "seat_inbox_controller.hpp"
#include "seat_inbox_supervisor.hpp"
#include "types.hpp"

#include <algorithm>
#include <cstddef>
#include <expected>
#include <memory>
#include <utility>

namespace omarchy::privilege {
namespace {

[[nodiscard]] auto nonzero(const auto &value) noexcept -> bool {
    return std::ranges::any_of(value, [](const std::byte byte) { return byte != std::byte{}; });
}

[[nodiscard]] auto valid_facts(const SeatInboxIssuerFacts &facts) noexcept -> bool {
    return facts.controller.uid == 1000U && facts.controller.pid > 0 &&
           facts.controller.start_identity != 0U && nonzero(facts.controller_executable_sha256) &&
           nonzero(facts.route_id.value) && !facts.selected_key.value.empty() &&
           facts.generation != 0U && !facts.requester_broker.pinned_key.empty() &&
           !facts.seat_broker.pinned_key.empty();
}

[[nodiscard]] auto matches(const SeatInboxIssuerFacts &facts,
                           const InboxRelayDiscovery &discovery) noexcept -> bool {
    return nonzero(discovery.scope_id.value) && nonzero(discovery.inbox_nonce.value) &&
           nonzero(discovery.relay_nonce.value) &&
           discovery.route_id.value == facts.route_id.value &&
           discovery.selected_key.value == facts.selected_key.value &&
           discovery.common_generation == facts.generation &&
           discovery.requester_broker.pinned_key == facts.requester_broker.pinned_key &&
           discovery.seat_broker.pinned_key == facts.seat_broker.pinned_key;
}

} // namespace

RootSeatInboxIssuer::RootSeatInboxIssuer(
    SeatInboxIssuerFacts facts, std::unique_ptr<SeatInboxControllerRecordSigner> signer) noexcept
    : facts_{std::move(facts)}, signer_{std::move(signer)} {}

RootSeatInboxIssuer::RootSeatInboxIssuer(
    SeatInboxSupervisor &supervisor,
    std::unique_ptr<SeatInboxControllerRecordSigner> signer) noexcept
    : supervisor_{&supervisor}, signer_{std::move(signer)} {}

auto RootSeatInboxIssuer::create_for_testing(
    SeatInboxIssuerFacts facts, std::unique_ptr<SeatInboxControllerRecordSigner> signer)
    -> Result<std::unique_ptr<RootSeatInboxIssuer>> {
    if (!valid_facts(facts) || !signer) {
        return std::unexpected{Error::invalid_input};
    }
    return std::make_unique<RootSeatInboxIssuer>(std::move(facts), std::move(signer));
}

auto RootSeatInboxIssuer::create_for_supervisor(
    SeatInboxSupervisor &supervisor, std::unique_ptr<SeatInboxControllerRecordSigner> signer)
    -> Result<std::unique_ptr<RootSeatInboxIssuer>> {
    if (!signer) {
        return std::unexpected{Error::invalid_input};
    }
    return std::make_unique<RootSeatInboxIssuer>(supervisor, std::move(signer));
}

auto RootSeatInboxIssuer::issue(const SeatInboxSignRequest &request)
    -> Result<SeatInboxSignSuccess> {
    if (supervisor_ != nullptr) {
        const auto active = supervisor_->active_for_signing(request.discovery);
        if (!active.has_value()) {
            return std::unexpected{active.error()};
        }
        facts_ = {
            .controller = active->second.controller,
            .controller_executable_sha256 = active->second.controller_executable_sha256,
            .route_id = active->first.route_id,
            .selected_key = active->first.selected_key,
            .generation = active->first.common_generation,
            .requester_broker = active->first.requester_broker,
            .seat_broker = active->first.seat_broker,
        };
    }
    if (!signer_ || !valid_facts(facts_) || !matches(facts_, request.discovery)) {
        return std::unexpected{Error::denied};
    }
    const SeatInboxControllerClaim claim{
        .route_id = facts_.route_id,
        .scope_id = request.discovery.scope_id,
        .inbox_nonce = request.discovery.inbox_nonce,
        .relay_nonce = request.discovery.relay_nonce,
        .selected_key = facts_.selected_key,
        .common_generation = facts_.generation,
        .requester_broker = facts_.requester_broker,
        .seat_broker = facts_.seat_broker,
        .controller = facts_.controller,
        .controller_executable_sha256 = facts_.controller_executable_sha256,
    };
    const auto record = encode_seat_inbox_controller_claim(claim);
    if (!record.has_value()) {
        return std::unexpected{record.error()};
    }
    const auto decoded = decode_seat_inbox_controller_claim(*record);
    const auto canonical = decoded ? encode_seat_inbox_controller_claim(*decoded)
                                   : Result<Bytes>{std::unexpected{Error::invalid_input}};
    if (!canonical.has_value() || *canonical != *record) {
        return std::unexpected{Error::denied};
    }
    const auto signature = signer_->sign_seat_inbox_controller_v1(*canonical);
    if (!signature.has_value() || signature->empty() ||
        signature->size() > Limits::maximum_frame_bytes) {
        return std::unexpected{signature.has_value() ? Error::denied : signature.error()};
    }
    if (supervisor_ != nullptr) {
        const auto current = supervisor_->active_for_signing(request.discovery);
        if (!current || current->second.controller.pid != facts_.controller.pid ||
            current->second.controller.start_identity != facts_.controller.start_identity ||
            current->second.controller_executable_sha256 != facts_.controller_executable_sha256) {
            return std::unexpected{Error::unavailable};
        }
    }
    return SeatInboxSignSuccess{.claim_record = *canonical, .signature = *signature};
}

auto RootSeatInboxIssuer::issue_from_peer(const SeatInboxSignRequest &request,
                                          const ProcessIdentity &peer)
    -> Result<SeatInboxSignSuccess> {
    if (supervisor_ != nullptr) {
        const auto active = supervisor_->active_for_signing(request.discovery);
        if (!active.has_value() || peer.uid != active->second.controller.uid ||
            peer.pid != active->second.controller.pid ||
            peer.start_identity != active->second.controller.start_identity) {
            return std::unexpected{Error::denied};
        }
    } else if (peer.uid != facts_.controller.uid || peer.pid != facts_.controller.pid ||
               peer.start_identity != facts_.controller.start_identity) {
        return std::unexpected{Error::denied};
    }
    return issue(request);
}

} // namespace omarchy::privilege
