#pragma once
#include "inbox_freshness_wire.hpp"
#include "seat_inbox_management_wire.hpp"
#include "seat_inbox_supervisor.hpp"
#include <optional>

namespace omarchy::privilege {
struct SeatInboxChildContext final {
    SeatInboxManagementRequest selector;
    PolicyGeneration generation{};
    MachineIdentity requester_broker;
    MachineIdentity seat_broker;
    MachineIdentity target_broker;
    std::array<std::byte, 32U> helper_digest{};
};
[[nodiscard]] auto decode_seat_inbox_child_context(ByteView input) -> Result<SeatInboxChildContext>;
[[nodiscard]] auto build_seat_inbox_helper_context(const InboxApprovalEnvelope &envelope,
                                                   const SeatInboxChildContext &context)
    -> Result<Bytes>;
class SeatInboxHelperSession final {
  public:
    explicit SeatInboxHelperSession(InboxApprovalEnvelope envelope);
    [[nodiscard]] auto request(ByteView helper_call) -> Result<Bytes>;
    [[nodiscard]] auto response(ByteView passenger_frame) -> Result<Bytes>;
    [[nodiscard]] auto complete() const noexcept -> bool;

  private:
    [[nodiscard]] auto emit_request(std::uint8_t operation, ByteView payload) -> Result<Bytes>;
    [[nodiscard]] auto signed_request(std::uint8_t operation, ByteView payload) -> Result<Bytes>;
    [[nodiscard]] auto boot_request(ByteView record, const Bytes &signature) -> Result<Bytes>;
    [[nodiscard]] auto observation_request(ByteView record, const Bytes &signature)
        -> Result<Bytes>;
    [[nodiscard]] auto approval_request(ByteView bytes, const Bytes &signature) -> Result<Bytes>;
    [[nodiscard]] auto update_freshness(const TargetExchangeWireResponse &decoded) -> Result<void>;
    InboxApprovalEnvelope envelope_;
    std::optional<SeatFreshnessChallenge> freshness_;
    std::optional<Nonce> admission_nonce_;
    std::optional<std::uint8_t> outstanding_;
    bool boot_{};
    bool admission_{};
    bool approval_{};
    bool complete_{};
};

// Names one queued frame after a channel hangup. The caller still fails the session.
auto log_pending_channel_close(int fd, bool datagram, const char *event, const char *endpoint)
    -> void;
} // namespace omarchy::privilege
