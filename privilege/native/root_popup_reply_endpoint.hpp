#pragma once

#include "seat_popup_service.hpp"
#include "types.hpp"

#include <memory>
#include <optional>

namespace omarchy::privilege {

namespace detail {

// This bounded receive primitive is separate so its no-frame timeout is testable without
// creating a root listener. It is not a user-session IPC API.
[[nodiscard]] auto wait_for_popup_reply(int descriptor, std::chrono::nanoseconds deadline,
                                        const SeatPopupReplyGuard *guard = nullptr) -> Result<void>;
[[nodiscard]] auto accepts_popup_reply_flags(int flags) noexcept -> bool;
[[nodiscard]] auto send_popup_reply_receipt(int descriptor) noexcept -> bool;

} // namespace detail

// The root endpoint accepts one datagram only. Its public wire contract intentionally uses the
// exact 128-bit canonical request key: A|C, 32 hexadecimal request-ID characters, 32 hexadecimal
// request-key characters, then an optional PIN. This matches the installed popup reply helper.
[[nodiscard]] auto decode_root_popup_reply_frame(ByteView frame, const RequestId &request_id,
                                                 ByteView request_key)
    -> Result<std::optional<Bytes>>;

// A root-owned factory for one-request abstract SOCK_SEQPACKET listeners. The caller supplies
// the enrolled user-session UID; root and an unspecified UID are never valid popup peers.
class RootPopupReplySocketListener final : public RootPopupReplyListener {
  public:
    RootPopupReplySocketListener(const RootPopupReplySocketListener &) = delete;
    auto operator=(const RootPopupReplySocketListener &) -> RootPopupReplySocketListener & = delete;
    RootPopupReplySocketListener(RootPopupReplySocketListener &&) = delete;
    auto operator=(RootPopupReplySocketListener &&) -> RootPopupReplySocketListener & = delete;
    ~RootPopupReplySocketListener() override;

    [[nodiscard]] static auto create(UserId expected_popup_uid)
        -> Result<std::unique_ptr<RootPopupReplySocketListener>>;

    [[nodiscard]] auto open(const RequestId &request_id)
        -> Result<std::unique_ptr<RootPopupReplyEndpoint>> override;

  private:
    class ConstructionToken final {
      private:
        friend class RootPopupReplySocketListener;
        ConstructionToken() = default;
    };

  public:
    // The unconstructible private token keeps construction confined to create() while allowing
    // std::make_unique to own the allocation.
    RootPopupReplySocketListener(UserId expected_popup_uid, ProcessId server_pid,
                                 ProcessStartIdentity server_start, ConstructionToken) noexcept;

  private:
    UserId expected_popup_uid_{};
    ProcessId server_pid_{};
    ProcessStartIdentity server_start_{};
};

} // namespace omarchy::privilege
