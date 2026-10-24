#pragma once

#include "seat_popup_service.hpp"
#include "types.hpp"

#include <memory>

namespace omarchy::privilege {

// The fixed verifier sends only this raw signed envelope. Its decoded storage owns all bytes so
// a later service lookup cannot retain views into a caller's receive buffer.
struct VerifierContextEnvelope final {
    Bytes admission_record;
    Bytes signature;
    Bytes card_record;
};

// PVCQ\x01 carries exactly the raw PUA record, detached signature, and PUC record. PVCR\x01
// carries the complete root-derived expectation, including the root reply receiver identity.
[[nodiscard]] auto encode_verifier_context_request(const PopupVerifierContextRequest &request)
    -> Result<Bytes>;
[[nodiscard]] auto decode_verifier_context_request(ByteView packet)
    -> Result<VerifierContextEnvelope>;
[[nodiscard]] auto encode_verifier_context_response(const PopupVerifierContext &context)
    -> Result<Bytes>;
[[nodiscard]] auto decode_verifier_context_response(ByteView packet)
    -> Result<PopupVerifierContext>;

namespace detail {

// This narrow lookup seam lets the packet and kernel-peer checks be tested with an actual Unix
// socket. Production always adapts the root-owned SeatPopupAdmissionService below.
class VerifierContextLookup {
  public:
    virtual ~VerifierContextLookup() = default;
    [[nodiscard]] virtual auto verifier_context(const PopupVerifierContextRequest &request)
        -> Result<PopupVerifierContext> = 0;
};

// Test-only seam: the caller supplies a real connected Unix descriptor. It checks SO_PEERCRED
// and both before/after /proc start identities; no caller-selected socket path participates.
[[nodiscard]] auto
serve_verifier_context_connection_for_test(int descriptor, UserId expected_popup_uid,
                                           const RootPopupReplyIdentity &server_identity,
                                           VerifierContextLookup &lookup) -> Result<void>;

} // namespace detail

// The production endpoint is fixed at /run/omarchy-privilege-seat/verifier-context.sock. Its
// factory refuses non-root callers and an unspecified or root popup UID. It creates a root-owned
// 0711 directory and root-owned 0666 socket; kernel peer credentials restrict use to the enrolled
// popup UID, rather than relying on a caller-controlled Unix-group membership.
class SeatContextSocket final {
  public:
    SeatContextSocket(const SeatContextSocket &) = delete;
    auto operator=(const SeatContextSocket &) -> SeatContextSocket & = delete;
    SeatContextSocket(SeatContextSocket &&) = delete;
    auto operator=(SeatContextSocket &&) -> SeatContextSocket & = delete;
    ~SeatContextSocket();

    [[nodiscard]] static auto create(UserId expected_popup_uid, SeatPopupAdmissionService &service)
        -> Result<std::unique_ptr<SeatContextSocket>>;

    // Handles at most one connected verifier. It waits at most one second for that verifier's
    // packet. A refused or timed-out connection is handled locally and leaves the listener open
    // for the next call. A caller must arrange listener readiness polling. This inactive
    // component never starts a daemon or opens PIN input.
    [[nodiscard]] auto serve_once() -> Result<void>;

  private:
    class ConstructionToken final {
      private:
        friend class SeatContextSocket;
        ConstructionToken() = default;
    };

  public:
    SeatContextSocket(int listener, UserId expected_popup_uid, ProcessId server_pid,
                      ProcessStartIdentity server_start, SeatPopupAdmissionService &service,
                      ConstructionToken) noexcept;

  private:
    class Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace omarchy::privilege
