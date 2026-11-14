#pragma once

#include "types.hpp"

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <set>
#include <vector>

namespace omarchy::privilege {

// This signature purpose is deliberately separate from target challenges and seat observations.
// Only the root-owned seat broker may select the corresponding enrolled signing key.
enum class PopupAdmissionSignaturePurpose : std::uint8_t {
    popup_admission_v1 = 0xB7U,
};

// This digest has the PUC\x01 card record as its only permitted preimage. It is intentionally
// distinct from ChallengeDigest so an invocation or challenge digest cannot bind popup text.
struct PopupCardDigest final {
    Bytes value;
};

// A root broker builds this record only after it has re-verified the target challenge and origin
// proof, rendered the exact card, and inspected the live reply listener. The unprivileged popup
// must verify this detached record before displaying a PIN field.
struct PopupAdmission final {
    RequestId request_id;
    Bytes request_key;
    ChallengeDigest target_challenge_digest;
    PopupCardDigest displayed_card_digest;
    Bytes reply_socket_address;
    UserId reply_server_uid{};
    ProcessId reply_server_pid{};
    ProcessStartIdentity reply_server_start{};
    std::chrono::nanoseconds issued_at{};
    // The shell must begin presenting this signed card within this short local window. It is
    // distinct from the reply deadline so normal PIN entry and touch do not inherit the 2s
    // freshness window used to admit the card.
    std::chrono::nanoseconds admission_open_expires_at{};
    // The root reply listener accepts one PIN only before this deadline. Its duration is bounded
    // by the target-signed remaining approval lifetime and by root seat policy.
    std::chrono::nanoseconds reply_expires_at{};
    MachineIdentity issuer_broker;
    BootIdentity issuer_boot_identity;
    MachineIdentity approval_seat;
    HardwareKeyFingerprint selected_key;
    Nonce one_use_nonce;
};

struct SignedPopupAdmission final {
    PopupAdmission admission;
    Bytes signature;
};

// PUC\x01 is the card contract between the root admission service and the user-session panel.
// PUC\x02 is the card for a v4 challenge, which names no key before signing: selected_key_label
// is empty, allowed_key_labels holds 1 to 8 distinct labels in the challenge's list order, and
// key_fingerprint is key_set_fingerprint of that list. A PUC\x01 card has no labels list.
// The target lifetime is a signed duration from the target's boot epoch. It is descriptive only:
// the seat never compares that duration to its own monotonic clock. The panel's live countdown is
// derived from PopupAdmission::reply_expires_at after its signature is verified. The short
// PopupAdmission::admission_open_expires_at deadline only controls the initial card opening.
struct PopupAdmissionCard final {
    RequestId request_id;
    BootIdentity target_boot_identity;
    std::chrono::nanoseconds target_remaining_lifetime{};
    Bytes requester_label;
    Bytes target_label;
    Bytes seat_label;
    Bytes requesting_account;
    Bytes execution_account;
    Bytes selected_key_label;
    std::vector<Bytes> allowed_key_labels;
    HardwareKeyFingerprint key_fingerprint;
    Argv argv;
};

// The caller supplies the exact parsed PUC card and every endpoint field it independently
// obtained. consume() re-encodes and hashes displayed_card; it never trusts a caller-supplied
// digest for displayed fields.
struct PopupAdmissionBinding final {
    RequestId request_id;
    Bytes request_key;
    ChallengeDigest target_challenge_digest;
    PopupAdmissionCard displayed_card;
    Bytes reply_socket_address;
    UserId reply_server_uid{};
    ProcessId reply_server_pid{};
    ProcessStartIdentity reply_server_start{};
    MachineIdentity approval_seat;
    HardwareKeyFingerprint selected_key;
};

class PopupAdmissionVerifier {
  public:
    virtual ~PopupAdmissionVerifier() = default;
    [[nodiscard]] virtual auto verify_popup_admission(PopupAdmissionSignaturePurpose purpose,
                                                      const MachineIdentity &issuer,
                                                      ByteView canonical_record,
                                                      ByteView signature) const -> Result<void> = 0;
};

class PopupAdmissionClock {
  public:
    virtual ~PopupAdmissionClock() = default;
    [[nodiscard]] virtual auto now() const noexcept -> std::chrono::nanoseconds = 0;
};

// This resolver belongs to the root-owned enrollment store. It is the single authority that
// maps a display label such as "0406" to its enrolled SSH security-key fingerprint. Callers
// cannot select this mapping from panel IPC or from the signed card.
class PopupAdmissionKeyResolver {
  public:
    virtual ~PopupAdmissionKeyResolver() = default;
    [[nodiscard]] virtual auto resolve_displayed_key(ByteView key_label)
        -> Result<HardwareKeyFingerprint> = 0;
};

// Root owns one registry for the active seat service. consume() serializes verification and nonce
// insertion so concurrent popup helpers cannot both use the same signed record. Expired nonces
// remain tombstoned until this service instance exits; a restart invalidates its signing epoch.
class PopupAdmissionUseRegistry final {
  public:
    PopupAdmissionUseRegistry(const PopupAdmissionUseRegistry &) = delete;
    auto operator=(const PopupAdmissionUseRegistry &) -> PopupAdmissionUseRegistry & = delete;
    PopupAdmissionUseRegistry(PopupAdmissionUseRegistry &&) = delete;
    auto operator=(PopupAdmissionUseRegistry &&) -> PopupAdmissionUseRegistry & = delete;
    ~PopupAdmissionUseRegistry() = default;

    [[nodiscard]] static auto create(std::size_t maximum_consumed, PopupAdmissionVerifier &verifier,
                                     PopupAdmissionKeyResolver &key_resolver,
                                     const PopupAdmissionClock &clock)
        -> Result<std::unique_ptr<PopupAdmissionUseRegistry>>;

    PopupAdmissionUseRegistry(std::size_t maximum_consumed, PopupAdmissionVerifier &verifier,
                              PopupAdmissionKeyResolver &key_resolver,
                              const PopupAdmissionClock &clock) noexcept
        : maximum_consumed_{maximum_consumed}, verifier_{verifier}, key_resolver_{key_resolver},
          clock_{clock} {}

    // Re-encodes the canonical detached-signature record, then verifies the fixed issuer identity,
    // time bound, and every caller-supplied binding. A successful return consumes the nonce.
    [[nodiscard]] auto consume(const SignedPopupAdmission &submission,
                               const PopupAdmissionBinding &expected,
                               const MachineIdentity &expected_issuer,
                               const BootIdentity &expected_issuer_boot) -> Result<void>;

  private:
    std::size_t maximum_consumed_{};
    PopupAdmissionVerifier &verifier_;
    PopupAdmissionKeyResolver &key_resolver_;
    const PopupAdmissionClock &clock_;
    std::mutex mutex_;
    std::set<std::array<std::byte, 32>> consumed_nonces_;
};

// True for a PUC\x02 or PVCR\x02 label list: 1 to 8 labels, each passing valid_key_label, no two
// equal. The card and the verifier context share this one rule.
[[nodiscard]] auto valid_allowed_key_labels(const std::vector<Bytes> &labels) noexcept -> bool;

// Resolves the card's labels through root enrollment and checks the card's key field against
// them. A PUC\x01 card returns its one enrolled key, which must equal key_fingerprint. A PUC\x02
// card returns the enrolled keys in label order; they must form a valid sorted list whose
// key_set_fingerprint equals key_fingerprint. Any unresolved label or mismatch is denied.
[[nodiscard]] auto resolve_card_keys(const PopupAdmissionCard &card,
                                     PopupAdmissionKeyResolver &resolver)
    -> Result<std::vector<HardwareKeyFingerprint>>;

// PUA\x01 is the canonical detached-signature record. It never carries a PIN, a FIDO signature,
// a polkit cookie, a target challenge body, or a route capability; it carries only the target
// challenge's fixed digest.
[[nodiscard]] auto encode_popup_admission_record(const PopupAdmission &admission) -> Result<Bytes>;
[[nodiscard]] auto decode_popup_admission_record(ByteView record) -> Result<PopupAdmission>;

// PUC\x01 serializes every fixed user-visible approval field. PUC\x02 writes the same fields with
// an empty selected-key label, then a u8 label count and each label as a u32-length blob, before
// the key-set fingerprint. The fixed `numbered-argv-v1`
// renderer consumes argv directly. Dynamic countdown/status strings are derived from the verified
// PUA record and are therefore not independently accepted from panel IPC.
[[nodiscard]] auto encode_popup_admission_card(const PopupAdmissionCard &card) -> Result<Bytes>;
[[nodiscard]] auto decode_popup_admission_card(ByteView record) -> Result<PopupAdmissionCard>;
[[nodiscard]] auto popup_admission_card_digest(const PopupAdmissionCard &card)
    -> Result<PopupCardDigest>;

} // namespace omarchy::privilege
