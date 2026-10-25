#pragma once

#include "types.hpp"

#include <cstdint>
#include <filesystem>

namespace omarchy::privilege {

class SeatPopupReplyGuard;

// A proof derives the public key through a fixed root-owned ssh-keygen executable, then compares
// its complete SSH public-key blob with enrollment. It never reads a .pub sidecar or parses an
// OpenSSH private-key file.
class SeatKeyBindingProof {
  public:
    SeatKeyBindingProof() = default;
    SeatKeyBindingProof(const SeatKeyBindingProof &) = delete;
    auto operator=(const SeatKeyBindingProof &) -> SeatKeyBindingProof & = delete;
    SeatKeyBindingProof(SeatKeyBindingProof &&) = delete;
    auto operator=(SeatKeyBindingProof &&) -> SeatKeyBindingProof & = delete;
    virtual ~SeatKeyBindingProof() = default;

    [[nodiscard]] virtual auto prove(const std::filesystem::path &private_key,
                                     const MachineIdentity &enrolled_identity) const
        -> Result<void> = 0;
};

namespace detail {

[[nodiscard]] auto decode_seat_hardware_public_key_for_testing(ByteView output) -> Result<Bytes>;

// This exists only to exercise the production validation sequence without an installed root
// helper. Production callers must use verify_root_owned_seat_key_binding below.
struct SeatKeyBindingVerificationOptions final {
    std::uintmax_t expected_owner{};
    bool require_root_caller{true};
    bool require_secure_root_ancestors{true};
};

[[nodiscard]] auto
verify_seat_key_binding_for_testing(const std::filesystem::path &private_key,
                                    const MachineIdentity &enrolled_identity,
                                    const SeatKeyBindingVerificationOptions &options,
                                    const SeatKeyBindingProof &proof) -> Result<void>;

// Exercises the fixed ssh-keygen proof through the same metadata validation as production while
// allowing an unprivileged test fixture to own its generated private key.
[[nodiscard]] auto verify_seat_key_binding_with_ssh_keygen_for_testing(
    const std::filesystem::path &private_key, const MachineIdentity &enrolled_identity,
    const SeatKeyBindingVerificationOptions &options, bool force_pidfd_open_failure = false,
    const SeatPopupReplyGuard *guard = nullptr) -> Result<void>;

} // namespace detail

// Validates the fixed root-owned private-key path before proving its correspondence to the
// selected root-policy seat broker identity. It is fail-closed and performs no hardware action.
[[nodiscard]] auto verify_root_owned_seat_key_binding(const std::filesystem::path &private_key,
                                                      const MachineIdentity &enrolled_identity)
    -> Result<void>;

// Reads only the handle's public half through ssh-keygen -y; it never opens an authenticator.
// Requires an Ed25519 SK credential for application ssh:ntw and exact root enrollment bytes.
[[nodiscard]] auto verify_root_owned_hardware_key_binding(const std::filesystem::path &handle,
                                                          ByteView enrolled_public_key,
                                                          const SeatPopupReplyGuard &guard)
    -> Result<void>;

} // namespace omarchy::privilege
