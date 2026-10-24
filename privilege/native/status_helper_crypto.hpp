#pragma once

#include "status_session.hpp"
#include "target_exchange_wire.hpp"

#include <filesystem>
#include <memory>
#include <utility>

namespace omarchy::privilege {

struct StatusHelperCryptoConfiguration final {
    std::filesystem::path signing_key;
};

// Root-only adapter for the dedicated PST v1 status signature domain. It invokes only the
// installed, root-owned helpers and never accepts a helper path from an RPC caller.
class StatusHelperCrypto final : public StatusRecordSigner, public StatusRecordVerifier {
  public:
    [[nodiscard]] static auto create(StatusHelperCryptoConfiguration configuration)
        -> Result<std::unique_ptr<StatusHelperCrypto>>;

    // Public only so std::make_unique can retain sole ownership. create() validates the
    // configuration before constructing this root-only adapter.
    explicit StatusHelperCrypto(StatusHelperCryptoConfiguration configuration)
        : configuration_{std::move(configuration)} {}

    StatusHelperCrypto(const StatusHelperCrypto &) = delete;
    auto operator=(const StatusHelperCrypto &) -> StatusHelperCrypto & = delete;
    StatusHelperCrypto(StatusHelperCrypto &&) = delete;
    auto operator=(StatusHelperCrypto &&) -> StatusHelperCrypto & = delete;
    ~StatusHelperCrypto() override = default;

    [[nodiscard]] auto sign_status(StatusSignaturePurpose purpose, ByteView record) const
        -> Result<Bytes> override;
    [[nodiscard]] auto verify_status(StatusSignaturePurpose purpose,
                                     const MachineIdentity &identity, ByteView record,
                                     ByteView signature) const -> Result<void> override;
    [[nodiscard]] auto sign_target_result(const TargetExecutionResult &state,
                                          const MachineIdentity &target_broker) const
        -> Result<SignedTargetExecutionResult>;
    [[nodiscard]] auto verify_target_result(const SignedTargetExecutionResult &result,
                                            const MachineIdentity &target_broker) const
        -> Result<void>;

  private:
    StatusHelperCryptoConfiguration configuration_;
};

} // namespace omarchy::privilege
