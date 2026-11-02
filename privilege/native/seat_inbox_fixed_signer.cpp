#include "seat_inbox_fixed_signer.hpp"
#include "seat_inbox_controller.hpp"
#include "seat_inbox_issuer.hpp"
#include "seat_inbox_runtime.hpp"
#include "types.hpp"
#include <algorithm>
#include <expected>
#include <filesystem>
#include <memory>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>

namespace omarchy::privilege {
namespace {
constexpr char helper[]{"/usr/libexec/omarchy-privilege/privilege-broker-sign"};
class FixedSigner final : public SeatInboxControllerRecordSigner {
  public:
    explicit FixedSigner(std::filesystem::path key) : key_{std::move(key)} {}
    [[nodiscard]] auto sign_seat_inbox_controller_v1(const ByteView record)
        -> Result<Bytes> override {
        const auto decoded = decode_seat_inbox_controller_claim(record);
        const auto canonical = decoded ? encode_seat_inbox_controller_claim(*decoded)
                                       : Result<Bytes>{std::unexpected{Error::denied}};
        if (!canonical || !std::ranges::equal(*canonical, record)) {
            return std::unexpected{Error::denied};
        }
        const auto checked = create_root_owned_seat_inbox_signer(key_);
        if (!checked) {
            return std::unexpected{checked.error()};
        }
        const auto signature = inbox_runtime::helper_exchange(
            helper, {helper, "--purpose", "seat-inbox-controller-v1", "--key", key_.string()},
            record);
        if (!signature || signature->empty()) {
            return std::unexpected{signature ? Error::denied : signature.error()};
        }
        return signature;
    }

  private:
    std::filesystem::path key_;
};
} // namespace
auto create_root_owned_seat_inbox_signer(const std::filesystem::path &private_key)
    -> Result<std::unique_ptr<SeatInboxControllerRecordSigner>> {
    struct stat metadata{};
    if (::geteuid() != 0U || !inbox_runtime::executable_digest(helper, true) ||
        !inbox_runtime::executable_digest(private_key, true) ||
        ::lstat(private_key.c_str(), &metadata) != 0 || (metadata.st_mode & 0077U) != 0U) {
        return std::unexpected{Error::denied};
    }
    return std::make_unique<FixedSigner>(private_key);
}
} // namespace omarchy::privilege
