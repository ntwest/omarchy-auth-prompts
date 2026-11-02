#pragma once
#include "seat_inbox_issuer.hpp"
#include <filesystem>
namespace omarchy::privilege {
[[nodiscard]] auto create_root_owned_seat_inbox_signer(const std::filesystem::path &private_key)
    -> Result<std::unique_ptr<SeatInboxControllerRecordSigner>>;
}
