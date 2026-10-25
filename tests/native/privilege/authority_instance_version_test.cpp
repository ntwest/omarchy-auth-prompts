#include "authority_instance.hpp"

#include <filesystem>
#include <string_view>

namespace privilege = omarchy::privilege;

namespace {

[[nodiscard]] auto recognizes_only_supported_stock_polkit_versions() -> bool {
    const auto legacy = privilege::supported_stock_polkit_package("127-3");
    const auto current = privilege::supported_stock_polkit_package("128-1");
    return legacy.has_value() && legacy->release == privilege::StockPolkitVersion::version_127_3 &&
           legacy->version == "127-3" &&
           legacy->authority_executable == "/usr/lib/polkit-1/polkitd" &&
           legacy->package_description == "/var/lib/pacman/local/polkit-127-3/desc" &&
           current.has_value() &&
           current->release == privilege::StockPolkitVersion::version_128_1 &&
           current->version == "128-1" &&
           current->authority_executable == "/usr/lib/polkit-1/polkitd" &&
           current->package_description == "/var/lib/pacman/local/polkit-128-1/desc";
}

[[nodiscard]] auto rejects_nearby_or_untrusted_package_versions() -> bool {
    constexpr std::string_view rejected_versions[]{
        "", "128-2", "1291", "/var/lib/pacman/local/polkit-128-1/desc", "128-1\n",
    };
    for (const std::string_view version : rejected_versions) {
        if (privilege::supported_stock_polkit_package(version).has_value()) {
            return false;
        }
    }
    return true;
}

} // namespace

auto main() -> int {
    return recognizes_only_supported_stock_polkit_versions() &&
                   rejects_nearby_or_untrusted_package_versions()
               ? 0
               : 1;
}
