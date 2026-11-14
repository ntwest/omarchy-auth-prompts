#pragma once

#include "types.hpp"

#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

namespace omarchy::privilege {

// The USB device above one FIDO hidraw node, read from sysfs attributes only. Nothing here comes
// from opening the node: a census never opens /dev/hidraw*, so it cannot race a pending
// authentication for the device.
struct FidoDeviceIdentity final {
    std::string usb_path;
    std::uint32_t busnum{};
    std::uint32_t devnum{};
    std::uint16_t vendor{};
    std::uint16_t product{};
    // Empty when the device has no serial attribute.
    std::string serial;
};

// The boot and every FIDO device present at one moment, sorted so two censuses compare exactly.
struct FidoCensus final {
    std::string boot_id;
    std::vector<FidoDeviceIdentity> devices;
};

// A node counts as FIDO when its device/report_descriptor starts with the usage-page item
// 06 d0 f1. Its USB device is the nearest ancestor of the node's device directory with busnum and
// devnum. Any node that cannot be read or has no USB ancestor fails the whole census closed.
// Production paths are /sys/class/hidraw and /proc/sys/kernel/random/boot_id.
[[nodiscard]] auto take_fido_census(const std::filesystem::path &hidraw_class,
                                    const std::filesystem::path &boot_id) -> Result<FidoCensus>;

// True only when the boot and every device field are identical, in the same order.
[[nodiscard]] auto same_fido_census(const FidoCensus &first, const FidoCensus &second) noexcept
    -> bool;

} // namespace omarchy::privilege
