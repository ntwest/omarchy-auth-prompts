#include "seat_fido_census.hpp"

#include "types.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <fcntl.h>
#include <filesystem>
#include <optional>
#include <string>
#include <sys/types.h>
#include <system_error>
#include <tuple>
#include <unistd.h>
#include <utility>
#include <vector>

namespace omarchy::privilege {
namespace {

// The kernel allows 64 hidraw minors; anything far beyond that is not a sysfs class directory.
constexpr std::size_t maximum_nodes{256U};
constexpr std::size_t maximum_attribute_bytes{256U};
constexpr std::size_t maximum_boot_id_bytes{64U};
// The same bound lib/keys.py:plug_identity uses for the walk to the USB device.
constexpr std::size_t maximum_ancestor_steps{8U};
// HID item Usage Page (vendor-defined 0xF1D0, FIDO), the first item of a FIDO descriptor.
constexpr std::array<char, 3U> fido_usage_page{'\x06', '\xd0', '\xf1'};

class File final {
  public:
    explicit File(const int value) noexcept : value_{value} {}
    File(const File &) = delete;
    auto operator=(const File &) -> File & = delete;
    File(File &&) = delete;
    auto operator=(File &&) -> File & = delete;
    ~File() {
        if (value_ >= 0) {
            static_cast<void>(::close(value_));
        }
    }
    [[nodiscard]] auto get() const noexcept -> int { return value_; }

  private:
    int value_;
};

enum class ReadStatus : std::uint8_t { present, absent, failed };

struct Attribute final {
    ReadStatus status{ReadStatus::failed};
    std::string text;
};

// Reads at most limit bytes. With exact set, a longer file fails instead of being cut short.
[[nodiscard]] auto read_attribute(const std::filesystem::path &path, const std::size_t limit,
                                  const bool exact) -> Attribute {
    const File file{::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW)};
    if (file.get() < 0) {
        return {.status = errno == ENOENT ? ReadStatus::absent : ReadStatus::failed, .text = {}};
    }
    std::string text(limit + 1U, '\0');
    std::size_t used{};
    while (used < text.size()) {
        const ssize_t count = ::read(file.get(), text.data() + used, text.size() - used);
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count < 0) {
            return {.status = ReadStatus::failed, .text = {}};
        }
        if (count == 0) {
            break;
        }
        used += static_cast<std::size_t>(count);
    }
    if (used > limit && exact) {
        return {.status = ReadStatus::failed, .text = {}};
    }
    text.resize(std::min(used, limit));
    return {.status = ReadStatus::present, .text = std::move(text)};
}

// Sysfs ends each attribute with one newline.
[[nodiscard]] auto attribute_value(std::string text) -> std::string {
    if (!text.empty() && text.back() == '\n') {
        text.pop_back();
    }
    return text;
}

template <typename Value>
[[nodiscard]] auto parse_number(const std::string &text, const int base) -> std::optional<Value> {
    Value value{};
    const auto *const end = text.data() + text.size();
    const auto [stopped, error] = std::from_chars(text.data(), end, value, base);
    if (text.empty() || error != std::errc{} || stopped != end) {
        return std::nullopt;
    }
    return value;
}

[[nodiscard]] auto parse_usb_id(const std::string &text) -> std::optional<std::uint16_t> {
    constexpr std::size_t usb_id_digits{4U};
    return text.size() == usb_id_digits ? parse_number<std::uint16_t>(text, 16) : std::nullopt;
}

[[nodiscard]] auto read_required(const std::filesystem::path &path) -> std::optional<std::string> {
    auto attribute = read_attribute(path, maximum_attribute_bytes, true);
    if (attribute.status != ReadStatus::present) {
        return std::nullopt;
    }
    return attribute_value(std::move(attribute.text));
}

[[nodiscard]] auto usb_identity(const std::filesystem::path &directory, std::string busnum)
    -> Result<FidoDeviceIdentity> {
    const auto devnum = read_required(directory / "devnum");
    const auto vendor = read_required(directory / "idVendor");
    const auto product = read_required(directory / "idProduct");
    auto serial = read_attribute(directory / "serial", maximum_attribute_bytes, true);
    if (!devnum.has_value() || !vendor.has_value() || !product.has_value() ||
        serial.status == ReadStatus::failed) {
        return std::unexpected{Error::unavailable};
    }
    const auto bus = parse_number<std::uint32_t>(attribute_value(std::move(busnum)), 10);
    const auto device = parse_number<std::uint32_t>(*devnum, 10);
    const auto vendor_id = parse_usb_id(*vendor);
    const auto product_id = parse_usb_id(*product);
    if (!bus.has_value() || !device.has_value() || !vendor_id.has_value() ||
        !product_id.has_value()) {
        return std::unexpected{Error::unavailable};
    }
    return FidoDeviceIdentity{
        .usb_path = directory.string(),
        .busnum = *bus,
        .devnum = *device,
        .vendor = *vendor_id,
        .product = *product_id,
        .serial = serial.status == ReadStatus::present ? attribute_value(std::move(serial.text))
                                                       : std::string{},
    };
}

// Walks up from the node's device directory to the first directory with busnum, the way
// lib/keys.py:plug_identity does. A missing busnum moves up; any other failure is fatal.
[[nodiscard]] auto usb_ancestor(const std::filesystem::path &node) -> Result<FidoDeviceIdentity> {
    std::error_code error;
    std::filesystem::path current = std::filesystem::canonical(node / "device", error);
    if (error) {
        return std::unexpected{Error::unavailable};
    }
    for (std::size_t step{}; step < maximum_ancestor_steps; ++step) {
        auto busnum = read_attribute(current / "busnum", maximum_attribute_bytes, true);
        if (busnum.status == ReadStatus::present) {
            return usb_identity(current, std::move(busnum.text));
        }
        std::filesystem::path parent = current.parent_path();
        if (busnum.status == ReadStatus::failed || parent == current) {
            return std::unexpected{Error::unavailable};
        }
        current = std::move(parent);
    }
    return std::unexpected{Error::unavailable};
}

[[nodiscard]] auto node_names(const std::filesystem::path &hidraw_class)
    -> Result<std::vector<std::string>> {
    std::vector<std::string> names;
    std::error_code error;
    std::filesystem::directory_iterator entry{hidraw_class, error};
    if (error) {
        // No hidraw class at all means no HID devices, which is an empty census.
        return error == std::errc::no_such_file_or_directory
                   ? Result<std::vector<std::string>>{std::move(names)}
                   : Result<std::vector<std::string>>{std::unexpected{Error::unavailable}};
    }
    for (; entry != std::filesystem::directory_iterator{}; entry.increment(error)) {
        if (error || names.size() == maximum_nodes) {
            return std::unexpected{Error::unavailable};
        }
        names.push_back(entry->path().filename().string());
    }
    if (error) {
        return std::unexpected{Error::unavailable};
    }
    std::ranges::sort(names);
    return names;
}

[[nodiscard]] auto identity_key(const FidoDeviceIdentity &device) noexcept {
    return std::tie(device.usb_path, device.busnum, device.devnum, device.vendor, device.product,
                    device.serial);
}

} // namespace

auto take_fido_census(const std::filesystem::path &hidraw_class,
                      const std::filesystem::path &boot_id) -> Result<FidoCensus> {
    auto boot = read_attribute(boot_id, maximum_boot_id_bytes, true);
    if (boot.status != ReadStatus::present) {
        return std::unexpected{Error::unavailable};
    }
    FidoCensus census{.boot_id = attribute_value(std::move(boot.text)), .devices = {}};
    if (census.boot_id.empty()) {
        return std::unexpected{Error::unavailable};
    }
    const auto names = node_names(hidraw_class);
    if (!names.has_value()) {
        return std::unexpected{names.error()};
    }
    for (const std::string &name : *names) {
        const std::filesystem::path node = hidraw_class / name;
        const auto descriptor =
            read_attribute(node / "device" / "report_descriptor", fido_usage_page.size(), false);
        if (descriptor.status != ReadStatus::present) {
            return std::unexpected{Error::unavailable};
        }
        if (!std::ranges::equal(descriptor.text, fido_usage_page)) {
            continue;
        }
        auto device = usb_ancestor(node);
        if (!device.has_value()) {
            return std::unexpected{device.error()};
        }
        census.devices.push_back(std::move(*device));
    }
    std::ranges::sort(census.devices,
                      [](const FidoDeviceIdentity &left, const FidoDeviceIdentity &right) {
                          return identity_key(left) < identity_key(right);
                      });
    return census;
}

auto same_fido_census(const FidoCensus &first, const FidoCensus &second) noexcept -> bool {
    return first.boot_id == second.boot_id &&
           std::ranges::equal(first.devices, second.devices,
                              [](const FidoDeviceIdentity &left, const FidoDeviceIdentity &right) {
                                  return identity_key(left) == identity_key(right);
                              });
}

} // namespace omarchy::privilege
