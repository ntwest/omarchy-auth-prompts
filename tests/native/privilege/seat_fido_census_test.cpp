#include "seat_fido_census.hpp"

#include "types.hpp"

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <string_view>
#include <system_error>
#include <unistd.h>

namespace privilege = omarchy::privilege;
namespace {

[[nodiscard]] auto check(const bool condition, const std::string_view message) -> bool {
    if (!condition) {
        std::cerr << "failed: " << message << '\n';
    }
    return condition;
}

constexpr std::string_view fido_descriptor{"\x06\xd0\xf1\x09\x01\xa1\x01", 7U};
constexpr std::string_view keyboard_descriptor{"\x05\x01\x09\x06\xa1\x01", 6U};
// Contains the FIDO usage page, but not as the first item.
constexpr std::string_view embedded_fido_descriptor{"\x05\x01\x06\xd0\xf1\x09\x01", 7U};

[[nodiscard]] auto write_file(const std::filesystem::path &path, const std::string_view contents)
    -> bool {
    std::ofstream output{path, std::ios::binary | std::ios::trunc};
    output.write(contents.data(), static_cast<std::streamsize>(contents.size()));
    output.close();
    return static_cast<bool>(output);
}

struct FakeDevice final {
    std::string node;
    std::string port;
    std::string_view descriptor;
    std::string devnum;
    std::string serial;
};

// A test-owned copy of the sysfs layout: class/hidraw/<node>/device links to a HID interface
// directory below its USB device, which sits below a root hub that also has busnum.
class FakeSysfs final {
  public:
    FakeSysfs() {
        std::error_code error;
        static_cast<void>(std::filesystem::remove_all(root_, error));
        valid_ = std::filesystem::create_directories(root_ / "class/hidraw", error) &&
                 std::filesystem::create_directories(hub(), error) &&
                 write_file(root_ / ".nobackup", "") && write_file(hub() / "busnum", "1\n") &&
                 write_file(hub() / "devnum", "1\n") && write_file(hub() / "idVendor", "1d6b\n") &&
                 write_file(hub() / "idProduct", "0002\n") && set_boot("boot-a");
    }
    FakeSysfs(const FakeSysfs &) = delete;
    auto operator=(const FakeSysfs &) -> FakeSysfs & = delete;
    FakeSysfs(FakeSysfs &&) = delete;
    auto operator=(FakeSysfs &&) -> FakeSysfs & = delete;
    ~FakeSysfs() {
        std::error_code error;
        static_cast<void>(std::filesystem::remove_all(root_, error));
    }

    [[nodiscard]] auto valid() const noexcept -> bool { return valid_; }
    [[nodiscard]] auto hub() const -> std::filesystem::path { return root_ / "devices/usb1"; }
    [[nodiscard]] auto usb(const std::string &port) const -> std::filesystem::path {
        return hub() / ("1-" + port);
    }
    [[nodiscard]] auto node(const std::string &name) const -> std::filesystem::path {
        return root_ / "class/hidraw" / name;
    }
    [[nodiscard]] auto set_boot(const std::string_view value) const -> bool {
        return write_file(root_ / "boot_id", std::string{value} + "\n");
    }
    [[nodiscard]] auto add(const FakeDevice &device) const -> bool {
        const auto usb_device = usb(device.port);
        const auto hid =
            usb_device / ("1-" + device.port + ":1.0") / ("0003:1050:0407." + device.node);
        const auto node = this->node(device.node);
        std::error_code error;
        const bool made = std::filesystem::create_directories(hid, error) &&
                          std::filesystem::create_directories(node, error);
        std::filesystem::create_directory_symlink(hid, node / "device", error);
        return made && !error && write_file(hid / "report_descriptor", device.descriptor) &&
               write_file(usb_device / "busnum", "1\n") &&
               write_file(usb_device / "devnum", device.devnum + "\n") &&
               write_file(usb_device / "idVendor", "1050\n") &&
               write_file(usb_device / "idProduct", "0407\n") &&
               (device.serial.empty() || write_file(usb_device / "serial", device.serial + "\n"));
    }
    [[nodiscard]] auto census() const -> privilege::Result<privilege::FidoCensus> {
        return privilege::take_fido_census(root_ / "class/hidraw", root_ / "boot_id");
    }

  private:
    std::filesystem::path root_ = std::filesystem::temp_directory_path() /
                                  ("seat-fido-census-test-" + std::to_string(::getpid()));
    bool valid_{};
};

[[nodiscard]] auto census_counts_only_fido_usage_page() -> bool {
    const FakeSysfs sysfs;
    const bool built = sysfs.valid() &&
                       sysfs.add({
                           .node = "hidraw0",
                           .port = "2",
                           .descriptor = keyboard_descriptor,
                           .devnum = "3",
                           .serial = {},
                       }) &&
                       sysfs.add({
                           .node = "hidraw1",
                           .port = "4",
                           .descriptor = fido_descriptor,
                           .devnum = "5",
                           .serial = {},
                       }) &&
                       sysfs.add({
                           .node = "hidraw2",
                           .port = "6",
                           .descriptor = embedded_fido_descriptor,
                           .devnum = "7",
                           .serial = {},
                       });
    const auto census = sysfs.census();
    return check(built, "fake sysfs builds") &&
           check(census.has_value() && census->devices.size() == 1U &&
                     census->devices.front().devnum == 5U,
                 "only a descriptor that starts with 06 d0 f1 counts as FIDO");
}

[[nodiscard]] auto census_reads_usb_identity_and_optional_serial() -> bool {
    const FakeSysfs sysfs;
    const bool built = sysfs.valid() &&
                       sysfs.add({
                           .node = "hidraw3",
                           .port = "2",
                           .descriptor = fido_descriptor,
                           .devnum = "12",
                           .serial = "REDACTED-NFC-A",
                       }) &&
                       sysfs.add({
                           .node = "hidraw4",
                           .port = "3",
                           .descriptor = fido_descriptor,
                           .devnum = "13",
                           .serial = {},
                       });
    const auto census = sysfs.census();
    if (!check(built && census.has_value() && census->devices.size() == 2U,
               "two FIDO devices are counted")) {
        return false;
    }
    std::error_code error;
    const auto first_path = std::filesystem::canonical(sysfs.usb("2"), error);
    const auto second_path = std::filesystem::canonical(sysfs.usb("3"), error);
    const auto &first = census->devices[0];
    const auto &second = census->devices[1];
    constexpr std::uint16_t yubico{0x1050U};
    constexpr std::uint16_t security_key{0x0407U};
    return check(census->boot_id == "boot-a", "the boot id is read without its newline") &&
           check(first.usb_path == first_path.string() && first.busnum == 1U &&
                     first.devnum == 12U && first.vendor == yubico &&
                     first.product == security_key && first.serial == "REDACTED-NFC-A",
                 "the nearest USB ancestor supplies bus, device, vendor, product and serial") &&
           check(second.usb_path == second_path.string() && second.devnum == 13U &&
                     second.serial.empty(),
                 "a device without a serial attribute has an empty serial");
}

[[nodiscard]] auto census_differs_on_new_device_or_changed_devnum() -> bool {
    const FakeSysfs sysfs;
    const bool built = sysfs.valid() && sysfs.add({
                                            .node = "hidraw0",
                                            .port = "2",
                                            .descriptor = fido_descriptor,
                                            .devnum = "9",
                                            .serial = {},
                                        });
    const auto before = sysfs.census();
    const auto again = sysfs.census();
    const bool added = sysfs.add({
        .node = "hidraw1",
        .port = "5",
        .descriptor = fido_descriptor,
        .devnum = "10",
        .serial = {},
    });
    const auto with_new = sysfs.census();
    std::error_code error;
    static_cast<void>(std::filesystem::remove_all(sysfs.usb("5"), error));
    static_cast<void>(std::filesystem::remove_all(sysfs.node("hidraw1"), error));
    const auto removed_again = sysfs.census();
    const bool replugged = write_file(sysfs.usb("2") / "devnum", "11\n");
    const auto replug = sysfs.census();
    const bool restored = write_file(sysfs.usb("2") / "devnum", "9\n") && sysfs.set_boot("boot-b");
    const auto rebooted = sysfs.census();
    if (!check(built && added && replugged && restored && before.has_value() && again.has_value() &&
                   with_new.has_value() && removed_again.has_value() && replug.has_value() &&
                   rebooted.has_value(),
               "every census of the fake tree succeeds")) {
        return false;
    }
    return check(privilege::same_fido_census(*before, *again),
                 "an unchanged tree compares equal") &&
           check(!privilege::same_fido_census(*before, *with_new), "a new FIDO device differs") &&
           check(privilege::same_fido_census(*before, *removed_again),
                 "removing the new device restores the census") &&
           check(!privilege::same_fido_census(*before, *replug), "a changed devnum differs") &&
           check(!privilege::same_fido_census(*before, *rebooted), "a changed boot id differs");
}

[[nodiscard]] auto census_fails_closed_on_unreadable_node() -> bool {
    const FakeSysfs sysfs;
    const bool built = sysfs.valid() && sysfs.add({
                                            .node = "hidraw0",
                                            .port = "2",
                                            .descriptor = fido_descriptor,
                                            .devnum = "9",
                                            .serial = {},
                                        });
    std::error_code error;
    const bool dangling = std::filesystem::remove_all(sysfs.usb("2"), error) > 0U && !error;
    const auto census = sysfs.census();
    return check(built && dangling, "the fake device directory is removed") &&
           check(!census.has_value() && census.error() == privilege::Error::unavailable,
                 "a node whose device cannot be read fails the census closed");
}

[[nodiscard]] auto census_without_hidraw_class_is_empty() -> bool {
    const auto census = privilege::take_fido_census(std::filesystem::temp_directory_path() /
                                                        "seat-fido-census-no-such-class",
                                                    "/proc/sys/kernel/random/boot_id");
    return check(census.has_value() && census->devices.empty() && !census->boot_id.empty(),
                 "a missing hidraw class directory is an empty census");
}

} // namespace

int main() {
    return census_counts_only_fido_usage_page() &&
                   census_reads_usb_identity_and_optional_serial() &&
                   census_differs_on_new_device_or_changed_devnum() &&
                   census_fails_closed_on_unreadable_node() &&
                   census_without_hidraw_class_is_empty()
               ? 0
               : 1;
}
