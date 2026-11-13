#include "authority_instance.hpp"
#include "policy_image.hpp"
#include "types.hpp"

#include <array>
#include <cstddef>
#include <filesystem>
#include <fstream>
#include <ios>
#include <iostream>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>

namespace privilege = omarchy::privilege;

namespace {

auto sources(const std::filesystem::path &image, const std::filesystem::path &enrollment,
             const std::filesystem::path &review) -> privilege::ProfileSources {
    return {
        .source_directories =
            {
                "/etc/polkit-1/actions",
                "/etc/polkit-1/rules.d",
                "/run/polkit-1/actions",
                "/run/polkit-1/rules.d",
                "/usr/local/share/polkit-1/actions",
                "/usr/local/share/polkit-1/rules.d",
                "/usr/share/polkit-1/actions",
                "/usr/share/polkit-1/rules.d",
            },
        .compiled_action_directory = "/usr/share/polkit-1/actions",
        .compiled_rules_directory = "/usr/share/polkit-1/rules.d",
        .source_build_path = "/usr/lib/polkit-1/polkitd",
        .image_path = image,
        .enrollment_path = enrollment,
        .review_evidence_path = review,
    };
}

auto hex(const privilege::Bytes &bytes) -> std::string {
    constexpr std::string_view digits{"0123456789abcdef"};
    std::string result;
    result.reserve(bytes.size() * 2U);
    for (const std::byte value : bytes) {
        const auto byte_value = std::to_integer<unsigned char>(value);
        result.push_back(digits[byte_value >> 4U]);
        result.push_back(digits[byte_value & 0x0fU]);
    }
    return result;
}

// The standalone policy guest uses custom image/enrollment paths. Give authority
// verification the same root-owned source/image binding as the installed runtime.
auto write_guest_profile_manifest(const privilege::ProfileManifest &profile) -> bool {
    std::ifstream marker{"/etc/omarchy-privilege-lab-guest"};
    std::string marker_value;
    if (!std::getline(marker, marker_value) || marker_value != "omarchy-privilege-lab-v1") {
        return false;
    }
    const std::filesystem::path directory{"/var/lib/omarchy-privilege/policy"};
    std::error_code error;
    std::filesystem::create_directories(directory, error);
    if (error) {
        return false;
    }
    std::filesystem::permissions(directory, std::filesystem::perms::owner_all, error);
    if (error) {
        return false;
    }
    const auto path = directory / "profile-manifest.json";
    std::ofstream output{path, std::ios::binary | std::ios::trunc};
    output << R"({"state":"pending-activation","inventory_sha256":")" << std::string(64U, '0')
           << R"(","source_tree_sha256":")" << hex(profile.source_tree_digest)
           << R"(","review_sha256":")" << hex(profile.reviewed_non_retention_evidence)
           << R"(","profile":{"profile":"verified","profile_id":")" << hex(profile.id.value)
           << R"(","source_tree_sha256":")" << hex(profile.source_tree_digest)
           << R"(","image_sha256":")" << hex(profile.image_digest) << R"(","verity_sha256":")"
           << hex(profile.verity_digest) << "\"}}\n";
    output.close();
    std::filesystem::permissions(
        path, std::filesystem::perms::owner_read | std::filesystem::perms::owner_write, error);
    return static_cast<bool>(output) && !error;
}

auto print_capture(const privilege::ProfileManifest &profile) -> int {
    std::cout << "capture=ok source_tree_sha256=" << hex(profile.source_tree_digest)
              << " image_sha256=" << hex(profile.image_digest)
              << " verity_sha256=" << hex(profile.verity_digest)
              << " profile_sha256=" << hex(profile.id.value) << '\n';
    return 0;
}

auto usage(const std::string_view program) -> int {
    std::cerr << "usage: " << program
              << " load-active | measure <image> <enrollment> <review> |"
                 " capture <image> <enrollment> <review> | activate <image> <enrollment> <review> |"
                 " activate-forged <image> <enrollment> "
                 "<review> | activate-stale <image> <enrollment> <review> |"
                 " capture-reboot <image> <enrollment> <review> |"
                 " activate-reboot <image> <enrollment> <review> | maintenance\n";
    return 64;
}

auto failure(const privilege::Error error) -> int {
    constexpr std::array<std::string_view, 7> names{
        "invalid_input", "unsupported_operation",     "denied", "expired", "cancelled",
        "unavailable",   "unknown_execution_outcome",
    };
    std::cerr << "error=" << names[static_cast<std::size_t>(error)] << '\n';
    return 1;
}

auto run_forged(privilege::ProfileManifest &profile) -> int {
    profile.image_digest[0] ^= std::byte{0x01U};
    auto forged = privilege::activate_profile(profile);
    if (forged.has_value() || forged.error() != privilege::Error::denied) {
        return 1;
    }
    std::cout << "forged_manifest_refused=ok\n";
    return 0;
}

auto run_stale(const privilege::ProfileManifest &profile) -> int {
    auto maintenance = privilege::enter_maintenance();
    if (!maintenance.has_value()) {
        return failure(maintenance.error());
    }
    auto stale = privilege::activate_profile(profile);
    if (stale.has_value() || stale.error() != privilege::Error::denied) {
        return 1;
    }
    std::cout << "stale_capture_refused=ok\n";
    return 0;
}

auto capture_fingerprint(const privilege::ProfileManifest &profile) -> std::string {
    return hex(profile.id.value) + " " + hex(profile.source_tree_digest) + " " +
           hex(profile.reviewed_non_retention_evidence);
}

auto save_reboot_capture(const privilege::ProfileManifest &profile) -> int {
    std::ofstream saved{"/var/lib/omarchy-privilege-lab/captured-before-reboot"};
    saved << hex(profile.capture_boot_identity.value) << ' ' << profile.capture_epoch << '\n'
          << capture_fingerprint(profile) << '\n';
    saved.close();
    return saved.fail() ? 1 : 0;
}

auto run_reboot_capture(privilege::ProfileManifest &profile) -> int {
    std::ifstream saved{"/var/lib/omarchy-privilege-lab/captured-before-reboot"};
    std::string previous_boot;
    privilege::PolicyGeneration previous_epoch{};
    std::string fingerprint;
    if (!(saved >> previous_boot >> previous_epoch) || previous_boot.size() != 64U) {
        return 1;
    }
    saved.ignore();
    std::getline(saved, fingerprint);
    if (fingerprint != capture_fingerprint(profile) ||
        previous_boot == hex(profile.capture_boot_identity.value) ||
        previous_epoch != profile.capture_epoch) {
        return 1;
    }
    constexpr std::string_view digits{"0123456789abcdef"};
    privilege::Bytes boot;
    for (std::size_t index = 0; index < previous_boot.size(); index += 2U) {
        const auto high = digits.find(previous_boot[index]);
        const auto low = digits.find(previous_boot[index + 1U]);
        if (high == std::string_view::npos || low == std::string_view::npos) {
            return 1;
        }
        boot.push_back(static_cast<std::byte>((high << 4U) | low));
    }
    std::cout << "previous_boot=" << previous_boot
              << " current_boot=" << hex(profile.capture_boot_identity.value) << '\n';
    profile.capture_boot_identity.value = std::move(boot);
    const auto stale = privilege::activate_profile(profile);
    if (stale.has_value() || stale.error() != privilege::Error::denied) {
        return 1;
    }
    std::cout << "reboot_capture_refused=ok unchanged_profile=" << hex(profile.id.value) << '\n';
    return 0;
}

auto run_single_argument_operation(const std::string_view operation, const std::string_view program)
    -> int {
    if (operation == "maintenance") {
        auto maintenance = privilege::enter_maintenance();
        if (!maintenance.has_value()) {
            return failure(maintenance.error());
        }
        std::cout << "maintenance=ok\n";
        return 0;
    }
    if (operation == "load-active") {
        auto instance = privilege::load_active_instance();
        if (!instance.has_value()) {
            return failure(instance.error());
        }
        std::cout << "active_instance=ok pid=" << instance->authority_process.pid << '\n';
        return 0;
    }
    return usage(program);
}

} // namespace

auto main(const int argument_count, char *const *const arguments) -> int {
    if (argument_count < 2) {
        return usage(arguments[0]);
    }
    const std::string_view operation{arguments[1]};
    if (argument_count == 2) {
        return run_single_argument_operation(operation, arguments[0]);
    }
    if (argument_count != 5 ||
        (operation != "measure" && operation != "capture" && operation != "activate" &&
         operation != "activate-forged" && operation != "activate-stale" &&
         operation != "capture-reboot" && operation != "activate-reboot")) {
        return usage(arguments[0]);
    }
    const auto profile_sources = sources(arguments[2], arguments[3], arguments[4]);
    if (operation == "measure") {
        auto measured = privilege::measure_profile_sources(profile_sources);
        if (!measured.has_value()) {
            return failure(measured.error());
        }
        std::cout << "source_tree_sha256=" << hex(*measured) << '\n';
        return 0;
    }
    auto profile = privilege::capture_profile(profile_sources);
    if (!profile.has_value()) {
        return failure(profile.error());
    }
    if (operation == "capture-reboot") {
        return save_reboot_capture(*profile);
    }
    if (operation == "activate-reboot") {
        return run_reboot_capture(*profile);
    }
    if (operation == "capture") {
        return print_capture(*profile);
    }
    if (operation == "activate-forged") {
        return run_forged(*profile);
    }
    if (operation == "activate-stale") {
        return run_stale(*profile);
    }
    if (!write_guest_profile_manifest(*profile)) {
        return failure(privilege::Error::unavailable);
    }
    auto instance = privilege::activate_profile(*profile);
    if (!instance.has_value()) {
        return failure(instance.error());
    }
    auto verified = privilege::verify_instance(*instance);
    if (!verified.has_value()) {
        return failure(verified.error());
    }
    auto stale_instance = *instance;
    stale_instance.broker_boot_identity.value[0] ^= std::byte{0x01U};
    if (privilege::verify_instance(stale_instance).has_value()) {
        return 1;
    }
    stale_instance = *instance;
    ++stale_instance.policy_generation;
    if (privilege::verify_instance(stale_instance).has_value()) {
        return 1;
    }
    std::cout << "activation=ok pid=" << instance->authority_process.pid
              << " start=" << instance->authority_process.start_identity
              << " mount_namespace=" << instance->mount_namespace << " bus_owner=";
    for (const std::byte value : instance->system_bus_owner) {
        std::cout << static_cast<char>(std::to_integer<unsigned char>(value));
    }
    std::cout << '\n';
    return 0;
}
