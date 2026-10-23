#include "authority_instance.hpp"
#include "policy_image.hpp"
#include "types.hpp"

#include <array>
#include <cstddef>
#include <filesystem>
#include <iostream>
#include <string>
#include <string_view>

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

auto print_capture(const privilege::ProfileManifest &profile) -> int {
    std::cout << "capture=ok source_tree_sha256=" << hex(profile.source_tree_digest)
              << " image_sha256=" << hex(profile.image_digest)
              << " verity_sha256=" << hex(profile.verity_digest)
              << " profile_sha256=" << hex(profile.id.value) << '\n';
    return 0;
}

auto usage(const std::string_view program) -> int {
    std::cerr << "usage: " << program
              << " measure <image> <enrollment> <review> | capture <image> <enrollment> <review> |"
                 " activate <image> <enrollment> <review> | activate-forged <image> <enrollment> "
                 "<review> | activate-stale <image> <enrollment> <review> |"
                 " maintenance\n";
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

} // namespace

auto main(const int argument_count, char *const *const arguments) -> int {
    if (argument_count < 2) {
        return usage(arguments[0]);
    }
    const std::string_view operation{arguments[1]};
    if (operation == "maintenance") {
        if (argument_count != 2) {
            return usage(arguments[0]);
        }
        auto maintenance = privilege::enter_maintenance();
        if (!maintenance.has_value()) {
            return failure(maintenance.error());
        }
        std::cout << "maintenance=ok\n";
        return 0;
    }
    if (argument_count != 5 ||
        (operation != "measure" && operation != "capture" && operation != "activate" &&
         operation != "activate-forged" && operation != "activate-stale")) {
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
    if (operation == "capture") {
        return print_capture(*profile);
    }
    if (operation == "activate-forged") {
        return run_forged(*profile);
    }
    if (operation == "activate-stale") {
        return run_stale(*profile);
    }
    auto instance = privilege::activate_profile(*profile);
    if (!instance.has_value()) {
        return failure(instance.error());
    }
    auto verified = privilege::verify_instance(*instance);
    if (!verified.has_value()) {
        return failure(verified.error());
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
