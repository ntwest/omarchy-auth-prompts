#include "authority_instance.hpp"
#include "policy_image.hpp"
#include "types.hpp"
#include <filesystem>

namespace privilege = omarchy::privilege;

namespace {

auto profile_sources() -> privilege::ProfileSources {
    return {
        .source_directories =
            {
                std::filesystem::path{"/etc/polkit-1/actions"},
                std::filesystem::path{"/etc/polkit-1/rules.d"},
                std::filesystem::path{"/run/polkit-1/actions"},
                std::filesystem::path{"/run/polkit-1/rules.d"},
                std::filesystem::path{"/usr/local/share/polkit-1/actions"},
                std::filesystem::path{"/usr/local/share/polkit-1/rules.d"},
                std::filesystem::path{"/usr/share/polkit-1/actions"},
                std::filesystem::path{"/usr/share/polkit-1/rules.d"},
            },
        .compiled_action_directory = std::filesystem::path{"/usr/share/polkit-1/actions"},
        .compiled_rules_directory = std::filesystem::path{"/usr/share/polkit-1/rules.d"},
        .source_build_path = std::filesystem::path{"/usr/lib/polkit-1/polkitd"},
        .image_path = std::filesystem::path{"/var/lib/omarchy-privilege/policy.squashfs"},
        .enrollment_path = std::filesystem::path{"/etc/omarchy-privilege/policy.enrollment"},
        .review_evidence_path = std::filesystem::path{"/etc/omarchy-privilege/policy.review"},
    };
}

} // namespace

auto main() -> int {
    const auto boot = privilege::current_boot_identity();
    const auto same_boot = privilege::current_boot_identity();
    if (!boot.has_value() || !same_boot.has_value() || boot->value.size() != 32U ||
        boot->value != same_boot->value) {
        return 1;
    }
    privilege::ProfileManifest captured{};
    captured.capture_boot_identity = *boot;
    if (captured.capture_boot_identity.value != boot->value) {
        return 1;
    }
    auto sources = profile_sources();
    if (privilege::capture_profile(sources).has_value()) {
        return 1;
    }

    sources.source_directories[3] = std::filesystem::path{"/tmp/polkit-rules"};
    if (privilege::capture_profile(sources).has_value()) {
        return 1;
    }
    if (privilege::measure_profile_sources(sources).has_value()) {
        return 1;
    }
    if (privilege::current_profile_epoch().has_value()) {
        return 1;
    }

    sources = profile_sources();
    sources.enrollment_path = std::filesystem::path{"relative-enrollment"};
    if (privilege::capture_profile(sources).has_value()) {
        return 1;
    }

    const privilege::ProfileManifest untrusted_manifest{};
    if (privilege::activate_profile(untrusted_manifest).has_value()) {
        return 1;
    }
    const privilege::AuthorityInstance untrusted_instance{};
    if (privilege::verify_instance(untrusted_instance).has_value()) {
        return 1;
    }
    if (privilege::enter_maintenance().has_value()) {
        return 1;
    }

    return 0;
}
