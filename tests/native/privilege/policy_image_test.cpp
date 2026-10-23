#include "policy_image.hpp"
#include "types.hpp"

#include <array>
#include <cstddef>
#include <filesystem>
#include <string_view>

namespace privilege = omarchy::privilege;

namespace {

auto bytes(std::string_view value) -> privilege::Bytes {
    privilege::Bytes result;
    result.reserve(value.size());
    for (const char character : value) {
        result.push_back(static_cast<std::byte>(character));
    }
    return result;
}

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
        .image_digest = bytes("01234567890123456789012345678901"),
        .verity_digest = bytes("abcdefghijklmnopqrstuvwxyzABCDEF"),
        .reviewed_non_retention_evidence = bytes("reviewed-policy-v1"),
        .mappings =
            {
                {
                    .executable_path = std::filesystem::path{"/usr/bin/id"},
                    .action_id = "org.freedesktop.policykit.exec",
                    .argv1 = "-u",
                    .reviewed = true,
                },
            },
    };
}

} // namespace

auto main() -> int {
    auto sources = profile_sources();
    const auto captured = privilege::capture_profile(sources);
    if (!captured.has_value()) {
        return 1;
    }
    if (captured->source_directories != sources.source_directories ||
        captured->image_digest != sources.image_digest ||
        captured->verity_digest != sources.verity_digest || captured->mappings.size() != 1U) {
        return 1;
    }

    sources.source_directories[3] = std::filesystem::path{"relative/rules.d"};
    if (privilege::capture_profile(sources).has_value()) {
        return 1;
    }

    sources = profile_sources();
    sources.mappings[0].reviewed = false;
    if (privilege::capture_profile(sources).has_value()) {
        return 1;
    }

    sources = profile_sources();
    sources.mappings[0].argv1 = "";
    if (privilege::capture_profile(sources).has_value()) {
        return 1;
    }

    return 0;
}
