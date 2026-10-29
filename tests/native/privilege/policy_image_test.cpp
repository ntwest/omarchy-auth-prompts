#include "authority_instance.hpp"
#include "policy_image.hpp"
#include "types.hpp"
#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>

#ifdef OMARCHY_PRIVILEGE_POLICY_IMAGE_TEST_HARNESS
namespace omarchy::privilege {

class PolicyImageTestAccess final {
  public:
    [[nodiscard]] static auto
    runtime_eligibility_is_allowed(const Bytes &metadata, const Bytes &enrollment,
                                   const Bytes &review, const ImageMeasurement &image,
                                   const AuthorityInstance &authority, const Invocation &invocation)
        -> Result<bool> {
        return VerifiedRuntimeEligibility::runtime_eligibility_is_allowed_for_test(
            metadata, enrollment, review, image, authority, invocation);
    }
};

} // namespace omarchy::privilege
#endif

namespace privilege = omarchy::privilege;

namespace {

[[nodiscard]] auto hashes_canonical_authority_record_bytes() -> bool {
    constexpr std::array<std::uint8_t, 32U> expected{
        0xbaU, 0x78U, 0x16U, 0xbfU, 0x8fU, 0x01U, 0xcfU, 0xeaU, 0x41U, 0x41U, 0x40U,
        0xdeU, 0x5dU, 0xaeU, 0x22U, 0x23U, 0xb0U, 0x03U, 0x61U, 0xa3U, 0x96U, 0x17U,
        0x7aU, 0x9cU, 0xb4U, 0x10U, 0xffU, 0x61U, 0xf2U, 0x00U, 0x15U, 0xadU,
    };
    const auto digest = privilege::authority_record_digest("abc");
    return digest.has_value() && digest->size() == expected.size() &&
           std::ranges::equal(*digest, expected,
                              [](const std::byte actual, const std::uint8_t wanted) {
                                  return std::to_integer<std::uint8_t>(actual) == wanted;
                              }) &&
           !privilege::authority_record_digest({}).has_value();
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
        .enrollment_path = std::filesystem::path{"/etc/omarchy-privilege/policy.enrollment"},
        .review_evidence_path = std::filesystem::path{"/etc/omarchy-privilege/policy.review"},
    };
}

#ifdef OMARCHY_PRIVILEGE_POLICY_IMAGE_TEST_HARNESS
auto bytes(const std::string_view value) -> privilege::Bytes {
    privilege::Bytes result;
    result.reserve(value.size());
    for (const char character : value) {
        result.push_back(static_cast<std::byte>(static_cast<unsigned char>(character)));
    }
    return result;
}

auto repeated_hex(const char value, const std::size_t count) -> std::string {
    auto result = std::string(count, value);
    return result;
}

[[nodiscard]] auto runtime_metadata_binds_frozen_reviewed_mapping() -> bool {
    const std::string image_hex = repeated_hex('1', 64U);
    const std::string verity_hex = repeated_hex('2', 64U);
    const std::string source_hex = repeated_hex('3', 64U);
    const std::string inventory_hex = repeated_hex('4', 64U);
    const std::string review_hex{
        "a0b3677fc4be05d51f326fc472ef1094e39fda812a4cd25fb84d0882812b8d9c"};
    const std::string profile_hex = image_hex + verity_hex;
    const std::string review =
        R"({"version":1,"inventory_sha256":")" + inventory_hex + R"(","source_tree_sha256":")" +
        source_hex +
        R"(","complete_dependency_review":true,"no_retained_authorization":true,"reviewed_mappings":[{"executable_path":"/usr/bin/true","action_id":"org.freedesktop.policykit.exec","argv1":"/usr/bin/true"}]})";
    const std::string metadata =
        R"({"inventory_sha256":")" + inventory_hex + R"(","profile":{"image_sha256":")" +
        image_hex + R"(","profile":"verified","profile_id":")" + profile_hex +
        R"(","source_tree_sha256":")" + source_hex + R"(","verity_sha256":")" + verity_hex +
        R"("},"review_sha256":")" + review_hex + R"(","source_tree_sha256":")" + source_hex +
        R"(","state":"pending-activation"})";
    const std::string enrollment =
        "version=1\nsource_tree_sha256=" + source_hex + "\nreview_evidence_sha256=" + review_hex +
        "\nmapping=/usr/bin/true|org.freedesktop.policykit.exec|/usr/bin/true\n";
    const privilege::Bytes image(32U, std::byte{0x11});
    const privilege::Bytes verity(32U, std::byte{0x22});
    privilege::Bytes profile = image;
    profile.insert(profile.end(), verity.begin(), verity.end());
    const privilege::AuthorityInstance authority{
        .profile = {.value = profile},
        .broker_boot_identity = {.value = privilege::Bytes(32U, std::byte{0x55})},
        .policy_generation = 7U,
        .authority_process = {.uid = 0U, .pid = 1, .start_identity = 1U},
        .mount_namespace = 1U,
        .system_bus_owner = privilege::Bytes{std::byte{0x66}},
        .policy_snapshot_digest = image,
        .policy_snapshot_verity_digest = verity,
        .policy_snapshot_device = 1U,
        .policy_snapshot_inode = 1U,
    };
    const privilege::ImageMeasurement measurement{
        .digest = image,
        .verity_digest = verity,
        .device = authority.policy_snapshot_device,
        .inode = authority.policy_snapshot_inode,
    };
    const privilege::Invocation invocation{
        .argv = {bytes("/usr/bin/true")},
        .executable =
            {
                .path = bytes("/usr/bin/true"),
                .file_identity = privilege::Bytes{std::byte{0x77}},
            },
        .working_directory = bytes("/"),
        .environment_policy = {.digest = privilege::Bytes{std::byte{0x88}}},
        .stdin_policy = privilege::StdinPolicy::closed,
        .output_recipient =
            {
                .machine = {.pinned_key = privilege::Bytes{std::byte{0x99}}},
                .uid = 0U,
            },
    };
    const auto allowed = privilege::PolicyImageTestAccess::runtime_eligibility_is_allowed(
        bytes(metadata), bytes(enrollment), bytes(review), measurement, authority, invocation);
    // Runtime eligibility consumes the attested documents and image measurement
    // only; no mutable policy-source directory is an input after activation.
    const auto attested_documents_reloaded =
        privilege::PolicyImageTestAccess::runtime_eligibility_is_allowed(
            bytes(metadata), bytes(enrollment), bytes(review), measurement, authority, invocation);
    std::string altered_metadata = metadata;
    altered_metadata.replace(altered_metadata.find(review_hex), review_hex.size(),
                             repeated_hex('0', 64U));
    const auto manifest_tampered = privilege::PolicyImageTestAccess::runtime_eligibility_is_allowed(
        bytes(altered_metadata), bytes(enrollment), bytes(review), measurement, authority,
        invocation);
    std::string altered_review = review;
    altered_review.replace(altered_review.find("/usr/bin/true"),
                           std::string{"/usr/bin/true"}.size(), "/usr/bin/false");
    const auto review_tampered = privilege::PolicyImageTestAccess::runtime_eligibility_is_allowed(
        bytes(metadata), bytes(enrollment), bytes(altered_review), measurement, authority,
        invocation);
    std::string altered_enrollment = enrollment;
    altered_enrollment.replace(altered_enrollment.find("/usr/bin/true"),
                               std::string{"/usr/bin/true"}.size(), "/usr/bin/false");
    const auto enrollment_tampered =
        privilege::PolicyImageTestAccess::runtime_eligibility_is_allowed(
            bytes(metadata), bytes(altered_enrollment), bytes(review), measurement, authority,
            invocation);
    return allowed.has_value() && *allowed && attested_documents_reloaded.has_value() &&
           *attested_documents_reloaded && manifest_tampered.has_value() && !*manifest_tampered &&
           review_tampered.has_value() && !*review_tampered && enrollment_tampered.has_value() &&
           !*enrollment_tampered;
}
#endif

} // namespace

auto main() -> int {
    if (!hashes_canonical_authority_record_bytes()) {
        return 1;
    }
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

#ifdef OMARCHY_PRIVILEGE_POLICY_IMAGE_TEST_HARNESS
    if (!runtime_metadata_binds_frozen_reviewed_mapping()) {
        return 1;
    }
#endif

    return 0;
}
