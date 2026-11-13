#include "authority_instance.hpp"
#include "policy_image.hpp"
#include "types.hpp"
#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <ios>
#include <string>
#include <string_view>
#include <system_error>
#include <unistd.h>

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
[[nodiscard]] auto staged_source_tree_hashes_actual_bytes_and_refuses_links() -> bool {
    const std::filesystem::path root =
        std::filesystem::temp_directory_path() /
        ("omarchy-policy-source-test-" + std::to_string(static_cast<unsigned long>(::getpid())));
    std::error_code error;
    if (!std::filesystem::create_directory(root, error) || error) {
        return false;
    }
    const auto finish = [&root](const bool result) {
        std::error_code cleanup_error;
        std::filesystem::remove_all(root, cleanup_error);
        return result && !cleanup_error;
    };
    {
        const std::ofstream marker{root / ".nobackup", std::ios::binary};
        if (!marker) {
            return finish(false);
        }
    }
    std::array<std::filesystem::path, privilege::policy_source_directory_count> directories{};
    for (std::size_t index{}; index < directories.size(); ++index) {
        directories[index] = root / std::to_string(index);
        if (!std::filesystem::create_directory(directories[index], error) || error) {
            return finish(false);
        }
    }
    const std::filesystem::path rule = directories[6U] / "fixture.rules";
    {
        std::ofstream output{rule, std::ios::binary};
        output << "fixture-one\n";
        if (!output) {
            return finish(false);
        }
    }
    const auto first = privilege::measure_profile_source_directories_for_test(directories);
    if (!first.has_value() ||
        !privilege::verify_live_profile_source_directories_for_test(directories, *first)
             .has_value() ||
        privilege::verify_live_profile_source_directories_for_test(directories, {}).has_value()) {
        return finish(false);
    }
    {
        std::ofstream output{rule, std::ios::binary | std::ios::trunc};
        output << "fixture-two\n";
        if (!output) {
            return finish(false);
        }
    }
    const auto changed = privilege::measure_profile_source_directories_for_test(directories);
    const auto changed_verified =
        privilege::verify_live_profile_source_directories_for_test(directories, *first);
    std::filesystem::create_symlink(rule, directories[7U] / "unsafe-link", error);
    const auto linked = privilege::measure_profile_source_directories_for_test(directories);
    const auto linked_verified =
        privilege::verify_live_profile_source_directories_for_test(directories, *first);
    return finish(first.has_value() && changed.has_value() && *first != *changed &&
                  !changed_verified.has_value() && !linked.has_value() &&
                  !linked_verified.has_value());
}
#endif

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

[[nodiscard]] auto prepared_authority_fixture_rejects_mismatches() -> bool {
    const std::string profile_hex = repeated_hex('1', 128U);
    const std::string boot_hex = repeated_hex('2', 64U);
    const std::string image_hex = repeated_hex('3', 64U);
    const std::string verity_hex = repeated_hex('4', 64U);
    const std::string record = "version=1\nprofile=" + profile_hex +
                               "\npid=1\nstart=2\nmount_namespace=3\n"
                               "bus_owner=:1.2\nsnapshot_sha256=" +
                               image_hex + "\nsnapshot_verity_sha256=" + verity_hex +
                               "\nsnapshot_device=4\nsnapshot_inode=5\npolkit_package=127-3\n"
                               "authority_executable=/usr/lib/polkit-1/polkitd\n"
                               "snapshot_image=/var/lib/omarchy-privilege/"
                               "policy.squashfs\nboot_sha256=" +
                               boot_hex + "\ngeneration=7\n";
    const privilege::AuthorityInstance instance{
        .profile = {.value = privilege::Bytes(64U, std::byte{0x11})},
        .broker_boot_identity = {.value = privilege::Bytes(32U, std::byte{0x22})},
        .policy_generation = 7U,
        .authority_process = {.uid = 0U, .pid = 1, .start_identity = 2U},
        .mount_namespace = 3U,
        .system_bus_owner = bytes(":1.2"),
        .policy_snapshot_digest = privilege::Bytes(32U, std::byte{0x33}),
        .policy_snapshot_verity_digest = privilege::Bytes(32U, std::byte{0x44}),
        .policy_snapshot_device = 4U,
        .policy_snapshot_inode = 5U,
    };
    const auto matches = [&instance](const std::string_view actual_mode,
                                     const std::string_view expected_mode,
                                     const std::string &candidate) {
        return privilege::AuthorityInstanceTestAccess::record_matches_for_test(
            actual_mode, expected_mode, candidate, instance);
    };
    const auto replace_once = [&record](const std::string_view from, const std::string_view to) {
        std::string altered = record;
        const std::size_t position = altered.find(from);
        if (position == std::string::npos) {
            return std::string{};
        }
        altered.replace(position, from.size(), to);
        return altered;
    };
    const auto digest = privilege::authority_record_digest(record);
    const std::string receipt = "prepared profile_id=" + profile_hex +
                                " profile_epoch=7 active_instance_generation=7 "
                                "authority_instance_sha256=" +
                                repeated_hex('5', 64U) + "\n";
    const privilege::Bytes receipt_digest(32U, std::byte{0x55});
    std::string leading_epoch_receipt = receipt;
    leading_epoch_receipt.replace(leading_epoch_receipt.find("profile_epoch=7"),
                                  std::string{"profile_epoch=7"}.size(), "profile_epoch=07");
    std::string leading_generation_receipt = receipt;
    leading_generation_receipt.replace(
        leading_generation_receipt.find("active_instance_generation=7"),
        std::string{"active_instance_generation=7"}.size(), "active_instance_generation=07");
    return matches("maintenance\n", "maintenance\n", record) &&
           !matches("maintenance\n", "enabled\n", record) &&
           !matches("maintenance\n", "maintenance\n",
                    replace_once("profile=" + profile_hex, "profile=" + repeated_hex('6', 128U))) &&
           !matches(
               "maintenance\n", "maintenance\n",
               replace_once("boot_sha256=" + boot_hex, "boot_sha256=" + repeated_hex('6', 64U))) &&
           !matches("maintenance\n", "maintenance\n",
                    replace_once("generation=7", "generation=8")) &&
           !matches("maintenance\n", "maintenance\n", replace_once("pid=1", "pid=2")) &&
           !matches("maintenance\n", "maintenance\n", replace_once("start=2", "start=3")) &&
           !matches("maintenance\n", "maintenance\n",
                    replace_once("mount_namespace=3", "mount_namespace=4")) &&
           !matches("maintenance\n", "maintenance\n",
                    replace_once("bus_owner=:1.2", "bus_owner=:1.3")) &&
           !matches("maintenance\n", "maintenance\n",
                    replace_once("snapshot_sha256=" + image_hex,
                                 "snapshot_sha256=" + repeated_hex('6', 64U))) &&
           !matches("maintenance\n", "maintenance\n",
                    replace_once("snapshot_verity_sha256=" + verity_hex,
                                 "snapshot_verity_sha256=" + repeated_hex('6', 64U))) &&
           !matches("maintenance\n", "maintenance\n",
                    replace_once("snapshot_device=4", "snapshot_device=6")) &&
           !matches("maintenance\n", "maintenance\n",
                    replace_once("snapshot_inode=5", "snapshot_inode=6")) &&
           !matches("maintenance\n", "maintenance\n",
                    replace_once("polkit_package=127-3", "polkit_package=128-2")) &&
           !matches("maintenance\n", "maintenance\n",
                    replace_once("authority_executable=/usr/lib/polkit-1/polkitd",
                                 "authority_executable=/usr/bin/false")) &&
           digest.has_value() &&
           privilege::AuthorityInstanceTestAccess::record_digest_matches_for_test(record,
                                                                                  *digest) &&
           !privilege::AuthorityInstanceTestAccess::record_digest_matches_for_test(
               record, privilege::Bytes(32U, std::byte{0x00})) &&
           privilege::AuthorityInstanceTestAccess::
               admission_handoff_mode_permissions_are_safe_for_test(0600U) &&
           privilege::AuthorityInstanceTestAccess::
               admission_handoff_mode_permissions_are_safe_for_test(0644U) &&
           !privilege::AuthorityInstanceTestAccess::
               admission_handoff_mode_permissions_are_safe_for_test(0640U) &&
           !privilege::AuthorityInstanceTestAccess::
               admission_handoff_mode_permissions_are_safe_for_test(0660U) &&
           privilege::AuthorityInstanceTestAccess::prepared_receipt_matches_for_test(
               receipt, instance.profile, instance.policy_generation, receipt_digest) &&
           !privilege::AuthorityInstanceTestAccess::prepared_receipt_matches_for_test(
               leading_epoch_receipt, instance.profile, instance.policy_generation,
               receipt_digest) &&
           !privilege::AuthorityInstanceTestAccess::prepared_receipt_matches_for_test(
               leading_generation_receipt, instance.profile, instance.policy_generation,
               receipt_digest);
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
    const auto offline = privilege::inspect_profile_image_documents_for_test(
        bytes(enrollment), bytes(review), measurement);
    // This fixture checks document binding. Production separately rechecks live
    // policy sources during authority verification, including after activation.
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
    const auto offline_review_tampered = privilege::inspect_profile_image_documents_for_test(
        bytes(enrollment), bytes(altered_review), measurement);
    const auto offline_mapping_tampered = privilege::inspect_profile_image_documents_for_test(
        bytes(altered_enrollment), bytes(review), measurement);
    const privilege::ImageMeasurement altered_verity{
        .digest = image,
        .verity_digest = privilege::Bytes(32U, std::byte{0x23}),
        .device = authority.policy_snapshot_device,
        .inode = authority.policy_snapshot_inode,
    };
    const auto offline_altered_verity = privilege::inspect_profile_image_documents_for_test(
        bytes(enrollment), bytes(review), altered_verity);
    return allowed.has_value() && *allowed && attested_documents_reloaded.has_value() &&
           *attested_documents_reloaded && manifest_tampered.has_value() && !*manifest_tampered &&
           review_tampered.has_value() && !*review_tampered && enrollment_tampered.has_value() &&
           !*enrollment_tampered && offline.has_value() && offline->profile.value == profile &&
           offline->source_tree_digest == privilege::Bytes(32U, std::byte{0x33}) &&
           !offline_review_tampered.has_value() && !offline_mapping_tampered.has_value() &&
           offline_altered_verity.has_value() && offline_altered_verity->profile.value != profile;
}
#endif

} // namespace

auto main() -> int {
    if (!hashes_canonical_authority_record_bytes() ||
        !prepared_authority_fixture_rejects_mismatches() ||
        !staged_source_tree_hashes_actual_bytes_and_refuses_links()) {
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
