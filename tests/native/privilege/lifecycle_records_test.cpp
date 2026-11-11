#include "activation_transaction.hpp"
#include "authority_instance.hpp"
#include "current_policy_witness.hpp"
#include "policy_image.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <expected>
#include <filesystem>
#include <fstream>
#include <random>
#include <string>
#include <string_view>
#include <sys/stat.h>

namespace privilege = omarchy::privilege;

namespace {

[[nodiscard]] auto bytes(const std::byte value, const std::size_t size) -> privilege::Bytes {
    return {size, value};
}

[[nodiscard]] auto witness() -> privilege::CurrentPolicyWitness {
    return {
        .profile = {.value = bytes(std::byte{0x11}, 64U)},
        .profile_epoch = 7U,
        .authority_instance_generation = 7U,
        .root_policy_generation = 7U,
        .boot = {.value = bytes(std::byte{0x22}, 32U)},
        .root_policy_digest = bytes(std::byte{0x33}, 32U),
        .public_enrollment_digest = bytes(std::byte{0x44}, 32U),
        .authority_record_digest = bytes(std::byte{0x55}, 32U),
    };
}

[[nodiscard]] auto parses_only_the_canonical_witness() -> bool {
    const auto encoded = privilege::encode_current_policy_witness(witness());
    if (!encoded.has_value()) {
        return false;
    }
    const auto parsed = privilege::parse_current_policy_witness(*encoded);
    return parsed.has_value() && parsed->profile.value == witness().profile.value &&
           parsed->profile_epoch == 7U && parsed->authority_instance_generation == 7U &&
           parsed->root_policy_generation == 7U && parsed->boot.value == witness().boot.value &&
           parsed->root_policy_digest == witness().root_policy_digest &&
           parsed->public_enrollment_digest == witness().public_enrollment_digest &&
           parsed->authority_record_digest == witness().authority_record_digest;
}

[[nodiscard]] auto rejects_noncanonical_or_divergent_witnesses() -> bool {
    const auto encoded = privilege::encode_current_policy_witness(witness());
    if (!encoded.has_value()) {
        return false;
    }
    const std::string &canonical = *encoded;
    const std::array<std::string, 7U> rejected{
        canonical + "extra=x\n",
        std::string{"profile_epoch=07\n"} + canonical.substr(canonical.find('\n') + 1U),
        canonical.substr(0U, canonical.find("authority_instance_generation=")) +
            "authority_instance_generation=8\n" +
            canonical.substr(canonical.find("root_policy_generation=")),
        canonical.substr(0U, canonical.find("root_policy_generation=")) +
            "root_policy_generation=0\n" + canonical.substr(canonical.find("boot_sha256=")),
        canonical.substr(0U, canonical.find("profile=")) + "profile=" + std::string(128U, 'A') +
            canonical.substr(canonical.find('\n')),
        canonical.substr(0U, canonical.find("boot_sha256=")) + "boot_sha256=" +
            std::string(63U, '2') + "\n" + canonical.substr(canonical.find("root_policy_sha256=")),
        canonical.substr(0U, canonical.size() - 1U),
    };
    return std::ranges::all_of(rejected, [](const std::string_view contents) {
        return !privilege::parse_current_policy_witness(contents).has_value();
    });
}

[[nodiscard]] auto active_authority_record_binds_exact_current_bytes() -> bool {
    constexpr std::string_view canonical_record{"authority-instance-v1\n"};
    const auto canonical_digest = privilege::authority_record_digest(canonical_record);
    const auto altered_digest =
        privilege::authority_record_digest(std::string{canonical_record} + '\n');
    const privilege::Bytes malformed_digest(31U, std::byte{0x55});
    return canonical_digest.has_value() && altered_digest.has_value() &&
           privilege::active_authority_record_digest_matches_published(*canonical_digest,
                                                                       *canonical_digest) &&
           !privilege::active_authority_record_digest_matches_published(*altered_digest,
                                                                        *canonical_digest) &&
           !privilege::active_authority_record_digest_matches_published(*canonical_digest,
                                                                        malformed_digest);
}

[[nodiscard]] auto parses_only_the_canonical_transaction() -> bool {
    const privilege::ActivationTransaction transaction{
        .state = privilege::ActivationTransactionState::pending,
        .witness = witness(),
    };
    const auto encoded = privilege::encode_activation_transaction(transaction);
    const auto parsed = encoded.has_value() ? privilege::parse_activation_transaction(*encoded)
                                            : privilege::Result<privilege::ActivationTransaction>{
                                                  std::unexpected{privilege::Error::invalid_input}};
    return parsed.has_value() && parsed->state == privilege::ActivationTransactionState::pending &&
           parsed->witness.authority_record_digest == witness().authority_record_digest &&
           !privilege::parse_activation_transaction("version=1\nstate=active\n").has_value();
}

[[nodiscard]] auto publishes_secure_records_in_a_test_directory() -> bool {
    std::random_device random;
    const std::filesystem::path directory{"/tmp/omarchy-lifecycle-records-" +
                                          std::to_string(random()) + "-" +
                                          std::to_string(random())};
    if (!std::filesystem::create_directory(directory)) {
        return false;
    }
    std::ofstream marker{directory / ".nobackup"};
    marker.close();
    if (!marker.good() || ::chmod(directory.c_str(), 0755U) != 0) {
        return false;
    }
    const std::filesystem::path witness_path = directory / "current-policy-witness-v1";
    const std::filesystem::path transaction_path = directory / "activation-transaction-v1";
    const privilege::LifecycleRecordTestPaths paths{
        .witness = witness_path,
        .transaction = transaction_path,
    };
    const privilege::ActivationTransaction transaction{
        .state = privilege::ActivationTransactionState::pending,
        .witness = witness(),
    };
    const auto witness_write =
        privilege::LifecycleRecordTestAccess::write_witness(paths, witness());
    auto changed_witness = witness();
    changed_witness.profile_epoch = 8U;
    changed_witness.authority_instance_generation = 8U;
    changed_witness.root_policy_generation = 8U;
    const auto stale_publication = privilege::LifecycleRecordTestAccess::publish_witness_if_current(
        paths, witness(), changed_witness);
    const auto transaction_write =
        privilege::LifecycleRecordTestAccess::write_transaction(paths, transaction);
    struct stat witness_metadata{};
    struct stat transaction_metadata{};
    struct stat directory_metadata{};
    const auto witness_read = privilege::LifecycleRecordTestAccess::read_witness(paths);
    const auto transaction_read = privilege::LifecycleRecordTestAccess::read_transaction(paths);
    const bool writable_parent_refused =
        ::chmod(directory.c_str(), 0777U) == 0 &&
        !privilege::LifecycleRecordTestAccess::write_transaction(paths, transaction).has_value() &&
        !privilege::LifecycleRecordTestAccess::read_transaction(paths).has_value();
    const bool hidden_controls_refused =
        ::chmod(directory.c_str(), 0700U) == 0 &&
        !privilege::LifecycleRecordTestAccess::write_transaction(paths, transaction).has_value() &&
        !privilege::LifecycleRecordTestAccess::read_transaction(paths).has_value();
    if (::chmod(directory.c_str(), 0755U) != 0) {
        return false;
    }
    const bool metadata =
        ::lstat(directory.c_str(), &directory_metadata) == 0 &&
        S_ISDIR(directory_metadata.st_mode) && (directory_metadata.st_mode & 0777U) == 0755U &&
        ::lstat(witness_path.c_str(), &witness_metadata) == 0 &&
        ::lstat(transaction_path.c_str(), &transaction_metadata) == 0 &&
        S_ISREG(witness_metadata.st_mode) && S_ISREG(transaction_metadata.st_mode) &&
        (witness_metadata.st_mode & 0777U) == 0600U &&
        (transaction_metadata.st_mode & 0777U) == 0600U;
    const bool removed =
        std::filesystem::remove(witness_path) && std::filesystem::remove(transaction_path) &&
        std::filesystem::remove(directory / ".nobackup") && std::filesystem::remove(directory);
    return witness_write.has_value() && !stale_publication.has_value() &&
           stale_publication.error() == privilege::Error::denied && transaction_write.has_value() &&
           writable_parent_refused && hidden_controls_refused && metadata &&
           witness_read.has_value() && witness_read->profile_epoch == 7U &&
           transaction_read.has_value() && removed;
}

} // namespace

auto main() -> int {
    return parses_only_the_canonical_witness() && rejects_noncanonical_or_divergent_witnesses() &&
                   active_authority_record_binds_exact_current_bytes() &&
                   parses_only_the_canonical_transaction() &&
                   publishes_secure_records_in_a_test_directory()
               ? 0
               : 1;
}
