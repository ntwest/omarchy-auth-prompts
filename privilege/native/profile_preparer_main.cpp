#include "authority_instance.hpp"
#include "policy_image.hpp"
#include "profile_preparer.hpp"
#include "types.hpp"

#include <cstddef>
#include <cstdlib>
#include <iostream>
#include <string>
#include <string_view>
#include <unistd.h>
#include <vector>

namespace privilege = omarchy::privilege;

namespace {

constexpr std::size_t maximum_public_identifier_bytes{64U};

[[nodiscard]] auto public_identifier(const privilege::Bytes &value) -> std::string {
    constexpr std::string_view digits{"0123456789abcdef"};
    if (value.empty() || value.size() > maximum_public_identifier_bytes) {
        return {};
    }
    std::string result;
    result.reserve(value.size() * 2U);
    for (const std::byte byte : value) {
        const auto number = std::to_integer<unsigned char>(byte);
        result.push_back(digits[number >> 4U]);
        result.push_back(digits[number & 0x0fU]);
    }
    return result;
}

auto usage(const std::string_view program) -> int {
    std::cerr << "usage: " << program
              << " measure-sources | inspect IMAGE ENROLLMENT REVIEW |"
                 " activate IMAGE ENROLLMENT REVIEW | prepare IMAGE ENROLLMENT REVIEW |"
                 " status | maintenance\n";
    return EXIT_FAILURE;
}

auto refused(const std::string_view reason) -> int {
    std::cerr << "refused: " << reason << '\n';
    return EXIT_FAILURE;
}

auto print_profile(const privilege::ProfileManifest &profile, const std::string_view state) -> int {
    const std::string profile_id = public_identifier(profile.id.value);
    const std::string source_digest = public_identifier(profile.source_tree_digest);
    const std::string image_digest = public_identifier(profile.image_digest);
    const std::string verity_digest = public_identifier(profile.verity_digest);
    if (profile_id.empty() || source_digest.empty() || image_digest.empty() ||
        verity_digest.empty()) {
        return refused("invalid verified profile identifier");
    }
    std::cout << "profile=" << state << " profile_id=" << profile_id
              << " source_tree_sha256=" << source_digest << " image_sha256=" << image_digest
              << " verity_sha256=" << verity_digest << '\n';
    return EXIT_SUCCESS;
}

auto inspect(const privilege::ProfileSources &sources) -> int {
    const auto profile = privilege::capture_profile(sources);
    if (!profile.has_value()) {
        return refused("profile capture did not verify");
    }
    return print_profile(*profile, "verified");
}

auto activate(const privilege::ProfileSources &sources) -> int {
    const auto profile = privilege::capture_profile(sources);
    if (!profile.has_value()) {
        return refused("profile capture did not verify");
    }
    const auto instance = privilege::activate_profile(*profile);
    if (!instance.has_value() || !privilege::verify_instance(*instance).has_value()) {
        return refused("profile activation did not verify");
    }
    const std::string profile_id = public_identifier(instance->profile.value);
    if (profile_id.empty()) {
        return refused("invalid active profile identifier");
    }
    std::cout << "profile=active profile_id=" << profile_id << '\n';
    return EXIT_SUCCESS;
}

auto prepare(const privilege::ProfileSources &sources) -> int {
    const auto profile = privilege::capture_profile(sources);
    if (!profile.has_value()) {
        return refused("profile capture did not verify");
    }
    const auto prepared = privilege::prepare_profile(*profile);
    if (!prepared.has_value()) {
        return refused("profile preparation did not verify");
    }
    const std::string profile_id = public_identifier(prepared->profile().value);
    const std::string authority_record_digest =
        public_identifier(prepared->authority_record_digest());
    if (profile_id.empty() || prepared->policy_generation() == 0U ||
        authority_record_digest.size() != 64U) {
        return refused("invalid prepared profile identifier");
    }
    std::cout << "prepared profile_id=" << profile_id
              << " profile_epoch=" << prepared->policy_generation()
              << " active_instance_generation=" << prepared->policy_generation()
              << " authority_instance_sha256=" << authority_record_digest << '\n';
    return EXIT_SUCCESS;
}

auto status() -> int {
    const auto instance = privilege::load_active_instance();
    if (!instance.has_value() || !privilege::verify_instance(*instance).has_value()) {
        return refused("active profile did not verify");
    }
    const std::string profile_id = public_identifier(instance->profile.value);
    if (profile_id.empty()) {
        return refused("invalid active profile identifier");
    }
    std::cout << "profile=active profile_id=" << profile_id << '\n';
    return EXIT_SUCCESS;
}

auto run_command(const privilege::ProfilePreparerCommand &command) -> int {
    switch (command.operation) {
    case privilege::ProfilePreparerOperation::measure_sources: {
        const auto digest = privilege::measure_profile_sources(command.sources);
        const std::string source_digest =
            digest.has_value() ? public_identifier(*digest) : std::string{};
        if (source_digest.empty()) {
            return refused("policy sources did not measure");
        }
        std::cout << "source_tree_sha256=" << source_digest << '\n';
        return EXIT_SUCCESS;
    }
    case privilege::ProfilePreparerOperation::inspect:
        return inspect(command.sources);
    case privilege::ProfilePreparerOperation::activate:
        return activate(command.sources);
    case privilege::ProfilePreparerOperation::prepare:
        return prepare(command.sources);
    case privilege::ProfilePreparerOperation::status:
        return status();
    case privilege::ProfilePreparerOperation::maintenance:
        if (!privilege::enter_maintenance().has_value()) {
            return refused("maintenance transition did not verify");
        }
        std::cout << "maintenance=entered\n";
        return EXIT_SUCCESS;
    }
    return refused("unknown administrative command");
}

} // namespace

auto main(const int argc, char *const *const argv) -> int {
    if (argc < 1 || argv == nullptr || argv[0] == nullptr) {
        return EXIT_FAILURE;
    }
    std::vector<std::string_view> arguments;
    arguments.reserve(static_cast<std::size_t>(argc - 1));
    for (int index{1}; index < argc; ++index) {
        if (argv[index] == nullptr) {
            return usage(argv[0]);
        }
        arguments.emplace_back(argv[index]);
    }
    const auto command = privilege::parse_profile_preparer_command(arguments);
    if (!command.has_value()) {
        return usage(argv[0]);
    }
    const auto real_uid = static_cast<privilege::UserId>(::getuid());
    const auto effective_uid = static_cast<privilege::UserId>(::geteuid());
    if (!privilege::is_profile_preparer_administrator(real_uid, effective_uid)) {
        return refused("real and effective uid 0 are required");
    }
    return run_command(*command);
}
