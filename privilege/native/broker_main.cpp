#include "authority_instance.hpp"
#include "broker.hpp"
#include "broker_server.hpp"
#include "types.hpp"

#include <cerrno>
#include <chrono>
#include <fcntl.h>
#include <grp.h>
#include <iostream>
#include <string_view>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

namespace {
constexpr char policy_path[]{"/etc/omarchy-privilege/root-policy-v1.json"};
constexpr char outcomes_path[]{"/var/lib/omarchy-privilege/outcomes"};
constexpr char administrator_enrollment_path[]{
    "/etc/omarchy-privilege/administrator-enrollment-v1",
};
constexpr char broker_signing_key_path[]{
    "/var/lib/omarchy-privilege/identity/target-broker-ed25519",
};
constexpr char requester_submissions_path[]{"/var/lib/omarchy-privilege/requester-submissions"};
constexpr char socket_directory[]{"/run/omarchy-privilege-broker"};
constexpr char socket_path[]{"/run/omarchy-privilege-broker/broker.sock"};

auto report_startup_failure(const std::string_view stage, const omarchy::privilege::Error error)
    -> void {
    std::cerr << "broker startup stage=" << stage << " error=" << static_cast<int>(error) << '\n';
}

[[nodiscard]] auto prepare_socket_directory(const gid_t wheel_group) -> bool {
    bool created = false;
    if (::mkdir(socket_directory, 0700U) == 0) {
        created = true;
    } else if (errno != EEXIST) {
        return false;
    }
    const int descriptor =
        ::open(socket_directory, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (descriptor < 0) {
        return false;
    }
    bool valid = true;
    if (created) {
        valid = ::fchown(descriptor, 0, wheel_group) == 0 && ::fchmod(descriptor, 0750U) == 0;
    }
    struct stat metadata{};
    valid = valid && ::fstat(descriptor, &metadata) == 0 && S_ISDIR(metadata.st_mode) &&
            metadata.st_uid == 0 && metadata.st_gid == wheel_group &&
            (metadata.st_mode & 0777U) == 0750U;
    (void)::close(descriptor);
    return valid;
}

[[nodiscard]] auto policy_matches_authority(const omarchy::privilege::RootPolicy &policy,
                                            const omarchy::privilege::AuthorityInstance &instance)
    -> bool {
    return policy.profile().value == instance.profile.value &&
           policy.policy_generation() == instance.policy_generation &&
           policy.boot_identity().value == instance.broker_boot_identity.value;
}
} // namespace

auto main() -> int {
    if (::geteuid() != 0) {
        report_startup_failure("euid", omarchy::privilege::Error::denied);
        return 1;
    }
    const auto policy = omarchy::privilege::RootPolicy::load_root_owned(policy_path);
    if (!policy.has_value()) {
        report_startup_failure("policy", policy.error());
        return 1;
    }
    const auto authority = omarchy::privilege::load_active_instance();
    if (!authority.has_value()) {
        report_startup_failure("authority", authority.error());
        return 1;
    }
    const group *const wheel = ::getgrnam("wheel");
    if (wheel == nullptr) {
        report_startup_failure("wheel-group", omarchy::privilege::Error::unavailable);
        return 1;
    }
    if (!policy_matches_authority(*policy, *authority)) {
        report_startup_failure("policy-authority", omarchy::privilege::Error::denied);
        return 1;
    }
    if (!prepare_socket_directory(wheel->gr_gid)) {
        report_startup_failure("socket-directory", omarchy::privilege::Error::denied);
        return 1;
    }
    auto server = omarchy::privilege::BrokerStatusServer::create_with_routes(
        {.path = socket_path, .owner = 0, .group = wheel->gr_gid, .mode = 0660U}, *policy,
        *authority,
        {
            .policy = policy_path,
            .outcomes = outcomes_path,
            .administrator_enrollment = administrator_enrollment_path,
            .status_signing_key = broker_signing_key_path,
            .target_challenge_signing_key = broker_signing_key_path,
            .requester_submissions = requester_submissions_path,
            .requester_signing_key = broker_signing_key_path,
            .requester_status_signing_key = broker_signing_key_path,
        });
    if (!server.has_value()) {
        report_startup_failure("server", server.error());
        return 1;
    }
    for (;;) {
        if (!(*server)->tick().has_value()) {
            return 1;
        }
        const auto accepted = (*server)->accept_client_for(std::chrono::seconds{1});
        if (!accepted.has_value()) {
            if (accepted.error() == omarchy::privilege::Error::unavailable) {
                continue;
            }
            return 1;
        }
        while ((*server)->serve_request().has_value()) {
            if (!(*server)->tick().has_value()) {
                return 1;
            }
        }
    }
}
