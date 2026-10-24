#include "authority_instance.hpp"
#include "broker.hpp"
#include "broker_server.hpp"
#include "types.hpp"

#include <grp.h>
#include <unistd.h>

namespace {
constexpr char policy_path[]{"/etc/omarchy-privilege/root-policy-v1.json"};
constexpr char socket_path[]{"/run/omarchy-privilege/broker.sock"};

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
        return 1;
    }
    const auto policy = omarchy::privilege::RootPolicy::load_root_owned(policy_path);
    const auto authority = omarchy::privilege::load_active_instance();
    const group *const wheel = ::getgrnam("wheel");
    if (!policy.has_value() || !authority.has_value() || wheel == nullptr ||
        !policy_matches_authority(*policy, *authority)) {
        return 1;
    }
    auto server = omarchy::privilege::BrokerStatusServer::create(
        {.path = socket_path, .owner = 0, .group = wheel->gr_gid, .mode = 0660U});
    if (!server.has_value()) {
        return 1;
    }
    for (;;) {
        if (!(*server)->accept_client().has_value()) {
            return 1;
        }
        while ((*server)->serve_request().has_value()) {
        }
    }
}
