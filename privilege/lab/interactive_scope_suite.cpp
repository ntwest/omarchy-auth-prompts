// Disposable-guest interactive-scope acceptance preflight. This fixture never
// stages a production signer or authorization provider.
#include "authority_instance.hpp"
#include "broker.hpp"
#include "broker_server.hpp"
#include "broker_wire.hpp"
#include "interactive_command_wire.hpp"
#include "interactive_launch_wire.hpp"
#include "launcher.hpp"
#include "policy_image.hpp"
#include "protocol.hpp"
#include "queued_command.hpp"
#include "requester_submissions.hpp"
#include "scope.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <asm-generic/socket.h>
#include <bits/types/idtype_t.h>
#include <bits/types/siginfo_t.h>
#include <bits/types/struct_iovec.h>
#include <bits/waitflags.h>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <climits>
#include <csignal>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <expected>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <grp.h>
#include <iostream>
#include <iterator>
#include <linux/limits.h>
#include <memory>
#include <optional>
#include <pty.h>
#include <pwd.h>
#include <span>
#include <sstream>
#include <string>
#include <string_view>
#include <sys/poll.h>
#include <sys/random.h>
#include <sys/signal.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <system_error>
#include <unistd.h>
#include <utility>
#include <variant>
#include <vector>

namespace privilege = omarchy::privilege;

namespace {

constexpr char guest_marker_path[]{"/etc/omarchy-privilege-lab-guest"};
constexpr char scope_suite_path[]{"/usr/local/libexec/privilege_scope_suite"};
constexpr char public_key_path[]{
    "/var/lib/omarchy-privilege-lab/crypto/public-key.blob",
};
constexpr char policy_path[]{
    "/run/omarchy-privilege-lab/interactive-policy.json",
};
constexpr char outcomes_path[]{
    "/run/omarchy-privilege-lab/interactive-outcomes",
};
constexpr char socket_path[]{"/run/omarchy-privilege-broker/broker.sock"};
constexpr char administrator_enrollment_path[]{
    "/etc/omarchy-privilege/administrator-enrollment-v1",
};
constexpr std::string_view guest_marker{"omarchy-privilege-lab-v1"};
constexpr int guest_unavailable{69};
constexpr int marker_descriptor{3};
constexpr char wrong_operation_canary[]{
    "/tmp/omarchy-interactive-wrong-operation-canary",
};
constexpr char replayed_ack_canary[]{
    "/tmp/omarchy-interactive-replayed-ack-canary",
};
constexpr char disconnect_canary[]{
    "/tmp/omarchy-interactive-disconnect-canary",
};
constexpr char tree_child_remote_canary[]{
    "/tmp/omarchy-interactive-tree-child-remote",
};
constexpr char tree_grandchild_remote_canary[]{
    "/tmp/omarchy-interactive-tree-grandchild-remote",
};
constexpr char tree_live_canary[]{
    "/tmp/omarchy-interactive-tree-live",
};
constexpr char tree_sibling_canary[]{
    "/tmp/omarchy-interactive-tree-sibling",
};
constexpr char tree_closed_canary[]{
    "/tmp/omarchy-interactive-tree-closed",
};
constexpr char tree_pid_canary[]{
    "/tmp/omarchy-interactive-tree-pid",
};
constexpr char tree_error_canary[]{
    "/tmp/omarchy-interactive-tree-error",
};
constexpr char scope_marker_path[]{"/run/omarchy-privilege-lab/scope-marker"};
constexpr char queued_submissions_path[]{
    "/run/omarchy-privilege-lab/queued-requester-submissions",
};
constexpr char broker_private_key_path[]{"/var/lib/omarchy-privilege-lab/crypto/broker-key"};
constexpr char broker_public_key_path[]{"/var/lib/omarchy-privilege-lab/crypto/broker-key.blob"};

enum class InteractiveCase : std::uint8_t {
    released_exit,
    held_wrong_operation,
    held_mismatched_ack,
    held_expiry,
    released_replayed_ack,
    released_disconnect,
    released_tree,
    released_after_silent_slots,
    queued_origin_proof,
    queued_origin_proof_cancelled,
    queued_origin_proof_scope_closed,
    queued_origin_proof_cgroup_drifted,
    queued_origin_proof_borrowed_scope_expired,
};

// The unprivileged controller reports only values that the root fixture then observes again from
// procfs while the scoped owner remains alive.  These descriptors never cross an exec boundary.
struct QueuedOwnerControl final {
    int ready_report{-1};
    int parent_release{-1};
    int pios_report{-1};
    int pird_ready{-1};
    int scope_closed{-1};
    int cgroup_drifted{-1};
    int expiry_elapsed{-1};
};

struct QueuedOwnerObservation final {
    privilege::ProcessIdentity owner;
    privilege::CgroupIdentity cgroup{};
    privilege::ProcessIdentity controller;
    privilege::RequestId scope_id;
    privilege::ChallengeDigest invocation_digest;
    bool pios_matches_owner{};
};

[[nodiscard]] auto request_hex(const privilege::RequestId &id) -> std::string;
[[nodiscard]] auto fresh_scope_disposition() -> std::optional<privilege::ScopeDisposition>;

[[nodiscard]] auto command_for(const InteractiveCase interactive_case,
                               const privilege::RouteId &route_id) -> std::string {
    if (interactive_case == InteractiveCase::released_exit ||
        interactive_case == InteractiveCase::released_after_silent_slots) {
        return "exit 42";
    }
    if (interactive_case == InteractiveCase::released_replayed_ack) {
        return "printf x > /tmp/omarchy-interactive-replayed-ack-canary; exit 42";
    }
    if (interactive_case == InteractiveCase::released_disconnect) {
        return "/usr/local/libexec/privilege_interactive_scope_suite "
               "post-release-probe";
    }
    if (interactive_case == InteractiveCase::released_tree) {
        return "/usr/local/libexec/privilege_interactive_scope_suite tree-probe";
    }
    if (interactive_case == InteractiveCase::queued_origin_proof ||
        interactive_case == InteractiveCase::queued_origin_proof_cancelled ||
        interactive_case == InteractiveCase::queued_origin_proof_scope_closed ||
        interactive_case == InteractiveCase::queued_origin_proof_cgroup_drifted ||
        interactive_case == InteractiveCase::queued_origin_proof_borrowed_scope_expired) {
        return "/usr/local/libexec/privilege_interactive_scope_suite "
               "queued-owner-probe " +
               request_hex({.value = route_id.value}) +
               (interactive_case == InteractiveCase::queued_origin_proof_borrowed_scope_expired
                    ? " expiry"
                    : "");
    }
    return "touch /tmp/omarchy-interactive-wrong-operation-canary";
}

[[nodiscard]] auto activate_marker_channel() -> bool {
    struct stat metadata{};
    const int access = ::fcntl(marker_descriptor, F_GETFL);
    const int flags = ::fcntl(marker_descriptor, F_GETFD);
    const auto access_bits = static_cast<unsigned int>(access);
    if (access < 0 || flags < 0 || ::fstat(marker_descriptor, &metadata) != 0 ||
        !S_ISREG(metadata.st_mode) || metadata.st_uid != 0U || metadata.st_nlink != 0U ||
        (metadata.st_mode & 07777U) != 0600U ||
        (access_bits & static_cast<unsigned int>(O_ACCMODE)) != static_cast<unsigned int>(O_RDWR)) {
        return false;
    }
    const auto close_on_exec =
        static_cast<unsigned int>(flags) | static_cast<unsigned int>(FD_CLOEXEC);
    return ::fcntl(marker_descriptor, F_SETFD, static_cast<int>(close_on_exec)) == 0;
}

[[nodiscard]] auto set_close_on_exec(const int descriptor) -> bool {
    const int flags = ::fcntl(descriptor, F_GETFD);
    if (flags < 0) {
        return false;
    }
    const auto close_on_exec =
        static_cast<unsigned int>(flags) | static_cast<unsigned int>(FD_CLOEXEC);
    return ::fcntl(descriptor, F_SETFD, static_cast<int>(close_on_exec)) == 0;
}

struct PtyPair final {
    int master{-1};
    int slave{-1};
};

[[nodiscard]] auto open_fresh_pty() -> std::optional<PtyPair> {
    PtyPair pair;
    if (::openpty(&pair.master, &pair.slave, nullptr, nullptr, nullptr) != 0 ||
        !set_close_on_exec(pair.master) || !set_close_on_exec(pair.slave)) {
        if (pair.master >= 0) {
            (void)::close(pair.master);
        }
        if (pair.slave >= 0) {
            (void)::close(pair.slave);
        }
        return std::nullopt;
    }
    return pair;
}

[[nodiscard]] auto write_marker(const std::string_view marker) -> bool {
    return ::write(marker_descriptor, marker.data(), marker.size()) ==
           static_cast<ssize_t>(marker.size());
}

[[nodiscard]] auto rewind_marker_channel() -> bool {
    return ::lseek(marker_descriptor, 0, SEEK_SET) == 0;
}

[[nodiscard]] auto bytes(const std::string_view input) -> privilege::Bytes {
    privilege::Bytes result;
    result.reserve(input.size());
    for (const char character : input) {
        result.push_back(static_cast<std::byte>(character));
    }
    return result;
}

[[nodiscard]] auto hex_bytes(const privilege::ByteView input) -> std::string {
    constexpr std::string_view digits{"0123456789abcdef"};
    std::string result;
    result.reserve(input.size() * 2U);
    for (const std::byte character : input) {
        const auto number = std::to_integer<unsigned char>(character);
        result.push_back(digits[number >> 4U]);
        result.push_back(digits[number & 0x0FU]);
    }
    return result;
}

[[nodiscard]] auto request_hex(const privilege::RequestId &id) -> std::string {
    return hex_bytes(id.value);
}

[[nodiscard]] auto wire_text(const privilege::ByteView input) -> std::string {
    std::string result;
    result.reserve(input.size());
    for (const std::byte character : input) {
        result.push_back(static_cast<char>(std::to_integer<unsigned char>(character)));
    }
    return result;
}

[[nodiscard]] auto random_id() -> std::optional<privilege::RequestId> {
    privilege::RequestId id{};
    return ::getrandom(id.value.data(), id.value.size(), 0) == static_cast<ssize_t>(id.value.size())
               ? std::optional<privilege::RequestId>{id}
               : std::nullopt;
}

[[nodiscard]] auto enrolled_broker() -> privilege::MachineIdentity {
    std::ifstream input{broker_public_key_path, std::ios::binary};
    const std::string encoded{std::istreambuf_iterator<char>{input},
                              std::istreambuf_iterator<char>{}};
    return input.is_open() && encoded.size() == 51U
               ? privilege::MachineIdentity{.pinned_key = bytes(encoded)}
               : privilege::MachineIdentity{};
}

[[nodiscard]] auto read_public_key() -> std::optional<privilege::Bytes> {
    std::ifstream input{public_key_path, std::ios::binary};
    const std::string data{std::istreambuf_iterator<char>{input}, std::istreambuf_iterator<char>{}};
    if (!input.is_open() || data.empty() || data.size() > 512U) {
        return std::nullopt;
    }
    return bytes(data);
}

[[nodiscard]] auto base64(const privilege::ByteView input) -> std::optional<std::string> {
    constexpr std::string_view alphabet{
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"};
    if (input.empty()) {
        return std::nullopt;
    }
    std::string result;
    result.reserve(4U * ((input.size() + 2U) / 3U));
    for (std::size_t index{}; index < input.size(); index += 3U) {
        const unsigned int first = std::to_integer<unsigned char>(input[index]);
        const unsigned int second =
            index + 1U < input.size() ? std::to_integer<unsigned char>(input[index + 1U]) : 0U;
        const unsigned int third =
            index + 2U < input.size() ? std::to_integer<unsigned char>(input[index + 2U]) : 0U;
        const unsigned int triple = (first << 16U) | (second << 8U) | third;
        result.push_back(alphabet[(triple >> 18U) & 0x3FU]);
        result.push_back(alphabet[(triple >> 12U) & 0x3FU]);
        result.push_back(index + 1U < input.size() ? alphabet[(triple >> 6U) & 0x3FU] : '=');
        result.push_back(index + 2U < input.size() ? alphabet[triple & 0x3FU] : '=');
    }
    return result;
}

[[nodiscard]] auto
route_for(const privilege::AuthorityInstance &instance, const privilege::ByteView public_key,
          const InteractiveCase interactive_case = InteractiveCase::released_exit)
    -> std::optional<privilege::Route> {
    const auto selected = privilege::fingerprint_public_key_blob(public_key);
    const auto id = random_id();
    if (!selected.has_value() || !id.has_value()) {
        return std::nullopt;
    }
    return privilege::Route{
        .id = {.value = id->value},
        .profile = instance.profile,
        .requester = {.pinned_key = bytes("guest-requester")},
        .target = {.pinned_key = bytes("guest-target")},
        .seat = {.pinned_key = bytes("guest-seat")},
        .selected_key = *selected,
        .policy_generation = instance.policy_generation,
        .remaining_lifetime =
            interactive_case == InteractiveCase::queued_origin_proof_borrowed_scope_expired
                ? std::chrono::seconds{4}
                : std::chrono::minutes{2},
    };
}

[[nodiscard]] auto alternate_public_key(const privilege::ByteView primary) -> privilege::Bytes {
    privilege::Bytes result{primary.begin(), primary.end()};
    constexpr std::size_t first_key_byte{34U};
    if (result.size() > first_key_byte) {
        result[first_key_byte] ^= std::byte{0x40};
    }
    return result;
}

[[nodiscard]] auto broker_policy(const privilege::AuthorityInstance &instance,
                                 const privilege::Route &route,
                                 const privilege::ByteView public_key)
    -> privilege::Result<privilege::RootPolicy> {
    const auto alternate = alternate_public_key(public_key);
    const auto alternate_fingerprint = privilege::fingerprint_public_key_blob(alternate);
    if (!alternate_fingerprint.has_value()) {
        return std::unexpected{alternate_fingerprint.error()};
    }
    const privilege::RouteEnrollment enrollment{
        .route = route,
        .requester_broker = enrolled_broker(),
        .target_broker = enrolled_broker(),
        .seat_broker = enrolled_broker(),
        .allowed_keys = {route.selected_key, *alternate_fingerprint},
        .caller_uids = {1000U},
        .administrator_uids = {0U, 1000U},
    };
    return privilege::RootPolicy::create({
        .boot_identity = instance.broker_boot_identity,
        .profile = instance.profile,
        .policy_generation = instance.policy_generation,
        .limits = {.maximum_pending_jobs_per_uid = 2U},
        .routes = {enrollment},
        .displayed_keys =
            {
                {
                    .label = bytes("0406"),
                    .fingerprint = route.selected_key,
                    .public_key = privilege::Bytes{public_key.begin(), public_key.end()},
                },
                {
                    .label = bytes("0407"),
                    .fingerprint = *alternate_fingerprint,
                    .public_key = alternate,
                },
            },
    });
}

[[nodiscard]] auto write_policy(const privilege::AuthorityInstance &instance,
                                const privilege::Route &route, const privilege::ByteView public_key)
    -> bool {
    const auto public_text = base64(public_key);
    const auto alternate = alternate_public_key(public_key);
    const auto alternate_fingerprint = privilege::fingerprint_public_key_blob(alternate);
    const auto alternate_text = base64(alternate);
    const auto broker_text = base64(enrolled_broker().pinned_key);
    if (!public_text.has_value() || !alternate_fingerprint.has_value() ||
        !alternate_text.has_value() || !broker_text.has_value()) {
        return false;
    }
    std::ofstream output{policy_path, std::ios::trunc};
    output
        << R"json({"version":1,"boot_identity":")json"
        << hex_bytes(instance.broker_boot_identity.value) << R"json(","profile":")json"
        << hex_bytes(instance.profile.value) << R"json(","policy_generation":)json"
        << instance.policy_generation
        << R"json(,"limits":{"maximum_route_seconds":86400,"maximum_approval_seconds":600,"maximum_pending_jobs_per_uid":2,"maximum_active_routes_per_uid":8},"displayed_keys":[{"label":"0406","fingerprint":")json"
        << wire_text(route.selected_key.value)
        << R"json(","public_key":"sk-ssh-ed25519@openssh.com )json" << *public_text
        << R"json("},{"label":"0407","fingerprint":")json"
        << wire_text(alternate_fingerprint->value)
        << R"json(","public_key":"sk-ssh-ed25519@openssh.com )json" << *alternate_text
        << R"json("}],"routes":[{"id":")json" << request_hex({.value = route.id.value})
        << R"json(","requester":"guest-requester","target":"guest-target","seat":"guest-seat","requester_broker":"ssh-ed25519 )json"
        << *broker_text << R"json(","target_broker":"ssh-ed25519 )json" << *broker_text
        << R"json(","seat_broker":"ssh-ed25519 )json" << *broker_text
        << R"json(","selected_key":")json" << wire_text(route.selected_key.value)
        << R"json(","allowed_keys":[")json" << wire_text(route.selected_key.value)
        << R"json(",")json" << wire_text(alternate_fingerprint->value)
        << R"json("],"caller_uids":[1000],"administrator_uids":[0,1000],"route_seconds":)json"
        << std::chrono::duration_cast<std::chrono::seconds>(route.remaining_lifetime).count()
        << R"json(}]})json" << '\n';
    output.close();
    return output.good() && ::chmod(policy_path, 0600) == 0;
}

[[nodiscard]] auto require_disposable_guest() -> bool {
    const int descriptor = ::open(guest_marker_path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (descriptor < 0) {
        return false;
    }
    std::array<char, 32> value{};
    const ssize_t size = ::read(descriptor, value.data(), value.size());
    (void)::close(descriptor);
    return ::geteuid() == 0 && size >= 0 &&
           std::string_view{value.data(), static_cast<std::size_t>(size)} == guest_marker;
}

[[nodiscard]] auto wait_for_exit(const decltype(::getpid()) child) -> bool {
    siginfo_t information{};
    while (::waitid(P_PID, static_cast<id_t>(child), &information, WEXITED) < 0) {
        if (errno != EINTR) {
            return false;
        }
    }
    return information.si_code == CLD_EXITED && information.si_status == EXIT_SUCCESS;
}

[[nodiscard]] auto run_existing_cgroup_proof() -> bool {
    const auto child = ::fork();
    if (child < 0) {
        return false;
    }
    if (child == 0) {
        const int marker = ::open(scope_marker_path, O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC, 0600);
        if (marker < 0 || ::unlink(scope_marker_path) != 0 ||
            ::dup2(marker, marker_descriptor) != marker_descriptor) {
            if (marker >= 0) {
                (void)::close(marker);
            }
            _exit(126);
        }
        if (marker != marker_descriptor) {
            (void)::close(marker);
        }
        ::execl(scope_suite_path, scope_suite_path, "run", nullptr);
        _exit(127);
    }
    return wait_for_exit(child);
}

[[nodiscard]] auto fresh_pty_is_not_inherited_terminal() -> bool {
    const auto pty = open_fresh_pty();
    if (!pty.has_value()) {
        return false;
    }
    struct stat master_stat{};
    struct stat stdin_stat{};
    const bool fresh =
        ::fstat(pty->master, &master_stat) == 0 && ::fstat(STDIN_FILENO, &stdin_stat) == 0 &&
        (master_stat.st_dev != stdin_stat.st_dev || master_stat.st_ino != stdin_stat.st_ino);
    (void)::close(pty->slave);
    (void)::close(pty->master);
    return fresh;
}

[[nodiscard]] auto pipes_are_distinct_and_stdin_is_eof() -> bool {
    std::array<int, 2> stdin_pipe{-1, -1};
    std::array<int, 2> stdout_pipe{-1, -1};
    std::array<int, 2> stderr_pipe{-1, -1};
    if (::pipe2(stdin_pipe.data(), O_CLOEXEC) != 0 || ::pipe2(stdout_pipe.data(), O_CLOEXEC) != 0 ||
        ::pipe2(stderr_pipe.data(), O_CLOEXEC) != 0) {
        for (const int descriptor : {
                 stdin_pipe[0],
                 stdin_pipe[1],
                 stdout_pipe[0],
                 stdout_pipe[1],
                 stderr_pipe[0],
                 stderr_pipe[1],
             }) {
            if (descriptor >= 0) {
                (void)::close(descriptor);
            }
        }
        return false;
    }
    struct stat stdin_stat{};
    struct stat stdout_stat{};
    struct stat stderr_stat{};
    const bool separate =
        ::fstat(stdin_pipe[0], &stdin_stat) == 0 && ::fstat(stdout_pipe[0], &stdout_stat) == 0 &&
        ::fstat(stderr_pipe[0], &stderr_stat) == 0 && stdin_stat.st_ino != stdout_stat.st_ino &&
        stdin_stat.st_ino != stderr_stat.st_ino && stdout_stat.st_ino != stderr_stat.st_ino;
    (void)::close(stdin_pipe[1]);
    char byte{};
    const bool eof = ::read(stdin_pipe[0], &byte, 1U) == 0;
    for (const int descriptor : {
             stdin_pipe[0],
             stdout_pipe[0],
             stdout_pipe[1],
             stderr_pipe[0],
             stderr_pipe[1],
         }) {
        (void)::close(descriptor);
    }
    return separate && eof;
}

[[nodiscard]] auto captured_kernel_peer_has_exactly_one_pidfd() -> bool {
    std::array<int, 2> sockets{-1, -1};
    std::array<int, 2> release{-1, -1};
    if (::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sockets.data()) != 0 ||
        ::pipe2(release.data(), O_CLOEXEC) != 0 ||
        !privilege::KernelPeer::enable_capture(sockets[0]).has_value()) {
        if (sockets[0] >= 0) {
            (void)::close(sockets[0]);
        }
        if (sockets[1] >= 0) {
            (void)::close(sockets[1]);
        }
        if (release[0] >= 0) {
            (void)::close(release[0]);
        }
        if (release[1] >= 0) {
            (void)::close(release[1]);
        }
        return false;
    }
    const auto child = ::fork();
    if (child < 0) {
        (void)::close(sockets[0]);
        (void)::close(sockets[1]);
        (void)::close(release[0]);
        (void)::close(release[1]);
        return false;
    }
    if (child == 0) {
        (void)::close(sockets[0]);
        (void)::close(release[1]);
        if (::setresgid(1000, 1000, 1000) != 0 || ::setresuid(1000, 1000, 1000) != 0) {
            _exit(125);
        }
        const std::byte marker{std::byte{0x49}};
        if (::send(sockets[1], &marker, sizeof(marker), MSG_NOSIGNAL) !=
            static_cast<ssize_t>(sizeof(marker))) {
            _exit(126);
        }
        char signal{};
        _exit(::read(release[0], &signal, 1U) == 1 ? EXIT_SUCCESS : 127);
    }
    (void)::close(sockets[1]);
    (void)::close(release[0]);
    std::array<std::byte, 1> input{};
    const auto peer = privilege::KernelPeer::receive(sockets[0], input);
    (void)::close(sockets[0]);
    constexpr char release_signal{'R'};
    const bool released = ::write(release[1], &release_signal, 1U) == 1;
    (void)::close(release[1]);
    const bool child_exited = wait_for_exit(child);
    return peer.has_value() && input.front() == std::byte{0x49} && released && child_exited &&
           peer->first.process().uid == 1000U && peer->first.process().pid == child &&
           peer->first.pidfd() >= 0 && peer->first.transferred_descriptor_count() == 0U;
}

[[nodiscard]] auto independent_kernel_scope_proof() -> bool {
    const bool cgroup = run_existing_cgroup_proof();
    const bool pty = fresh_pty_is_not_inherited_terminal();
    const bool pipes = pipes_are_distinct_and_stdin_is_eof();
    const bool peer = captured_kernel_peer_has_exactly_one_pidfd();
    std::cerr << "interactive_scope_stage independent_kernel cgroup=" << cgroup
              << " fresh_pty=" << pty << " pipes=" << pipes << " kernel_peer=" << peer << '\n';
    return cgroup && pty && pipes && peer;
}

[[nodiscard]] auto active_authority_preflight() -> bool {
    const auto authority = privilege::load_active_instance();
    if (!authority.has_value()) {
        std::cerr << "interactive_scope_stage active_authority_unavailable error="
                  << static_cast<int>(authority.error()) << '\n';
        return false;
    }
    std::cerr << "interactive_scope_stage active_authority_present\n";
    return true;
}

[[nodiscard]] auto real_factory_preflight() -> bool {
    const auto authority = privilege::load_active_instance();
    const auto public_key = read_public_key();
    if (!authority.has_value() || !public_key.has_value()) {
        std::cerr << "interactive_scope_stage factory_inputs authority=" << authority.has_value()
                  << " key=" << public_key.has_value() << '\n';
        return false;
    }
    const auto route = route_for(*authority, *public_key);
    if (!route.has_value()) {
        std::cerr << "interactive_scope_stage factory_route_failed\n";
        return false;
    }
    const auto policy = broker_policy(*authority, *route, *public_key);
    const group *const wheel = ::getgrnam("wheel");
    if (!policy.has_value() || wheel == nullptr) {
        std::cerr << "interactive_scope_stage factory_policy error="
                  << (policy.has_value() ? -1 : static_cast<int>(policy.error()))
                  << " wheel=" << (wheel != nullptr) << '\n';
        return false;
    }
    if (::mkdir(outcomes_path, 0700) != 0 && errno != EEXIST) {
        std::cerr << "interactive_scope_stage factory_outcomes errno=" << errno << '\n';
        return false;
    }
    if (!write_policy(*authority, *route, *public_key)) {
        std::cerr << "interactive_scope_stage factory_write_policy errno=" << errno << '\n';
        return false;
    }
    const auto loaded = privilege::RootPolicy::load_root_owned(policy_path);
    if (!loaded.has_value()) {
        std::cerr << "interactive_scope_stage factory_load_policy error="
                  << static_cast<int>(loaded.error()) << '\n';
        return false;
    }
    (void)::unlink(socket_path);
    auto server = privilege::BrokerStatusServer::create_with_routes(
        {.path = socket_path, .owner = 0U, .group = wheel->gr_gid, .mode = 0660U}, *policy,
        *authority,
        {
            .policy = policy_path,
            .outcomes = outcomes_path,
            .administrator_enrollment = administrator_enrollment_path,
        });
    if (!server.has_value()) {
        std::cerr << "interactive_scope_stage factory_refused error="
                  << static_cast<int>(server.error()) << '\n';
        return false;
    }
    const auto fair = (*server)->serve_fair_once(std::chrono::milliseconds{0});
    const bool result = fair.has_value();
    std::cerr << "interactive_scope_stage actual_factory fair_once=" << result << '\n';
    (*server).reset();
    (void)::unlink(socket_path);
    return result;
}

[[nodiscard]] auto connect_client() -> int {
    const int client = ::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    const std::string_view path{socket_path};
    if (client < 0 || path.size() >= sizeof(address.sun_path)) {
        if (client >= 0) {
            (void)::close(client);
        }
        return -1;
    }
    std::ranges::copy(path, address.sun_path);
    // INVARIANT: sockaddr_un begins with sa_family_t and is fully initialized.
    const auto *const address_ptr = reinterpret_cast<const sockaddr *>(&address);
    if (::connect(client, address_ptr, sizeof(address)) != 0) {
        (void)::close(client);
        return -1;
    }
    return client;
}

auto close_clients(std::vector<int> &clients) -> void {
    for (const int client : clients) {
        (void)::close(client);
    }
    clients.clear();
}

constexpr std::size_t silent_client_count{16U};

[[nodiscard]] auto open_silent_clients() -> std::optional<std::vector<int>> {
    std::vector<int> clients;
    clients.reserve(silent_client_count);
    for (std::size_t index{}; index < silent_client_count; ++index) {
        const int client = connect_client();
        if (client < 0) {
            close_clients(clients);
            return std::nullopt;
        }
        clients.push_back(client);
    }
    return clients;
}

struct SilentSlotControl final {
    int slots_ready{-1};
    int request_start{-1};
};

auto close_silent_slot_control(const SilentSlotControl &control) -> void {
    (void)::close(control.slots_ready);
    (void)::close(control.request_start);
}

[[nodiscard]] auto write_control_byte(const int descriptor, const char value) -> bool {
    return ::write(descriptor, &value, sizeof(value)) == static_cast<ssize_t>(sizeof(value));
}

[[nodiscard]] auto read_control_byte_now(const int descriptor, const char expected) -> bool {
    pollfd state{
        .fd = descriptor,
        .events = static_cast<short>(POLLIN),
        .revents = 0,
    };
    char received{};
    const int polled = descriptor >= 0 ? ::poll(&state, 1U, 0) : -1;
    const auto returned_events = static_cast<unsigned short>(state.revents);
    const auto readable_event = static_cast<unsigned short>(POLLIN);
    return polled == 1 && (returned_events & readable_event) != 0U &&
           ::read(descriptor, &received, sizeof(received)) ==
               static_cast<ssize_t>(sizeof(received)) &&
           received == expected;
}

[[nodiscard]] auto read_control_byte_for(const int descriptor, const char expected,
                                         const std::chrono::milliseconds timeout) -> bool {
    pollfd state{
        .fd = descriptor,
        .events = static_cast<short>(POLLIN),
        .revents = 0,
    };
    if (timeout < std::chrono::milliseconds::zero() || !std::in_range<int>(timeout.count())) {
        return false;
    }
    const int polled = ::poll(&state, 1U, static_cast<int>(timeout.count()));
    char received{};
    const auto returned_events = static_cast<unsigned short>(state.revents);
    const auto readable_event = static_cast<unsigned short>(POLLIN);
    return polled == 1 && (returned_events & readable_event) != 0U &&
           ::read(descriptor, &received, sizeof(received)) ==
               static_cast<ssize_t>(sizeof(received)) &&
           received == expected;
}

[[nodiscard]] auto read_control_byte(const int descriptor, const char expected) -> bool {
    return read_control_byte_for(descriptor, expected, std::chrono::seconds{2});
}

[[nodiscard]] auto admit_silent_clients(privilege::BrokerStatusServer &server) -> bool {
    for (std::size_t index{}; index < silent_client_count; ++index) {
        const auto accepted = server.serve_fair_once(std::chrono::milliseconds{50});
        if (!accepted.has_value()) {
            return false;
        }
    }
    return true;
}

[[nodiscard]] auto send_frame(const int socket, const privilege::ByteView frame) -> bool {
    return ::send(socket, frame.data(), frame.size(), MSG_NOSIGNAL) ==
           static_cast<ssize_t>(frame.size());
}

[[nodiscard]] auto send_frame_with_descriptor(const int socket, const privilege::ByteView frame,
                                              const int descriptor) -> bool {
    privilege::Bytes outbound{frame.begin(), frame.end()};
    iovec vector{.iov_base = outbound.data(), .iov_len = outbound.size()};
    std::array<char, CMSG_SPACE(sizeof(int))> control{};
    msghdr message{};
    message.msg_iov = &vector;
    message.msg_iovlen = 1U;
    message.msg_control = control.data();
    message.msg_controllen = control.size();
    cmsghdr *const header = CMSG_FIRSTHDR(&message);
    if (header == nullptr) {
        return false;
    }
    header->cmsg_level = SOL_SOCKET;
    header->cmsg_type = SCM_RIGHTS;
    header->cmsg_len = CMSG_LEN(sizeof(descriptor));
    // INVARIANT: this SCM_RIGHTS control record has exactly one int payload slot.
    std::memcpy(CMSG_DATA(header), &descriptor, sizeof(descriptor));
    return ::sendmsg(socket, &message, MSG_NOSIGNAL) == static_cast<ssize_t>(frame.size());
}

[[nodiscard]] auto send_frame_with_writers(const int socket, const privilege::ByteView frame,
                                           const int stdout_writer, const int stderr_writer)
    -> bool {
    privilege::Bytes outbound{frame.begin(), frame.end()};
    const std::array descriptors{stdout_writer, stderr_writer};
    iovec vector{.iov_base = outbound.data(), .iov_len = outbound.size()};
    std::array<char, CMSG_SPACE(sizeof(descriptors))> control{};
    msghdr message{};
    message.msg_iov = &vector;
    message.msg_iovlen = 1U;
    message.msg_control = control.data();
    message.msg_controllen = control.size();
    cmsghdr *const header = CMSG_FIRSTHDR(&message);
    if (header == nullptr) {
        return false;
    }
    header->cmsg_level = SOL_SOCKET;
    header->cmsg_type = SCM_RIGHTS;
    header->cmsg_len = CMSG_LEN(sizeof(descriptors));
    // INVARIANT: exactly two SCM_RIGHTS descriptor slots.
    std::memcpy(CMSG_DATA(header), descriptors.data(), sizeof(descriptors));
    return ::sendmsg(socket, &message, MSG_NOSIGNAL) == static_cast<ssize_t>(frame.size());
}

struct ClientFrame final {
    privilege::Bytes bytes;
    int descriptor{-1};
};

[[nodiscard]] auto receive_frame(const int socket) -> std::optional<ClientFrame> {
    std::array<std::byte, privilege::Limits::maximum_frame_bytes> input{};
    std::array<char, CMSG_SPACE(sizeof(int))> control{};
    iovec vector{.iov_base = input.data(), .iov_len = input.size()};
    msghdr message{};
    message.msg_iov = &vector;
    message.msg_iovlen = 1U;
    message.msg_control = control.data();
    message.msg_controllen = control.size();
    const ssize_t count = ::recvmsg(socket, &message, MSG_CMSG_CLOEXEC);
    const auto flags = static_cast<unsigned int>(message.msg_flags);
    const auto truncated = static_cast<unsigned int>(MSG_CTRUNC | MSG_TRUNC);
    if (count <= 0 || (flags & truncated) != 0U) {
        return std::nullopt;
    }
    int descriptor{-1};
    for (cmsghdr *header = CMSG_FIRSTHDR(&message); header != nullptr;
         header = CMSG_NXTHDR(&message, header)) {
        if (header->cmsg_level != SOL_SOCKET || header->cmsg_type != SCM_RIGHTS ||
            header->cmsg_len != CMSG_LEN(sizeof(descriptor)) || descriptor >= 0) {
            return std::nullopt;
        }
        // INVARIANT: checked SCM_RIGHTS payload holds exactly one int.
        std::memcpy(&descriptor, CMSG_DATA(header), sizeof(descriptor));
    }
    return ClientFrame{
        .bytes = privilege::Bytes{input.begin(), input.begin() + count},
        .descriptor = descriptor,
    };
}

[[nodiscard]] auto route_from_hex(const std::string_view text)
    -> std::optional<privilege::RouteId> {
    if (text.size() != 32U) {
        return std::nullopt;
    }
    privilege::RouteId route{};
    for (std::size_t index{}; index < route.value.size(); ++index) {
        unsigned int value{};
        const char *const begin = text.data() + (index * 2U);
        const auto parsed = std::from_chars(begin, begin + 2, value, 16);
        if (parsed.ec != std::errc{} || parsed.ptr != begin + 2 || value > 255U) {
            return std::nullopt;
        }
        route.value[index] = static_cast<std::byte>(value);
    }
    return route;
}

[[nodiscard]] auto request_from_file_name(const std::string_view name)
    -> std::optional<privilege::RequestId> {
    constexpr std::string_view prefix{"s-"};
    if (!name.starts_with(prefix)) {
        return std::nullopt;
    }
    const auto route = route_from_hex(name.substr(prefix.size()));
    return route.has_value()
               ? std::optional<privilege::RequestId>{privilege::RequestId{.value = route->value}}
               : std::nullopt;
}

[[nodiscard]] auto same_process(const privilege::ProcessIdentity &left,
                                const privilege::ProcessIdentity &right) -> bool {
    return left.uid == right.uid && left.pid == right.pid &&
           left.start_identity == right.start_identity;
}

[[nodiscard]] auto durable_queued_submission_is_original(const QueuedOwnerObservation &observation)
    -> bool {
    std::error_code error;
    std::optional<privilege::RequestId> request_id;
    std::size_t proof_markers{};
    for (const auto &entry : std::filesystem::directory_iterator{queued_submissions_path, error}) {
        if (error || !entry.is_regular_file(error) || error) {
            return false;
        }
        const std::string name = entry.path().filename().string();
        if (const auto parsed = request_from_file_name(name); parsed.has_value()) {
            if (request_id.has_value()) {
                return false;
            }
            request_id = *parsed;
        } else if (name.starts_with("p-")) {
            ++proof_markers;
        } else if (name != ".nobackup") {
            return false;
        }
    }
    if (!request_id.has_value()) {
        return false;
    }
    const auto store = privilege::RequesterSubmissionStore::open(queued_submissions_path);
    if (!store.has_value()) {
        return false;
    }
    const auto record = (*store)->lookup(*request_id);
    return proof_markers == 1U && record.has_value() && record->has_value() &&
           observation.pios_matches_owner && observation.owner.uid == 1000U &&
           observation.owner.pid > 0 && observation.owner.start_identity != 0U &&
           observation.cgroup != 0U && observation.owner.pid != observation.controller.pid &&
           !same_process(observation.owner, observation.controller) &&
           (*record)->requester_uid == observation.owner.uid &&
           same_process((*record)->original_caller, observation.owner) &&
           (*record)->requester_cgroup_identity == observation.cgroup &&
           (*record)->invocation_digest.value == observation.invocation_digest.value;
}

[[nodiscard]] auto durable_queued_submission_is_absent() -> bool {
    std::error_code error;
    std::size_t entries{};
    for (const auto &entry : std::filesystem::directory_iterator{queued_submissions_path, error}) {
        if (error || !entry.is_regular_file(error) || error ||
            entry.path().filename() != ".nobackup") {
            return false;
        }
        ++entries;
    }
    return !error && entries == 1U;
}

[[nodiscard]] auto queued_invocation() -> privilege::Invocation {
    return {
        .argv = {bytes("/usr/bin/true")},
        .executable = {.path = bytes("/usr/bin/true"), .file_identity = bytes("guest-queued")},
        .working_directory = bytes("/"),
        .environment_policy = {.digest = privilege::Bytes(32U, std::byte{0x51})},
        .stdin_policy = privilege::StdinPolicy::closed,
        .output_recipient = {.machine = {.pinned_key = bytes("guest-output")}, .uid = 1000U},
    };
}

[[nodiscard]] auto write_queued_owner_report(const int descriptor,
                                             const privilege::ProcessIdentity &owner) -> bool {
    const std::string report{
        "owner " + std::to_string(owner.pid) + " " + std::to_string(owner.start_identity) + "\n",
    };
    return descriptor >= 0 && report.size() <= PIPE_BUF &&
           ::write(descriptor, report.data(), report.size()) == static_cast<ssize_t>(report.size());
}

[[nodiscard]] auto write_queued_pios_report(const int descriptor,
                                            const privilege::OriginAttestation &attestation)
    -> bool {
    const std::string report{
        "pios " + std::to_string(attestation.requester_caller.pid) + " " +
            std::to_string(attestation.requester_caller.start_identity) + " " +
            hex_bytes(attestation.invocation_digest.value) + "\n",
    };
    return descriptor >= 0 && report.size() <= PIPE_BUF &&
           ::write(descriptor, report.data(), report.size()) == static_cast<ssize_t>(report.size());
}

[[nodiscard]] auto queued_owner_wait_for_scope_expiry(const bool observe_borrowed_scope_expiry)
    -> bool {
    bool observed_remote{};
    for (;;) {
        if (!observe_borrowed_scope_expiry) {
            (void)::pause();
            continue;
        }
        const auto classification = fresh_scope_disposition();
        observed_remote = observed_remote || classification == privilege::ScopeDisposition::remote;
        if (observed_remote && classification == privilege::ScopeDisposition::refuse) {
            if (::write(STDOUT_FILENO, "queued-owner-expiry remote=1 refuse=1\n", 38U) != 38) {
                return false;
            }
            for (;;) {
                (void)::pause();
            }
        }
        (void)::poll(nullptr, 0U, 25);
    }
}

[[nodiscard]] auto queued_owner_probe(const std::string_view route_text,
                                      const bool observe_borrowed_scope_expiry) -> bool {
    const auto route = route_from_hex(route_text);
    const auto invocation = queued_invocation();
    const auto canonical = privilege::encode_invocation_record(invocation);
    const privilege::QueueInteractiveCommandRequest request{
        .route_id = route.value_or(privilege::RouteId{}),
        .canonical_invocation = canonical.value_or(privilege::Bytes{}),
        .mode = privilege::QueuedCommandMode::direct,
    };
    const auto encoded =
        route.has_value() && canonical.has_value()
            ? privilege::encode_queue_interactive_command_request(request)
            : privilege::Result<privilege::Bytes>{std::unexpected{privilege::Error::invalid_input}};
    const int client = connect_client();
    const bool sent = client >= 0 && encoded.has_value() &&
                      send_frame_with_writers(client, *encoded, STDOUT_FILENO, STDERR_FILENO);
    const auto frame = sent ? receive_frame(client) : std::optional<ClientFrame>{};
    if (client >= 0) {
        (void)::close(client);
    }
    const auto reply = frame.has_value()
                           ? privilege::decode_queue_interactive_command_reply(
                                 frame->bytes, {.received_file_descriptors = 0U})
                           : privilege::Result<privilege::QueueInteractiveCommandReply>{
                                 std::unexpected{privilege::Error::unavailable}};
    const bool queued = reply.has_value() &&
                        std::holds_alternative<privilege::QueueInteractiveCommandReceipt>(*reply);
    if (!queued) {
        const auto *const refusal =
            reply.has_value() ? std::get_if<privilege::InteractiveCommandWireRefusal>(&*reply)
                              : nullptr;
        std::cerr << "queued_owner_probe sent=" << sent << " frame=" << frame.has_value()
                  << " reply=" << reply.has_value() << " refusal=" << (refusal != nullptr)
                  << " error=" << (refusal == nullptr ? -1 : static_cast<int>(refusal->error))
                  << '\n';
    }
    if (!queued || ::write(STDOUT_FILENO, "queued-owner-ready\n", 19U) != 19) {
        return false;
    }
    constexpr int hangup_signal{1}; // Linux SIGHUP.
    (void)::signal(hangup_signal, SIG_IGN);
    return queued_owner_wait_for_scope_expiry(observe_borrowed_scope_expiry);
}

[[nodiscard]] auto queued_owner_ready(const int pty_master) -> bool {
    std::array<char, 64> output{};
    for (int attempt{}; attempt < 40; ++attempt) {
        pollfd ready{.fd = pty_master, .events = POLLIN, .revents = 0};
        if (::poll(&ready, 1U, 50) > 0 &&
            (static_cast<unsigned int>(ready.revents) & static_cast<unsigned int>(POLLIN)) != 0U) {
            const ssize_t count = ::read(pty_master, output.data(), output.size());
            const std::string_view message{output.data(),
                                           static_cast<std::size_t>(count > 0 ? count : 0)};
            if (count > 0 && message.contains("queued-owner-ready")) {
                return true;
            }
            if (count > 0) {
                std::cerr << "queued_por owner_pty=" << message;
            }
        }
    }
    return false;
}

[[nodiscard]] auto queued_owner_expiry_observed(const int pty_master) -> bool {
    std::array<char, 96> output{};
    for (int attempt{}; attempt < 80; ++attempt) {
        pollfd ready{.fd = pty_master, .events = POLLIN, .revents = 0};
        if (::poll(&ready, 1U, 50) > 0 &&
            (static_cast<unsigned int>(ready.revents) & static_cast<unsigned int>(POLLIN)) != 0U) {
            const ssize_t count = ::read(pty_master, output.data(), output.size());
            const std::string_view message{output.data(),
                                           static_cast<std::size_t>(count > 0 ? count : 0)};
            if (count > 0 && message.contains("queued-owner-expiry remote=1 refuse=1")) {
                return true;
            }
            if (count > 0) {
                std::cerr << "queued_por owner_pty=" << message;
            }
        }
    }
    return false;
}

[[nodiscard]] auto post_release_probe_observes_refused_scope() -> bool {
    (void)::poll(nullptr, 0U, 350);
    const int client = connect_client();
    const privilege::Request request{
        .operation = privilege::BrokerOperation::classify,
        .payload = privilege::ClassifyRequest{},
    };
    const auto encoded = privilege::encode_broker_request(request);
    const bool sent = client >= 0 && encoded.has_value() && send_frame(client, *encoded);
    const auto frame = sent ? receive_frame(client) : std::optional<ClientFrame>{};
    if (client >= 0) {
        (void)::close(client);
    }
    const auto decoded =
        frame.has_value() ? privilege::decode_broker_route_response(frame->bytes, request.operation)
                          : privilege::Result<privilege::BrokerRouteReply>{
                                std::unexpected{privilege::Error::unavailable}};
    const auto *const classification =
        decoded.has_value() ? std::get_if<privilege::ScopeClassification>(&*decoded) : nullptr;
    return classification != nullptr &&
           classification->disposition == privilege::ScopeDisposition::refuse;
}

[[nodiscard]] auto fresh_scope_disposition() -> std::optional<privilege::ScopeDisposition> {
    const int client = connect_client();
    const privilege::Request request{
        .operation = privilege::BrokerOperation::classify,
        .payload = privilege::ClassifyRequest{},
    };
    const auto encoded = privilege::encode_broker_request(request);
    const bool sent = client >= 0 && encoded.has_value() && send_frame(client, *encoded);
    const auto frame = sent ? receive_frame(client) : std::optional<ClientFrame>{};
    if (client >= 0) {
        (void)::close(client);
    }
    const auto decoded =
        frame.has_value() ? privilege::decode_broker_route_response(frame->bytes, request.operation)
                          : privilege::Result<privilege::BrokerRouteReply>{
                                std::unexpected{privilege::Error::unavailable}};
    const auto *const classification =
        decoded.has_value() ? std::get_if<privilege::ScopeClassification>(&*decoded) : nullptr;
    return classification == nullptr
               ? std::nullopt
               : std::optional<privilege::ScopeDisposition>{classification->disposition};
}

[[nodiscard]] auto write_tree_canary(const char *const path, const std::string_view contents)
    -> bool {
    const int descriptor = ::open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
    if (descriptor < 0) {
        return false;
    }
    std::size_t written{};
    while (written < contents.size()) {
        const ssize_t count =
            ::write(descriptor, contents.data() + written, contents.size() - written);
        if (count <= 0) {
            (void)::close(descriptor);
            return false;
        }
        written += static_cast<std::size_t>(count);
    }
    return ::close(descriptor) == 0;
}

[[nodiscard]] auto read_tree_canary(const char *const path) -> std::optional<std::string> {
    std::ifstream input{path, std::ios::binary};
    std::string contents{std::istreambuf_iterator<char>{input}, std::istreambuf_iterator<char>{}};
    if (!input.is_open() || contents.empty() || contents.size() > 512U) {
        return std::nullopt;
    }
    return contents;
}

[[nodiscard]] auto wait_for_tree_canary(const char *const path, const std::string_view expected)
    -> bool {
    for (int attempt{}; attempt < 100; ++attempt) {
        const auto contents = read_tree_canary(path);
        if (contents.has_value()) {
            return *contents == expected;
        }
        (void)::poll(nullptr, 0U, 50);
    }
    return false;
}

[[nodiscard]] auto close_inherited_descriptors() -> bool {
    return ::syscall(SYS_close_range, 3U, UINT_MAX, 0U) == 0;
}

[[nodiscard]] auto close_inherited_except(const int retained_descriptor) -> bool {
    if (retained_descriptor < 3 || retained_descriptor == INT_MAX) {
        return false;
    }
    const bool closed_before =
        retained_descriptor == 3 ||
        ::syscall(SYS_close_range, 3U, static_cast<unsigned int>(retained_descriptor - 1), 0U) == 0;
    const bool closed_after =
        ::syscall(SYS_close_range, static_cast<unsigned int>(retained_descriptor + 1), UINT_MAX,
                  0U) == 0;
    return closed_before && closed_after;
}

[[nodiscard]] auto managed_cgroup_directory() -> std::optional<std::string> {
    std::ifstream cgroup{"/proc/self/cgroup"};
    std::string line;
    constexpr std::string_view prefix{"0::/omarchy-privilege/s-"};
    while (std::getline(cgroup, line)) {
        if (std::string_view{line}.starts_with(prefix)) {
            return "/sys/fs/cgroup" + line.substr(3U);
        }
    }
    return std::nullopt;
}

[[nodiscard]] auto wait_until_reparented(const decltype(::getpid()) original_parent) -> bool {
    for (int attempt{}; attempt < 100; ++attempt) {
        if (::getppid() != original_parent) {
            return true;
        }
        (void)::poll(nullptr, 0U, 50);
    }
    return false;
}

[[nodiscard]] auto tree_failure(const std::string_view stage) -> int {
    (void)write_tree_canary(tree_error_canary, stage);
    return EXIT_FAILURE;
}

[[nodiscard]] auto ignore_terminal_hangup() -> bool {
    constexpr int linux_sighup{1};
    return std::signal(linux_sighup, SIG_IGN) != SIG_ERR;
}

[[nodiscard]] auto tree_grandchild(const decltype(::getpid()) original_parent) -> int {
    if (!close_inherited_descriptors() || !ignore_terminal_hangup()) {
        return tree_failure("grandchild-close");
    }
    if (fresh_scope_disposition() != privilege::ScopeDisposition::remote) {
        return tree_failure("grandchild-fresh");
    }
    if (!write_tree_canary(tree_grandchild_remote_canary, "remote")) {
        return tree_failure("grandchild-write");
    }
    if (!write_tree_canary(tree_pid_canary, std::to_string(::getpid()))) {
        return tree_failure("grandchild-pid");
    }
    if (!wait_until_reparented(original_parent)) {
        return tree_failure("grandchild-reparent");
    }
    const auto cgroup_directory = managed_cgroup_directory();
    if (!cgroup_directory.has_value()) {
        return tree_failure("grandchild-cgroup");
    }
    if (fresh_scope_disposition() != privilege::ScopeDisposition::remote) {
        return tree_failure("grandchild-reparented-fresh");
    }
    if (!write_tree_canary(tree_live_canary, *cgroup_directory)) {
        return tree_failure("grandchild-live-write");
    }
    for (int attempt{}; attempt < 100; ++attempt) {
        const auto disposition = fresh_scope_disposition();
        if (disposition == privilege::ScopeDisposition::refuse) {
            return write_tree_canary(tree_closed_canary, "refuse") ? EXIT_SUCCESS : EXIT_FAILURE;
        }
        if (disposition != privilege::ScopeDisposition::remote) {
            return tree_failure("grandchild-post-live");
        }
        (void)::poll(nullptr, 0U, 50);
    }
    return tree_failure("grandchild-close-timeout");
}

[[nodiscard]] auto tree_child() -> int {
    if (!close_inherited_descriptors()) {
        return tree_failure("child-close");
    }
    if (fresh_scope_disposition() != privilege::ScopeDisposition::remote) {
        return tree_failure("child-fresh");
    }
    if (!write_tree_canary(tree_child_remote_canary, "remote")) {
        return tree_failure("child-write");
    }
    const auto child_pid = ::getpid();
    const auto grandchild = ::fork();
    if (grandchild < 0) {
        return tree_failure("child-fork");
    }
    if (grandchild == 0) {
        _exit(tree_grandchild(child_pid));
    }
    return EXIT_SUCCESS;
}

[[nodiscard]] auto tree_probe() -> bool {
    const auto child = ::fork();
    if (child < 0) {
        (void)write_tree_canary(tree_error_canary, "tree-fork");
        return false;
    }
    if (child == 0) {
        _exit(tree_child());
    }
    return wait_for_exit(child) && wait_for_tree_canary(tree_grandchild_remote_canary, "remote");
}

[[nodiscard]] auto is_tree_cgroup_directory(const std::string_view directory) -> bool {
    constexpr std::string_view prefix{"/sys/fs/cgroup/omarchy-privilege/s-"};
    return directory.starts_with(prefix) && !directory.contains("..");
}

[[nodiscard]] auto drop_to_guest_user() -> bool {
    const passwd *const guest = ::getpwuid(1000U);
    return guest != nullptr && ::initgroups(guest->pw_name, guest->pw_gid) == 0 &&
           ::setgid(guest->pw_gid) == 0 && ::setuid(guest->pw_uid) == 0;
}

[[nodiscard]] auto copied_descriptor_sibling(const int copied_descriptor) -> int {
    if (!close_inherited_except(copied_descriptor) || !drop_to_guest_user() ||
        ::fcntl(copied_descriptor, F_GETFD) < 0 ||
        fresh_scope_disposition() != privilege::ScopeDisposition::local) {
        return EXIT_FAILURE;
    }
    return EXIT_SUCCESS;
}

[[nodiscard]] auto spawn_copied_descriptor_sibling(const std::string_view cgroup_directory)
    -> std::optional<decltype(::getpid())> {
    if (!is_tree_cgroup_directory(cgroup_directory)) {
        return std::nullopt;
    }
    const std::string path{cgroup_directory};
    const int copied_descriptor =
        ::open(path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (copied_descriptor < 0) {
        return std::nullopt;
    }
    const auto child = ::fork();
    if (child < 0) {
        (void)::close(copied_descriptor);
        return std::nullopt;
    }
    if (child == 0) {
        _exit(copied_descriptor_sibling(copied_descriptor));
    }
    (void)::close(copied_descriptor);
    return child;
}

auto remove_tree_canaries() -> void {
    for (const char *const path : {
             tree_child_remote_canary,
             tree_grandchild_remote_canary,
             tree_live_canary,
             tree_sibling_canary,
             tree_closed_canary,
             tree_pid_canary,
             tree_error_canary,
         }) {
        (void)::unlink(path);
    }
}

[[nodiscard]] auto write_disconnect_canary() -> bool {
    if (!post_release_probe_observes_refused_scope()) {
        return false;
    }
    std::ofstream output{disconnect_canary, std::ios::binary | std::ios::trunc};
    output << "refuse";
    output.close();
    return output.good();
}

[[nodiscard]] auto client_opens_route(const privilege::Route &route)
    -> std::optional<privilege::BrokerRouteLeaseInfo> {
    const int client = connect_client();
    const privilege::Request request{
        .operation = privilege::BrokerOperation::open,
        .payload =
            privilege::OpenRequest{
                .route_id = route.id,
                .requested_lifetime = std::min(
                    route.remaining_lifetime,
                    std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::seconds{30})),
                .selected_key = route.selected_key,
            },
    };
    const auto encoded = privilege::encode_broker_request(request);
    const bool sent = client >= 0 && encoded.has_value() && send_frame(client, *encoded);
    const auto reply = sent ? receive_frame(client) : std::optional<ClientFrame>{};
    if (client >= 0) {
        (void)::close(client);
    }
    const auto decoded =
        reply.has_value() ? privilege::decode_broker_route_response(reply->bytes, request.operation)
                          : privilege::Result<privilege::BrokerRouteReply>{
                                std::unexpected{privilege::Error::unavailable}};
    const auto *const lease =
        decoded.has_value() ? std::get_if<privilege::BrokerRouteLeaseInfo>(&*decoded) : nullptr;
    if (lease == nullptr) {
        std::cerr << "interactive_scope_client open_failed client=" << client
                  << " encoded=" << encoded.has_value() << " sent=" << sent
                  << " reply=" << reply.has_value() << '\n';
    }
    return lease == nullptr ? std::nullopt : std::optional<privilege::BrokerRouteLeaseInfo>{*lease};
}

struct PreparedInteractiveClient final {
    int client{-1};
    int pty_master{-1};
    int launcher_pidfd{-1};
    privilege::InteractiveLaunchPrepared launch;
    privilege::BrokerRouteLeaseInfo route_lease;
};

[[nodiscard]] auto pidfd_is_alive(int pidfd) -> bool;

auto close_prepared_interactive_client(const PreparedInteractiveClient &prepared) -> void {
    (void)::close(prepared.launcher_pidfd);
    (void)::close(prepared.client);
    (void)::close(prepared.pty_master);
}

[[nodiscard]] auto borrowed_route_is_preserved(const PreparedInteractiveClient &prepared) -> bool {
    const int client = connect_client();
    const privilege::Request request{
        .operation = privilege::BrokerOperation::list,
        .payload = privilege::ListRequest{},
    };
    const auto encoded = privilege::encode_broker_request(request);
    const bool sent = client >= 0 && encoded.has_value() && send_frame(client, *encoded);
    const auto frame = sent ? receive_frame(client) : std::optional<ClientFrame>{};
    if (client >= 0) {
        (void)::close(client);
    }
    const auto decoded =
        frame.has_value() ? privilege::decode_broker_route_response(frame->bytes, request.operation)
                          : privilege::Result<privilege::BrokerRouteReply>{
                                std::unexpected{privilege::Error::unavailable}};
    const auto *const routes =
        decoded.has_value() ? std::get_if<privilege::BrokerRouteList>(&*decoded) : nullptr;
    if (routes == nullptr || routes->leases.size() != 1U) {
        return false;
    }
    const privilege::BrokerRouteLeaseInfo &after = routes->leases.front();
    const auto elapsed = prepared.route_lease.remaining_lifetime - after.remaining_lifetime;
    return after.route_id.value == prepared.route_lease.route_id.value &&
           after.selected_key.value == prepared.route_lease.selected_key.value &&
           after.remaining_lifetime > std::chrono::nanoseconds::zero() &&
           after.remaining_lifetime <= prepared.route_lease.remaining_lifetime &&
           elapsed <= std::chrono::seconds{10};
}

[[nodiscard]] auto release_refusal_is_denied(const std::optional<ClientFrame> &frame) -> bool {
    if (!frame.has_value()) {
        return false;
    }
    const auto reply = privilege::decode_interactive_release_reply(
        frame->bytes, {.received_file_descriptors = 0U});
    const auto *const refusal =
        reply.has_value() ? std::get_if<privilege::InteractiveWireRefusal>(&*reply) : nullptr;
    return refusal != nullptr && refusal->error == privilege::Error::denied;
}

[[nodiscard]] auto held_wrong_operation_is_refused(const PreparedInteractiveClient &prepared)
    -> bool {
    const privilege::InteractiveExitQuery query{
        .route_id = prepared.launch.route_id,
        .scope_id = prepared.launch.scope_id,
    };
    const auto encoded = privilege::encode_interactive_exit_query(query);
    const bool sent = encoded.has_value() && send_frame(prepared.client, *encoded);
    const bool refused = sent && release_refusal_is_denied(receive_frame(prepared.client));
    close_prepared_interactive_client(prepared);
    return refused;
}

[[nodiscard]] auto held_mismatched_ack_is_refused(const PreparedInteractiveClient &prepared)
    -> bool {
    privilege::InteractiveLaunchAcknowledgement acknowledgement{
        .scope_id = prepared.launch.scope_id,
        .route_id = prepared.launch.route_id,
        .acknowledgement_nonce = prepared.launch.acknowledgement_nonce,
        .launcher = prepared.launch.launcher,
    };
    acknowledgement.acknowledgement_nonce.value.front() ^= std::byte{0x40};
    const auto encoded = privilege::encode_interactive_launch_acknowledgement(acknowledgement);
    const bool sent = encoded.has_value() && send_frame(prepared.client, *encoded);
    const bool refused = sent && release_refusal_is_denied(receive_frame(prepared.client));
    close_prepared_interactive_client(prepared);
    return refused;
}

[[nodiscard]] auto held_scope_expires(const PreparedInteractiveClient &prepared) -> bool {
    (void)::poll(nullptr, 0U, 1'200);
    std::byte unused{};
    const bool closed = ::recv(prepared.client, &unused, sizeof(unused), 0) == 0;
    close_prepared_interactive_client(prepared);
    return closed;
}

[[nodiscard]] auto released_launcher_exits_42(const PreparedInteractiveClient &prepared) -> bool {
    const privilege::InteractiveLaunchAcknowledgement acknowledgement{
        .scope_id = prepared.launch.scope_id,
        .route_id = prepared.launch.route_id,
        .acknowledgement_nonce = prepared.launch.acknowledgement_nonce,
        .launcher = prepared.launch.launcher,
    };
    const auto encoded_ack = privilege::encode_interactive_launch_acknowledgement(acknowledgement);
    const bool acknowledged = encoded_ack.has_value() && send_frame(prepared.client, *encoded_ack);
    const auto released_frame =
        acknowledged ? receive_frame(prepared.client) : std::optional<ClientFrame>{};
    if (!released_frame.has_value()) {
        close_prepared_interactive_client(prepared);
        return false;
    }
    const auto released = privilege::decode_interactive_release_reply(
        released_frame->bytes, {.received_file_descriptors = 0U});
    const bool confirmed =
        released.has_value() &&
        std::holds_alternative<privilege::InteractiveReleaseConfirmed>(*released);
    const privilege::InteractiveExitQuery query{
        .route_id = prepared.launch.route_id,
        .scope_id = prepared.launch.scope_id,
    };
    const auto encoded_query = privilege::encode_interactive_exit_query(query);
    const bool queried =
        confirmed && encoded_query.has_value() && send_frame(prepared.client, *encoded_query);
    const auto exit_frame = queried ? receive_frame(prepared.client) : std::optional<ClientFrame>{};
    close_prepared_interactive_client(prepared);
    if (!exit_frame.has_value()) {
        return false;
    }
    const auto reply = privilege::decode_interactive_exit_reply(exit_frame->bytes,
                                                                {.received_file_descriptors = 0U});
    const auto *const record =
        reply.has_value() ? std::get_if<privilege::InteractiveExitRecord>(&*reply) : nullptr;
    const auto *const exited =
        record == nullptr ? nullptr : std::get_if<privilege::InteractiveExitExited>(&record->state);
    return exited != nullptr && exited->exit_code == 42U;
}

enum class QueuedProofAction : std::uint8_t {
    submit,
    cancel,
    close_scope,
    drift_cgroup,
    expire_borrowed_scope,
};

[[nodiscard]] auto queued_proof_action(const InteractiveCase interactive_case)
    -> QueuedProofAction {
    if (interactive_case == InteractiveCase::queued_origin_proof_cancelled) {
        return QueuedProofAction::cancel;
    }
    if (interactive_case == InteractiveCase::queued_origin_proof_scope_closed) {
        return QueuedProofAction::close_scope;
    }
    if (interactive_case == InteractiveCase::queued_origin_proof_cgroup_drifted) {
        return QueuedProofAction::drift_cgroup;
    }
    if (interactive_case == InteractiveCase::queued_origin_proof_borrowed_scope_expired) {
        return QueuedProofAction::expire_borrowed_scope;
    }
    return QueuedProofAction::submit;
}

[[nodiscard]] auto queued_owner_is_released(const PreparedInteractiveClient &prepared,
                                            const QueuedOwnerControl *const owner_control) -> bool {
    const privilege::InteractiveLaunchAcknowledgement acknowledgement{
        .scope_id = prepared.launch.scope_id,
        .route_id = prepared.launch.route_id,
        .acknowledgement_nonce = prepared.launch.acknowledgement_nonce,
        .launcher = prepared.launch.launcher,
    };
    const auto encoded_ack = privilege::encode_interactive_launch_acknowledgement(acknowledgement);
    const bool released = encoded_ack.has_value() && send_frame(prepared.client, *encoded_ack);
    const auto release_frame =
        released ? receive_frame(prepared.client) : std::optional<ClientFrame>{};
    const auto release_reply = release_frame.has_value()
                                   ? privilege::decode_interactive_release_reply(
                                         release_frame->bytes, {.received_file_descriptors = 0U})
                                   : privilege::Result<privilege::InteractiveReleaseReply>{
                                         std::unexpected{privilege::Error::unavailable}};
    const bool release_confirmed =
        release_reply.has_value() &&
        std::holds_alternative<privilege::InteractiveReleaseConfirmed>(*release_reply);
    const bool owner_ready = release_confirmed && queued_owner_ready(prepared.pty_master);
    const bool owner_alive = owner_ready && pidfd_is_alive(prepared.launcher_pidfd);
    const bool owner_reported =
        owner_alive && owner_control != nullptr &&
        write_queued_owner_report(owner_control->ready_report, prepared.launch.launcher);
    const bool parent_released =
        owner_reported && read_control_byte(owner_control->parent_release, 'G');
    if (!parent_released) {
        std::cerr << "queued_por controller release=" << release_confirmed
                  << " owner_ready=" << owner_ready << " owner_alive=" << owner_alive
                  << " owner_reported=" << owner_reported << " parent_released=" << parent_released
                  << '\n';
        return false;
    }
    return true;
}

[[nodiscard]] auto read_queued_dispatch(const PreparedInteractiveClient &prepared,
                                        const privilege::Route &route)
    -> std::optional<privilege::QueuedInteractiveCommandDispatch> {
    const auto encoded_read = privilege::encode_read_queued_interactive_command_request({
        .route_id = route.id,
    });
    const bool read_sent = encoded_read.has_value() && send_frame(prepared.client, *encoded_read);
    const auto read_frame =
        read_sent ? receive_frame(prepared.client) : std::optional<ClientFrame>{};
    const auto read_reply = read_frame.has_value()
                                ? privilege::decode_read_queued_interactive_command_reply(
                                      read_frame->bytes, {.received_file_descriptors = 0U})
                                : privilege::Result<privilege::ReadQueuedInteractiveCommandReply>{
                                      std::unexpected{privilege::Error::unavailable}};
    const auto *const dispatch =
        read_reply.has_value()
            ? std::get_if<privilege::QueuedInteractiveCommandDispatch>(&*read_reply)
            : nullptr;
    if (dispatch == nullptr) {
        std::cerr << "queued_por controller PIRD refused\n";
        return std::nullopt;
    }
    return *dispatch;
}

[[nodiscard]] auto
cancel_queued_dispatch(const PreparedInteractiveClient &prepared, const privilege::Route &route,
                       const privilege::QueuedInteractiveCommandDispatch &dispatch) -> bool {
    const auto encoded_cancel = privilege::encode_cancel_queued_interactive_command_request({
        .request_id = dispatch.request_id,
        .ticket = dispatch.ticket,
        .route_id = route.id,
    });
    const bool cancel_sent =
        encoded_cancel.has_value() && send_frame(prepared.client, *encoded_cancel);
    const auto cancel_frame =
        cancel_sent ? receive_frame(prepared.client) : std::optional<ClientFrame>{};
    const auto cancel_reply =
        cancel_frame.has_value()
            ? privilege::decode_cancel_queued_interactive_command_reply(
                  cancel_frame->bytes, {.received_file_descriptors = 0U})
            : privilege::Result<privilege::CancelQueuedInteractiveCommandResult>{
                  std::unexpected{privilege::Error::unavailable}};
    return cancel_reply.has_value() &&
           std::holds_alternative<privilege::CancelQueuedInteractiveCommandReply>(*cancel_reply) &&
           pidfd_is_alive(prepared.launcher_pidfd);
}

[[nodiscard]] auto wait_for_queued_preproof_action(const QueuedProofAction action,
                                                   const PreparedInteractiveClient &prepared,
                                                   const QueuedOwnerControl *const owner_control)
    -> bool {
    if (action == QueuedProofAction::submit) {
        return true;
    }
    if (action == QueuedProofAction::cancel || owner_control == nullptr ||
        !write_control_byte(owner_control->pird_ready, 'R')) {
        return false;
    }
    if (action == QueuedProofAction::close_scope) {
        return read_control_byte(owner_control->scope_closed, 'C');
    }
    if (action == QueuedProofAction::drift_cgroup) {
        return read_control_byte(owner_control->cgroup_drifted, 'D');
    }
    return read_control_byte_for(owner_control->expiry_elapsed, 'E', std::chrono::seconds{6}) &&
           queued_owner_expiry_observed(prepared.pty_master);
}

[[nodiscard]] auto
encoded_queued_origin_proof(const privilege::Route &route,
                            const privilege::QueuedInteractiveCommandDispatch &dispatch)
    -> std::optional<privilege::Bytes> {
    privilege::Nonce nonce{};
    const bool nonce_ready = ::getrandom(nonce.value.data(), nonce.value.size(), 0) ==
                             static_cast<ssize_t>(nonce.value.size());
    const privilege::QueuedOriginProofRequest proof{
        .route_id = route.id,
        .request_id = dispatch.request_id,
        .ticket = dispatch.ticket,
        .notice =
            {
                .request_id = dispatch.request_id,
                .route_id = route.id,
                .target_nonce = nonce,
                .target_boot_identity = {.value = privilege::Bytes(32U, std::byte{0x4b})},
                .target_policy_generation = route.policy_generation,
                .invocation_digest =
                    {
                        .value = privilege::Bytes(dispatch.invocation_digest.value.begin(),
                                                  dispatch.invocation_digest.value.end()),
                    },
            },
    };
    const auto encoded_proof =
        nonce_ready
            ? privilege::encode_queued_origin_proof_request(proof)
            : privilege::Result<privilege::Bytes>{std::unexpected{privilege::Error::invalid_input}};
    return encoded_proof.has_value() ? std::optional<privilege::Bytes>{*encoded_proof}
                                     : std::nullopt;
}

[[nodiscard]] auto request_queued_origin_proof(const PreparedInteractiveClient &prepared,
                                               const privilege::ByteView encoded_proof)
    -> std::optional<privilege::QueuedOriginProofReply> {
    const bool proof_sent = send_frame(prepared.client, encoded_proof);
    const auto proof_frame =
        proof_sent ? receive_frame(prepared.client) : std::optional<ClientFrame>{};
    const auto proof_reply = proof_frame.has_value()
                                 ? privilege::decode_queued_origin_proof_reply(
                                       proof_frame->bytes, {.received_file_descriptors = 0U})
                                 : privilege::Result<privilege::QueuedOriginProofReply>{
                                       std::unexpected{privilege::Error::unavailable}};
    return proof_reply.has_value() ? std::optional<privilege::QueuedOriginProofReply>{*proof_reply}
                                   : std::nullopt;
}

[[nodiscard]] auto queued_proof_is_denied(const privilege::QueuedOriginProofReply &reply) -> bool {
    const auto *const refusal = std::get_if<privilege::InteractiveCommandWireRefusal>(&reply);
    return refusal != nullptr && refusal->error == privilege::Error::denied;
}

[[nodiscard]] auto
queued_proof_is_original(const PreparedInteractiveClient &prepared,
                         const privilege::QueuedInteractiveCommandDispatch &dispatch,
                         const QueuedOwnerControl *const owner_control,
                         const privilege::QueuedOriginProofReply &reply,
                         const privilege::ByteView encoded_proof) -> bool {
    const auto *const success = std::get_if<privilege::QueuedOriginProofSuccess>(&reply);
    const auto expected_digest = privilege::invocation_digest(queued_invocation());
    const bool original =
        success != nullptr &&
        same_process(success->attestation.requester_caller, prepared.launch.launcher) &&
        success->attestation.requester_caller.uid == 1000U &&
        success->attestation.requester_caller.pid != ::getpid() && expected_digest.has_value() &&
        success->attestation.invocation_digest.value == expected_digest->value &&
        std::ranges::equal(success->attestation.invocation_digest.value,
                           dispatch.invocation_digest.value);
    const bool replay_sent = original && send_frame(prepared.client, encoded_proof);
    const auto replay_frame =
        replay_sent ? receive_frame(prepared.client) : std::optional<ClientFrame>{};
    const auto replay_reply = replay_frame.has_value()
                                  ? privilege::decode_queued_origin_proof_reply(
                                        replay_frame->bytes, {.received_file_descriptors = 0U})
                                  : privilege::Result<privilege::QueuedOriginProofReply>{
                                        std::unexpected{privilege::Error::unavailable}};
    const auto *const refusal =
        replay_reply.has_value()
            ? std::get_if<privilege::InteractiveCommandWireRefusal>(&*replay_reply)
            : nullptr;
    const bool one_proof = refusal != nullptr && refusal->error == privilege::Error::denied;
    const bool reported =
        original && one_proof && owner_control != nullptr &&
        write_queued_pios_report(owner_control->pios_report, success->attestation);
    std::cerr << "queued_por original=" << original << " one_proof=" << one_proof
              << " reported=" << reported << '\n';
    return reported;
}

[[nodiscard]] auto queued_origin_proof_uses_original_owner(
    const PreparedInteractiveClient &prepared, const privilege::Route &route,
    const QueuedOwnerControl *const owner_control, const InteractiveCase interactive_case) -> bool {
    const QueuedProofAction action = queued_proof_action(interactive_case);
    if (!queued_owner_is_released(prepared, owner_control)) {
        close_prepared_interactive_client(prepared);
        return false;
    }
    const auto dispatch = read_queued_dispatch(prepared, route);
    if (!dispatch.has_value()) {
        close_prepared_interactive_client(prepared);
        return false;
    }
    const bool cancelled =
        action != QueuedProofAction::cancel || cancel_queued_dispatch(prepared, route, *dispatch);
    const bool action_ready =
        action == QueuedProofAction::cancel
            ? cancelled
            : wait_for_queued_preproof_action(action, prepared, owner_control);
    const auto encoded = cancelled && action_ready && pidfd_is_alive(prepared.launcher_pidfd)
                             ? encoded_queued_origin_proof(route, *dispatch)
                             : std::optional<privilege::Bytes>{};
    const auto reply = encoded.has_value() ? request_queued_origin_proof(prepared, *encoded)
                                           : std::optional<privilege::QueuedOriginProofReply>{};
    bool accepted{};
    if (action == QueuedProofAction::submit && reply.has_value() && encoded.has_value()) {
        accepted = queued_proof_is_original(prepared, *dispatch, owner_control, *reply, *encoded);
    }
    const bool refused =
        action != QueuedProofAction::submit && reply.has_value() && queued_proof_is_denied(*reply);
    std::cerr << "queued_por action=" << static_cast<unsigned int>(action)
              << " owner_alive_before_proof=" << encoded.has_value()
              << " refused_without_por=" << refused << " original_submission=" << accepted << '\n';
    close_prepared_interactive_client(prepared);
    return accepted || refused;
}

[[nodiscard]] auto query_interactive_exit(const PreparedInteractiveClient &prepared)
    -> std::optional<privilege::InteractiveExitState> {
    const privilege::InteractiveExitQuery query{
        .route_id = prepared.launch.route_id,
        .scope_id = prepared.launch.scope_id,
    };
    const auto encoded = privilege::encode_interactive_exit_query(query);
    if (!encoded.has_value() || !send_frame(prepared.client, *encoded)) {
        return std::nullopt;
    }
    const auto frame = receive_frame(prepared.client);
    if (!frame.has_value()) {
        return std::nullopt;
    }
    const auto reply =
        privilege::decode_interactive_exit_reply(frame->bytes, {.received_file_descriptors = 0U});
    const auto *const record =
        reply.has_value() ? std::get_if<privilege::InteractiveExitRecord>(&*reply) : nullptr;
    return record == nullptr ? std::nullopt
                             : std::optional<privilege::InteractiveExitState>{record->state};
}

[[nodiscard]] auto terminal_exit_42(const PreparedInteractiveClient &prepared) -> bool {
    for (int attempt{}; attempt < 20; ++attempt) {
        const auto state = query_interactive_exit(prepared);
        const auto *const exited =
            state.has_value() ? std::get_if<privilege::InteractiveExitExited>(&*state) : nullptr;
        if (exited != nullptr && exited->exit_code == 42U) {
            return true;
        }
        (void)::poll(nullptr, 0U, 50);
    }
    return false;
}

[[nodiscard]] auto replay_canary_was_written_once() -> bool {
    std::ifstream input{replayed_ack_canary, std::ios::binary};
    const std::string contents{std::istreambuf_iterator<char>{input},
                               std::istreambuf_iterator<char>{}};
    return input.is_open() && contents == "x";
}

[[nodiscard]] auto disconnect_canary_confirms_refused_scope() -> bool {
    std::ifstream input{disconnect_canary, std::ios::binary};
    const std::string contents{std::istreambuf_iterator<char>{input},
                               std::istreambuf_iterator<char>{}};
    return input.is_open() && contents == "refuse";
}

[[nodiscard]] auto released_ack_replay_is_refused(const PreparedInteractiveClient &prepared)
    -> bool {
    const privilege::InteractiveLaunchAcknowledgement acknowledgement{
        .scope_id = prepared.launch.scope_id,
        .route_id = prepared.launch.route_id,
        .acknowledgement_nonce = prepared.launch.acknowledgement_nonce,
        .launcher = prepared.launch.launcher,
    };
    const auto encoded = privilege::encode_interactive_launch_acknowledgement(acknowledgement);
    const bool sent = encoded.has_value() && send_frame(prepared.client, *encoded);
    const auto first_frame = sent ? receive_frame(prepared.client) : std::optional<ClientFrame>{};
    if (!first_frame.has_value()) {
        close_prepared_interactive_client(prepared);
        return false;
    }
    const auto first = privilege::decode_interactive_release_reply(
        first_frame->bytes, {.received_file_descriptors = 0U});
    const bool confirmed =
        first.has_value() && std::holds_alternative<privilege::InteractiveReleaseConfirmed>(*first);
    const bool exited = confirmed && terminal_exit_42(prepared);
    const bool replayed = exited && send_frame(prepared.client, *encoded);
    const bool refused = replayed && release_refusal_is_denied(receive_frame(prepared.client));
    const bool wrote_once = replay_canary_was_written_once();
    close_prepared_interactive_client(prepared);
    return confirmed && exited && refused && wrote_once;
}

[[nodiscard]] auto
released_controller_disconnect_closes_scope(const PreparedInteractiveClient &prepared) -> bool {
    const privilege::InteractiveLaunchAcknowledgement acknowledgement{
        .scope_id = prepared.launch.scope_id,
        .route_id = prepared.launch.route_id,
        .acknowledgement_nonce = prepared.launch.acknowledgement_nonce,
        .launcher = prepared.launch.launcher,
    };
    const auto encoded = privilege::encode_interactive_launch_acknowledgement(acknowledgement);
    const bool sent = encoded.has_value() && send_frame(prepared.client, *encoded);
    const auto frame = sent ? receive_frame(prepared.client) : std::optional<ClientFrame>{};
    const auto reply = frame.has_value() ? privilege::decode_interactive_release_reply(
                                               frame->bytes, {.received_file_descriptors = 0U})
                                         : privilege::Result<privilege::InteractiveReleaseReply>{
                                               std::unexpected{privilege::Error::unavailable}};
    const bool confirmed =
        reply.has_value() && std::holds_alternative<privilege::InteractiveReleaseConfirmed>(*reply);
    (void)::close(prepared.client);
    (void)::poll(nullptr, 0U, 900);
    const bool closed_scope = disconnect_canary_confirms_refused_scope();
    const bool preserved_route = closed_scope && borrowed_route_is_preserved(prepared);
    (void)::close(prepared.launcher_pidfd);
    (void)::close(prepared.pty_master);
    return confirmed && closed_scope && preserved_route;
}

[[nodiscard]] auto wait_for_tree_live_cgroup() -> std::optional<std::string> {
    for (int attempt{}; attempt < 100; ++attempt) {
        const auto contents = read_tree_canary(tree_live_canary);
        if (contents.has_value()) {
            return contents;
        }
        (void)::poll(nullptr, 0U, 50);
    }
    return std::nullopt;
}

[[nodiscard]] auto open_tree_grandchild_pidfd() -> int {
    const auto contents = read_tree_canary(tree_pid_canary);
    int pid{};
    if (!contents.has_value()) {
        return -1;
    }
    const auto parsed = std::from_chars(contents->data(), contents->data() + contents->size(), pid);
    if (parsed.ec != std::errc{} || parsed.ptr != contents->data() + contents->size() || pid <= 0) {
        return -1;
    }
    return static_cast<int>(::syscall(SYS_pidfd_open, pid, 0U));
}

[[nodiscard]] auto pidfd_is_alive(const int pidfd) -> bool {
    pollfd state{
        .fd = pidfd,
        .events = static_cast<short>(POLLIN),
        .revents = 0,
    };
    return ::poll(&state, 1U, 0) == 0;
}

[[nodiscard]] auto released_tree_reparents_and_refuses(const PreparedInteractiveClient &prepared)
    -> bool {
    const privilege::InteractiveLaunchAcknowledgement acknowledgement{
        .scope_id = prepared.launch.scope_id,
        .route_id = prepared.launch.route_id,
        .acknowledgement_nonce = prepared.launch.acknowledgement_nonce,
        .launcher = prepared.launch.launcher,
    };
    const auto encoded = privilege::encode_interactive_launch_acknowledgement(acknowledgement);
    const bool sent = encoded.has_value() && send_frame(prepared.client, *encoded);
    const auto frame = sent ? receive_frame(prepared.client) : std::optional<ClientFrame>{};
    const auto reply = frame.has_value() ? privilege::decode_interactive_release_reply(
                                               frame->bytes, {.received_file_descriptors = 0U})
                                         : privilege::Result<privilege::InteractiveReleaseReply>{
                                               std::unexpected{privilege::Error::unavailable}};
    const bool confirmed =
        reply.has_value() && std::holds_alternative<privilege::InteractiveReleaseConfirmed>(*reply);
    const bool child_remote = confirmed && wait_for_tree_canary(tree_child_remote_canary, "remote");
    const bool grandchild_remote =
        child_remote && wait_for_tree_canary(tree_grandchild_remote_canary, "remote");
    const bool reparented_remote = grandchild_remote && wait_for_tree_live_cgroup().has_value();
    const bool sibling_local =
        reparented_remote && wait_for_tree_canary(tree_sibling_canary, "local");
    const bool descendants_remote =
        child_remote && grandchild_remote && reparented_remote && sibling_local;
    const int grandchild_pidfd = descendants_remote ? open_tree_grandchild_pidfd() : -1;
    const bool alive_before_close = grandchild_pidfd >= 0 && pidfd_is_alive(grandchild_pidfd);
    (void)::close(prepared.client);
    const bool closed_scope =
        descendants_remote && wait_for_tree_canary(tree_closed_canary, "refuse");
    const bool alive_after_close = grandchild_pidfd >= 0 && pidfd_is_alive(grandchild_pidfd);
    const auto error_stage = read_tree_canary(tree_error_canary);
    std::cerr << "interactive_scope_tree confirmed=" << confirmed
              << " child_remote=" << child_remote << " grandchild_remote=" << grandchild_remote
              << " reparented_remote=" << reparented_remote << " sibling_local=" << sibling_local
              << " alive_before_close=" << alive_before_close << " closed_scope=" << closed_scope
              << " alive_after_close=" << alive_after_close
              << " error=" << (error_stage.has_value() ? *error_stage : "none") << '\n';
    if (grandchild_pidfd >= 0) {
        (void)::close(grandchild_pidfd);
    }
    (void)::close(prepared.launcher_pidfd);
    (void)::close(prepared.pty_master);
    return confirmed && descendants_remote && alive_before_close && closed_scope;
}

[[nodiscard]] auto finish_prepared_interactive(const PreparedInteractiveClient &prepared,
                                               const privilege::Route &route,
                                               const InteractiveCase interactive_case,
                                               const QueuedOwnerControl *const owner_control)
    -> bool {
    if (interactive_case == InteractiveCase::queued_origin_proof ||
        interactive_case == InteractiveCase::queued_origin_proof_cancelled ||
        interactive_case == InteractiveCase::queued_origin_proof_scope_closed ||
        interactive_case == InteractiveCase::queued_origin_proof_cgroup_drifted ||
        interactive_case == InteractiveCase::queued_origin_proof_borrowed_scope_expired) {
        return queued_origin_proof_uses_original_owner(prepared, route, owner_control,
                                                       interactive_case);
    }
    if (interactive_case == InteractiveCase::held_wrong_operation) {
        return held_wrong_operation_is_refused(prepared);
    }
    if (interactive_case == InteractiveCase::held_mismatched_ack) {
        return held_mismatched_ack_is_refused(prepared);
    }
    if (interactive_case == InteractiveCase::held_expiry) {
        return held_scope_expires(prepared);
    }
    if (interactive_case == InteractiveCase::released_replayed_ack) {
        return released_ack_replay_is_refused(prepared);
    }
    if (interactive_case == InteractiveCase::released_disconnect) {
        return released_controller_disconnect_closes_scope(prepared);
    }
    if (interactive_case == InteractiveCase::released_tree) {
        return released_tree_reparents_and_refuses(prepared);
    }
    return released_launcher_exits_42(prepared);
}

[[nodiscard]] auto master_pty_is_refused(const privilege::ByteView encoded, const int pty_master)
    -> bool {
    const int client = connect_client();
    const bool sent = client >= 0 && send_frame_with_descriptor(client, encoded, pty_master);
    const auto frame = sent ? receive_frame(client) : std::optional<ClientFrame>{};
    if (client >= 0) {
        (void)::close(client);
    }
    if (!frame.has_value()) {
        return false;
    }
    const auto reply =
        privilege::decode_interactive_launch_reply(frame->bytes, {.received_file_descriptors = 0U});
    const auto *const refusal =
        reply.has_value() ? std::get_if<privilege::InteractiveWireRefusal>(&*reply) : nullptr;
    return refusal != nullptr && refusal->error == privilege::Error::denied;
}

[[nodiscard]] auto prepare_interactive_client(const privilege::ByteView encoded, const PtyPair &pty,
                                              const privilege::BrokerRouteLeaseInfo &route_lease)
    -> std::optional<PreparedInteractiveClient> {
    const int client = connect_client();
    const bool sent = client >= 0 && send_frame_with_descriptor(client, encoded, pty.slave);
    const auto frame = sent ? receive_frame(client) : std::optional<ClientFrame>{};
    (void)::close(pty.slave);
    const int descriptor = frame.has_value() ? frame->descriptor : -1;
    const auto reply = frame.has_value()
                           ? privilege::decode_interactive_launch_reply(
                                 frame->bytes,
                                 {
                                     .received_file_descriptors = descriptor >= 0 ? 1U : 0U,
                                 })
                           : privilege::Result<privilege::InteractiveLaunchReply>{
                                 std::unexpected{privilege::Error::unavailable}};
    const auto *const prepared =
        reply.has_value() ? std::get_if<privilege::InteractiveLaunchPrepared>(&*reply) : nullptr;
    if (client < 0 || descriptor < 0 || prepared == nullptr) {
        std::cerr << "queued_por client_prepare client=" << client << " sent=" << sent
                  << " frame=" << frame.has_value() << " descriptor=" << descriptor
                  << " prepared=" << (prepared != nullptr) << '\n';
        if (descriptor >= 0) {
            (void)::close(descriptor);
        }
        if (client >= 0) {
            (void)::close(client);
        }
        return std::nullopt;
    }
    return PreparedInteractiveClient{
        .client = client,
        .pty_master = pty.master,
        .launcher_pidfd = descriptor,
        .launch = *prepared,
        .route_lease = route_lease,
    };
}

[[nodiscard]] auto client_runs_interactive(const privilege::Route &route,
                                           const InteractiveCase interactive_case,
                                           const SilentSlotControl *const silent_slot_control,
                                           const QueuedOwnerControl *const owner_control) -> bool {
    std::vector<int> silent_clients;
    const bool fills_fair_slots = interactive_case == InteractiveCase::released_after_silent_slots;
    if (fills_fair_slots != (silent_slot_control != nullptr)) {
        std::cerr << "queued_por client_case=" << static_cast<unsigned int>(interactive_case)
                  << " stage=silent_control\n";
        return false;
    }
    if (interactive_case == InteractiveCase::released_after_silent_slots) {
        auto opened = open_silent_clients();
        if (!opened.has_value()) {
            std::cerr << "queued_por client_case=" << static_cast<unsigned int>(interactive_case)
                      << " stage=silent_open\n";
            return false;
        }
        silent_clients = std::move(*opened);
        const bool request_released = write_control_byte(silent_slot_control->slots_ready, 'R') &&
                                      read_control_byte(silent_slot_control->request_start, 'G');
        close_silent_slot_control(*silent_slot_control);
        if (!request_released) {
            std::cerr << "queued_por client_case=" << static_cast<unsigned int>(interactive_case)
                      << " stage=silent_release\n";
            close_clients(silent_clients);
            return false;
        }
    }
    const auto route_request_started = std::chrono::steady_clock::now();
    const auto route_lease = client_opens_route(route);
    const auto route_response_elapsed = std::chrono::steady_clock::now() - route_request_started;
    constexpr auto minimum_silent_slot_expiry_wait = std::chrono::milliseconds{800};
    const bool waited_for_silent_slot_expiry =
        !fills_fair_slots || route_response_elapsed >= minimum_silent_slot_expiry_wait;
    if (!route_lease.has_value()) {
        std::cerr << "queued_por client_case=" << static_cast<unsigned int>(interactive_case)
                  << " stage=route_open\n";
        close_clients(silent_clients);
        return false;
    }
    if (!waited_for_silent_slot_expiry) {
        std::cerr << "queued_por client_case=" << static_cast<unsigned int>(interactive_case)
                  << " stage=silent_expiry\n";
        close_clients(silent_clients);
        return false;
    }
    const auto pty = open_fresh_pty();
    const privilege::InteractiveLaunchRequest request{
        .topology = privilege::InteractiveStdioTopology::pty,
        .argv =
            {
                bytes("/bin/sh"),
                bytes("-c"),
                bytes(command_for(interactive_case, route.id)),
            },
        .working_directory = "/",
        .environment = {"PATH=/home/ntw/.local/bin:/usr/bin:/bin"},
    };
    const auto encoded = privilege::encode_interactive_launch_request(route.id, request);
    if (!pty.has_value() || !encoded.has_value()) {
        std::cerr << "queued_por client_case=" << static_cast<unsigned int>(interactive_case)
                  << " stage=pty_or_encode pty=" << pty.has_value()
                  << " encoded=" << encoded.has_value() << '\n';
        close_clients(silent_clients);
        return false;
    }
    const int pty_master = pty->master;
    const int pty_slave = pty->slave;
    const bool master_refused =
        interactive_case != InteractiveCase::released_exit ||
        (encoded.has_value() && master_pty_is_refused(*encoded, pty_master));
    const bool marked =
        interactive_case != InteractiveCase::released_exit ||
        write_marker("OMARCHY_PRIVILEGE_LAB interactive_master_pty_refused passed\n");
    if (!master_refused || !marked) {
        std::cerr << "queued_por client_case=" << static_cast<unsigned int>(interactive_case)
                  << " stage=master_refusal refused=" << master_refused << " marked=" << marked
                  << '\n';
        (void)::close(pty_slave);
        (void)::close(pty_master);
        close_clients(silent_clients);
        return false;
    }
    const auto prepared = prepare_interactive_client(*encoded, *pty, *route_lease);
    if (!prepared.has_value()) {
        std::cerr << "queued_por client_case=" << static_cast<unsigned int>(interactive_case)
                  << " stage=prepare\n";
        (void)::close(pty_master);
        close_clients(silent_clients);
        return false;
    }
    const bool completed =
        finish_prepared_interactive(*prepared, route, interactive_case, owner_control);
    close_clients(silent_clients);
    return completed;
}

struct SilentSlotPipes final {
    std::array<int, 2> slots_ready{-1, -1};
    std::array<int, 2> request_start{-1, -1};
};

struct QueuedOwnerPipes final {
    std::array<int, 2> ready_report{-1, -1};
    std::array<int, 2> parent_release{-1, -1};
    std::array<int, 2> pios_report{-1, -1};
    std::array<int, 2> pird_ready{-1, -1};
    std::array<int, 2> scope_closed{-1, -1};
    std::array<int, 2> cgroup_drifted{-1, -1};
    std::array<int, 2> expiry_elapsed{-1, -1};
};

auto close_silent_slot_pipes(const SilentSlotPipes &pipes) -> void {
    for (const int descriptor : {
             pipes.slots_ready[0],
             pipes.slots_ready[1],
             pipes.request_start[0],
             pipes.request_start[1],
         }) {
        if (descriptor >= 0) {
            (void)::close(descriptor);
        }
    }
}

auto close_queued_owner_pipes(const QueuedOwnerPipes &pipes) -> void {
    for (const int descriptor : {
             pipes.ready_report[0],
             pipes.ready_report[1],
             pipes.parent_release[0],
             pipes.parent_release[1],
             pipes.pios_report[0],
             pipes.pios_report[1],
             pipes.pird_ready[0],
             pipes.pird_ready[1],
             pipes.scope_closed[0],
             pipes.scope_closed[1],
             pipes.cgroup_drifted[0],
             pipes.cgroup_drifted[1],
             pipes.expiry_elapsed[0],
             pipes.expiry_elapsed[1],
         }) {
        if (descriptor >= 0) {
            (void)::close(descriptor);
        }
    }
}

[[nodiscard]] auto open_silent_slot_pipes() -> std::optional<SilentSlotPipes> {
    SilentSlotPipes pipes;
    if (::pipe2(pipes.slots_ready.data(), O_CLOEXEC) != 0 ||
        ::pipe2(pipes.request_start.data(), O_CLOEXEC) != 0) {
        close_silent_slot_pipes(pipes);
        return std::nullopt;
    }
    return pipes;
}

[[nodiscard]] auto open_queued_owner_pipes() -> std::optional<QueuedOwnerPipes> {
    QueuedOwnerPipes pipes;
    if (::pipe2(pipes.ready_report.data(), O_CLOEXEC) != 0 ||
        ::pipe2(pipes.parent_release.data(), O_CLOEXEC) != 0 ||
        ::pipe2(pipes.pios_report.data(), O_CLOEXEC) != 0 ||
        ::pipe2(pipes.pird_ready.data(), O_CLOEXEC) != 0 ||
        ::pipe2(pipes.scope_closed.data(), O_CLOEXEC) != 0 ||
        ::pipe2(pipes.cgroup_drifted.data(), O_CLOEXEC) != 0 ||
        ::pipe2(pipes.expiry_elapsed.data(), O_CLOEXEC) != 0) {
        close_queued_owner_pipes(pipes);
        return std::nullopt;
    }
    return pipes;
}

auto terminate_child(const decltype(::getpid()) child) -> void {
    constexpr int force_terminate_signal{9};
    (void)::syscall(SYS_kill, child, force_terminate_signal);
    (void)wait_for_exit(child);
}

[[nodiscard]] auto spawn_interactive_client(const gid_t wheel_group, const privilege::Route &route,
                                            const InteractiveCase interactive_case,
                                            const SilentSlotPipes *const pipes,
                                            const QueuedOwnerPipes *const queued_owner_pipes)
    -> decltype(::getpid()) {
    const auto child = ::fork();
    if (child != 0) {
        return child;
    }
    if (pipes != nullptr) {
        (void)::close(pipes->slots_ready[0]);
        (void)::close(pipes->request_start[1]);
    }
    if (queued_owner_pipes != nullptr) {
        (void)::close(queued_owner_pipes->ready_report[0]);
        (void)::close(queued_owner_pipes->parent_release[1]);
        (void)::close(queued_owner_pipes->pios_report[0]);
        (void)::close(queued_owner_pipes->pird_ready[0]);
        (void)::close(queued_owner_pipes->scope_closed[1]);
        (void)::close(queued_owner_pipes->cgroup_drifted[1]);
        (void)::close(queued_owner_pipes->expiry_elapsed[1]);
    }
    if (::setgid(wheel_group) != 0 || ::setuid(1000U) != 0) {
        _exit(125);
    }
    const SilentSlotControl control{
        .slots_ready = pipes == nullptr ? -1 : pipes->slots_ready[1],
        .request_start = pipes == nullptr ? -1 : pipes->request_start[0],
    };
    const QueuedOwnerControl queued_control{
        .ready_report = queued_owner_pipes == nullptr ? -1 : queued_owner_pipes->ready_report[1],
        .parent_release =
            queued_owner_pipes == nullptr ? -1 : queued_owner_pipes->parent_release[0],
        .pios_report = queued_owner_pipes == nullptr ? -1 : queued_owner_pipes->pios_report[1],
        .pird_ready = queued_owner_pipes == nullptr ? -1 : queued_owner_pipes->pird_ready[1],
        .scope_closed = queued_owner_pipes == nullptr ? -1 : queued_owner_pipes->scope_closed[0],
        .cgroup_drifted =
            queued_owner_pipes == nullptr ? -1 : queued_owner_pipes->cgroup_drifted[0],
        .expiry_elapsed =
            queued_owner_pipes == nullptr ? -1 : queued_owner_pipes->expiry_elapsed[0],
    };
    _exit(client_runs_interactive(route, interactive_case, pipes == nullptr ? nullptr : &control,
                                  queued_owner_pipes == nullptr ? nullptr : &queued_control)
              ? EXIT_SUCCESS
              : EXIT_FAILURE);
}

[[nodiscard]] auto release_queued_critical_request(privilege::BrokerStatusServer &server,
                                                   const SilentSlotPipes &pipes) -> bool {
    (void)::close(pipes.slots_ready[1]);
    (void)::close(pipes.request_start[0]);
    const bool released = read_control_byte(pipes.slots_ready[0], 'R') &&
                          admit_silent_clients(server) &&
                          write_control_byte(pipes.request_start[1], 'G');
    (void)::close(pipes.slots_ready[0]);
    (void)::close(pipes.request_start[1]);
    return released;
}

[[nodiscard]] auto process_start_for_pid(const privilege::ProcessId pid)
    -> std::optional<privilege::ProcessStartIdentity> {
    if (pid <= 0) {
        return std::nullopt;
    }
    std::ifstream input{"/proc/" + std::to_string(pid) + "/stat"};
    std::string line;
    if (!std::getline(input, line)) {
        return std::nullopt;
    }
    const auto command_end = line.rfind(')');
    if (command_end == std::string::npos || command_end + 2U >= line.size()) {
        return std::nullopt;
    }
    std::istringstream fields{line.substr(command_end + 2U)};
    std::string field;
    for (std::size_t index{}; index <= 19U; ++index) {
        if (!(fields >> field)) {
            return std::nullopt;
        }
    }
    std::uint64_t start{};
    const auto parsed = std::from_chars(field.data(), field.data() + field.size(), start);
    return parsed.ec == std::errc{} && parsed.ptr == field.data() + field.size() && start != 0U
               ? std::optional<privilege::ProcessStartIdentity>{start}
               : std::nullopt;
}

[[nodiscard]] auto observe_process_identity(const privilege::ProcessId pid)
    -> std::optional<privilege::ProcessIdentity> {
    struct stat metadata{};
    const std::string path{"/proc/" + std::to_string(pid)};
    const auto start = process_start_for_pid(pid);
    if (::stat(path.c_str(), &metadata) != 0 || metadata.st_uid > UINT32_MAX ||
        !start.has_value()) {
        return std::nullopt;
    }
    return privilege::ProcessIdentity{
        .uid = static_cast<privilege::UserId>(metadata.st_uid),
        .pid = pid,
        .start_identity = *start,
    };
}

[[nodiscard]] auto cgroup_identity_for_pid(const privilege::ProcessId pid,
                                           const bool require_managed_scope)
    -> std::optional<privilege::CgroupIdentity> {
    std::ifstream cgroup{"/proc/" + std::to_string(pid) + "/cgroup"};
    std::string line;
    constexpr std::string_view prefix{"0::"};
    constexpr std::string_view managed_prefix{"0::/omarchy-privilege/s-"};
    while (std::getline(cgroup, line)) {
        const std::string_view view{line};
        if (!view.starts_with(prefix) ||
            (require_managed_scope && !view.starts_with(managed_prefix))) {
            continue;
        }
        struct stat metadata{};
        const std::string directory{"/sys/fs/cgroup" + line.substr(3U)};
        if (::stat(directory.c_str(), &metadata) != 0 || metadata.st_ino == 0) {
            return std::nullopt;
        }
        return static_cast<privilege::CgroupIdentity>(metadata.st_ino);
    }
    return std::nullopt;
}

[[nodiscard]] auto scope_id_for_pid(const privilege::ProcessId pid)
    -> std::optional<privilege::RequestId> {
    if (pid <= 0) {
        return std::nullopt;
    }
    std::ifstream cgroup{"/proc/" + std::to_string(pid) + "/cgroup"};
    std::string line;
    constexpr std::string_view prefix{"0::/omarchy-privilege/"};
    while (std::getline(cgroup, line)) {
        const std::string_view view{line};
        if (!view.starts_with(prefix)) {
            continue;
        }
        return request_from_file_name(view.substr(prefix.size()));
    }
    return std::nullopt;
}

[[nodiscard]] auto cgroup_drift_path(const privilege::RequestId &scope_id)
    -> std::filesystem::path {
    return std::filesystem::path{"/sys/fs/cgroup"} /
           ("omarchy-privilege-lab-drift-" + request_hex(scope_id));
}

[[nodiscard]] auto saved_scope_deadline(const privilege::RequestId &scope_id)
    -> std::optional<std::chrono::steady_clock::time_point> {
    const std::filesystem::path path =
        std::filesystem::path{"/var/lib/omarchy-privilege/scopes"} / ("s-" + request_hex(scope_id));
    const int descriptor = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    struct stat metadata{};
    std::array<char, 4096> contents{};
    const ssize_t count =
        descriptor >= 0 ? ::read(descriptor, contents.data(), contents.size()) : -1;
    const int stat_result = descriptor >= 0 ? ::fstat(descriptor, &metadata) : -1;
    const int close_result = descriptor >= 0 ? ::close(descriptor) : -1;
    if (count <= 0 || std::cmp_equal(count, contents.size()) || stat_result != 0 ||
        close_result != 0 || !S_ISREG(metadata.st_mode) || metadata.st_uid != 0U ||
        metadata.st_nlink != 1U || (metadata.st_mode & 07777U) != 0600U) {
        return std::nullopt;
    }
    std::istringstream input{std::string{contents.data(), static_cast<std::size_t>(count)}};
    std::array<std::string, 18> lines;
    for (std::string &line : lines) {
        if (!std::getline(input, line)) {
            return std::nullopt;
        }
    }
    std::string surplus;
    if (std::getline(input, surplus) || lines[0] != "OAPR-S2" ||
        lines[1] != request_hex(scope_id)) {
        return std::nullopt;
    }
    std::int64_t deadline{};
    const auto parsed =
        std::from_chars(lines[7].data(), lines[7].data() + lines[7].size(), deadline);
    if (parsed.ec != std::errc{} || parsed.ptr != lines[7].data() + lines[7].size() ||
        deadline <= 0) {
        return std::nullopt;
    }
    return std::chrono::steady_clock::time_point{std::chrono::nanoseconds{deadline}};
}

[[nodiscard]] auto move_owner_to_drift_cgroup(const QueuedOwnerObservation &owner,
                                              const decltype(::getpid()) controller) -> bool {
    const auto before_identity = observe_process_identity(owner.owner.pid);
    const auto before_cgroup = cgroup_identity_for_pid(owner.owner.pid, true);
    const auto controller_identity = observe_process_identity(controller);
    const int owner_pidfd = static_cast<int>(::syscall(SYS_pidfd_open, owner.owner.pid, 0U));
    const bool owner_alive = owner_pidfd >= 0 && pidfd_is_alive(owner_pidfd);
    if (owner_pidfd >= 0) {
        (void)::close(owner_pidfd);
    }
    const std::filesystem::path path = cgroup_drift_path(owner.scope_id);
    std::error_code error;
    const bool created = std::filesystem::create_directory(path, error) && !error;
    const int procs =
        created ? ::open((path / "cgroup.procs").c_str(), O_WRONLY | O_CLOEXEC | O_NOFOLLOW) : -1;
    const std::string pid_text{std::to_string(owner.owner.pid) + "\n"};
    const bool moved = procs >= 0 && ::write(procs, pid_text.data(), pid_text.size()) ==
                                         static_cast<ssize_t>(pid_text.size());
    if (procs >= 0) {
        (void)::close(procs);
    }
    struct stat drift_metadata{};
    const auto after_identity = moved ? observe_process_identity(owner.owner.pid)
                                      : std::optional<privilege::ProcessIdentity>{};
    const auto after_cgroup = moved ? cgroup_identity_for_pid(owner.owner.pid, false)
                                    : std::optional<privilege::CgroupIdentity>{};
    const auto after_scope =
        moved ? scope_id_for_pid(owner.owner.pid) : std::optional<privilege::RequestId>{};
    const auto current_controller =
        moved ? observe_process_identity(controller) : std::optional<privilege::ProcessIdentity>{};
    const bool drift_directory =
        moved && ::stat(path.c_str(), &drift_metadata) == 0 && drift_metadata.st_ino != 0;
    const bool drifted =
        created && owner_alive && before_identity.has_value() && before_cgroup.has_value() &&
        controller_identity.has_value() && moved && after_identity.has_value() &&
        after_cgroup.has_value() && !after_scope.has_value() && current_controller.has_value() &&
        same_process(*before_identity, owner.owner) && *before_cgroup == owner.cgroup &&
        same_process(*controller_identity, owner.controller) &&
        same_process(*current_controller, owner.controller) &&
        same_process(*after_identity, owner.owner) && *after_cgroup != owner.cgroup &&
        drift_directory &&
        *after_cgroup == static_cast<privilege::CgroupIdentity>(drift_metadata.st_ino);
    std::cerr << "queued_por root_cgroup_drifted=" << drifted
              << " owner_alive_before_proof=" << owner_alive << " old_cgroup=" << owner.cgroup
              << " new_cgroup=" << (after_cgroup.has_value() ? *after_cgroup : 0U) << '\n';
    return drifted;
}

[[nodiscard]] auto read_queued_report(const int descriptor) -> std::optional<std::string> {
    pollfd state{.fd = descriptor, .events = POLLIN, .revents = 0};
    if (descriptor < 0 || ::poll(&state, 1U, 0) != 1 ||
        (static_cast<unsigned int>(state.revents) & static_cast<unsigned int>(POLLIN)) == 0U) {
        return std::nullopt;
    }
    std::array<char, 192> line{};
    const ssize_t count = ::read(descriptor, line.data(), line.size());
    if (count <= 0 || std::cmp_equal(count, line.size())) {
        return std::nullopt;
    }
    return std::string{line.data(), static_cast<std::size_t>(count)};
}

[[nodiscard]] auto parse_queued_owner_report(const std::string_view report)
    -> std::optional<privilege::ProcessIdentity> {
    std::istringstream fields{std::string{report}};
    std::string label;
    privilege::ProcessId pid{};
    privilege::ProcessStartIdentity start{};
    std::string surplus;
    if (!(fields >> label >> pid >> start) || label != "owner" || pid <= 0 || start == 0U ||
        fields >> surplus) {
        return std::nullopt;
    }
    return privilege::ProcessIdentity{.uid = 1000U, .pid = pid, .start_identity = start};
}

[[nodiscard]] auto pios_report_matches(const std::string_view report,
                                       const QueuedOwnerObservation &observation) -> bool {
    std::istringstream fields{std::string{report}};
    std::string label;
    privilege::ProcessId pid{};
    privilege::ProcessStartIdentity start{};
    std::string digest;
    std::string surplus;
    return (fields >> label >> pid >> start >> digest) && label == "pios" && pid > 0 &&
           start != 0U && !(fields >> surplus) && pid == observation.owner.pid &&
           start == observation.owner.start_identity &&
           digest == hex_bytes(observation.invocation_digest.value);
}

struct FairChildResult final {
    bool served{};
    siginfo_t information{};
    std::optional<QueuedOwnerObservation> queued_owner;
};

struct TreeSiblingState final {
    decltype(::getpid()) child{-1};
    bool complete{};
};

[[nodiscard]] auto progress_tree_sibling(TreeSiblingState &state) -> bool {
    if (state.complete) {
        return true;
    }
    if (state.child < 0) {
        const auto directory = read_tree_canary(tree_live_canary);
        if (!directory.has_value()) {
            return true;
        }
        const auto sibling = spawn_copied_descriptor_sibling(*directory);
        if (!sibling.has_value()) {
            return false;
        }
        state.child = *sibling;
    }
    siginfo_t information{};
    if (::waitid(P_PID, static_cast<id_t>(state.child), &information, WEXITED | WNOHANG) != 0) {
        return false;
    }
    if (information.si_pid == 0) {
        return true;
    }
    if (information.si_code != CLD_EXITED || information.si_status != EXIT_SUCCESS) {
        return false;
    }
    state.complete = write_tree_canary(tree_sibling_canary, "local");
    return state.complete;
}

[[nodiscard]] auto process_is_alive(const privilege::ProcessId pid) -> bool {
    const int pidfd = static_cast<int>(::syscall(SYS_pidfd_open, pid, 0U));
    const bool alive = pidfd >= 0 && pidfd_is_alive(pidfd);
    if (pidfd >= 0) {
        (void)::close(pidfd);
    }
    return alive;
}

struct FairLoopState final {
    bool served{};
    TreeSiblingState tree_sibling;
    std::optional<QueuedOwnerObservation> queued_owner;
    bool scope_closed{};
    std::optional<std::chrono::steady_clock::time_point> borrowed_scope_deadline;
    bool borrowed_scope_expired{};
};

[[nodiscard]] auto capture_queued_owner(const QueuedOwnerPipes *const pipes,
                                        const decltype(::getpid()) controller, FairLoopState &state)
    -> bool {
    if (pipes == nullptr || state.queued_owner.has_value()) {
        return true;
    }
    const auto report = read_queued_report(pipes->ready_report[0]);
    if (!report.has_value()) {
        return true;
    }
    const auto reported = parse_queued_owner_report(*report);
    if (!reported.has_value()) {
        return false;
    }
    const auto owner = observe_process_identity(reported->pid);
    const auto owner_cgroup = cgroup_identity_for_pid(reported->pid, true);
    const auto owner_scope = scope_id_for_pid(reported->pid);
    const auto controller_identity = observe_process_identity(controller);
    const auto controller_cgroup = cgroup_identity_for_pid(controller, false);
    const auto digest = privilege::invocation_digest(queued_invocation());
    const bool owner_alive = process_is_alive(reported->pid);
    const bool identities_match = owner.has_value() && same_process(*reported, *owner);
    const bool cgroups_differ = owner_cgroup.has_value() && controller_cgroup.has_value() &&
                                *owner_cgroup != *controller_cgroup;
    const bool valid = owner.has_value() && owner_cgroup.has_value() && owner_scope.has_value() &&
                       controller_identity.has_value() && controller_cgroup.has_value() &&
                       digest.has_value() && owner_alive && identities_match &&
                       reported->uid == owner->uid && cgroups_differ;
    if (!valid || !write_control_byte(pipes->parent_release[1], 'G')) {
        std::cerr << "queued_por root_owner_observation reported=" << reported.has_value()
                  << " owner=" << owner.has_value() << " owner_cgroup=" << owner_cgroup.has_value()
                  << " owner_scope=" << owner_scope.has_value()
                  << " controller=" << controller_identity.has_value()
                  << " controller_cgroup=" << controller_cgroup.has_value()
                  << " digest=" << digest.has_value() << " alive=" << owner_alive
                  << " match=" << identities_match << " cgroups_differ=" << cgroups_differ << '\n';
        return false;
    }
    state.queued_owner = QueuedOwnerObservation{
        .owner = *owner,
        .cgroup = *owner_cgroup,
        .controller = *controller_identity,
        .scope_id = *owner_scope,
        .invocation_digest = *digest,
        .pios_matches_owner = false,
    };
    return true;
}

auto collect_pios_report(const QueuedOwnerPipes *const pipes, FairLoopState &state) -> void {
    if (pipes == nullptr || !state.queued_owner.has_value() ||
        state.queued_owner->pios_matches_owner) {
        return;
    }
    const auto report = read_queued_report(pipes->pios_report[0]);
    if (report.has_value()) {
        state.queued_owner->pios_matches_owner = pios_report_matches(*report, *state.queued_owner);
    }
}

[[nodiscard]] auto close_queued_scope(const QueuedOwnerPipes &pipes, FairLoopState &state) -> bool {
    if (state.scope_closed || !state.queued_owner.has_value() ||
        !read_control_byte_now(pipes.pird_ready[0], 'R')) {
        return true;
    }
    const bool owner_alive = process_is_alive(state.queued_owner->owner.pid);
    const auto closed = owner_alive
                            ? privilege::close_scope(state.queued_owner->scope_id)
                            : privilege::Result<void>{std::unexpected{privilege::Error::denied}};
    state.scope_closed = closed.has_value() && write_control_byte(pipes.scope_closed[1], 'C');
    std::cerr << "queued_por root_scope_closed=" << state.scope_closed
              << " owner_alive_before_proof=" << owner_alive << '\n';
    return state.scope_closed;
}

[[nodiscard]] auto drift_queued_owner(const QueuedOwnerPipes &pipes,
                                      const decltype(::getpid()) controller,
                                      const FairLoopState &state) -> bool {
    if (!state.queued_owner.has_value() || !read_control_byte_now(pipes.pird_ready[0], 'R')) {
        return true;
    }
    return move_owner_to_drift_cgroup(*state.queued_owner, controller) &&
           write_control_byte(pipes.cgroup_drifted[1], 'D');
}

[[nodiscard]] auto start_borrowed_scope_expiry(const QueuedOwnerPipes &pipes, FairLoopState &state)
    -> bool {
    if (state.borrowed_scope_deadline.has_value() || !state.queued_owner.has_value() ||
        !read_control_byte_now(pipes.pird_ready[0], 'R')) {
        return true;
    }
    state.borrowed_scope_deadline = saved_scope_deadline(state.queued_owner->scope_id);
    return state.borrowed_scope_deadline.has_value() &&
           *state.borrowed_scope_deadline > std::chrono::steady_clock::now();
}

[[nodiscard]] auto finish_borrowed_scope_expiry(const QueuedOwnerPipes &pipes,
                                                const decltype(::getpid()) controller,
                                                FairLoopState &state) -> bool {
    if (!state.borrowed_scope_deadline.has_value() || state.borrowed_scope_expired ||
        std::chrono::steady_clock::now() <
            *state.borrowed_scope_deadline + std::chrono::milliseconds{150}) {
        return true;
    }
    if (!state.queued_owner.has_value()) {
        return false;
    }
    const auto owner = observe_process_identity(state.queued_owner->owner.pid);
    const auto cgroup = cgroup_identity_for_pid(state.queued_owner->owner.pid, true);
    const auto scope = scope_id_for_pid(state.queued_owner->owner.pid);
    const auto controller_identity = observe_process_identity(controller);
    const bool owner_alive = process_is_alive(state.queued_owner->owner.pid);
    state.borrowed_scope_expired =
        owner.has_value() && cgroup.has_value() && scope.has_value() &&
        controller_identity.has_value() && owner_alive &&
        same_process(*owner, state.queued_owner->owner) && *cgroup == state.queued_owner->cgroup &&
        scope->value == state.queued_owner->scope_id.value &&
        same_process(*controller_identity, state.queued_owner->controller) &&
        write_control_byte(pipes.expiry_elapsed[1], 'E');
    std::cerr << "queued_por root_borrowed_scope_expired=" << state.borrowed_scope_expired
              << " owner_alive_before_proof=" << owner_alive << " cgroup_preserved="
              << (cgroup.has_value() && *cgroup == state.queued_owner->cgroup) << '\n';
    return state.borrowed_scope_expired;
}

[[nodiscard]] auto progress_queued_case(const InteractiveCase interactive_case,
                                        const QueuedOwnerPipes *const pipes,
                                        const decltype(::getpid()) controller, FairLoopState &state)
    -> bool {
    if (pipes == nullptr || !state.queued_owner.has_value()) {
        return true;
    }
    if (interactive_case == InteractiveCase::queued_origin_proof_scope_closed) {
        return close_queued_scope(*pipes, state);
    }
    if (interactive_case == InteractiveCase::queued_origin_proof_cgroup_drifted) {
        return drift_queued_owner(*pipes, controller, state);
    }
    if (interactive_case == InteractiveCase::queued_origin_proof_borrowed_scope_expired) {
        return start_borrowed_scope_expiry(*pipes, state) &&
               finish_borrowed_scope_expiry(*pipes, controller, state);
    }
    if (interactive_case == InteractiveCase::queued_origin_proof) {
        collect_pios_report(pipes, state);
        return true;
    }
    return true;
}

[[nodiscard]] auto serve_until_child_exit(privilege::BrokerStatusServer &server,
                                          const decltype(::getpid()) child,
                                          const InteractiveCase interactive_case,
                                          const QueuedOwnerPipes *const queued_owner_pipes)
    -> std::optional<FairChildResult> {
    const auto deadline =
        std::chrono::steady_clock::now() +
        (interactive_case == InteractiveCase::queued_origin_proof_borrowed_scope_expired
             ? std::chrono::seconds{15}
             : std::chrono::seconds{10});
    FairLoopState state;
    while (std::chrono::steady_clock::now() < deadline) {
        siginfo_t information{};
        const int waited =
            ::waitid(P_PID, static_cast<id_t>(child), &information, WEXITED | WNOHANG);
        if (waited != 0) {
            std::cerr << "queued_por waitid errno=" << errno << '\n';
            return std::nullopt;
        }
        if (information.si_pid != 0) {
            collect_pios_report(queued_owner_pipes, state);
            return FairChildResult{
                .served = state.served,
                .information = information,
                .queued_owner = state.queued_owner,
            };
        }
        if (interactive_case == InteractiveCase::released_tree &&
            !progress_tree_sibling(state.tree_sibling)) {
            return std::nullopt;
        }
        if (!capture_queued_owner(queued_owner_pipes, child, state)) {
            return std::nullopt;
        }
        if (!progress_queued_case(interactive_case, queued_owner_pipes, child, state)) {
            return std::nullopt;
        }
        const auto step = server.serve_fair_once(std::chrono::milliseconds{50});
        if (!step.has_value() && step.error() != privilege::Error::unavailable) {
            std::cerr << "queued_por serve error=" << static_cast<int>(step.error()) << '\n';
            return std::nullopt;
        }
        state.served = state.served || step.has_value();
    }
    return std::nullopt;
}

[[nodiscard]] auto
run_fair_interactive_client(privilege::BrokerStatusServer &server, const gid_t wheel_group,
                            const privilege::Route &route, const InteractiveCase interactive_case)
    -> std::optional<FairChildResult> {
    const bool fills_fair_slots = interactive_case == InteractiveCase::released_after_silent_slots;
    const auto pipes = fills_fair_slots ? open_silent_slot_pipes()
                                        : std::optional<SilentSlotPipes>{SilentSlotPipes{}};
    if (!pipes.has_value()) {
        std::cerr << "queued_por silent_pipe_open_failed errno=" << errno << '\n';
        return std::nullopt;
    }
    const bool is_queued_por =
        interactive_case == InteractiveCase::queued_origin_proof ||
        interactive_case == InteractiveCase::queued_origin_proof_cancelled ||
        interactive_case == InteractiveCase::queued_origin_proof_scope_closed ||
        interactive_case == InteractiveCase::queued_origin_proof_cgroup_drifted ||
        interactive_case == InteractiveCase::queued_origin_proof_borrowed_scope_expired;
    const auto queued_owner_pipes = is_queued_por
                                        ? open_queued_owner_pipes()
                                        : std::optional<QueuedOwnerPipes>{QueuedOwnerPipes{}};
    if (!queued_owner_pipes.has_value()) {
        std::cerr << "queued_por owner_pipe_open_failed errno=" << errno << '\n';
        if (fills_fair_slots) {
            close_silent_slot_pipes(*pipes);
        }
        return std::nullopt;
    }
    const SilentSlotPipes *const control = fills_fair_slots ? &*pipes : nullptr;
    const QueuedOwnerPipes *const queued_control = is_queued_por ? &*queued_owner_pipes : nullptr;
    const auto child =
        spawn_interactive_client(wheel_group, route, interactive_case, control, queued_control);
    if (child < 0) {
        std::cerr << "queued_por client_fork_failed errno=" << errno << '\n';
        if (fills_fair_slots) {
            close_silent_slot_pipes(*pipes);
        }
        if (queued_control != nullptr) {
            close_queued_owner_pipes(*queued_owner_pipes);
        }
        return std::nullopt;
    }
    if (queued_control != nullptr) {
        (void)::close(queued_owner_pipes->ready_report[1]);
        (void)::close(queued_owner_pipes->parent_release[0]);
        (void)::close(queued_owner_pipes->pios_report[1]);
        (void)::close(queued_owner_pipes->pird_ready[1]);
        (void)::close(queued_owner_pipes->scope_closed[0]);
        (void)::close(queued_owner_pipes->cgroup_drifted[0]);
        (void)::close(queued_owner_pipes->expiry_elapsed[0]);
    }
    if (fills_fair_slots && !release_queued_critical_request(server, *pipes)) {
        std::cerr << "queued_por silent_release_failed\n";
        terminate_child(child);
        return std::nullopt;
    }
    const auto result = serve_until_child_exit(server, child, interactive_case, queued_control);
    if (!result.has_value()) {
        std::cerr << "queued_por child_service_failed\n";
        terminate_child(child);
    }
    if (queued_control != nullptr) {
        (void)::close(queued_owner_pipes->ready_report[0]);
        (void)::close(queued_owner_pipes->parent_release[1]);
        (void)::close(queued_owner_pipes->pios_report[0]);
        (void)::close(queued_owner_pipes->pird_ready[0]);
        (void)::close(queued_owner_pipes->scope_closed[1]);
        (void)::close(queued_owner_pipes->cgroup_drifted[1]);
        (void)::close(queued_owner_pipes->expiry_elapsed[1]);
    }
    return result;
}

[[nodiscard]] auto real_fair_interactive_exchange(const InteractiveCase interactive_case) -> bool {
    const auto authority = privilege::load_active_instance();
    const auto public_key = read_public_key();
    if (!authority.has_value() || !public_key.has_value()) {
        return false;
    }
    const auto route = route_for(*authority, *public_key, interactive_case);
    const auto policy =
        route.has_value()
            ? broker_policy(*authority, *route, *public_key)
            : privilege::Result<privilege::RootPolicy>{std::unexpected{privilege::Error::denied}};
    const group *const wheel = ::getgrnam("wheel");
    if (!route.has_value() || !policy.has_value() || wheel == nullptr ||
        !write_policy(*authority, *route, *public_key)) {
        return false;
    }
    privilege::RequestId signer_request{};
    privilege::Nonce signer_nonce{};
    const bool signer_ids_ready =
        ::getrandom(signer_request.value.data(), signer_request.value.size(), 0) ==
            static_cast<ssize_t>(signer_request.value.size()) &&
        ::getrandom(signer_nonce.value.data(), signer_nonce.value.size(), 0) ==
            static_cast<ssize_t>(signer_nonce.value.size());
    const privilege::OriginAttestation signer_attestation{
        .route_id = route->id,
        .request_id = signer_request,
        .target_nonce = signer_nonce,
        .requester_caller = {.uid = 1000U, .pid = 1, .start_identity = 1U},
        .invocation_digest = {.value = privilege::Bytes(32U, std::byte{0x31})},
        .requester_broker = enrolled_broker(),
        .signature = {},
    };
    const auto signer_preflight =
        signer_ids_ready
            ? privilege::sign_origin_attestation(*policy,
                                                 {
                                                     .attestation = signer_attestation,
                                                     .private_key = broker_private_key_path,
                                                 })
            : privilege::Result<privilege::OriginAttestation>{
                  std::unexpected{privilege::Error::unavailable}};
    std::cerr << "queued_por signer_preflight=" << signer_preflight.has_value()
              << " signature_bytes="
              << (signer_preflight.has_value() ? signer_preflight->signature.size() : 0U) << '\n';
    if (!signer_preflight.has_value() || signer_preflight->signature.empty()) {
        return false;
    }
    std::error_code cleanup_error;
    std::filesystem::remove_all(queued_submissions_path, cleanup_error);
    if (cleanup_error ||
        !std::filesystem::create_directory(queued_submissions_path, cleanup_error) ||
        cleanup_error || ::chmod(queued_submissions_path, 0700U) != 0) {
        return false;
    }
    std::ofstream no_backup{std::filesystem::path{queued_submissions_path} / ".nobackup"};
    no_backup.close();
    if (!no_backup.good() ||
        ::chmod((std::filesystem::path{queued_submissions_path} / ".nobackup").c_str(), 0600U) !=
            0) {
        return false;
    }
    (void)::unlink(wrong_operation_canary);
    (void)::unlink(replayed_ack_canary);
    (void)::unlink(disconnect_canary);
    remove_tree_canaries();
    (void)::unlink(socket_path);
    auto server = privilege::BrokerStatusServer::create_with_routes(
        {.path = socket_path, .owner = 0U, .group = wheel->gr_gid, .mode = 0660U}, *policy,
        *authority,
        {
            .policy = policy_path,
            .outcomes = outcomes_path,
            .administrator_enrollment = administrator_enrollment_path,
            .requester_submissions = queued_submissions_path,
            .requester_signing_key = broker_private_key_path,
        });
    if (!server.has_value()) {
        std::cerr << "queued_por server_create error=" << static_cast<int>(server.error()) << '\n';
        return false;
    }
    const auto child =
        run_fair_interactive_client(**server, wheel->gr_gid, *route, interactive_case);
    if (!child.has_value()) {
        std::cerr << "queued_por child_exchange unavailable\n";
        return false;
    }
    const bool exited_success =
        child->information.si_code == CLD_EXITED && child->information.si_status == EXIT_SUCCESS;
    const bool queued_submission_is_original =
        interactive_case != InteractiveCase::queued_origin_proof ||
        (child->queued_owner.has_value() &&
         durable_queued_submission_is_original(*child->queued_owner));
    const bool cancelled_submission_is_absent =
        (interactive_case != InteractiveCase::queued_origin_proof_cancelled &&
         interactive_case != InteractiveCase::queued_origin_proof_scope_closed &&
         interactive_case != InteractiveCase::queued_origin_proof_cgroup_drifted &&
         interactive_case != InteractiveCase::queued_origin_proof_borrowed_scope_expired) ||
        (child->queued_owner.has_value() && durable_queued_submission_is_absent());
    std::cerr << "interactive_scope_server exchange served=" << child->served
              << " exited=" << exited_success << " status=" << child->information.si_status << '\n';
    (*server).reset();
    (void)::unlink(socket_path);
    std::filesystem::remove_all(queued_submissions_path, cleanup_error);
    const bool wrong_operation_absent =
        interactive_case == InteractiveCase::released_exit ||
        interactive_case == InteractiveCase::released_replayed_ack ||
        ::access(wrong_operation_canary, F_OK) != 0;
    const bool replay_canary_exactly_once =
        interactive_case != InteractiveCase::released_replayed_ack ||
        replay_canary_was_written_once();
    (void)::unlink(wrong_operation_canary);
    (void)::unlink(replayed_ack_canary);
    (void)::unlink(disconnect_canary);
    remove_tree_canaries();
    return child->served && exited_success && queued_submission_is_original &&
           cancelled_submission_is_absent && wrong_operation_absent && replay_canary_exactly_once;
}

} // namespace

auto main(const int argc, char *const *const argv) -> int {
    if (argc == 2 && std::string_view{argv[1]} == "post-release-probe") {
        return write_disconnect_canary() ? EXIT_SUCCESS : EXIT_FAILURE;
    }
    if (argc == 2 && std::string_view{argv[1]} == "tree-probe") {
        return tree_probe() ? EXIT_SUCCESS : EXIT_FAILURE;
    }
    if ((argc == 3 || (argc == 4 && std::string_view{argv[3]} == "expiry")) &&
        std::string_view{argv[1]} == "queued-owner-probe") {
        const bool observe_borrowed_scope_expiry =
            argc == 4 && std::string_view{argv[3]} == "expiry";
        return queued_owner_probe(argv[2], observe_borrowed_scope_expiry) ? EXIT_SUCCESS
                                                                          : EXIT_FAILURE;
    }
    if (argc != 2 || std::string_view{argv[1]} != "run" || !require_disposable_guest()) {
        std::cerr << "interactive scope fixture refuses outside the disposable "
                     "root guest\n";
        return EXIT_FAILURE;
    }
    if (!activate_marker_channel()) {
        std::cerr << "interactive scope fixture refuses an invalid marker channel\n";
        return EXIT_FAILURE;
    }
    if (!independent_kernel_scope_proof()) {
        return EXIT_FAILURE;
    }
    // The Phase 1 factory has no test bypass: this is deliberately a real
    // active-authority preflight, so this fixture cannot turn missing guest
    // authority material into a false pass.
    if (!active_authority_preflight()) {
        return guest_unavailable;
    }
    if (!real_factory_preflight()) {
        return guest_unavailable;
    }
    const bool exchange = real_fair_interactive_exchange(InteractiveCase::released_exit);
    const bool wrong_operation =
        real_fair_interactive_exchange(InteractiveCase::held_wrong_operation);
    const bool mismatched_ack =
        real_fair_interactive_exchange(InteractiveCase::held_mismatched_ack);
    const bool expiry = real_fair_interactive_exchange(InteractiveCase::held_expiry);
    const bool replayed_ack =
        real_fair_interactive_exchange(InteractiveCase::released_replayed_ack);
    const bool disconnect = real_fair_interactive_exchange(InteractiveCase::released_disconnect);
    const bool tree = real_fair_interactive_exchange(InteractiveCase::released_tree);
    const bool silent_slots =
        real_fair_interactive_exchange(InteractiveCase::released_after_silent_slots);
    const bool queued_origin_proof =
        real_fair_interactive_exchange(InteractiveCase::queued_origin_proof);
    const bool queued_origin_proof_cancelled =
        real_fair_interactive_exchange(InteractiveCase::queued_origin_proof_cancelled);
    const bool queued_origin_proof_scope_closed =
        real_fair_interactive_exchange(InteractiveCase::queued_origin_proof_scope_closed);
    const bool queued_origin_proof_cgroup_drifted =
        real_fair_interactive_exchange(InteractiveCase::queued_origin_proof_cgroup_drifted);
    const bool queued_origin_proof_borrowed_scope_expired =
        real_fair_interactive_exchange(InteractiveCase::queued_origin_proof_borrowed_scope_expired);
    std::cerr << "interactive_scope_stage fair_pils_pila_pilr_exit42=" << exchange
              << " held_wrong_operation=" << wrong_operation
              << " held_mismatched_ack=" << mismatched_ack << " held_expiry=" << expiry
              << " replayed_ack=" << replayed_ack << " released_disconnect=" << disconnect
              << " tree=" << tree << " silent_slots=" << silent_slots
              << " queued_por=" << queued_origin_proof
              << " queued_por_cancelled=" << queued_origin_proof_cancelled
              << " queued_por_scope_closed=" << queued_origin_proof_scope_closed
              << " queued_por_cgroup_drifted=" << queued_origin_proof_cgroup_drifted
              << " queued_por_borrowed_scope_expired=" << queued_origin_proof_borrowed_scope_expired
              << '\n';
    const bool markers_written =
        write_marker("OMARCHY_PRIVILEGE_LAB "
                     "interactive_held_wrong_operation_refused passed\n") &&
        write_marker("OMARCHY_PRIVILEGE_LAB "
                     "interactive_held_mismatched_ack_refused passed\n") &&
        write_marker("OMARCHY_PRIVILEGE_LAB interactive_held_expiry_refused passed\n") &&
        write_marker("OMARCHY_PRIVILEGE_LAB interactive_replayed_ack_refused passed\n") &&
        write_marker("OMARCHY_PRIVILEGE_LAB "
                     "interactive_released_disconnect_closes_scope passed\n") &&
        write_marker("OMARCHY_PRIVILEGE_LAB "
                     "interactive_s2_tree_reparent_refuses_after_closure passed\n") &&
        write_marker("OMARCHY_PRIVILEGE_LAB "
                     "interactive_silent_slots_expire_before_critical_response "
                     "passed\n") &&
        write_marker("OMARCHY_PRIVILEGE_LAB queued_por_original_owner_submission "
                     "passed\n") &&
        write_marker("OMARCHY_PRIVILEGE_LAB queued_por_cancelled_owner_refused passed\n") &&
        write_marker("OMARCHY_PRIVILEGE_LAB queued_por_scope_closed_owner_refused passed\n") &&
        write_marker("OMARCHY_PRIVILEGE_LAB queued_por_cgroup_drifted_owner_refused passed\n") &&
        write_marker("OMARCHY_PRIVILEGE_LAB "
                     "queued_por_borrowed_scope_expired_owner_refused passed\n") &&
        write_marker("OMARCHY_PRIVILEGE_LAB interactive_kernel_peer passed\n") &&
        write_marker("OMARCHY_PRIVILEGE_LAB interactive_factory passed\n") &&
        write_marker("OMARCHY_PRIVILEGE_LAB "
                     "interactive_fair_pils_pila_pilr_exit42 passed\n");
    if (!exchange || !wrong_operation || !mismatched_ack || !expiry || !replayed_ack ||
        !disconnect || !tree || !silent_slots || !queued_origin_proof ||
        !queued_origin_proof_cancelled || !queued_origin_proof_scope_closed || !markers_written ||
        !queued_origin_proof_cgroup_drifted || !queued_origin_proof_borrowed_scope_expired ||
        !rewind_marker_channel()) {
        return guest_unavailable;
    }
    return EXIT_SUCCESS;
}
