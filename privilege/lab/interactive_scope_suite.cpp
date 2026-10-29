// Disposable-guest interactive-scope acceptance preflight. This fixture never stages a
// production signer or authorization provider.
#include "authority_instance.hpp"
#include "broker_server.hpp"
#include "broker_wire.hpp"
#include "interactive_launch_wire.hpp"
#include "launcher.hpp"
#include "scope.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstddef>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <grp.h>
#include <iostream>
#include <optional>
#include <poll.h>
#include <span>
#include <string>
#include <string_view>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

namespace privilege = omarchy::privilege;

namespace {

constexpr char guest_marker_path[]{"/etc/omarchy-privilege-lab-guest"};
constexpr char scope_suite_path[]{"/usr/local/libexec/privilege_scope_suite"};
constexpr char public_key_path[]{"/var/lib/omarchy-privilege-lab/crypto/public-key.blob"};
constexpr char policy_path[]{"/run/omarchy-privilege-lab/interactive-policy.json"};
constexpr char outcomes_path[]{"/run/omarchy-privilege-lab/interactive-outcomes"};
constexpr char socket_path[]{"/run/omarchy-privilege-broker/broker.sock"};
constexpr char administrator_enrollment_path[]{
    "/etc/omarchy-privilege/administrator-enrollment-v1"};
constexpr std::string_view guest_marker{"omarchy-privilege-lab-v1"};
constexpr int guest_unavailable{69};
constexpr int marker_descriptor{3};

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
    return ::fcntl(marker_descriptor, F_SETFD,
                   flags | static_cast<int>(static_cast<unsigned int>(FD_CLOEXEC))) == 0;
}

[[nodiscard]] auto write_marker(const std::string_view marker) -> bool {
    return ::write(marker_descriptor, marker.data(), marker.size()) ==
           static_cast<ssize_t>(marker.size());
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
        const unsigned char number = std::to_integer<unsigned char>(character);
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
    privilege::MachineIdentity result;
    constexpr std::array<unsigned char, 19> header{
        0U, 0U, 0U, 11U, 's', 's', 'h', '-', 'e', 'd', '2', '5', '5', '1', '9', 0U, 0U, 0U, 32U,
    };
    result.pinned_key.reserve(header.size() + 32U);
    for (const unsigned char value : header) {
        result.pinned_key.push_back(static_cast<std::byte>(value));
    }
    for (unsigned char value{}; value < 32U; ++value) {
        result.pinned_key.push_back(static_cast<std::byte>(value + 1U));
    }
    return result;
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

[[nodiscard]] auto route_for(const privilege::AuthorityInstance &instance,
                             const privilege::ByteView public_key)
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
        .remaining_lifetime = std::chrono::minutes{2},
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
        .displayed_keys = {{.label = bytes("0406"),
                            .fingerprint = route.selected_key,
                            .public_key = privilege::Bytes{public_key.begin(), public_key.end()}},
                           {.label = bytes("0407"),
                            .fingerprint = *alternate_fingerprint,
                            .public_key = alternate}},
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
        << R"json("],"caller_uids":[1000],"administrator_uids":[0,1000],"route_seconds":120}]})json"
        << '\n';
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

[[nodiscard]] auto wait_for_exit(const pid_t child) -> bool {
    int status{};
    while (::waitpid(child, &status, 0) < 0) {
        if (errno != EINTR) {
            return false;
        }
    }
    return WIFEXITED(status) && WEXITSTATUS(status) == EXIT_SUCCESS;
}

[[nodiscard]] auto run_existing_cgroup_proof() -> bool {
    const pid_t child = ::fork();
    if (child < 0) {
        return false;
    }
    if (child == 0) {
        std::array<char, 64> marker_path{"/run/omarchy-privilege-lab/scope-marker.XXXXXX"};
        const int marker = ::mkstemp(marker_path.data());
        if (marker < 0 || ::fchmod(marker, 0600) != 0 || ::unlink(marker_path.data()) != 0 ||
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
    const int master = ::posix_openpt(O_RDWR | O_NOCTTY | O_CLOEXEC);
    if (master < 0 || ::grantpt(master) != 0 || ::unlockpt(master) != 0) {
        if (master >= 0) {
            (void)::close(master);
        }
        return false;
    }
    const char *const slave_name = ::ptsname(master);
    if (slave_name == nullptr) {
        (void)::close(master);
        return false;
    }
    const int slave = ::open(slave_name, O_RDWR | O_NOCTTY | O_CLOEXEC);
    struct stat master_stat{};
    struct stat stdin_stat{};
    const bool fresh =
        slave >= 0 && ::fstat(master, &master_stat) == 0 &&
        ::fstat(STDIN_FILENO, &stdin_stat) == 0 &&
        (master_stat.st_dev != stdin_stat.st_dev || master_stat.st_ino != stdin_stat.st_ino);
    if (slave >= 0) {
        (void)::close(slave);
    }
    (void)::close(master);
    return fresh;
}

[[nodiscard]] auto pipes_are_distinct_and_stdin_is_eof() -> bool {
    std::array<int, 2> stdin_pipe{-1, -1};
    std::array<int, 2> stdout_pipe{-1, -1};
    std::array<int, 2> stderr_pipe{-1, -1};
    if (::pipe2(stdin_pipe.data(), O_CLOEXEC) != 0 || ::pipe2(stdout_pipe.data(), O_CLOEXEC) != 0 ||
        ::pipe2(stderr_pipe.data(), O_CLOEXEC) != 0) {
        for (const int descriptor : {stdin_pipe[0], stdin_pipe[1], stdout_pipe[0], stdout_pipe[1],
                                     stderr_pipe[0], stderr_pipe[1]}) {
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
    for (const int descriptor :
         {stdin_pipe[0], stdout_pipe[0], stdout_pipe[1], stderr_pipe[0], stderr_pipe[1]}) {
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
    const pid_t child = ::fork();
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
        {.policy = policy_path,
         .outcomes = outcomes_path,
         .administrator_enrollment = administrator_enrollment_path});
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
    // INVARIANT: sockaddr_un begins with sa_family_t and has full socket-address storage.
    const auto *const socket_address = reinterpret_cast<const sockaddr *>(&address);
    if (::connect(client, socket_address, sizeof(address)) != 0) {
        (void)::close(client);
        return -1;
    }
    return client;
}

[[nodiscard]] auto send_frame(const int socket, const privilege::ByteView frame) -> bool {
    return ::send(socket, frame.data(), frame.size(), MSG_NOSIGNAL) ==
           static_cast<ssize_t>(frame.size());
}

[[nodiscard]] auto send_frame_with_descriptor(const int socket, const privilege::ByteView frame,
                                              const int descriptor) -> bool {
    // INVARIANT: sendmsg treats iov_base as read-only for this outbound frame.
    iovec vector{.iov_base = const_cast<std::byte *>(frame.data()), .iov_len = frame.size()};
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
    if (count <= 0 || (message.msg_flags & (MSG_CTRUNC | MSG_TRUNC)) != 0) {
        return std::nullopt;
    }
    int descriptor{-1};
    for (cmsghdr *header = CMSG_FIRSTHDR(&message); header != nullptr;
         header = CMSG_NXTHDR(&message, header)) {
        if (header->cmsg_level != SOL_SOCKET || header->cmsg_type != SCM_RIGHTS ||
            header->cmsg_len != CMSG_LEN(sizeof(descriptor)) || descriptor >= 0) {
            return std::nullopt;
        }
        // INVARIANT: the checked SCM_RIGHTS control record has exactly one int payload slot.
        std::memcpy(&descriptor, CMSG_DATA(header), sizeof(descriptor));
    }
    return ClientFrame{.bytes = privilege::Bytes{input.begin(), input.begin() + count},
                       .descriptor = descriptor};
}

[[nodiscard]] auto client_opens_route(const privilege::Route &route) -> bool {
    const int client = connect_client();
    const privilege::Request request{
        .operation = privilege::BrokerOperation::open,
        .payload = privilege::OpenRequest{.route_id = route.id,
                                          .requested_lifetime = std::chrono::seconds{30},
                                          .selected_key = route.selected_key},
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
    if (!decoded.has_value()) {
        std::cerr << "interactive_scope_client open_failed client=" << client
                  << " encoded=" << encoded.has_value() << " sent=" << sent
                  << " reply=" << reply.has_value() << '\n';
    }
    return decoded.has_value();
}

[[nodiscard]] auto client_runs_interactive(const privilege::Route &route) -> bool {
    if (!client_opens_route(route)) {
        return false;
    }
    const int pty_master = ::posix_openpt(O_RDWR | O_NOCTTY | O_CLOEXEC);
    if (pty_master < 0 || ::grantpt(pty_master) != 0 || ::unlockpt(pty_master) != 0) {
        if (pty_master >= 0) {
            (void)::close(pty_master);
        }
        return false;
    }
    const char *const slave_name = ::ptsname(pty_master);
    const int pty_slave =
        slave_name == nullptr ? -1 : ::open(slave_name, O_RDWR | O_NOCTTY | O_CLOEXEC);
    if (pty_slave < 0) {
        (void)::close(pty_master);
        return false;
    }
    const int client = connect_client();
    const privilege::InteractiveLaunchRequest request{
        .topology = privilege::InteractiveStdioTopology::pty,
        .argv = {bytes("/bin/sh"), bytes("-c"), bytes("exit 42")},
        .working_directory = "/",
        .environment = {"PATH=/home/ntw/.local/bin:/usr/bin:/bin"},
    };
    const auto encoded = privilege::encode_interactive_launch_request(route.id, request);
    const int master_client = connect_client();
    const bool master_sent = master_client >= 0 && encoded.has_value() &&
                             send_frame_with_descriptor(master_client, *encoded, pty_master);
    const auto master_frame =
        master_sent ? receive_frame(master_client) : std::optional<ClientFrame>{};
    const auto master_reply = master_frame.has_value()
                                  ? privilege::decode_interactive_launch_reply(
                                        master_frame->bytes, {.received_file_descriptors = 0U})
                                  : privilege::Result<privilege::InteractiveLaunchReply>{
                                        std::unexpected{privilege::Error::unavailable}};
    const auto *const master_error =
        master_reply.has_value() ? std::get_if<privilege::InteractiveWireRefusal>(&*master_reply)
                                 : nullptr;
    const bool master_refused =
        master_error != nullptr && master_error->error == privilege::Error::denied;
    if (master_client >= 0) {
        (void)::close(master_client);
    }
    if (!master_refused) {
        (void)::close(pty_slave);
        (void)::close(pty_master);
        return false;
    }
    if (!write_marker("OMARCHY_PRIVILEGE_LAB interactive_master_pty_refused passed\n")) {
        (void)::close(pty_slave);
        (void)::close(pty_master);
        return false;
    }
    const bool sent = client >= 0 && encoded.has_value() &&
                      send_frame_with_descriptor(client, *encoded, pty_slave);
    const auto prepared_frame = sent ? receive_frame(client) : std::optional<ClientFrame>{};
    (void)::close(pty_slave);
    const auto prepared_reply =
        prepared_frame.has_value()
            ? privilege::decode_interactive_launch_reply(
                  prepared_frame->bytes,
                  {.received_file_descriptors = prepared_frame->descriptor >= 0 ? 1U : 0U})
            : privilege::Result<privilege::InteractiveLaunchReply>{
                  std::unexpected{privilege::Error::unavailable}};
    const auto *const prepared =
        prepared_reply.has_value()
            ? std::get_if<privilege::InteractiveLaunchPrepared>(&*prepared_reply)
            : nullptr;
    if (client < 0 || prepared == nullptr || prepared_frame->descriptor < 0) {
        const auto *const refusal =
            prepared_reply.has_value()
                ? std::get_if<privilege::InteractiveWireRefusal>(&*prepared_reply)
                : nullptr;
        std::cerr << "interactive_scope_client launch_failed sent=" << sent
                  << " frame=" << prepared_frame.has_value()
                  << " reply=" << prepared_reply.has_value() << " descriptor="
                  << (prepared_frame.has_value() ? prepared_frame->descriptor : -1)
                  << " error=" << (refusal == nullptr ? -1 : static_cast<int>(refusal->error))
                  << '\n';
        if (prepared_frame.has_value() && prepared_frame->descriptor >= 0) {
            (void)::close(prepared_frame->descriptor);
        }
        if (client >= 0) {
            (void)::close(client);
        }
        (void)::close(pty_master);
        return false;
    }
    const privilege::InteractiveLaunchAcknowledgement acknowledgement{
        .scope_id = prepared->scope_id,
        .route_id = prepared->route_id,
        .acknowledgement_nonce = prepared->acknowledgement_nonce,
        .launcher = prepared->launcher,
    };
    const auto encoded_ack = privilege::encode_interactive_launch_acknowledgement(acknowledgement);
    const bool acknowledged = encoded_ack.has_value() && send_frame(client, *encoded_ack);
    const auto released_frame = acknowledged ? receive_frame(client) : std::optional<ClientFrame>{};
    const auto released = released_frame.has_value()
                              ? privilege::decode_interactive_release_reply(
                                    released_frame->bytes, {.received_file_descriptors = 0U})
                              : privilege::Result<privilege::InteractiveReleaseReply>{
                                    std::unexpected{privilege::Error::unavailable}};
    const bool release_confirmed =
        released.has_value() &&
        std::holds_alternative<privilege::InteractiveReleaseConfirmed>(*released);
    const auto *const release_refusal =
        released.has_value() ? std::get_if<privilege::InteractiveWireRefusal>(&*released) : nullptr;
    const privilege::InteractiveExitQuery query{.route_id = prepared->route_id,
                                                .scope_id = prepared->scope_id};
    const auto encoded_query = privilege::encode_interactive_exit_query(query);
    const bool queried =
        release_confirmed && encoded_query.has_value() && send_frame(client, *encoded_query);
    const auto exit_frame = queried ? receive_frame(client) : std::optional<ClientFrame>{};
    const auto exit_reply = exit_frame.has_value()
                                ? privilege::decode_interactive_exit_reply(
                                      exit_frame->bytes, {.received_file_descriptors = 0U})
                                : privilege::Result<privilege::InteractiveExitReply>{
                                      std::unexpected{privilege::Error::unavailable}};
    const auto *const exit_record =
        exit_reply.has_value() ? std::get_if<privilege::InteractiveExitRecord>(&*exit_reply)
                               : nullptr;
    const auto *const exit_code =
        exit_record == nullptr ? nullptr
                               : std::get_if<privilege::InteractiveExitExited>(&exit_record->state);
    (void)::close(prepared_frame->descriptor);
    (void)::close(client);
    (void)::close(pty_master);
    const bool completed = exit_code != nullptr && exit_code->exit_code == 42U;
    if (!completed) {
        std::cerr << "interactive_scope_client completion_failed acknowledged=" << acknowledged
                  << " decoded_release=" << released.has_value()
                  << " release_confirmed=" << release_confirmed << " release_error="
                  << (release_refusal == nullptr ? -1 : static_cast<int>(release_refusal->error))
                  << " queried=" << queried << " exit_reply=" << exit_reply.has_value() << '\n';
    }
    return completed;
}

[[nodiscard]] auto real_fair_interactive_exchange() -> bool {
    const auto authority = privilege::load_active_instance();
    const auto public_key = read_public_key();
    if (!authority.has_value() || !public_key.has_value()) {
        return false;
    }
    const auto route = route_for(*authority, *public_key);
    const auto policy =
        route.has_value()
            ? broker_policy(*authority, *route, *public_key)
            : privilege::Result<privilege::RootPolicy>{std::unexpected{privilege::Error::denied}};
    const group *const wheel = ::getgrnam("wheel");
    if (!route.has_value() || !policy.has_value() || wheel == nullptr ||
        !write_policy(*authority, *route, *public_key)) {
        return false;
    }
    (void)::unlink(socket_path);
    auto server = privilege::BrokerStatusServer::create_with_routes(
        {.path = socket_path, .owner = 0U, .group = wheel->gr_gid, .mode = 0660U}, *policy,
        *authority,
        {.policy = policy_path,
         .outcomes = outcomes_path,
         .administrator_enrollment = administrator_enrollment_path});
    if (!server.has_value()) {
        return false;
    }
    const pid_t child = ::fork();
    if (child == 0) {
        if (::setgid(wheel->gr_gid) != 0 || ::setuid(1000U) != 0) {
            _exit(125);
        }
        _exit(client_runs_interactive(*route) ? EXIT_SUCCESS : EXIT_FAILURE);
    }
    if (child < 0) {
        return false;
    }
    bool served{};
    int status{};
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{10};
    while (std::chrono::steady_clock::now() < deadline && ::waitpid(child, &status, WNOHANG) == 0) {
        const auto step = (*server)->serve_fair_once(std::chrono::milliseconds{50});
        if (!step.has_value()) {
            break;
        }
        served = true;
    }
    if (::waitpid(child, &status, WNOHANG) == 0) {
        (void)::kill(child, SIGKILL);
        (void)::waitpid(child, &status, 0);
        return false;
    }
    if (!served || !WIFEXITED(status) || WEXITSTATUS(status) != EXIT_SUCCESS) {
        std::cerr << "interactive_scope_server exchange_failed served=" << served
                  << " exited=" << WIFEXITED(status)
                  << " status=" << (WIFEXITED(status) ? WEXITSTATUS(status) : -1) << '\n';
    }
    (*server).reset();
    (void)::unlink(socket_path);
    return served && WIFEXITED(status) && WEXITSTATUS(status) == EXIT_SUCCESS;
}

} // namespace

auto main(const int argc, char *const *const argv) -> int {
    if (argc != 2 || std::string_view{argv[1]} != "run" || !require_disposable_guest()) {
        std::cerr << "interactive scope fixture refuses outside the disposable root guest\n";
        return EXIT_FAILURE;
    }
    if (!activate_marker_channel()) {
        std::cerr << "interactive scope fixture refuses an invalid marker channel\n";
        return EXIT_FAILURE;
    }
    if (!independent_kernel_scope_proof()) {
        return EXIT_FAILURE;
    }
    // The Phase 1 factory has no test bypass: this is deliberately a real active-authority
    // preflight, so this fixture cannot turn missing guest authority material into a false pass.
    if (!active_authority_preflight()) {
        return guest_unavailable;
    }
    if (!real_factory_preflight()) {
        return guest_unavailable;
    }
    const bool exchange = real_fair_interactive_exchange();
    std::cerr << "interactive_scope_stage fair_pils_pila_pilr_exit42=" << exchange << '\n';
    if (!exchange || !write_marker("OMARCHY_PRIVILEGE_LAB interactive_kernel_peer passed\n") ||
        !write_marker("OMARCHY_PRIVILEGE_LAB interactive_factory passed\n") ||
        !write_marker("OMARCHY_PRIVILEGE_LAB interactive_fair_pils_pila_pilr_exit42 passed\n")) {
        return guest_unavailable;
    }
    return EXIT_SUCCESS;
}
