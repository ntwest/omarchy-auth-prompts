#include "broker.hpp"
#include "broker_server.hpp"
#include "broker_wire.hpp"
#include "scope.hpp"
#include "status_wire.hpp"
#include "types.hpp"

#include <array>
#include <asm-generic/socket.h>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <iostream>
#include <limits>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <system_error>
#include <thread>
#include <type_traits>
#include <unistd.h>
#include <utility>
#include <variant>

namespace privilege = omarchy::privilege;

namespace {

using PrepareInternal = privilege::Result<privilege::OwnedJob> (privilege::BrokerStatusServer::*)(
    privilege::KernelPeer &, const privilege::PrepareRequest &);
static_assert(
    std::is_same_v<decltype(&privilege::BrokerStatusServer::prepare_internal), PrepareInternal>);
using CloseInternal = privilege::Result<privilege::Response> (privilege::BrokerStatusServer::*)(
    privilege::KernelPeer &, const privilege::CloseRequest &);
static_assert(
    std::is_same_v<decltype(&privilege::BrokerStatusServer::close_internal), CloseInternal>);

class Descriptor final {
  public:
    explicit Descriptor(const int descriptor = -1) noexcept : descriptor_{descriptor} {}
    Descriptor(const Descriptor &) = delete;
    auto operator=(const Descriptor &) -> Descriptor & = delete;
    Descriptor(Descriptor &&other) noexcept : descriptor_{std::exchange(other.descriptor_, -1)} {}
    auto operator=(Descriptor &&other) noexcept -> Descriptor & {
        if (this != &other) {
            reset();
            descriptor_ = std::exchange(other.descriptor_, -1);
        }
        return *this;
    }
    ~Descriptor() { reset(); }

    [[nodiscard]] auto get() const noexcept -> int { return descriptor_; }
    auto reset() noexcept -> void {
        if (descriptor_ >= 0) {
            (void)::close(descriptor_);
        }
        descriptor_ = -1;
    }

  private:
    int descriptor_;
};

class TemporaryDirectory final {
  public:
    TemporaryDirectory() {
        const auto base = std::filesystem::temp_directory_path();
        const std::string prefix = "omarchy-broker-test." + std::to_string(::getpid()) + ".";
        for (unsigned int attempt{}; attempt != 64U; ++attempt) {
            std::error_code error;
            const auto candidate = base / (prefix + std::to_string(attempt));
            if (std::filesystem::create_directory(candidate, error)) {
                std::filesystem::permissions(candidate, std::filesystem::perms::owner_all,
                                             std::filesystem::perm_options::replace, error);
                if (!error) {
                    path_ = candidate;
                }
                return;
            }
        }
    }
    TemporaryDirectory(const TemporaryDirectory &) = delete;
    auto operator=(const TemporaryDirectory &) -> TemporaryDirectory & = delete;
    ~TemporaryDirectory() {
        if (!path_.empty()) {
            std::error_code error;
            std::filesystem::remove_all(path_, error);
        }
    }

    [[nodiscard]] auto path() const -> const std::filesystem::path & { return path_; }
    [[nodiscard]] auto valid() const -> bool { return !path_.empty(); }

  private:
    std::filesystem::path path_;
};

[[nodiscard]] auto check(const bool condition, const std::string_view name) -> bool {
    if (!condition) {
        std::cerr << "failed: " << name << '\n';
    }
    return condition;
}

[[nodiscard]] auto request_id(const std::byte first) -> privilege::RequestId {
    privilege::RequestId result;
    result.value.front() = first;
    return result;
}

[[nodiscard]] auto status_packet(const std::byte first) -> privilege::Bytes {
    const privilege::Request request{
        .operation = privilege::BrokerOperation::status,
        .payload = privilege::StatusRequest{.request_id = request_id(first)},
    };
    const auto encoded = privilege::encode_broker_request(request);
    return encoded.has_value() ? *encoded : privilege::Bytes{};
}

[[nodiscard]] auto open_packet(const std::byte first) -> privilege::Bytes {
    privilege::RouteId route;
    route.value.front() = first;
    const privilege::Request request{
        .operation = privilege::BrokerOperation::open,
        .payload =
            privilege::OpenRequest{
                .route_id = route,
                .requested_lifetime = std::chrono::seconds{1},
                .selected_key = {.value = {std::byte{1}}},
            },
    };
    const auto encoded = privilege::encode_broker_request(request);
    return encoded.has_value() ? *encoded : privilege::Bytes{};
}

[[nodiscard]] auto status_wire_issue_packet(const std::byte first) -> privilege::Bytes {
    const privilege::StatusWireRequest request{
        privilege::StatusIssueWireRequest{.request_id = request_id(first)},
    };
    const auto encoded = privilege::encode_status_wire_request(request);
    return encoded.has_value() ? *encoded : privilege::Bytes{};
}

[[nodiscard]] auto address(const std::filesystem::path &path) -> sockaddr_un {
    sockaddr_un result{};
    result.sun_family = AF_UNIX;
    const std::string text = path.string();
    // INVARIANT: fixture path fits sun_path and sockaddr_un is zero initialized.
    std::memcpy(result.sun_path, text.data(), text.size());
    return result;
}

[[nodiscard]] auto connect_client(const std::filesystem::path &path) -> Descriptor {
    Descriptor client{::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0)};
    const sockaddr_un peer = address(path);
    if (client.get() < 0 ||
        ::connect(client.get(),
                  // INVARIANT: sockaddr_un begins with sa_family_t and peer is fully initialized.
                  reinterpret_cast<const sockaddr *>(&peer), sizeof(peer)) != 0) {
        return Descriptor{};
    }
    return client;
}

[[nodiscard]] auto write_packet(const int client, const privilege::Bytes &packet) -> bool {
    return !packet.empty() && ::send(client, packet.data(), packet.size(), MSG_NOSIGNAL) ==
                                  static_cast<ssize_t>(packet.size());
}

[[nodiscard]] auto unknown_response_matches(const privilege::Bytes &response,
                                            const privilege::RequestId &id) -> bool {
    privilege::Bytes expected{
        std::byte{'P'}, std::byte{'R'}, std::byte{'P'}, std::byte{'S'}, std::byte{1}, std::byte{8},
    };
    expected.insert(expected.end(), id.value.begin(), id.value.end());
    expected.insert(expected.end(), {std::byte{0}, std::byte{0}, std::byte{0}, std::byte{1}});
    expected.push_back(std::byte{0});
    return response == expected;
}

[[nodiscard]] auto read_response(const int client) -> privilege::Bytes {
    std::array<std::byte, privilege::Limits::maximum_frame_bytes> buffer{};
    const ssize_t received = ::recv(client, buffer.data(), buffer.size(), 0);
    if (received < 0) {
        return {};
    }
    return {buffer.begin(), buffer.begin() + static_cast<std::ptrdiff_t>(received)};
}

[[nodiscard]] auto endpoint_for(const TemporaryDirectory &directory)
    -> privilege::BrokerSocketEndpoint {
    return {
        .path = directory.path() / "broker.sock",
        .owner = ::geteuid(),
        .group = ::getegid(),
        .mode = 0660U,
    };
}

[[nodiscard]] auto server_accepts_two_status_messages() -> bool {
    const TemporaryDirectory directory;
    if (!check(directory.valid(), "temporary directory created")) {
        return false;
    }
    const auto endpoint = endpoint_for(directory);
    const auto server = privilege::BrokerStatusServer::create(endpoint);
    if (!check(server.has_value(), "server creates with temporary endpoint")) {
        return false;
    }
    struct stat socket_stat{};
    if (!check(::lstat(endpoint.path.c_str(), &socket_stat) == 0 && S_ISSOCK(socket_stat.st_mode) &&
                   socket_stat.st_uid == endpoint.owner && socket_stat.st_gid == endpoint.group &&
                   (socket_stat.st_mode & 0777U) == endpoint.mode,
               "socket ownership and mode are exact")) {
        return false;
    }
    const Descriptor client = connect_client(endpoint.path);
    const auto first = request_id(std::byte{0x11});
    const auto second = request_id(std::byte{0x22});
    return check(client.get() >= 0, "client connects") &&
           check((*server)->accept_client().has_value(), "server accepts") &&
           check(write_packet(client.get(), status_packet(std::byte{0x11})),
                 "first status sends") &&
           check((*server)->serve_request().has_value(), "first status serves") &&
           check(unknown_response_matches(read_response(client.get()), first),
                 "first is canonical unknown") &&
           check((*server)->has_client(), "connection remains after first message") &&
           check(write_packet(client.get(), status_packet(std::byte{0x22})),
                 "second status sends") &&
           check((*server)->serve_request().has_value(), "second status serves") &&
           check(unknown_response_matches(read_response(client.get()), second),
                 "second is canonical unknown") &&
           check((*server)->has_client(), "connection remains after second message");
}

[[nodiscard]] auto detached_status_wire_refuses_without_root_runtime() -> bool {
    const TemporaryDirectory directory;
    const auto endpoint = endpoint_for(directory);
    const auto server = privilege::BrokerStatusServer::create(endpoint);
    if (!check(directory.valid() && server.has_value(), "server creates without status runtime")) {
        return false;
    }
    const Descriptor client = connect_client(endpoint.path);
    const auto packet = status_wire_issue_packet(std::byte{0x60});
    if (!check(client.get() >= 0 && !packet.empty(), "status wire client and packet create") ||
        !check((*server)->accept_client().has_value(), "status wire client accepts") ||
        !check(write_packet(client.get(), packet), "status wire issue sends") ||
        !check((*server)->serve_request().has_value(), "status wire issue receives refusal")) {
        return false;
    }
    const auto response = privilege::decode_status_wire_response(
        read_response(client.get()), privilege::StatusWireOperation::issue);
    const auto *const refusal =
        response.has_value() ? std::get_if<privilege::StatusWireRefusal>(&*response) : nullptr;
    return check(refusal != nullptr &&
                     refusal->operation == privilege::StatusWireOperation::issue &&
                     refusal->error == privilege::Error::denied,
                 "status wire is typed denial without a root runtime") &&
           check((*server)->has_client(), "status wire refusal preserves the single connection");
}

[[nodiscard]] auto unsupported_operation_is_closed() -> bool {
    const TemporaryDirectory directory;
    const auto endpoint = endpoint_for(directory);
    const auto server = privilege::BrokerStatusServer::create(endpoint);
    if (!check(directory.valid() && server.has_value(), "server creates")) {
        return false;
    }
    const Descriptor client = connect_client(endpoint.path);
    return check(client.get() >= 0, "client connects") &&
           check((*server)->accept_client().has_value(), "server accepts") &&
           check(write_packet(client.get(), open_packet(std::byte{0x33})), "open sends") &&
           check(!(*server)->serve_request().has_value(), "open is refused") &&
           check(!(*server)->has_client(), "unsupported operation closes connection");
}

[[nodiscard]] auto transferred_descriptor_is_closed() -> bool {
    const TemporaryDirectory directory;
    const auto endpoint = endpoint_for(directory);
    const auto server = privilege::BrokerStatusServer::create(endpoint);
    if (!check(directory.valid() && server.has_value(), "server creates")) {
        return false;
    }
    const Descriptor client = connect_client(endpoint.path);
    const Descriptor transferred{::dup(STDIN_FILENO)};
    privilege::Bytes packet = status_packet(std::byte{0x44});
    std::array<std::byte, CMSG_SPACE(sizeof(int))> control{};
    using IoVector = std::remove_pointer_t<decltype(msghdr{}.msg_iov)>;
    IoVector payload{.iov_base = packet.data(), .iov_len = packet.size()};
    msghdr message{};
    message.msg_iov = &payload;
    message.msg_iovlen = 1U;
    message.msg_control = control.data();
    message.msg_controllen = control.size();
    cmsghdr *const header = CMSG_FIRSTHDR(&message);
    if (header != nullptr) {
        header->cmsg_level = SOL_SOCKET;
        header->cmsg_type = SCM_RIGHTS;
        header->cmsg_len = CMSG_LEN(sizeof(int));
        const int raw_descriptor = transferred.get();
        // INVARIANT: control stores a CMSG_LEN(sizeof(int)) SCM_RIGHTS payload.
        std::memcpy(CMSG_DATA(header), &raw_descriptor, sizeof(raw_descriptor));
    }
    return check(client.get() >= 0 && transferred.get() >= 0 && !packet.empty() &&
                     header != nullptr,
                 "fd fixture creates") &&
           check((*server)->accept_client().has_value(), "server accepts") &&
           check(::sendmsg(client.get(), &message, MSG_NOSIGNAL) ==
                     static_cast<ssize_t>(packet.size()),
                 "fd packet sends") &&
           check(!(*server)->serve_request().has_value(), "fd packet is refused") &&
           check(!(*server)->has_client(), "fd packet closes connection");
}

[[nodiscard]] auto truncated_packet_is_closed() -> bool {
    const TemporaryDirectory directory;
    const auto endpoint = endpoint_for(directory);
    const auto server = privilege::BrokerStatusServer::create(endpoint);
    if (!check(directory.valid() && server.has_value(), "server creates")) {
        return false;
    }
    const Descriptor client = connect_client(endpoint.path);
    const privilege::Bytes oversized(privilege::Limits::maximum_frame_bytes + 1U, std::byte{0});
    return check(client.get() >= 0, "client connects") &&
           check((*server)->accept_client().has_value(), "server accepts") &&
           check(write_packet(client.get(), oversized), "oversized packet sends") &&
           check(!(*server)->serve_request().has_value(), "truncated packet is refused") &&
           check(!(*server)->has_client(), "truncated packet closes connection");
}

[[nodiscard]] auto absent_capture_is_refused() -> bool {
    std::array<int, 2> pair{};
    if (::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair.data()) != 0) {
        return false;
    }
    const Descriptor sender{pair[0]};
    const Descriptor receiver{pair[1]};
    const privilege::Bytes packet = status_packet(std::byte{0x55});
    std::array<std::byte, privilege::Limits::maximum_frame_bytes> buffer{};
    return check(write_packet(sender.get(), packet), "packet sends without credential capture") &&
           check(!privilege::KernelPeer::receive(receiver.get(), buffer).has_value(),
                 "missing credentials are refused");
}

[[nodiscard]] auto forged_credentials_are_rejected_by_kernel() -> bool {
    std::array<int, 2> pair{};
    if (::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair.data()) != 0) {
        return false;
    }
    const Descriptor sender{pair[0]};
    const Descriptor receiver{pair[1]};
    privilege::Bytes packet = status_packet(std::byte{0x56});
    std::array<std::byte, CMSG_SPACE(sizeof(ucred))> control{};
    using IoVector = std::remove_pointer_t<decltype(msghdr{}.msg_iov)>;
    IoVector payload{.iov_base = packet.data(), .iov_len = packet.size()};
    msghdr message{};
    message.msg_iov = &payload;
    message.msg_iovlen = 1U;
    message.msg_control = control.data();
    message.msg_controllen = control.size();
    cmsghdr *const header = CMSG_FIRSTHDR(&message);
    if (header == nullptr) {
        return false;
    }
    header->cmsg_level = SOL_SOCKET;
    header->cmsg_type = SCM_CREDENTIALS;
    header->cmsg_len = CMSG_LEN(sizeof(ucred));
    const ucred forged{.pid = ::getpid() + 1, .uid = ::getuid(), .gid = ::getgid()};
    // INVARIANT: control stores a CMSG_LEN(sizeof(ucred)) SCM_CREDENTIALS payload.
    std::memcpy(CMSG_DATA(header), &forged, sizeof(forged));
    errno = 0;
    const ssize_t sent = ::sendmsg(sender.get(), &message, MSG_NOSIGNAL);
    return check(sent < 0 && errno == EPERM, "kernel rejects forged credentials");
}

[[nodiscard]] auto preexisting_target_is_refused() -> bool {
    const TemporaryDirectory directory;
    if (!directory.valid()) {
        return false;
    }
    const auto endpoint = endpoint_for(directory);
    const Descriptor file{
        ::open(endpoint.path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600U)};
    if (file.get() < 0) {
        return false;
    }
    return check(!privilege::BrokerStatusServer::create(endpoint).has_value(),
                 "existing target is never overwritten");
}

[[nodiscard]] auto writable_socket_parent_is_refused() -> bool {
    const TemporaryDirectory directory;
    if (!directory.valid()) {
        return false;
    }
    std::error_code error;
    std::filesystem::permissions(directory.path(), std::filesystem::perms::group_write,
                                 std::filesystem::perm_options::add, error);
    return check(!error, "test parent becomes group writable") &&
           check(!privilege::BrokerStatusServer::create(endpoint_for(directory)).has_value(),
                 "writable socket parent is refused");
}

[[nodiscard]] auto bound_socket_is_removed_for_restart() -> bool {
    const TemporaryDirectory directory;
    if (!directory.valid()) {
        return false;
    }
    const auto endpoint = endpoint_for(directory);
    {
        const auto first = privilege::BrokerStatusServer::create(endpoint);
        if (!check(first.has_value(), "initial server creates")) {
            return false;
        }
    }
    const bool removed = !std::filesystem::exists(endpoint.path);
    const auto second = privilege::BrokerStatusServer::create(endpoint);
    return check(removed, "destroyed server removes its socket") &&
           check(second.has_value(), "server restarts after cleanup");
}

[[nodiscard]] auto post_bind_failure_removes_socket() -> bool {
    const TemporaryDirectory directory;
    if (!directory.valid()) {
        return false;
    }
    auto endpoint = endpoint_for(directory);
    endpoint.group = std::numeric_limits<gid_t>::max();
    const auto rejected = privilege::BrokerStatusServer::create(endpoint);
    return check(!rejected.has_value(), "invalid post-bind ownership is refused") &&
           check(!std::filesystem::exists(endpoint.path), "post-bind failure removes its socket");
}

[[nodiscard]] auto silent_client_cannot_block_next_accept() -> bool {
    const TemporaryDirectory directory;
    const auto endpoint = endpoint_for(directory);
    const auto server = privilege::BrokerStatusServer::create(endpoint);
    if (!check(directory.valid() && server.has_value(), "server creates")) {
        return false;
    }
    const Descriptor silent = connect_client(endpoint.path);
    if (!check(silent.get() >= 0, "silent client connects") ||
        !check((*server)->accept_client().has_value(), "silent client accepts")) {
        return false;
    }
    const auto start = std::chrono::steady_clock::now();
    const bool refused = !(*server)->serve_request().has_value();
    const auto elapsed = std::chrono::steady_clock::now() - start;
    return check(refused && elapsed >= std::chrono::milliseconds{800} &&
                     elapsed < std::chrono::seconds{3},
                 "silent client times out within a bound") &&
           check(!(*server)->has_client(), "silent client disconnects");
}

[[nodiscard]] auto delayed_first_packet_is_served() -> bool {
    const TemporaryDirectory directory;
    const auto endpoint = endpoint_for(directory);
    const auto server = privilege::BrokerStatusServer::create(endpoint);
    if (!check(directory.valid() && server.has_value(), "server creates")) {
        return false;
    }
    const Descriptor client = connect_client(endpoint.path);
    if (!check(client.get() >= 0, "delayed client connects") ||
        !check((*server)->accept_client().has_value(), "delayed client accepts")) {
        return false;
    }
    const auto packet = status_packet(std::byte{0x58});
    bool sent = false;
    std::thread sender{[&] {
        std::this_thread::sleep_for(std::chrono::milliseconds{100});
        sent = write_packet(client.get(), packet);
    }};
    const bool served = (*server)->serve_request().has_value();
    sender.join();
    return check(sent && served, "packet sent after accept is served") &&
           check(unknown_response_matches(read_response(client.get()), request_id(std::byte{0x58})),
                 "delayed packet gets canonical reply");
}

[[nodiscard]] auto empty_probe_does_not_delay_next_client() -> bool {
    const TemporaryDirectory directory;
    const auto endpoint = endpoint_for(directory);
    const auto server = privilege::BrokerStatusServer::create(endpoint);
    if (!check(directory.valid() && server.has_value(), "server creates")) {
        return false;
    }
    Descriptor probe = connect_client(endpoint.path);
    if (!check(probe.get() >= 0, "empty probe connects") ||
        !check((*server)->accept_client().has_value(), "empty probe accepts")) {
        return false;
    }
    probe.reset();
    const auto start = std::chrono::steady_clock::now();
    const bool refused = !(*server)->serve_request().has_value();
    const auto elapsed = std::chrono::steady_clock::now() - start;
    const Descriptor client = connect_client(endpoint.path);
    return check(refused && elapsed < std::chrono::milliseconds{500} && !(*server)->has_client(),
                 "closed probe is discarded without waiting") &&
           check(client.get() >= 0 && (*server)->accept_client().has_value(),
                 "next client is accepted") &&
           check(write_packet(client.get(), status_packet(std::byte{0x59})), "next client sends") &&
           check((*server)->serve_request().has_value(), "next client serves") &&
           check(unknown_response_matches(read_response(client.get()), request_id(std::byte{0x59})),
                 "next client gets canonical reply");
}

[[nodiscard]] auto unread_client_cannot_block_response() -> bool {
    const TemporaryDirectory directory;
    const auto endpoint = endpoint_for(directory);
    const auto server = privilege::BrokerStatusServer::create(endpoint);
    if (!check(directory.valid() && server.has_value(), "server creates")) {
        return false;
    }
    const Descriptor client = connect_client(endpoint.path);
    int receive_buffer{512};
    const privilege::Bytes packet = status_packet(std::byte{0x57});
    if (!check(client.get() >= 0 && !packet.empty(), "unread client fixture creates") ||
        ::setsockopt(client.get(), SOL_SOCKET, SO_RCVBUF, &receive_buffer,
                     sizeof(receive_buffer)) != 0 ||
        !(*server)->accept_client().has_value()) {
        return false;
    }
    for (unsigned int request_count{}; request_count != 8'192U; ++request_count) {
        if (!write_packet(client.get(), packet)) {
            return false;
        }
        if (!(*server)->serve_request().has_value()) {
            return check(!(*server)->has_client(),
                         "unread client disconnects instead of blocking send");
        }
    }
    return check(false, "unread client eventually exhausts response queue");
}

} // namespace

auto main() -> int {
    const bool passed =
        server_accepts_two_status_messages() &&
        detached_status_wire_refuses_without_root_runtime() && unsupported_operation_is_closed() &&
        transferred_descriptor_is_closed() && truncated_packet_is_closed() &&
        absent_capture_is_refused() && forged_credentials_are_rejected_by_kernel() &&
        preexisting_target_is_refused() && writable_socket_parent_is_refused() &&
        bound_socket_is_removed_for_restart() && post_bind_failure_removes_socket() &&
        silent_client_cannot_block_next_accept() && delayed_first_packet_is_served() &&
        empty_probe_does_not_delay_next_client() && unread_client_cannot_block_response();
    return passed ? 0 : 1;
}
