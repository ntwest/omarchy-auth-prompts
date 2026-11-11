#include "panel_ipc.hpp"

#include <array>
#include <asm-generic/socket.h>
#include <bits/types/struct_iovec.h>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <iostream>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <system_error>
#include <unistd.h>

namespace ipc = omarchy::panel_ipc;

namespace {
constexpr int child_socket{3};
constexpr int witness_socket{4};

[[nodiscard]] auto inherit_descriptor(const int source, const int target) -> bool {
    if (source != target && ::dup2(source, target) != target) {
        return false;
    }
    if (source != target) {
        (void)::close(source);
    }
    const int flags = ::fcntl(target, F_GETFD);
    return flags >= 0 && ::fcntl(target, F_SETFD,
                                 static_cast<int>(static_cast<unsigned int>(flags) &
                                                  ~static_cast<unsigned int>(FD_CLOEXEC))) == 0;
}

[[nodiscard]] auto send_with_unexpected_rights(ipc::Bytes frame, const std::size_t rights_count)
    -> bool {
    if (rights_count != 1U && rights_count != 8U) {
        return false;
    }
    std::array<int, 8> rights{};
    rights.fill(child_socket);
    alignas(cmsghdr) std::array<char, CMSG_SPACE(sizeof(rights))> control{};
    iovec vector{.iov_base = frame.data(), .iov_len = frame.size()};
    msghdr message{};
    message.msg_iov = &vector;
    message.msg_iovlen = 1U;
    message.msg_control = control.data();
    message.msg_controllen = CMSG_SPACE(rights_count * sizeof(int));
    auto *entry = CMSG_FIRSTHDR(&message);
    if (entry == nullptr) {
        return false;
    }
    entry->cmsg_level = SOL_SOCKET;
    entry->cmsg_type = SCM_RIGHTS;
    entry->cmsg_len = CMSG_LEN(rights_count * sizeof(int));
    // INVARIANT: rights_count is bounded by the control array's eight-descriptor capacity.
    std::memcpy(CMSG_DATA(entry), rights.data(), rights_count * sizeof(int));
    return ::sendmsg(child_socket, &message, MSG_NOSIGNAL) == static_cast<ssize_t>(frame.size());
}

[[nodiscard]] auto parse_number(const char *const text) -> int {
    const std::string_view value{text};
    int result{};
    const auto parsed = std::from_chars(value.data(), value.data() + value.size(), result);
    return parsed.ec == std::errc{} && parsed.ptr == value.data() + value.size() ? result : -1;
}

[[nodiscard]] auto send_from_grandchild(const ipc::Reply &reply) -> bool {
    const pid_t sender = ::fork();
    if (sender == 0) {
        const auto forged = ipc::encode_reply(reply);
        _exit(forged.has_value() && ipc::send_frame(child_socket, *forged).has_value() ? 0 : 1);
    }
    int status{};
    if (sender <= 0 || ::waitpid(sender, &status, 0) != sender || status != 0) {
        return false;
    }
    ::usleep(200'000U);
    return true;
}

[[nodiscard]] auto send_invalid_frame(const std::string_view mode, const ipc::Reply &reply)
    -> bool {
    auto encoded = ipc::encode_reply(reply);
    if (!encoded.has_value()) {
        return false;
    }
    if (mode == "ancillary-one" || mode == "ancillary-truncated") {
        if (!send_with_unexpected_rights(*encoded, mode == "ancillary-one" ? 1U : 8U)) {
            return false;
        }
    } else {
        encoded->resize(6U + 16U + 2U + 1'024U + (mode == "truncated" ? 2U : 1U), std::byte{'1'});
        if (!ipc::send_frame(child_socket, *encoded).has_value()) {
            return false;
        }
    }
    ::usleep(200'000U);
    return true;
}

[[nodiscard]] auto deadline_for(const std::string_view mode, const std::uint64_t now)
    -> std::uint64_t {
    if (mode == "expired") {
        return now - 1U;
    }
    return now + (mode == "late-exit" ? 500'000'000U : 5'000'000'000U);
}

auto child_main(const std::string_view mode, const int parent_pid, const int parent_uid) -> int {
    if (!ipc::lock_down_process().has_value() ||
        !ipc::enable_peer_capture(child_socket).has_value() ||
        std::getenv("QML_IMPORT_PATH") != nullptr || std::getenv("QT_PLUGIN_PATH") != nullptr ||
        std::getenv("QT_QPA_PLATFORM_PLUGIN_PATH") != nullptr) {
        return 1;
    }
    auto parent = ipc::pin_peer(parent_pid, static_cast<uid_t>(parent_uid));
    if (!parent.has_value()) {
        return 1;
    }
    auto request = ipc::receive_request(child_socket, *parent, 3'000);
    if (!request.has_value()) {
        return 1;
    }
    ipc::Reply reply{
        .request_id = request->request_id,
        .kind = mode == "cancel" ? ipc::ReplyKind::cancel : ipc::ReplyKind::pin,
        .pin = mode == "cancel" ? ipc::Bytes{}
                                : ipc::Bytes{std::byte{'1'}, std::byte{'2'}, std::byte{'3'}},
    };
    if (mode == "wrong-id") {
        reply.request_id[0] ^= std::byte{1};
    }
    if (mode == "grandchild") {
        return send_from_grandchild(reply) ? 0 : 1;
    }
    if (mode == "oversized" || mode == "truncated" || mode == "ancillary-one" ||
        mode == "ancillary-truncated") {
        return send_invalid_frame(mode, reply) ? 0 : 1;
    }
    if (!ipc::send_reply(child_socket, *parent, reply, 3'000).has_value()) {
        return 1;
    }
    if (mode == "late-exit") {
        const char acknowledged{'A'};
        if (::send(witness_socket, &acknowledged, 1U, MSG_NOSIGNAL) != 1) {
            return 1;
        }
        ::usleep(700'000U);
    }
    if (mode == "extra") {
        const auto second = ipc::encode_reply(reply);
        if (!second.has_value() || !ipc::send_frame(child_socket, *second).has_value()) {
            return 1;
        }
    }
    return 0;
}

[[nodiscard]] auto expected_result(const std::string_view mode,
                                   const ipc::Result<ipc::Reply> &result) -> bool {
    if (mode != "pin" && mode != "cancel") {
        if (mode == "late-exit") {
            return !result.has_value() && result.error() == ipc::Error::expired;
        }
        return !result.has_value() && result.error() == ipc::Error::denied;
    }
    return result.has_value() &&
           result->kind == (mode == "cancel" ? ipc::ReplyKind::cancel : ipc::ReplyKind::pin) &&
           (result->kind == ipc::ReplyKind::cancel || result->pin.size() == 3U);
}

[[nodiscard]] auto run_session(const std::string_view mode) -> bool {
    std::array<int, 2> sockets{-1, -1};
    std::array<int, 2> witness{-1, -1};
    if (::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sockets.data()) != 0 ||
        !ipc::enable_peer_capture(sockets[0]).has_value()) {
        return false;
    }
    if (::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, witness.data()) != 0) {
        (void)::close(sockets[0]);
        (void)::close(sockets[1]);
        return false;
    }
    const int parent_pid = ::getpid();
    const int parent_uid = static_cast<int>(::getuid());
    const pid_t child = ::fork();
    if (child == 0) {
        (void)::close(sockets[0]);
        (void)::close(witness[0]);
        if (!inherit_descriptor(sockets[1], child_socket) ||
            !inherit_descriptor(witness[1], witness_socket)) {
            _exit(1);
        }
        std::string pid = std::to_string(parent_pid);
        std::string uid = std::to_string(parent_uid);
        std::string mode_text{mode};
        char program[] = "/proc/self/exe";
        char child_flag[] = "--child";
        char *const arguments[]{
            program, child_flag, mode_text.data(), pid.data(), uid.data(), nullptr,
        };
        char path[] = "PATH=/usr/bin:/bin";
        char lang[] = "LANG=C";
        char *const environment[]{path, lang, nullptr};
        (void)::execve(program, arguments, environment);
        _exit(1);
    }
    (void)::close(sockets[1]);
    (void)::close(witness[1]);
    if (child < 0) {
        (void)::close(sockets[0]);
        (void)::close(witness[0]);
        return false;
    }
    const auto expected_uid = static_cast<uid_t>(parent_uid + (mode == "wrong-uid" ? 1 : 0));
    auto peer = ipc::pin_peer(child, expected_uid);
    auto now = ipc::monotonic_ns();
    bool passed{};
    if (peer.has_value() && now.has_value()) {
        ipc::Request request{};
        request.request_id.fill(std::byte{0x42});
        request.deadline_ns = deadline_for(mode, *now);
        request.phase = ipc::Phase::pin;
        request.context = {std::byte{'{'}, std::byte{'}'}};
        const auto sent = ipc::send_request(sockets[0], request);
        if (mode == "expired") {
            passed = !sent.has_value() && sent.error() == ipc::Error::expired;
        } else if (sent.has_value()) {
            passed = expected_result(mode, ipc::receive_reply(sockets[0], *peer, request, 3'000));
        }
    }
    (void)::close(sockets[0]);
    if (mode == "late-exit") {
        char acknowledged{};
        passed = passed && ::recv(witness[0], &acknowledged, 1U, 0) == 1 && acknowledged == 'A';
    }
    (void)::close(witness[0]);
    if (!passed || (mode != "pin" && mode != "cancel")) {
        (void)::waitpid(child, nullptr, 0);
    }
    return passed;
}
} // namespace

auto main(const int argc, char *argv[]) -> int {
    if (argc == 5 && std::string_view{argv[1]} == "--child") {
        return child_main(argv[2], parse_number(argv[3]), parse_number(argv[4]));
    }
    if (argc != 1 || !ipc::lock_down_process().has_value() ||
        std::getenv("QML_IMPORT_PATH") == nullptr || std::getenv("QT_PLUGIN_PATH") == nullptr) {
        return 1;
    }
    for (const std::string_view mode : {
             "pin",
             "cancel",
             "wrong-id",
             "extra",
             "wrong-uid",
             "grandchild",
             "expired",
             "late-exit",
             "oversized",
             "truncated",
             "ancillary-one",
             "ancillary-truncated",
         }) {
        if (!run_session(mode)) {
            std::cerr << "panel IPC session failed: " << mode << '\n';
            return 1;
        }
    }
    return 0;
}
