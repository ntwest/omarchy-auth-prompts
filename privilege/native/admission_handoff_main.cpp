#include <bits/types/struct_iovec.h>

#include "admission_handoff_wire.hpp"

#ifdef OMARCHY_PRIVILEGE_ADMISSION_HANDOFF_TEST_HARNESS
#include "admission_handoff_client.hpp"
#endif

#include <array>
#ifndef OMARCHY_PRIVILEGE_ADMISSION_HANDOFF_TEST_HARNESS
#include <asm-generic/socket.h>
#endif
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstring>
#include <iostream>
#ifndef OMARCHY_PRIVILEGE_ADMISSION_HANDOFF_TEST_HARNESS
#include <fcntl.h>
#endif
#include <sys/poll.h>
#include <sys/socket.h>
#include <sys/types.h>
#ifndef OMARCHY_PRIVILEGE_ADMISSION_HANDOFF_TEST_HARNESS
#include <sys/un.h>
#endif
#include <string_view>
#include <unistd.h>
#include <variant>

namespace omarchy::privilege {
using Deadline = std::chrono::steady_clock::time_point;

[[nodiscard]] static auto receives_handoff_success_from_socket(int descriptor, Deadline deadline)
    -> bool;

namespace {

enum class WaitResult {
    ready,
    timeout,
    failed,
};

[[nodiscard]] auto wait_for(int descriptor, short events, Deadline deadline) -> WaitResult;
// Authority and filesystem revalidation are bounded but may take longer than a scheduler slice.
// This limits only the local root transport; it does not alter authorization or job deadlines.
constexpr auto handoff_timeout{std::chrono::seconds{5}};

#ifndef OMARCHY_PRIVILEGE_ADMISSION_HANDOFF_TEST_HARNESS
constexpr char socket_path[]{"/run/omarchy-privilege-broker/broker.sock"};
#endif

class Descriptor final {
  public:
    explicit Descriptor(const int descriptor = -1) noexcept : descriptor_{descriptor} {}
    Descriptor(const Descriptor &) = delete;
    auto operator=(const Descriptor &) -> Descriptor & = delete;
    Descriptor(Descriptor &&) = delete;
    auto operator=(Descriptor &&) -> Descriptor & = delete;
    ~Descriptor() {
        if (descriptor_ >= 0) {
            (void)::close(descriptor_);
        }
    }

    [[nodiscard]] auto get() const noexcept -> int { return descriptor_; }

  private:
    int descriptor_;
};

auto report_admission_handoff_client_stage(const std::string_view stage, const int error) -> void {
    std::cerr << "admission-handoff client stage=" << stage << " error=" << error << '\n';
}

auto report_admission_handoff_client_wait(const std::string_view stage, const WaitResult result)
    -> void {
    const std::string_view outcome = result == WaitResult::timeout ? "timeout" : "failed";
    std::cerr << "admission-handoff client stage=" << stage << " result=" << outcome << '\n';
}

#ifndef OMARCHY_PRIVILEGE_ADMISSION_HANDOFF_TEST_HARNESS
[[nodiscard]] auto environment_is_empty() -> bool {
    const Descriptor environment{::open("/proc/self/environ", O_RDONLY | O_CLOEXEC | O_NOFOLLOW)};
    if (environment.get() < 0) {
        return false;
    }
    char value{};
    ssize_t count{};
    do {
        count = ::read(environment.get(), &value, 1U);
    } while (count < 0 && errno == EINTR);
    return count == 0;
}

[[nodiscard]] auto use_null_standard_input() -> bool {
    const Descriptor null_input{::open("/dev/null", O_RDONLY | O_CLOEXEC | O_NOFOLLOW)};
    if (null_input.get() < 0) {
        return false;
    }
    return null_input.get() == STDIN_FILENO ||
           ::dup2(null_input.get(), STDIN_FILENO) == STDIN_FILENO;
}
#endif

#ifndef OMARCHY_PRIVILEGE_ADMISSION_HANDOFF_TEST_HARNESS
[[nodiscard]] auto connect_fixed_root_broker(const int descriptor, const sockaddr_un &address,
                                             const Deadline deadline) -> bool {
    if (::connect(descriptor,
                  // INVARIANT: sockaddr_un begins with sa_family_t and address is initialized.
                  reinterpret_cast<const sockaddr *>(&address), sizeof(address)) != 0) {
        if (errno != EINPROGRESS) {
            report_admission_handoff_client_stage("connect", errno);
            return false;
        }
        const WaitResult ready = wait_for(descriptor, POLLOUT, deadline);
        if (ready != WaitResult::ready) {
            report_admission_handoff_client_wait("connect", ready);
            return false;
        }
    }
    int error{};
    socklen_t size{sizeof(error)};
    struct ucred peer{};
    socklen_t peer_size{sizeof(peer)};
    const int socket_error_result = ::getsockopt(descriptor, SOL_SOCKET, SO_ERROR, &error, &size);
    if (socket_error_result != 0 || size != sizeof(error) || error != 0) {
        report_admission_handoff_client_stage("connect-complete",
                                              socket_error_result == 0 ? error : errno);
        return false;
    }
    const int peer_result = ::getsockopt(descriptor, SOL_SOCKET, SO_PEERCRED, &peer, &peer_size);
    if (peer_result != 0 || peer_size != sizeof(peer) || peer.uid != 0U || peer.pid <= 0) {
        report_admission_handoff_client_stage("peer", peer_result == 0 ? 0 : errno);
        return false;
    }
    return true;
}
#endif

#ifndef OMARCHY_PRIVILEGE_ADMISSION_HANDOFF_TEST_HARNESS
[[nodiscard]] auto request_admission_handoff() -> bool {
    const Descriptor socket{::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0)};
    if (socket.get() < 0) {
        report_admission_handoff_client_stage("socket", errno);
        return false;
    }
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    constexpr std::size_t path_size{sizeof(socket_path) - 1U};
    static_assert(path_size < sizeof(address.sun_path));
    // INVARIANT: socket_path fits sun_path and address is zero initialized.
    std::memcpy(address.sun_path, socket_path, path_size);
    const Deadline deadline = std::chrono::steady_clock::now() + handoff_timeout;
    if (!connect_fixed_root_broker(socket.get(), address, deadline)) {
        return false;
    }
    const auto request = encode_admission_handoff_wire_request();
    if (!request.has_value() || ::send(socket.get(), request->data(), request->size(),
                                       MSG_NOSIGNAL) != static_cast<ssize_t>(request->size())) {
        report_admission_handoff_client_stage(
            request.has_value() ? "send" : "encode-request",
            request.has_value() ? errno : static_cast<int>(request.error()));
        return false;
    }
    return receives_handoff_success_from_socket(socket.get(), deadline);
}
#endif

[[nodiscard]] auto wait_for(const int descriptor, const short events, const Deadline deadline)
    -> WaitResult {
    for (;;) {
        const auto remaining = deadline - std::chrono::steady_clock::now();
        if (remaining <= std::chrono::steady_clock::duration::zero()) {
            return WaitResult::timeout;
        }
        const auto milliseconds = std::chrono::duration_cast<std::chrono::milliseconds>(remaining);
        if (milliseconds.count() <= 0) {
            return WaitResult::timeout;
        }
        pollfd pending{.fd = descriptor, .events = events, .revents = 0};
        const int ready = ::poll(&pending, 1U, static_cast<int>(milliseconds.count()));
        if (ready == 1) {
            const auto received = static_cast<unsigned int>(pending.revents);
            const auto fatal = static_cast<unsigned int>(POLLERR | POLLNVAL);
            if ((received & fatal) != 0U || (received & static_cast<unsigned int>(events)) == 0U) {
                return WaitResult::failed;
            }
            // A fair broker closes this noninteractive connection after queuing PAHA. POLLIN
            // still requires recvmsg to validate that queued packet; HUP alone never suffices.
            return events == POLLIN || (received & static_cast<unsigned int>(POLLHUP)) == 0U
                       ? WaitResult::ready
                       : WaitResult::failed;
        }
        if (ready == 0 || errno != EINTR) {
            return ready == 0 ? WaitResult::timeout : WaitResult::failed;
        }
    }
}

} // namespace

[[nodiscard]] static auto receives_handoff_success_from_socket(const int descriptor,
                                                               const Deadline deadline) -> bool {
    const WaitResult ready = wait_for(descriptor, POLLIN, deadline);
    if (ready != WaitResult::ready) {
        report_admission_handoff_client_wait("response", ready);
        return false;
    }
    std::array<std::byte, 64U> frame{};
    alignas(cmsghdr) std::array<std::byte, CMSG_SPACE(sizeof(int))> control{};
    struct iovec payload{.iov_base = frame.data(), .iov_len = frame.size()};
    msghdr message{};
    message.msg_iov = &payload;
    message.msg_iovlen = 1U;
    message.msg_control = control.data();
    message.msg_controllen = control.size();
    const ssize_t count = ::recvmsg(descriptor, &message, MSG_CMSG_CLOEXEC | MSG_DONTWAIT);
    if (count <= 0 || message.msg_controllen != 0U ||
        (static_cast<unsigned int>(message.msg_flags) &
         static_cast<unsigned int>(MSG_CTRUNC | MSG_TRUNC)) != 0U) {
        report_admission_handoff_client_stage("response-frame", count < 0 ? errno : 0);
        return false;
    }
    const auto decoded = decode_admission_handoff_wire_response(
        ByteView{frame.data(), static_cast<std::size_t>(count)}, {});
    if (!decoded.has_value()) {
        report_admission_handoff_client_stage("response-decode", static_cast<int>(decoded.error()));
        return false;
    }
    if (const auto *const refusal = std::get_if<AdmissionHandoffWireRefusal>(&*decoded);
        refusal != nullptr) {
        report_admission_handoff_client_stage("response-refusal", static_cast<int>(refusal->error));
        return false;
    }
    return true;
}

#ifdef OMARCHY_PRIVILEGE_ADMISSION_HANDOFF_TEST_HARNESS
auto AdmissionHandoffClientTestAccess::receives_handoff_success(
    const int descriptor, const std::chrono::milliseconds timeout) -> bool {
    return receives_handoff_success_from_socket(descriptor,
                                                std::chrono::steady_clock::now() + timeout);
}

auto AdmissionHandoffClientTestAccess::transport_timeout() -> std::chrono::milliseconds {
    return std::chrono::duration_cast<std::chrono::milliseconds>(handoff_timeout);
}
#endif

#ifndef OMARCHY_PRIVILEGE_ADMISSION_HANDOFF_TEST_HARNESS
[[nodiscard]] static auto runs_admission_handoff(const int argc, char *const *const argv) -> bool {
    if (argc != 1 || argv == nullptr || ::getuid() != 0 || ::geteuid() != 0 ||
        !environment_is_empty() || !use_null_standard_input() || !request_admission_handoff()) {
        return false;
    }
    return ::write(STDOUT_FILENO, "admission=opened\n", 17U) == 17;
}
#endif

} // namespace omarchy::privilege

#ifndef OMARCHY_PRIVILEGE_ADMISSION_HANDOFF_TEST_HARNESS
auto main(const int argc, char *const *const argv) -> int {
    return omarchy::privilege::runs_admission_handoff(argc, argv) ? 0 : 1;
}
#endif
