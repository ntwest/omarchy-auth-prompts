#include "admission_handoff_client.hpp"

#include "admission_handoff_wire.hpp"
#include "types.hpp"

#include <array>
#include <chrono>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <utility>

namespace privilege = omarchy::privilege;

namespace {

class Descriptor final {
  public:
    explicit Descriptor(const int descriptor = -1) noexcept : descriptor_{descriptor} {}
    Descriptor(const Descriptor &) = delete;
    auto operator=(const Descriptor &) -> Descriptor & = delete;
    Descriptor(Descriptor &&other) noexcept : descriptor_{std::exchange(other.descriptor_, -1)} {}
    auto operator=(Descriptor &&other) noexcept -> Descriptor & {
        if (this != &other) {
            reset(std::exchange(other.descriptor_, -1));
        }
        return *this;
    }
    ~Descriptor() { reset(); }

    [[nodiscard]] auto get() const noexcept -> int { return descriptor_; }
    [[nodiscard]] auto release() noexcept -> int { return std::exchange(descriptor_, -1); }

  private:
    auto reset(const int replacement = -1) noexcept -> void {
        if (descriptor_ >= 0) {
            (void)::close(descriptor_);
        }
        descriptor_ = replacement;
    }

    int descriptor_;
};

[[nodiscard]] auto receives_queued_success_after_peer_close() -> bool {
    std::array<int, 2U> pair{-1, -1};
    if (::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair.data()) != 0) {
        return false;
    }
    const Descriptor receiver{pair[0]};
    Descriptor sender{pair[1]};
    const auto response =
        privilege::encode_admission_handoff_wire_response(privilege::AdmissionHandoffWireSuccess{});
    const bool queued = response.has_value() &&
                        ::send(sender.get(), response->data(), response->size(), MSG_NOSIGNAL) ==
                            static_cast<ssize_t>(response->size());
    const bool closed = queued && ::close(sender.release()) == 0;
    return closed && privilege::AdmissionHandoffClientTestAccess::receives_handoff_success(
                         receiver.get(), std::chrono::milliseconds{100});
}

[[nodiscard]] auto refuses_hangup_without_packet() -> bool {
    std::array<int, 2U> pair{-1, -1};
    if (::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair.data()) != 0) {
        return false;
    }
    const Descriptor receiver{pair[0]};
    Descriptor sender{pair[1]};
    const bool closed = ::close(sender.release()) == 0;
    return closed && !privilege::AdmissionHandoffClientTestAccess::receives_handoff_success(
                         receiver.get(), std::chrono::milliseconds{100});
}

[[nodiscard]] auto refuses_queued_refusal_after_peer_close() -> bool {
    std::array<int, 2U> pair{-1, -1};
    if (::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair.data()) != 0) {
        return false;
    }
    const Descriptor receiver{pair[0]};
    Descriptor sender{pair[1]};
    const auto response = privilege::encode_admission_handoff_wire_response(
        privilege::AdmissionHandoffWireRefusal{.error = privilege::Error::denied});
    const bool queued = response.has_value() &&
                        ::send(sender.get(), response->data(), response->size(), MSG_NOSIGNAL) ==
                            static_cast<ssize_t>(response->size());
    const bool closed = queued && ::close(sender.release()) == 0;
    return closed && !privilege::AdmissionHandoffClientTestAccess::receives_handoff_success(
                         receiver.get(), std::chrono::milliseconds{100});
}

[[nodiscard]] auto delayed_valid_refusal_is_decoded_before_transport_deadline() -> bool {
    constexpr auto peer_delay{std::chrono::milliseconds{500}};
    std::array<int, 2U> pair{-1, -1};
    if (::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair.data()) != 0) {
        return false;
    }
    const Descriptor receiver{pair[0]};
    Descriptor sender{pair[1]};
    const int child = ::fork();
    if (child < 0) {
        return false;
    }
    if (child == 0) {
        (void)::close(receiver.get());
        std::this_thread::sleep_for(peer_delay);
        const auto response = privilege::encode_admission_handoff_wire_response(
            privilege::AdmissionHandoffWireRefusal{.error = privilege::Error::denied});
        const bool sent = response.has_value() &&
                          ::send(sender.get(), response->data(), response->size(), MSG_NOSIGNAL) ==
                              static_cast<ssize_t>(response->size());
        _exit(sent ? 0 : 1);
    }
    const bool closed = ::close(sender.release()) == 0;
    const auto started = std::chrono::steady_clock::now();
    const bool accepted = privilege::AdmissionHandoffClientTestAccess::receives_handoff_success(
        receiver.get(), privilege::AdmissionHandoffClientTestAccess::transport_timeout());
    const auto elapsed = std::chrono::steady_clock::now() - started;
    int status{};
    const bool reaped = ::waitpid(child, &status, 0) == child;
    return closed && !accepted && reaped && status == 0 && elapsed >= peer_delay &&
           elapsed < privilege::AdmissionHandoffClientTestAccess::transport_timeout();
}

} // namespace

auto main() -> int {
    return receives_queued_success_after_peer_close() && refuses_hangup_without_packet() &&
                   refuses_queued_refusal_after_peer_close() &&
                   delayed_valid_refusal_is_decoded_before_transport_deadline()
               ? 0
               : 1;
}
