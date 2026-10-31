#include "admission_handoff_client.hpp"

#include "admission_handoff_wire.hpp"

#include <array>
#include <chrono>
#include <sys/socket.h>
#include <sys/types.h>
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

} // namespace

auto main() -> int {
    return receives_queued_success_after_peer_close() && refuses_hangup_without_packet() ? 0 : 1;
}
