#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <sys/types.h>
#include <vector>

namespace omarchy::panel_ipc {

using Bytes = std::vector<std::byte>;
using RequestId = std::array<std::byte, 16>;

enum class Error { invalid, denied, expired, unavailable };
template <typename Value> using Result = std::expected<Value, Error>;

enum class Phase : std::uint8_t { approval = 1, pin = 2, retry = 3 };
enum class ReplyKind : std::uint8_t { pin = 2, cancel = 3 };

struct Request final {
    RequestId request_id{};
    std::uint64_t deadline_ns{};
    Phase phase{Phase::approval};
    Bytes context;
};

struct Reply final {
    RequestId request_id{};
    ReplyKind kind{ReplyKind::cancel};
    Bytes pin;
};

[[nodiscard]] auto encode_request(const Request &request) -> Result<Bytes>;
[[nodiscard]] auto decode_request(std::span<const std::byte> frame) -> Result<Request>;
[[nodiscard]] auto encode_reply(const Reply &reply) -> Result<Bytes>;
[[nodiscard]] auto decode_reply(std::span<const std::byte> frame) -> Result<Reply>;

class PinnedPeer final {
  public:
    PinnedPeer(pid_t pid, uid_t uid, int pidfd) noexcept;
    PinnedPeer(const PinnedPeer &) = delete;
    auto operator=(const PinnedPeer &) -> PinnedPeer & = delete;
    PinnedPeer(PinnedPeer &&other) noexcept;
    auto operator=(PinnedPeer &&other) noexcept -> PinnedPeer &;
    ~PinnedPeer();

    [[nodiscard]] auto pid() const noexcept -> pid_t;
    [[nodiscard]] auto uid() const noexcept -> uid_t;
    [[nodiscard]] auto pidfd() const noexcept -> int;

  private:
    pid_t pid_;
    uid_t uid_;
    int pidfd_;
};

[[nodiscard]] auto lock_down_process() -> Result<void>;
[[nodiscard]] auto pin_peer(pid_t pid, uid_t uid) -> Result<PinnedPeer>;
[[nodiscard]] auto enable_peer_capture(int socket) -> Result<void>;
[[nodiscard]] auto monotonic_ns() -> Result<std::uint64_t>;
[[nodiscard]] auto send_frame(int socket, std::span<const std::byte> frame) -> Result<void>;
[[nodiscard]] auto receive_authenticated(int socket, const PinnedPeer &peer, std::size_t maximum,
                                         int timeout_ms) -> Result<Bytes>;
[[nodiscard]] auto send_request(int socket, const Request &request) -> Result<void>;
[[nodiscard]] auto receive_request(int socket, const PinnedPeer &parent, int timeout_ms)
    -> Result<Request>;
[[nodiscard]] auto send_reply(int socket, const PinnedPeer &parent, const Reply &reply,
                              int timeout_ms) -> Result<void>;
[[nodiscard]] auto receive_reply(int socket, const PinnedPeer &child, const Request &request,
                                 int timeout_ms) -> Result<Reply>;

} // namespace omarchy::panel_ipc
