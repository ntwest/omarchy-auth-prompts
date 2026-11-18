#pragma once

#include "types.hpp"

#include <array>
#include <chrono>
#include <filesystem>
#include <string>
#include <utility>
#include <vector>

namespace omarchy::privilege::inbox_runtime {

class Descriptor final {
  public:
    explicit Descriptor(int value = -1) noexcept;
    Descriptor(const Descriptor &) = delete;
    auto operator=(const Descriptor &) -> Descriptor & = delete;
    Descriptor(Descriptor &&other) noexcept;
    auto operator=(Descriptor &&other) noexcept -> Descriptor &;
    ~Descriptor();
    [[nodiscard]] auto get() const noexcept -> int;
    [[nodiscard]] auto release() noexcept -> int;

  private:
    int value_;
};

class Child final {
  public:
    Child(ProcessId pid, Descriptor pidfd) noexcept;
    Child(const Child &) = delete;
    auto operator=(const Child &) -> Child & = delete;
    Child(Child &&other) noexcept;
    auto operator=(Child &&other) noexcept -> Child &;
    ~Child();
    [[nodiscard]] auto live() const -> bool;
    [[nodiscard]] auto pid() const noexcept -> ProcessId;
    [[nodiscard]] auto finish(std::chrono::milliseconds timeout) -> Result<void>;
    auto terminate() noexcept -> void;

  private:
    ProcessId pid_{};
    Descriptor pidfd_;
};

[[nodiscard]] auto spawn(const std::filesystem::path &executable,
                         std::vector<std::string> arguments,
                         const std::vector<std::pair<int, int>> &descriptors, UserId uid)
    -> Result<Child>;
[[nodiscard]] auto start_identity(ProcessId pid) -> Result<ProcessStartIdentity>;
[[nodiscard]] auto executable_digest(const std::filesystem::path &path, bool root_owned)
    -> Result<std::array<std::byte, 32U>>;
[[nodiscard]] auto same_process(ProcessId pid, UserId uid, ProcessStartIdentity start) -> bool;
[[nodiscard]] auto wait(int fd, short events, std::chrono::milliseconds timeout) -> bool;
[[nodiscard]] auto events_contain(short events, unsigned int mask) noexcept -> bool;
// POLLERR and POLLNVAL close immediately. POLLHUP with POLLIN still has one queued frame, which
// the caller delivers before closing. POLLHUP alone closes.
enum class PollClose : std::uint8_t { none, deliver_then_close, close };
[[nodiscard]] auto poll_close(short revents) noexcept -> PollClose;
// A zero-length read is the peer closing. A frame is bytes the caller still has to accept.
enum class FrameRead : std::uint8_t { frame, closed, failed };
struct FrameOutcome {
    FrameRead kind{FrameRead::failed};
    Error error{Error::unavailable};
    Bytes bytes;
};
[[nodiscard]] auto read_frame_outcome(int fd) -> FrameOutcome;
[[nodiscard]] auto read_datagram_outcome(int fd) -> FrameOutcome;
// not_read means the poll had no queued input. empty is a zero-length read. bytes still belong
// to the caller. io_error is a failed read.
enum class CloseRead : std::uint8_t { not_read, empty, bytes, io_error };
// resume leaves any queued bytes with the caller. finished is exit 0. failed is exit 1.
enum class ChannelStop : std::uint8_t { resume, finished, failed };
// A clean hangup finishes the process only after its work is done. A poll error, a failed read,
// or a hangup before that work fails it.
[[nodiscard]] auto channel_stop(short revents, CloseRead read, bool work_finished) noexcept
    -> ChannelStop;
[[nodiscard]] auto set_nonblocking(int fd) -> bool;
[[nodiscard]] auto send_packet(int fd, ByteView packet) -> Result<void>;
[[nodiscard]] auto receive_packet(int fd) -> Result<Bytes>;
[[nodiscard]] auto write_frame(int fd, ByteView packet) -> Result<void>;
[[nodiscard]] auto read_frame(int fd) -> Result<Bytes>;
[[nodiscard]] auto connect_root_socket(const std::filesystem::path &path) -> Result<Descriptor>;
[[nodiscard]] auto append_field(Bytes &output, ByteView value) -> bool;
[[nodiscard]] auto take_field(ByteView input, std::size_t &offset) -> Result<Bytes>;
[[nodiscard]] auto helper_exchange(const std::filesystem::path &executable,
                                   std::vector<std::string> arguments, ByteView input)
    -> Result<Bytes>;

} // namespace omarchy::privilege::inbox_runtime
