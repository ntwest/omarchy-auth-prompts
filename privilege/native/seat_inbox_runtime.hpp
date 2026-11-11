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
