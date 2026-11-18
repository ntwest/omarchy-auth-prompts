#include "seat_inbox_runtime.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <asm-generic/socket.h>
#include <bit>
#include <bits/types/struct_iovec.h>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <ctime>
#include <expected>
#include <fcntl.h>
#include <filesystem>
#include <grp.h>
#include <limits>
#include <linux/prctl.h>
#include <memory>
#include <openssl/evp.h>
#include <poll.h>
#include <span>
#include <string>
#include <string_view>
#include <sys/poll.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <system_error>
#include <unistd.h>
#include <utility>
#include <vector>

namespace omarchy::privilege::inbox_runtime {
namespace {
constexpr auto io_timeout = std::chrono::milliseconds{5'000};
constexpr int terminate_signal{15}; // Linux SIGTERM ABI.
constexpr int kill_signal{9};       // Linux SIGKILL ABI.

[[nodiscard]] auto transfer(const int fd, const std::span<std::byte> bytes, const bool writing)
    -> Result<void> {
    std::size_t offset{};
    const auto deadline = std::chrono::steady_clock::now() + io_timeout;
    while (offset < bytes.size()) {
        const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
            deadline - std::chrono::steady_clock::now());
        if (!wait(fd, writing ? POLLOUT : POLLIN, remaining)) {
            return std::unexpected{Error::unavailable};
        }
        ssize_t amount{};
        if (writing) {
            amount = ::send(fd, bytes.data() + offset, bytes.size() - offset,
                            MSG_NOSIGNAL | MSG_DONTWAIT);
            if (amount < 0 && errno == ENOTSOCK) {
                amount = ::write(fd, bytes.data() + offset, bytes.size() - offset);
            }
        } else {
            amount = ::read(fd, bytes.data() + offset, bytes.size() - offset);
        }
        if (amount < 0 && (errno == EINTR || errno == EAGAIN)) {
            continue;
        }
        if (amount <= 0) {
            return std::unexpected{Error::unavailable};
        }
        // INVARIANT: a positive syscall count is bounded by the remaining span length.
        offset += static_cast<std::size_t>(amount);
    }
    return {};
}

[[nodiscard]] auto read_text(const std::filesystem::path &path) -> Result<std::string> {
    const Descriptor file{::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW)};
    std::array<char, 16'384U> bytes{};
    const ssize_t count = file.get() >= 0 ? ::read(file.get(), bytes.data(), bytes.size()) : -1;
    if (count <= 0 || std::cmp_greater_equal(count, bytes.size())) {
        return std::unexpected{Error::unavailable};
    }
    // INVARIANT: count is positive and below the bounded array capacity.
    return std::string{bytes.data(), static_cast<std::size_t>(count)};
}
[[noreturn]] auto exec_child(const std::filesystem::path &executable,
                             const std::vector<char *> &argv,
                             const std::vector<std::pair<int, int>> &descriptors,
                             const std::vector<Descriptor> &copies, int highest, UserId uid,
                             ProcessId parent_pid, int gate_fd) -> void {
    std::byte permit{};
    if (::recv(gate_fd, &permit, 1U, 0) != 1 || permit != std::byte{1}) {
        _exit(127);
    }
    const int null = ::open("/dev/null", O_RDWR | O_CLOEXEC);
    if (null < 0) {
        _exit(127);
    }
    for (int standard{}; standard < 3; ++standard) {
        if (::dup2(null, standard) < 0) {
            _exit(127);
        }
    }
    for (std::size_t index{}; index < descriptors.size(); ++index) {
        if (::dup2(copies[index].get(), descriptors[index].second) < 0) {
            _exit(127);
        }
    }
    for (int descriptor = 3; descriptor < highest; ++descriptor) {
        const bool mapped = std::ranges::any_of(descriptors, [descriptor](const auto &mapping) {
            return mapping.second == descriptor;
        });
        if (!mapped) {
            static_cast<void>(::close(descriptor));
        }
    }
    // INVARIANT: highest is at least three and at most seventeen from the checked fd mapping.
    if (::syscall(SYS_close_range, static_cast<unsigned int>(highest),
                  std::numeric_limits<unsigned int>::max(), 0U) != 0) {
        _exit(127);
    }
    if (::geteuid() == 0U && uid != 0U &&
        (::setgroups(0U, nullptr) != 0 || ::setgid(uid) != 0 || ::setuid(uid) != 0)) {
        _exit(127);
    }
    if (::prctl(PR_SET_PDEATHSIG, kill_signal) != 0 || ::getppid() != parent_pid) {
        _exit(127);
    }
    char path[] = "PATH=/usr/bin:/bin";
    char runtime[] = "XDG_RUNTIME_DIR=/run/user/1000";
    char bus[] = "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus";
    char home[] = "HOME=/nonexistent";
    char lang[] = "LANG=C";
    char omarchy_path[] = "OMARCHY_PATH=/usr/share/omarchy";
    char *const environment[]{path, runtime, bus, home, lang, omarchy_path, nullptr};
    ::execve(executable.c_str(), argv.data(), environment);
    _exit(127);
}
[[nodiscard]] auto secure_root_parents(const std::filesystem::path &path) -> bool {

    std::filesystem::path ancestor{"/"};
    for (const auto &component : path.parent_path().relative_path()) {
        ancestor /= component;
        struct stat metadata{};
        if (::lstat(ancestor.c_str(), &metadata) != 0 || !S_ISDIR(metadata.st_mode) ||
            metadata.st_uid != 0U || (metadata.st_mode & 0022U) != 0U) {
            return false;
        }
    }
    return true;
}
} // namespace

Descriptor::Descriptor(const int value) noexcept : value_{value} {}
Descriptor::Descriptor(Descriptor &&other) noexcept : value_{other.release()} {}
auto Descriptor::operator=(Descriptor &&other) noexcept -> Descriptor & {
    if (this != &other) {
        if (value_ >= 0) {
            static_cast<void>(::close(value_));
        }
        value_ = other.release();
    }
    return *this;
}
Descriptor::~Descriptor() {
    if (value_ >= 0) {
        static_cast<void>(::close(value_));
    }
}
auto Descriptor::get() const noexcept -> int { return value_; }
auto Descriptor::release() noexcept -> int { return std::exchange(value_, -1); }
Child::Child(const ProcessId pid, Descriptor pidfd) noexcept
    : pid_{pid}, pidfd_{std::move(pidfd)} {}
Child::Child(Child &&other) noexcept
    : pid_{std::exchange(other.pid_, 0)}, pidfd_{std::move(other.pidfd_)} {}
auto Child::operator=(Child &&other) noexcept -> Child & {
    if (this != &other) {
        terminate();
        pid_ = std::exchange(other.pid_, 0);
        pidfd_ = std::move(other.pidfd_);
    }
    return *this;
}
Child::~Child() { terminate(); }
auto Child::pid() const noexcept -> ProcessId { return pid_; }
auto Child::live() const -> bool {
    pollfd state{.fd = pidfd_.get(), .events = POLLIN, .revents = 0};
    return pid_ > 0 && pidfd_.get() >= 0 && ::poll(&state, 1U, 0) == 0;
}
auto Child::terminate() noexcept -> void {
    if (pid_ <= 0) {
        return;
    }
    if (pidfd_.get() >= 0) {
        static_cast<void>(
            ::syscall(SYS_pidfd_send_signal, pidfd_.get(), terminate_signal, nullptr, 0U));
        if (!wait(pidfd_.get(), POLLIN, std::chrono::milliseconds{100})) {
            static_cast<void>(
                ::syscall(SYS_pidfd_send_signal, pidfd_.get(), kill_signal, nullptr, 0U));
        }
    }
    while (::waitpid(pid_, nullptr, 0) < 0 && errno == EINTR) {
    }
    pid_ = 0;
}
auto Child::finish(const std::chrono::milliseconds timeout) -> Result<void> {
    if (!wait(pidfd_.get(), POLLIN, timeout)) {
        return std::unexpected{Error::unavailable};
    }
    int status{};
    ProcessId result{};
    do {
        result = ::waitpid(pid_, &status, 0);
    } while (result < 0 && errno == EINTR);
    if (result != pid_) {
        return std::unexpected{Error::unavailable};
    }
    pid_ = 0;
    // Linux waitpid encodes a normal zero exit as exactly zero.
    return status == 0 ? Result<void>{} : Result<void>{std::unexpected{Error::denied}};
}

auto spawn(const std::filesystem::path &executable, std::vector<std::string> arguments,
           const std::vector<std::pair<int, int>> &descriptors, const UserId uid) -> Result<Child> {
    if (!executable.is_absolute() || arguments.empty() ||
        arguments.front() != executable.string() || (::geteuid() != 0U && ::geteuid() != uid)) {
        return std::unexpected{Error::denied};
    }
    std::vector<Descriptor> copies;
    copies.reserve(descriptors.size());
    int highest = 3;
    for (const auto &[source, destination] : descriptors) {
        if (source < 0 || destination < 0 || destination > 16) {
            return std::unexpected{Error::invalid_input};
        }
        const int copy = ::fcntl(source, F_DUPFD_CLOEXEC, 32);
        if (copy < 0) {
            return std::unexpected{Error::unavailable};
        }
        copies.emplace_back(copy);
        highest = std::max(highest, destination + 1);
    }
    std::vector<char *> argv;
    argv.reserve(arguments.size() + 1U);
    for (auto &argument : arguments) {
        argv.push_back(argument.data());
    }
    argv.push_back(nullptr);
    std::array<int, 2U> gate{-1, -1};
    if (::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, gate.data()) != 0) {
        return std::unexpected{Error::unavailable};
    }
    Descriptor const parent_gate{gate[0]};
    Descriptor const child_gate{gate[1]};
    const ProcessId parent_pid = ::getpid();
    const ProcessId pid = ::fork();
    if (pid == 0) {
        exec_child(executable, argv, descriptors, copies, highest, uid, parent_pid,
                   child_gate.get());
    }
    if (pid < 0) {
        return std::unexpected{Error::unavailable};
    }
    const long opened = ::syscall(SYS_pidfd_open, pid, 0U);
    if (opened < 0 || opened > std::numeric_limits<int>::max()) {
        // INVARIANT: pid is our unreaped child blocked on a private gate; it cannot be recycled.
        static_cast<void>(::syscall(SYS_kill, pid, kill_signal));
        static_cast<void>(::waitpid(pid, nullptr, 0));
        return std::unexpected{Error::unavailable};
    }
    // INVARIANT: opened was checked to fit int and is an owned kernel descriptor.
    Child child{pid, Descriptor{static_cast<int>(opened)}};
    const std::byte permit{1};
    if (::send(parent_gate.get(), &permit, 1U, MSG_NOSIGNAL) != 1) {
        return std::unexpected{Error::unavailable};
    }
    return child;
}

auto start_identity(const ProcessId pid) -> Result<ProcessStartIdentity> {
    const auto contents = read_text("/proc/" + std::to_string(pid) + "/stat");
    if (!contents) {
        return std::unexpected{contents.error()};
    }
    const auto closing = contents->rfind(')');
    if (closing == std::string::npos || closing + 2U >= contents->size()) {
        return std::unexpected{Error::denied};
    }
    std::string_view fields{*contents};
    fields.remove_prefix(closing + 2U);
    for (unsigned int index{}; index < 19U; ++index) {
        const auto space = fields.find(' ');
        if (space == std::string_view::npos) {
            return std::unexpected{Error::denied};
        }
        fields.remove_prefix(space + 1U);
    }
    const auto number = fields.substr(0U, fields.find(' '));
    ProcessStartIdentity start{};
    const auto [end, error] = std::from_chars(number.data(), number.data() + number.size(), start);
    if (error != std::errc{} || end != number.data() + number.size() || start == 0U) {
        return std::unexpected{Error::denied};
    }
    return start;
}
auto same_process(const ProcessId pid, const UserId uid, const ProcessStartIdentity start) -> bool {
    struct stat metadata{};
    const auto observed = start_identity(pid);
    return ::stat(("/proc/" + std::to_string(pid)).c_str(), &metadata) == 0 &&
           metadata.st_uid == uid && observed && *observed == start;
}
auto executable_digest(const std::filesystem::path &path, const bool root_owned)
    -> Result<std::array<std::byte, 32U>> {
    if (!path.is_absolute()) {
        return std::unexpected{Error::invalid_input};
    }
    if (root_owned && !secure_root_parents(path)) {
        return std::unexpected{Error::denied};
    }
    // /proc/PID/exe is deliberately followed only for a process whose retained pidfd is checked by
    // the caller.
    const int flags = O_RDONLY | O_CLOEXEC | (root_owned ? O_NOFOLLOW : 0);
    const Descriptor file{::open(path.c_str(), flags)};
    struct stat before{};
    if (file.get() < 0 || ::fstat(file.get(), &before) != 0 || !S_ISREG(before.st_mode) ||
        before.st_size <= 0 || before.st_size > 64LL * 1'024LL * 1'024LL ||
        (root_owned && (before.st_uid != 0U || (before.st_mode & 0022U) != 0U))) {
        return std::unexpected{Error::denied};
    }
    const std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> context{EVP_MD_CTX_new(),
                                                                          EVP_MD_CTX_free};
    if (!context || EVP_DigestInit_ex(context.get(), EVP_sha256(), nullptr) != 1) {
        return std::unexpected{Error::unavailable};
    }
    std::array<std::byte, 16'384U> bytes{};
    std::uint64_t total{};
    for (;;) {
        const ssize_t count = ::read(file.get(), bytes.data(), bytes.size());
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count < 0) {
            return std::unexpected{Error::unavailable};
        }
        if (count == 0) {
            break;
        }
        // INVARIANT: count is positive and no larger than the read buffer.
        const auto amount = static_cast<std::size_t>(count);
        total += amount;
        if (total > 64ULL * 1'024ULL * 1'024ULL ||
            EVP_DigestUpdate(context.get(), bytes.data(), amount) != 1) {
            return std::unexpected{Error::denied};
        }
    }
    struct stat after{};
    if (::fstat(file.get(), &after) != 0 || before.st_dev != after.st_dev ||
        before.st_ino != after.st_ino || before.st_size != after.st_size ||
        before.st_ctim.tv_sec != after.st_ctim.tv_sec ||
        before.st_ctim.tv_nsec != after.st_ctim.tv_nsec) {
        return std::unexpected{Error::denied};
    }
    std::array<unsigned char, 32U> digest{};
    unsigned int size{};
    if (EVP_DigestFinal_ex(context.get(), digest.data(), &size) != 1 || size != digest.size()) {
        return std::unexpected{Error::unavailable};
    }
    return std::bit_cast<std::array<std::byte, 32U>>(digest);
}
auto events_contain(const short events, const unsigned int mask) noexcept -> bool {
    // INVARIANT: negative poll flags are invalid; checked nonnegative values widen exactly.
    return events >= 0 && (static_cast<unsigned int>(events) & mask) != 0U;
}
auto poll_close(const short revents) noexcept -> PollClose {
    if (events_contain(revents,
                       static_cast<unsigned int>(POLLERR) | static_cast<unsigned int>(POLLNVAL))) {
        return PollClose::close;
    }
    if (!events_contain(revents, static_cast<unsigned int>(POLLHUP))) {
        return PollClose::none;
    }
    return events_contain(revents, static_cast<unsigned int>(POLLIN))
               ? PollClose::deliver_then_close
               : PollClose::close;
}
auto set_nonblocking(const int fd) -> bool {
    const int flags = ::fcntl(fd, F_GETFL);
    if (flags < 0) {
        return false;
    }
    // INVARIANT: fcntl flags and O_NONBLOCK are positive int flags; adding this defined flag fits
    // int.
    const auto updated = static_cast<unsigned int>(flags) | static_cast<unsigned int>(O_NONBLOCK);
    // INVARIANT: updated adds only the OS-defined nonblocking int flag to existing valid int flags.
    return ::fcntl(fd, F_SETFL, static_cast<int>(updated)) == 0;
}
auto wait(const int fd, const short events, const std::chrono::milliseconds timeout) -> bool {
    if (fd < 0 || timeout.count() < 0) {
        return false;
    }
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    for (;;) {
        const auto remaining = std::chrono::ceil<std::chrono::milliseconds>(
            deadline - std::chrono::steady_clock::now());
        if (remaining.count() < 0 || remaining.count() > std::numeric_limits<int>::max()) {
            return false;
        }
        pollfd state{.fd = fd, .events = events, .revents = 0};
        // INVARIANT: remaining was bounded to the nonnegative int range above.
        const int ready = ::poll(&state, 1U, static_cast<int>(remaining.count()));
        if (ready < 0 && errno == EINTR) {
            continue;
        }
        // INVARIANT: events contains only caller-supplied poll event flags, all nonnegative.
        return ready == 1 && events_contain(state.revents, static_cast<unsigned int>(events));
    }
}
auto send_packet(const int fd, const ByteView packet) -> Result<void> {
    if (packet.empty() || packet.size() > Limits::maximum_frame_bytes ||
        !wait(fd, POLLOUT, io_timeout)) {
        return std::unexpected{Error::unavailable};
    }
    const ssize_t sent = ::send(fd, packet.data(), packet.size(), MSG_NOSIGNAL | MSG_DONTWAIT);
    return sent > 0 && std::cmp_equal(sent, packet.size())
               ? Result<void>{}
               : Result<void>{std::unexpected{Error::unavailable}};
}
auto read_datagram_outcome(const int fd) -> FrameOutcome {
    if (!wait(fd, POLLIN, io_timeout)) {
        return {.kind = FrameRead::failed, .error = Error::unavailable, .bytes = {}};
    }
    Bytes bytes(Limits::maximum_frame_bytes);
    alignas(cmsghdr) std::array<std::byte, CMSG_SPACE(sizeof(int) * 16U)> control{};
    iovec body{.iov_base = bytes.data(), .iov_len = bytes.size()};
    msghdr message{};
    message.msg_iov = &body;
    message.msg_iovlen = 1U;
    message.msg_control = control.data();
    message.msg_controllen = control.size();
    const ssize_t count = ::recvmsg(fd, &message, MSG_CMSG_CLOEXEC | MSG_DONTWAIT);
    bool ancillary{};
    for (cmsghdr *header = CMSG_FIRSTHDR(&message); header != nullptr;
         header = CMSG_NXTHDR(&message, header)) {
        ancillary = true;
        if (header->cmsg_level == SOL_SOCKET && header->cmsg_type == SCM_RIGHTS &&
            header->cmsg_len >= CMSG_LEN(0U)) {
            const auto payload = header->cmsg_len - CMSG_LEN(0U);
            for (std::size_t offset{}; offset + sizeof(int) <= payload; offset += sizeof(int)) {
                std::array<unsigned char, sizeof(int)> encoded{};
                std::ranges::copy_n(CMSG_DATA(header) + offset, sizeof(int), encoded.begin());
                static_cast<void>(::close(std::bit_cast<int>(encoded)));
            }
        }
    }
    constexpr unsigned int rejected_flags{MSG_TRUNC | MSG_CTRUNC};
    // INVARIANT: conversion preserves all kernel flag bits; only the unsigned mask is inspected.
    const auto received_flags = static_cast<unsigned int>(message.msg_flags);
    // A plain zero-length read is the peer closing. Rights or truncation on that read are not.
    if (count == 0 && !ancillary && (received_flags & rejected_flags) == 0U) {
        return {.kind = FrameRead::closed, .error = Error::denied, .bytes = {}};
    }
    if (count <= 0 || std::cmp_greater(count, bytes.size()) || ancillary ||
        (received_flags & rejected_flags) != 0U) {
        return {.kind = FrameRead::failed, .error = Error::denied, .bytes = {}};
    }
    // INVARIANT: positive count fits the allocated packet buffer.
    bytes.resize(static_cast<std::size_t>(count));
    return {.kind = FrameRead::frame, .bytes = std::move(bytes)};
}
auto receive_packet(const int fd) -> Result<Bytes> {
    const auto outcome = read_datagram_outcome(fd);
    if (outcome.kind != FrameRead::frame) {
        return std::unexpected{outcome.error};
    }
    return outcome.bytes;
}
auto append_field(Bytes &output, const ByteView value) -> bool {
    if (value.empty() || value.size() > Limits::maximum_frame_bytes ||
        output.size() + value.size() + 4U > Limits::maximum_frame_bytes) {
        return false;
    }
    for (unsigned int const shift : {24U, 16U, 8U, 0U}) {
        // INVARIANT: value.size() is bounded by 65536 and each shifted low byte is masked.
        output.push_back(static_cast<std::byte>((value.size() >> shift) & 0xffU));
    }
    output.insert(output.end(), value.begin(), value.end());
    return true;
}
auto take_field(const ByteView input, std::size_t &offset) -> Result<Bytes> {
    if (offset > input.size() || input.size() - offset < 4U) {
        return std::unexpected{Error::invalid_input};
    }
    std::size_t size{};
    for (unsigned int index{}; index < 4U; ++index) {
        size = (size << 8U) | std::to_integer<unsigned int>(input[offset++]);
    }
    if (size == 0U || size > input.size() - offset) {
        return std::unexpected{Error::invalid_input};
    }
    const auto value = input.subspan(offset, size);
    offset += size;
    return Bytes{value.begin(), value.end()};
}
auto write_frame(const int fd, const ByteView packet) -> Result<void> {
    if (packet.empty() || packet.size() > Limits::maximum_frame_bytes) {
        return std::unexpected{Error::invalid_input};
    }
    Bytes framed;
    for (unsigned int const shift : {24U, 16U, 8U, 0U}) {
        // INVARIANT: packet size is at most 65536 and each emitted byte is masked.
        framed.push_back(static_cast<std::byte>((packet.size() >> shift) & 0xffU));
    }
    framed.insert(framed.end(), packet.begin(), packet.end());
    return transfer(fd, framed, true);
}
namespace {
[[nodiscard]] auto read_prefix(const int fd, const std::span<std::byte> dest) -> FrameRead {
    std::size_t got{};
    while (got < dest.size()) {
        if (!wait(fd, POLLIN, io_timeout)) {
            return FrameRead::failed;
        }
        const ssize_t amount = ::read(fd, dest.data() + got, dest.size() - got);
        if (amount < 0 && (errno == EINTR || errno == EAGAIN)) {
            continue;
        }
        if (amount < 0) {
            return FrameRead::failed;
        }
        if (amount == 0) {
            return got == 0U ? FrameRead::closed : FrameRead::failed;
        }
        // INVARIANT: a positive read count is bounded by the remaining prefix length.
        got += static_cast<std::size_t>(amount);
    }
    return FrameRead::frame;
}
} // namespace
auto read_frame_outcome(const int fd) -> FrameOutcome {
    std::array<std::byte, 4U> size{};
    const auto prefix = read_prefix(fd, size);
    if (prefix == FrameRead::closed) {
        return {.kind = FrameRead::closed, .error = Error::unavailable, .bytes = {}};
    }
    if (prefix != FrameRead::frame) {
        return {.kind = FrameRead::failed, .error = Error::unavailable, .bytes = {}};
    }
    std::size_t length{};
    for (const auto byte : size) {
        length = (length << 8U) | std::to_integer<unsigned int>(byte);
    }
    if (length == 0U || length > Limits::maximum_frame_bytes) {
        return {.kind = FrameRead::failed, .error = Error::denied, .bytes = {}};
    }
    Bytes result(length);
    const auto body = transfer(fd, result, false);
    if (!body) {
        return {.kind = FrameRead::failed, .error = body.error(), .bytes = {}};
    }
    return {.kind = FrameRead::frame, .bytes = std::move(result)};
}
auto read_frame(const int fd) -> Result<Bytes> {
    const auto outcome = read_frame_outcome(fd);
    if (outcome.kind != FrameRead::frame) {
        return std::unexpected{outcome.error};
    }
    return outcome.bytes;
}
auto channel_stop(const short revents, const CloseRead read, const bool work_finished) noexcept
    -> ChannelStop {
    if (events_contain(revents,
                       static_cast<unsigned int>(POLLERR) | static_cast<unsigned int>(POLLNVAL)) ||
        read == CloseRead::io_error) {
        return ChannelStop::failed;
    }
    if (read == CloseRead::empty) {
        return work_finished ? ChannelStop::finished : ChannelStop::failed;
    }
    const auto closed = poll_close(revents);
    if (closed == PollClose::none || read == CloseRead::bytes) {
        return ChannelStop::resume;
    }
    if (closed == PollClose::close && read == CloseRead::not_read) {
        return work_finished ? ChannelStop::finished : ChannelStop::failed;
    }
    return ChannelStop::failed;
}
auto connect_root_socket(const std::filesystem::path &path) -> Result<Descriptor> {
    const std::string name = path.string();
    if (name.empty() || name.size() >= sizeof(sockaddr_un::sun_path)) {
        return std::unexpected{Error::invalid_input};
    }
    struct stat metadata{};
    if (::lstat(path.c_str(), &metadata) != 0 || !S_ISSOCK(metadata.st_mode) ||
        metadata.st_uid != 0U) {
        return std::unexpected{Error::denied};
    }
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    std::ranges::copy(name, address.sun_path);
    Descriptor socket{::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0)};
    // INVARIANT: sockaddr_un and sockaddr share the initialized family prefix.
    if (socket.get() < 0 || ::connect(socket.get(), reinterpret_cast<const sockaddr *>(&address),
                                      sizeof(address)) != 0) {
        return std::unexpected{Error::unavailable};
    }
    ucred peer{};
    socklen_t size = sizeof(peer);
    if (::getsockopt(socket.get(), SOL_SOCKET, SO_PEERCRED, &peer, &size) != 0 ||
        size != sizeof(peer) || peer.uid != 0U || peer.pid <= 0) {
        return std::unexpected{Error::denied};
    }
    return socket;
}
auto helper_exchange(const std::filesystem::path &executable, std::vector<std::string> arguments,
                     const ByteView input) -> Result<Bytes> {
    std::array<int, 2U> pair{-1, -1};
    if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair.data()) != 0) {
        return std::unexpected{Error::unavailable};
    }
    Descriptor const parent{pair[0]};
    Descriptor child_endpoint{pair[1]};
    auto child = spawn(executable, std::move(arguments),
                       {{child_endpoint.get(), 0}, {child_endpoint.get(), 1}}, ::geteuid());
    if (!child) {
        return std::unexpected{child.error()};
    }
    child_endpoint = Descriptor{};
    Bytes request{input.begin(), input.end()};
    if (!transfer(parent.get(), request, true) || ::shutdown(parent.get(), SHUT_WR) != 0) {
        return std::unexpected{Error::unavailable};
    }
    Bytes output;
    const auto deadline = std::chrono::steady_clock::now() + io_timeout;
    std::array<std::byte, 4'096U> buffer{};
    for (;;) {
        const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
            deadline - std::chrono::steady_clock::now());
        if (!wait(parent.get(), POLLIN, remaining)) {
            return std::unexpected{Error::unavailable};
        }
        const ssize_t count = ::recv(parent.get(), buffer.data(), buffer.size(), MSG_DONTWAIT);
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count < 0) {
            return std::unexpected{Error::unavailable};
        }
        if (count == 0) {
            break;
        }
        // INVARIANT: positive count fits the receive buffer.
        const auto amount = static_cast<std::size_t>(count);
        if (amount > Limits::maximum_frame_bytes - output.size()) {
            return std::unexpected{Error::denied};
        }
        output.insert(output.end(), buffer.begin(), buffer.begin() + count);
    }
    const auto finished = child->finish(io_timeout);
    return finished ? Result<Bytes>{std::move(output)}
                    : Result<Bytes>{std::unexpected{finished.error()}};
}
} // namespace omarchy::privilege::inbox_runtime
