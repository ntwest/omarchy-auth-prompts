#include "root_popup_reply_endpoint.hpp"

#include "seat_popup_service.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <asm-generic/socket.h>
#include <bits/types/struct_iovec.h>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <expected>
#include <fcntl.h>
#include <functional>
#include <limits>
#include <memory>
#include <optional>
#include <string.h> // NOLINT(modernize-deprecated-headers): explicit_bzero has no C++ header.
#include <string>
#include <string_view>
#include <sys/poll.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>
#include <utility>

namespace omarchy::privilege {
namespace {

constexpr UserId root_uid{0U};
constexpr std::size_t request_id_hex_bytes{32U};
constexpr std::size_t request_key_hex_bytes{32U};
constexpr std::size_t request_key_bytes{16U};
constexpr std::size_t reply_header_bytes{1U + request_id_hex_bytes + request_key_hex_bytes};
constexpr std::size_t maximum_pin_bytes{1'024U};
constexpr std::size_t maximum_reply_bytes{reply_header_bytes + maximum_pin_bytes};
constexpr std::string_view abstract_prefix{"omarchy-privilege-root-"};

class Descriptor final {
  public:
    explicit Descriptor(const int descriptor = -1) noexcept : descriptor_{descriptor} {}
    Descriptor(const Descriptor &) = delete;
    auto operator=(const Descriptor &) -> Descriptor & = delete;
    Descriptor(Descriptor &&other) noexcept : descriptor_{std::exchange(other.descriptor_, -1)} {}
    auto operator=(Descriptor &&other) noexcept -> Descriptor & {
        if (this != &other) {
            reset(other.release());
        }
        return *this;
    }
    ~Descriptor() { reset(); }

    [[nodiscard]] auto get() const noexcept -> int { return descriptor_; }
    [[nodiscard]] auto valid() const noexcept -> bool { return descriptor_ >= 0; }
    [[nodiscard]] auto release() noexcept -> int { return std::exchange(descriptor_, -1); }
    auto reset(const int replacement = -1) noexcept -> void {
        if (descriptor_ >= 0) {
            (void)::close(descriptor_);
        }
        descriptor_ = replacement;
    }

  private:
    int descriptor_;
};

class WipeBytes final {
  public:
    explicit WipeBytes(Bytes &value) noexcept : value_{value} {}
    WipeBytes(const WipeBytes &) = delete;
    auto operator=(const WipeBytes &) -> WipeBytes & = delete;
    WipeBytes(WipeBytes &&) = delete;
    auto operator=(WipeBytes &&) -> WipeBytes & = delete;
    ~WipeBytes() {
        if (!value_.empty()) {
            ::explicit_bzero(value_.data(), value_.size());
        }
    }

  private:
    Bytes &value_;
};

[[nodiscard]] auto nonzero(const RequestId &request_id) noexcept -> bool {
    return std::ranges::any_of(request_id.value,
                               [](const std::byte value) { return value != std::byte{}; });
}

[[nodiscard]] auto hex_value(const std::byte value) noexcept -> std::optional<unsigned int> {
    const unsigned int character = std::to_integer<unsigned char>(value);
    if (character >= static_cast<unsigned int>('0') &&
        character <= static_cast<unsigned int>('9')) {
        return character - static_cast<unsigned int>('0');
    }
    if (character >= static_cast<unsigned int>('a') &&
        character <= static_cast<unsigned int>('f')) {
        return character - static_cast<unsigned int>('a') + 10U;
    }
    return std::nullopt;
}

template <std::size_t Size>
[[nodiscard]] auto decode_hex(const ByteView input, std::array<std::byte, Size> &output) noexcept
    -> bool {
    if (input.size() != Size * 2U) {
        return false;
    }
    for (std::size_t index{}; index < Size; ++index) {
        const auto high = hex_value(input[index * 2U]);
        const auto low = hex_value(input[index * 2U + 1U]);
        if (!high.has_value() || !low.has_value()) {
            return false;
        }
        output[index] = static_cast<std::byte>((*high << 4U) | *low);
    }
    return true;
}

[[nodiscard]] auto process_start_identity(const ProcessId pid)
    -> std::optional<ProcessStartIdentity> {
    if (pid <= 0) {
        return std::nullopt;
    }
    const std::string path = "/proc/" + std::to_string(pid) + "/stat";
    const Descriptor file{::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW)};
    if (!file.valid()) {
        return std::nullopt;
    }
    std::array<char, 4'096U> content{};
    const ssize_t count = ::read(file.get(), content.data(), content.size());
    if (count <= 0 || std::cmp_equal(count, content.size())) {
        return std::nullopt;
    }
    const std::string_view line{content.data(), static_cast<std::size_t>(count)};
    const std::size_t close = line.rfind(')');
    if (close == std::string_view::npos || close + 2U >= line.size()) {
        return std::nullopt;
    }
    std::string_view fields = line.substr(close + 2U);
    for (std::size_t field{}; field < 19U; ++field) {
        const std::size_t separator = fields.find(' ');
        if (separator == std::string_view::npos || separator + 1U >= fields.size()) {
            return std::nullopt;
        }
        fields.remove_prefix(separator + 1U);
    }
    const std::size_t separator = fields.find(' ');
    const std::string_view value = fields.substr(0U, separator);
    if (value.empty()) {
        return std::nullopt;
    }
    ProcessStartIdentity result{};
    for (const char character : value) {
        if (character < '0' || character > '9') {
            return std::nullopt;
        }
        const auto digit = static_cast<ProcessStartIdentity>(character - '0');
        if (result > (std::numeric_limits<ProcessStartIdentity>::max() - digit) / 10U) {
            return std::nullopt;
        }
        result = result * 10U + digit;
    }
    return result == 0U ? std::nullopt : std::optional{result};
}

[[nodiscard]] auto abstract_address() -> Result<RootPopupReplyIdentity> {
    std::array<std::byte, 16U> random{};
    if (::getrandom(random.data(), random.size(), 0U) != static_cast<ssize_t>(random.size())) {
        return std::unexpected{Error::unavailable};
    }
    constexpr std::string_view digits{"0123456789abcdef"};
    Bytes address;
    address.reserve(1U + abstract_prefix.size() + random.size() * 2U);
    address.push_back(std::byte{});
    for (const char character : abstract_prefix) {
        address.push_back(static_cast<std::byte>(static_cast<unsigned char>(character)));
    }
    for (const std::byte value : random) {
        const auto byte = std::to_integer<unsigned char>(value);
        address.push_back(static_cast<std::byte>(static_cast<unsigned char>(digits[byte >> 4U])));
        address.push_back(static_cast<std::byte>(static_cast<unsigned char>(digits[byte & 0x0fU])));
    }
    return RootPopupReplyIdentity{.abstract_socket_address = std::move(address)};
}

[[nodiscard]] auto socket_address(const Bytes &abstract_address) -> Result<sockaddr_un> {
    if (abstract_address.empty() || abstract_address.size() > sizeof(sockaddr_un::sun_path) ||
        abstract_address.front() != std::byte{}) {
        return std::unexpected{Error::invalid_input};
    }
    sockaddr_un result{};
    result.sun_family = AF_UNIX;
    for (std::size_t index{}; index < abstract_address.size(); ++index) {
        result.sun_path[index] =
            static_cast<char>(std::to_integer<unsigned char>(abstract_address[index]));
    }
    return result;
}

[[nodiscard]] auto poll_timeout(const std::chrono::nanoseconds deadline) -> Result<int> {
    const auto now = std::chrono::duration_cast<std::chrono::nanoseconds>(
        std::chrono::steady_clock::now().time_since_epoch());
    if (deadline <= now) {
        return std::unexpected{Error::expired};
    }
    const auto remaining = deadline - now;
    const auto milliseconds = std::chrono::ceil<std::chrono::milliseconds>(remaining);
    if (milliseconds.count() > std::numeric_limits<int>::max()) {
        return std::numeric_limits<int>::max();
    }
    return static_cast<int>(milliseconds.count());
}

[[nodiscard]] auto wait_readable(const int descriptor, const std::chrono::nanoseconds deadline,
                                 const SeatPopupReplyGuard *guard) -> Result<void> {
    constexpr auto failure_events = static_cast<short>(POLLERR | POLLHUP | POLLNVAL);
    for (;;) {
        if (guard != nullptr) {
            const auto live = guard->check();
            if (!live.has_value()) {
                return std::unexpected{live.error()};
            }
        }
        const auto timeout = poll_timeout(deadline);
        if (!timeout.has_value()) {
            return std::unexpected{timeout.error()};
        }
        pollfd waiting{.fd = descriptor, .events = POLLIN, .revents = 0};
        const int result =
            ::poll(&waiting, 1U, guard == nullptr ? *timeout : std::min(*timeout, 50));
        if (result == 0) {
            continue;
        }
        if (result < 0) {
            if (errno == EINTR) {
                continue;
            }
            return std::unexpected{Error::unavailable};
        }
        if (std::bit_and<short>{}(waiting.revents, failure_events) != 0) {
            return std::unexpected{Error::denied};
        }
        if (std::bit_and<short>{}(waiting.revents, static_cast<short>(POLLIN)) != 0) {
            return {};
        }
        return std::unexpected{Error::denied};
    }
}

} // namespace

namespace detail {

auto wait_for_popup_reply(const int descriptor, const std::chrono::nanoseconds deadline,
                          const SeatPopupReplyGuard *guard) -> Result<void> {
    return wait_readable(descriptor, deadline, guard);
}

auto accepts_popup_reply_flags(const int flags) noexcept -> bool {
    constexpr int forbidden = MSG_TRUNC | MSG_CTRUNC;
    return std::bit_and<int>{}(flags, forbidden) == 0;
}

auto send_popup_reply_receipt(const int descriptor) noexcept -> bool {
    constexpr std::array receipt{
        std::byte{'P'},
        std::byte{'R'},
        std::byte{'A'},
        std::byte{'1'},
    };
    for (;;) {
        const ssize_t sent = ::send(descriptor, receipt.data(), receipt.size(), MSG_NOSIGNAL);
        if (std::cmp_equal(sent, receipt.size())) {
            return true;
        }
        if (sent < 0 && errno == EINTR) {
            continue;
        }
        return false;
    }
}

} // namespace detail

namespace {

class RootPopupReplySocketEndpoint final : public RootPopupReplyEndpoint {
  public:
    RootPopupReplySocketEndpoint(Descriptor listener, RootPopupReplyIdentity identity,
                                 const UserId expected_popup_uid) noexcept
        : listener_{std::move(listener)}, identity_{std::move(identity)},
          expected_popup_uid_{expected_popup_uid} {}

    [[nodiscard]] auto identity() const -> const RootPopupReplyIdentity & override {
        return identity_;
    }

    [[nodiscard]] auto receive_pin(const RequestId &request_id, const ByteView request_key,
                                   const std::chrono::nanoseconds deadline)
        -> Result<Bytes> override {
        return receive_pin_guarded(request_id, request_key, deadline, nullptr);
    }

    [[nodiscard]] auto receive_pin_guarded(const RequestId &request_id, const ByteView request_key,
                                           const std::chrono::nanoseconds deadline,
                                           const SeatPopupReplyGuard *guard)
        -> Result<Bytes> override {
        if (consumed_ || !listener_.valid() || !nonzero(request_id)) {
            return std::unexpected{Error::denied};
        }
        consumed_ = true;
        const Descriptor listener{std::move(listener_)};
        const auto listener_ready = detail::wait_for_popup_reply(listener.get(), deadline, guard);
        if (!listener_ready.has_value()) {
            return std::unexpected{listener_ready.error()};
        }
        const Descriptor peer{
            ::accept4(listener.get(), nullptr, nullptr, SOCK_CLOEXEC | SOCK_NONBLOCK)};
        if (!peer.valid()) {
            return std::unexpected{Error::unavailable};
        }
        ucred credentials{};
        socklen_t credential_size = sizeof(credentials);
        if (::getsockopt(peer.get(), SOL_SOCKET, SO_PEERCRED, &credentials, &credential_size) !=
                0 ||
            credential_size != sizeof(credentials) || credentials.pid <= 0 ||
            credentials.uid != expected_popup_uid_) {
            return std::unexpected{Error::denied};
        }
        const auto before = process_start_identity(static_cast<ProcessId>(credentials.pid));
        if (!before.has_value()) {
            return std::unexpected{Error::denied};
        }
        Bytes frame(maximum_reply_bytes + 1U);
        WipeBytes const wipe{frame};
        iovec payload{.iov_base = frame.data(), .iov_len = frame.size()};
        msghdr message{};
        message.msg_iov = &payload;
        message.msg_iovlen = 1U;
        ssize_t count{};
        for (;;) {
            const auto peer_ready = detail::wait_for_popup_reply(peer.get(), deadline, guard);
            if (!peer_ready.has_value()) {
                return std::unexpected{peer_ready.error()};
            }
            count = ::recvmsg(peer.get(), &message, 0);
            if (count >= 0) {
                break;
            }
            if (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK) {
                return std::unexpected{Error::unavailable};
            }
        }
        const auto after = process_start_identity(static_cast<ProcessId>(credentials.pid));
        if (count < 0 || !detail::accepts_popup_reply_flags(message.msg_flags) ||
            !after.has_value() || *before != *after ||
            std::cmp_greater(count, maximum_reply_bytes)) {
            return std::unexpected{Error::denied};
        }
        if (!poll_timeout(deadline).has_value()) {
            return std::unexpected{Error::expired};
        }
        frame.resize(static_cast<std::size_t>(count));
        auto decoded = decode_root_popup_reply_frame(frame, request_id, request_key);
        if (!decoded.has_value()) {
            return std::unexpected{decoded.error()};
        }
        if (!detail::send_popup_reply_receipt(peer.get())) {
            return std::unexpected{Error::denied};
        }
        if (!decoded->has_value()) {
            return std::unexpected{Error::denied};
        }
        return std::move(*decoded.value());
    }

  private:
    Descriptor listener_;
    RootPopupReplyIdentity identity_;
    UserId expected_popup_uid_{};
    bool consumed_{};
};

} // namespace

auto decode_root_popup_reply_frame(const ByteView frame, const RequestId &request_id,
                                   const ByteView request_key) -> Result<std::optional<Bytes>> {
    if (!nonzero(request_id) || request_key.size() != request_key_hex_bytes ||
        frame.size() < reply_header_bytes || frame.size() > maximum_reply_bytes ||
        (frame.front() != std::byte{'A'} && frame.front() != std::byte{'C'})) {
        return std::unexpected{Error::invalid_input};
    }
    RequestId supplied_request{};
    std::array<std::byte, request_key_bytes> supplied_request_key{};
    std::array<std::byte, request_key_bytes> expected_request_key{};
    if (!decode_hex(frame.subspan(1U, request_id_hex_bytes), supplied_request.value) ||
        !decode_hex(frame.subspan(1U + request_id_hex_bytes, request_key_hex_bytes),
                    supplied_request_key) ||
        !decode_hex(request_key, expected_request_key) ||
        supplied_request.value != request_id.value ||
        supplied_request_key != expected_request_key) {
        return std::unexpected{Error::denied};
    }
    if (frame.front() == std::byte{'C'}) {
        return frame.size() == reply_header_bytes
                   ? std::optional<Bytes>{}
                   : Result<std::optional<Bytes>>{std::unexpected{Error::invalid_input}};
    }
    if (frame.size() == reply_header_bytes) {
        return std::unexpected{Error::invalid_input};
    }
    Bytes pin;
    pin.reserve(frame.size() - reply_header_bytes);
    for (const std::byte value : frame.subspan(reply_header_bytes)) {
        const auto character = std::to_integer<unsigned char>(value);
        if (character == 0U || character == static_cast<unsigned char>('\n') ||
            character == static_cast<unsigned char>('\r')) {
            if (!pin.empty()) {
                ::explicit_bzero(pin.data(), pin.size());
            }
            return std::unexpected{Error::invalid_input};
        }
        pin.push_back(value);
    }
    return std::optional{std::move(pin)};
}

RootPopupReplySocketListener::RootPopupReplySocketListener(const UserId expected_popup_uid,
                                                           const ProcessId server_pid,
                                                           const ProcessStartIdentity server_start,
                                                           ConstructionToken) noexcept
    : expected_popup_uid_{expected_popup_uid}, server_pid_{server_pid},
      server_start_{server_start} {}

RootPopupReplySocketListener::~RootPopupReplySocketListener() = default;

auto RootPopupReplySocketListener::create(const UserId expected_popup_uid)
    -> Result<std::unique_ptr<RootPopupReplySocketListener>> {
    const auto server_pid = static_cast<ProcessId>(::getpid());
    const auto server_start = process_start_identity(server_pid);
    if (::geteuid() != root_uid || expected_popup_uid == root_uid || !server_start.has_value()) {
        return std::unexpected{Error::denied};
    }
    return std::make_unique<RootPopupReplySocketListener>(expected_popup_uid, server_pid,
                                                          *server_start, ConstructionToken{});
}

auto RootPopupReplySocketListener::open(const RequestId &request_id)
    -> Result<std::unique_ptr<RootPopupReplyEndpoint>> {
    if (!nonzero(request_id) || ::geteuid() != root_uid || expected_popup_uid_ == root_uid ||
        server_pid_ != static_cast<ProcessId>(::getpid()) ||
        process_start_identity(server_pid_) != std::optional{server_start_}) {
        return std::unexpected{Error::denied};
    }
    auto identity = abstract_address();
    if (!identity.has_value()) {
        return std::unexpected{identity.error()};
    }
    identity->uid = root_uid;
    identity->pid = server_pid_;
    identity->start_identity = server_start_;
    const auto address = socket_address(identity->abstract_socket_address);
    if (!address.has_value()) {
        return std::unexpected{address.error()};
    }
    Descriptor listener{::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0)};
    if (!listener.valid()) {
        return std::unexpected{Error::unavailable};
    }
    const auto address_size = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) +
                                                     identity->abstract_socket_address.size());
    // INVARIANT: address is a fully initialized sockaddr_un with sa_family_t first.
    if (::bind(listener.get(), reinterpret_cast<const sockaddr *>(&*address), address_size) != 0 ||
        ::listen(listener.get(), 1) != 0) {
        return std::unexpected{Error::unavailable};
    }
    return std::make_unique<RootPopupReplySocketEndpoint>(std::move(listener), std::move(*identity),
                                                          expected_popup_uid_);
}

} // namespace omarchy::privilege
