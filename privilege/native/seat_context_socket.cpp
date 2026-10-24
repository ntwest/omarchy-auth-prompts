#include "seat_context_socket.hpp"

#include "seat_popup_service.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <asm-generic/socket.h>
#include <bits/types/struct_iovec.h>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <expected>
#include <fcntl.h>
#include <filesystem>
#include <functional>
#include <limits>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <sys/poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>
#include <utility>

namespace omarchy::privilege {
namespace {

constexpr UserId root_uid{0U};
constexpr char socket_directory[]{"/run/omarchy-privilege-seat"};
constexpr char socket_path[]{"/run/omarchy-privilege-seat/verifier-context.sock"};
constexpr mode_t directory_mode{0711U};
constexpr mode_t socket_mode{0666U};
constexpr std::array request_magic{
    std::byte{'P'}, std::byte{'V'}, std::byte{'C'}, std::byte{'Q'}, std::byte{1},
};
constexpr std::array response_magic{
    std::byte{'P'}, std::byte{'V'}, std::byte{'C'}, std::byte{'R'}, std::byte{1},
};
constexpr std::size_t request_id_bytes{16U};
constexpr std::size_t digest_bytes{32U};
constexpr std::size_t boot_identity_bytes{32U};
constexpr std::size_t maximum_request_key_bytes{64U};
constexpr std::size_t maximum_machine_identity_bytes{512U};
constexpr std::size_t maximum_socket_address_bytes{108U};
constexpr std::size_t fingerprint_bytes{50U};
constexpr int context_packet_wait_milliseconds{1'000};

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

class BoundSocketPath final {
  public:
    BoundSocketPath(std::filesystem::path path, const struct stat &bound) noexcept
        : path_{std::move(path)}, device_{bound.st_dev}, inode_{bound.st_ino} {}
    BoundSocketPath(const BoundSocketPath &) = delete;
    auto operator=(const BoundSocketPath &) -> BoundSocketPath & = delete;
    BoundSocketPath(BoundSocketPath &&other) noexcept
        : path_{std::move(other.path_)}, device_{other.device_}, inode_{other.inode_},
          active_{std::exchange(other.active_, false)} {}
    auto operator=(BoundSocketPath &&other) noexcept -> BoundSocketPath & {
        if (this != &other) {
            cleanup();
            path_ = std::move(other.path_);
            device_ = other.device_;
            inode_ = other.inode_;
            active_ = std::exchange(other.active_, false);
        }
        return *this;
    }
    ~BoundSocketPath() { cleanup(); }

  private:
    auto cleanup() noexcept -> void {
        if (!active_) {
            return;
        }
        struct stat current{};
        if (::lstat(path_.c_str(), &current) == 0 && S_ISSOCK(current.st_mode) &&
            current.st_dev == device_ && current.st_ino == inode_) {
            (void)::unlink(path_.c_str());
        }
        active_ = false;
    }

    std::filesystem::path path_;
    dev_t device_{};
    ino_t inode_{};
    bool active_{true};
};

class Writer final {
  public:
    explicit Writer(const std::array<std::byte, 5U> &magic) {
        contents_.insert(contents_.end(), magic.begin(), magic.end());
    }

    [[nodiscard]] auto fixed(const ByteView value, const std::size_t expected) -> bool {
        return value.size() == expected && append(value);
    }
    [[nodiscard]] auto blob(const ByteView value, const std::size_t maximum) -> bool {
        return !value.empty() && value.size() <= maximum &&
               value.size() <= Limits::maximum_frame_bytes &&
               u32(static_cast<std::uint32_t>(value.size())) && append(value);
    }
    [[nodiscard]] auto u32(const std::uint32_t value) -> bool {
        std::array<std::byte, 4U> bytes{};
        for (std::size_t index{}; index < bytes.size(); ++index) {
            const auto shift = static_cast<unsigned int>((bytes.size() - 1U - index) * 8U);
            bytes[index] = static_cast<std::byte>((value >> shift) & 0xffU);
        }
        return append(bytes);
    }
    [[nodiscard]] auto u64(const std::uint64_t value) -> bool {
        std::array<std::byte, 8U> bytes{};
        for (std::size_t index{}; index < bytes.size(); ++index) {
            const auto shift = static_cast<unsigned int>((bytes.size() - 1U - index) * 8U);
            bytes[index] = static_cast<std::byte>((value >> shift) & 0xffU);
        }
        return append(bytes);
    }
    [[nodiscard]] auto take() noexcept -> Bytes { return std::move(contents_); }

  private:
    [[nodiscard]] auto append(const ByteView value) -> bool {
        if (value.size() > Limits::maximum_frame_bytes - contents_.size()) {
            return false;
        }
        contents_.insert(contents_.end(), value.begin(), value.end());
        return true;
    }

    Bytes contents_;
};

class Reader final {
  public:
    explicit Reader(const ByteView packet) : packet_{packet} {}

    [[nodiscard]] auto magic(const std::array<std::byte, 5U> &expected) -> bool {
        const auto value = take(expected.size());
        return value.has_value() && std::ranges::equal(*value, expected);
    }
    [[nodiscard]] auto fixed(const std::size_t count) -> std::optional<ByteView> {
        return take(count);
    }
    [[nodiscard]] auto blob(const std::size_t maximum) -> std::optional<ByteView> {
        const auto count = u32();
        if (!count.has_value() || *count == 0U || *count > maximum) {
            return std::nullopt;
        }
        return take(*count);
    }
    [[nodiscard]] auto u32() -> std::optional<std::size_t> {
        const auto bytes = take(4U);
        if (!bytes.has_value()) {
            return std::nullopt;
        }
        std::uint32_t result{};
        for (const std::byte value : *bytes) {
            result =
                static_cast<std::uint32_t>((result << 8U) | std::to_integer<unsigned int>(value));
        }
        return static_cast<std::size_t>(result);
    }
    [[nodiscard]] auto u64() -> std::optional<std::uint64_t> {
        const auto bytes = take(8U);
        if (!bytes.has_value()) {
            return std::nullopt;
        }
        std::uint64_t result{};
        for (const std::byte value : *bytes) {
            result = (result << 8U) | std::to_integer<unsigned int>(value);
        }
        return result;
    }
    [[nodiscard]] auto done() const noexcept -> bool { return offset_ == packet_.size(); }

  private:
    [[nodiscard]] auto take(const std::size_t count) -> std::optional<ByteView> {
        if (count > packet_.size() - offset_) {
            return std::nullopt;
        }
        const ByteView result = packet_.subspan(offset_, count);
        offset_ += count;
        return result;
    }

    ByteView packet_;
    std::size_t offset_{};
};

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
    std::array<char, 4'096U> contents{};
    const ssize_t count = ::read(file.get(), contents.data(), contents.size());
    if (count <= 0 || std::cmp_equal(count, contents.size())) {
        return std::nullopt;
    }
    const std::string_view line{contents.data(), static_cast<std::size_t>(count)};
    const std::size_t closing_parenthesis = line.rfind(')');
    if (closing_parenthesis == std::string_view::npos || closing_parenthesis + 2U >= line.size()) {
        return std::nullopt;
    }
    std::string_view fields = line.substr(closing_parenthesis + 2U);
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

[[nodiscard]] auto valid_reply_identity(const RootPopupReplyIdentity &value) -> bool {
    return !value.abstract_socket_address.empty() &&
           value.abstract_socket_address.size() <= maximum_socket_address_bytes &&
           value.abstract_socket_address.front() == std::byte{} && value.uid == root_uid &&
           value.pid > 0 && value.start_identity != 0U;
}

[[nodiscard]] auto nonzero(const ByteView value) noexcept -> bool {
    return std::ranges::any_of(value, [](const std::byte item) { return item != std::byte{}; });
}

[[nodiscard]] auto valid_fingerprint(const ByteView value) noexcept -> bool {
    if (value.size() != fingerprint_bytes ||
        !std::ranges::equal(value.first(7U), std::string_view{"SHA256:"},
                            [](const std::byte left, const char right) {
                                return std::to_integer<unsigned char>(left) ==
                                       static_cast<unsigned char>(right);
                            })) {
        return false;
    }
    return std::ranges::all_of(value.subspan(7U), [](const std::byte item) {
        const auto character = std::to_integer<unsigned char>(item);
        return (character >= static_cast<unsigned char>('A') &&
                character <= static_cast<unsigned char>('Z')) ||
               (character >= static_cast<unsigned char>('a') &&
                character <= static_cast<unsigned char>('z')) ||
               (character >= static_cast<unsigned char>('0') &&
                character <= static_cast<unsigned char>('9')) ||
               character == static_cast<unsigned char>('+') ||
               character == static_cast<unsigned char>('/');
    });
}

[[nodiscard]] auto valid_context(const PopupVerifierContext &value) -> bool {
    const Bytes expected_0406{std::byte{'0'}, std::byte{'4'}, std::byte{'0'}, std::byte{'6'}};
    const Bytes expected_0407{std::byte{'0'}, std::byte{'4'}, std::byte{'0'}, std::byte{'7'}};
    return nonzero(value.request_id.value) && !value.request_key.empty() &&
           value.request_key.size() <= maximum_request_key_bytes &&
           value.target_challenge_digest.value.size() == digest_bytes &&
           nonzero(value.target_challenge_digest.value) &&
           !value.issuer_broker.pinned_key.empty() &&
           value.issuer_broker.pinned_key.size() <= maximum_machine_identity_bytes &&
           value.issuer_boot_identity.value.size() == boot_identity_bytes &&
           nonzero(value.issuer_boot_identity.value) && !value.approval_seat.pinned_key.empty() &&
           value.approval_seat.pinned_key.size() <= maximum_machine_identity_bytes &&
           (value.selected_key_label == expected_0406 ||
            value.selected_key_label == expected_0407) &&
           valid_fingerprint(value.selected_key_fingerprint.value) &&
           valid_reply_identity(value.reply_receiver);
}

[[nodiscard]] auto packet_flags_are_safe(const int flags) noexcept -> bool {
    const auto unsigned_flags = static_cast<unsigned int>(flags);
    return std::bit_and<unsigned int>{}(unsigned_flags,
                                        static_cast<unsigned int>(MSG_TRUNC | MSG_CTRUNC)) == 0U;
}

[[nodiscard]] auto peer_identity(const int descriptor, const UserId expected_popup_uid)
    -> Result<ProcessIdentity> {
    ucred credentials{};
    socklen_t size = sizeof(credentials);
    if (::getsockopt(descriptor, SOL_SOCKET, SO_PEERCRED, &credentials, &size) != 0 ||
        size != sizeof(credentials) || credentials.pid <= 0 ||
        std::cmp_greater(credentials.pid, std::numeric_limits<ProcessId>::max()) ||
        static_cast<UserId>(credentials.uid) != expected_popup_uid) {
        return std::unexpected{Error::denied};
    }
    const auto pid = static_cast<ProcessId>(credentials.pid);
    const auto start_identity = process_start_identity(pid);
    if (!start_identity.has_value()) {
        return std::unexpected{Error::denied};
    }
    return ProcessIdentity{
        .uid = expected_popup_uid,
        .pid = pid,
        .start_identity = *start_identity,
    };
}

[[nodiscard]] auto wait_for_packet(const int descriptor) -> Result<void> {
    pollfd poll_descriptor{.fd = descriptor, .events = POLLIN, .revents = 0};
    const int waited = ::poll(&poll_descriptor, 1U, context_packet_wait_milliseconds);
    if (waited == 0) {
        return std::unexpected{Error::expired};
    }
    if (waited < 0) {
        return std::unexpected{Error::unavailable};
    }
    if (std::bit_and<short>{}(poll_descriptor.revents, POLLIN) == 0) {
        return std::unexpected{Error::unavailable};
    }
    return {};
}

[[nodiscard]] auto receive_packet(const int descriptor) -> Result<Bytes> {
    const auto ready = wait_for_packet(descriptor);
    if (!ready.has_value()) {
        return std::unexpected{ready.error()};
    }
    std::array<std::byte, Limits::maximum_frame_bytes + 1U> packet{};
    iovec payload{.iov_base = packet.data(), .iov_len = packet.size()};
    msghdr message{};
    message.msg_iov = &payload;
    message.msg_iovlen = 1U;
    const ssize_t count = ::recvmsg(descriptor, &message, 0);
    if (count < 0) {
        return std::unexpected{Error::unavailable};
    }
    if (!packet_flags_are_safe(message.msg_flags) ||
        std::cmp_greater(count, Limits::maximum_frame_bytes)) {
        return std::unexpected{Error::denied};
    }
    return Bytes(packet.begin(), packet.begin() + count);
}

[[nodiscard]] auto send_packet(const int descriptor, const ByteView packet) -> Result<void> {
    if (packet.empty() || packet.size() > Limits::maximum_frame_bytes ||
        ::send(descriptor, packet.data(), packet.size(), MSG_NOSIGNAL) !=
            static_cast<ssize_t>(packet.size())) {
        return std::unexpected{Error::unavailable};
    }
    return {};
}

[[nodiscard]] auto safe_directory() -> bool {
    if (::mkdir(socket_directory, directory_mode) != 0 && errno != EEXIST) {
        return false;
    }
    struct stat directory{};
    return ::lstat(socket_directory, &directory) == 0 && S_ISDIR(directory.st_mode) &&
           directory.st_uid == root_uid && directory.st_gid == root_uid &&
           (directory.st_mode & 0777U) == directory_mode;
}

[[nodiscard]] auto socket_address() -> sockaddr_un {
    sockaddr_un result{};
    result.sun_family = AF_UNIX;
    // INVARIANT: socket_path fits sun_path and result is zero initialized.
    std::memcpy(result.sun_path, socket_path, sizeof(socket_path) - 1U);
    return result;
}

class SeatServiceLookup final : public detail::VerifierContextLookup {
  public:
    explicit SeatServiceLookup(SeatPopupAdmissionService &service) noexcept : service_{service} {}

    [[nodiscard]] auto verifier_context(const PopupVerifierContextRequest &request)
        -> Result<PopupVerifierContext> override {
        return service_.verifier_context(request);
    }

  private:
    SeatPopupAdmissionService &service_;
};

} // namespace

class SeatContextSocket::Impl final {
  public:
    Impl(Descriptor listener, const UserId expected_popup_uid, const ProcessId server_pid,
         const ProcessStartIdentity server_start, SeatPopupAdmissionService &service) noexcept
        : listener_{std::move(listener)}, expected_popup_uid_{expected_popup_uid},
          server_pid_{server_pid}, server_start_{server_start}, service_{service} {}

    Descriptor listener_;
    std::unique_ptr<BoundSocketPath> path_;
    UserId expected_popup_uid_{};
    ProcessId server_pid_{};
    ProcessStartIdentity server_start_{};
    SeatPopupAdmissionService &service_;
};

auto encode_verifier_context_request(const PopupVerifierContextRequest &request) -> Result<Bytes> {
    Writer writer{request_magic};
    if (!writer.blob(request.admission_record, Limits::maximum_frame_bytes) ||
        !writer.blob(request.signature, Limits::maximum_frame_bytes) ||
        !writer.blob(request.card_record, Limits::maximum_frame_bytes)) {
        return std::unexpected{Error::invalid_input};
    }
    return writer.take();
}

auto decode_verifier_context_request(const ByteView packet) -> Result<VerifierContextEnvelope> {
    if (packet.empty() || packet.size() > Limits::maximum_frame_bytes) {
        return std::unexpected{Error::invalid_input};
    }
    Reader reader{packet};
    if (!reader.magic(request_magic)) {
        return std::unexpected{Error::invalid_input};
    }
    const auto admission = reader.blob(Limits::maximum_frame_bytes);
    const auto signature =
        admission.has_value() ? reader.blob(Limits::maximum_frame_bytes) : std::nullopt;
    const auto card =
        signature.has_value() ? reader.blob(Limits::maximum_frame_bytes) : std::nullopt;
    if (!admission.has_value() || !signature.has_value() || !card.has_value() || !reader.done()) {
        return std::unexpected{Error::invalid_input};
    }
    return VerifierContextEnvelope{
        .admission_record = Bytes(admission->begin(), admission->end()),
        .signature = Bytes(signature->begin(), signature->end()),
        .card_record = Bytes(card->begin(), card->end()),
    };
}

auto encode_verifier_context_response(const PopupVerifierContext &context) -> Result<Bytes> {
    if (!valid_context(context)) {
        return std::unexpected{Error::invalid_input};
    }
    Writer writer{response_magic};
    if (!writer.fixed(context.request_id.value, request_id_bytes) ||
        !writer.blob(context.request_key, maximum_request_key_bytes) ||
        !writer.fixed(context.target_challenge_digest.value, digest_bytes) ||
        !writer.blob(context.issuer_broker.pinned_key, maximum_machine_identity_bytes) ||
        !writer.fixed(context.issuer_boot_identity.value, boot_identity_bytes) ||
        !writer.blob(context.approval_seat.pinned_key, maximum_machine_identity_bytes) ||
        !writer.blob(context.selected_key_label, 4U) ||
        !writer.fixed(context.selected_key_fingerprint.value, fingerprint_bytes) ||
        !writer.blob(context.reply_receiver.abstract_socket_address,
                     maximum_socket_address_bytes) ||
        !writer.u32(context.reply_receiver.uid) ||
        !writer.u64(static_cast<std::uint64_t>(context.reply_receiver.pid)) ||
        !writer.u64(context.reply_receiver.start_identity)) {
        return std::unexpected{Error::invalid_input};
    }
    return writer.take();
}

auto decode_verifier_context_response(const ByteView packet) -> Result<PopupVerifierContext> {
    if (packet.empty() || packet.size() > Limits::maximum_frame_bytes) {
        return std::unexpected{Error::invalid_input};
    }
    Reader reader{packet};
    if (!reader.magic(response_magic)) {
        return std::unexpected{Error::invalid_input};
    }
    const auto request_id = reader.fixed(request_id_bytes);
    const auto request_key =
        request_id.has_value() ? reader.blob(maximum_request_key_bytes) : std::nullopt;
    const auto digest = request_key.has_value() ? reader.fixed(digest_bytes) : std::nullopt;
    const auto issuer =
        digest.has_value() ? reader.blob(maximum_machine_identity_bytes) : std::nullopt;
    const auto boot = issuer.has_value() ? reader.fixed(boot_identity_bytes) : std::nullopt;
    const auto seat = boot.has_value() ? reader.blob(maximum_machine_identity_bytes) : std::nullopt;
    const auto label = seat.has_value() ? reader.blob(4U) : std::nullopt;
    const auto fingerprint = label.has_value() ? reader.fixed(fingerprint_bytes) : std::nullopt;
    const auto address =
        fingerprint.has_value() ? reader.blob(maximum_socket_address_bytes) : std::nullopt;
    const auto uid = address.has_value() ? reader.u32() : std::nullopt;
    const auto pid = uid.has_value() ? reader.u64() : std::nullopt;
    const auto start = pid.has_value() ? reader.u64() : std::nullopt;
    if (!request_id.has_value() || !request_key.has_value() || !digest.has_value() ||
        !issuer.has_value() || !boot.has_value() || !seat.has_value() || !label.has_value() ||
        !fingerprint.has_value() || !address.has_value() || !uid.has_value() || !pid.has_value() ||
        !start.has_value() || !reader.done() ||
        *pid > static_cast<std::uint64_t>(std::numeric_limits<ProcessId>::max())) {
        return std::unexpected{Error::invalid_input};
    }
    PopupVerifierContext result{};
    result.request_key = Bytes(request_key->begin(), request_key->end());
    result.target_challenge_digest.value = Bytes(digest->begin(), digest->end());
    result.issuer_broker.pinned_key = Bytes(issuer->begin(), issuer->end());
    result.issuer_boot_identity.value = Bytes(boot->begin(), boot->end());
    result.approval_seat.pinned_key = Bytes(seat->begin(), seat->end());
    result.selected_key_label = Bytes(label->begin(), label->end());
    result.selected_key_fingerprint.value = Bytes(fingerprint->begin(), fingerprint->end());
    result.reply_receiver.abstract_socket_address = Bytes(address->begin(), address->end());
    result.reply_receiver.uid = static_cast<UserId>(*uid);
    result.reply_receiver.pid = static_cast<ProcessId>(*pid);
    result.reply_receiver.start_identity = *start;
    std::copy(request_id->begin(), request_id->end(), result.request_id.value.begin());
    if (!valid_context(result)) {
        return std::unexpected{Error::invalid_input};
    }
    return result;
}

namespace detail {

auto serve_verifier_context_connection_for_test(const int descriptor,
                                                const UserId expected_popup_uid,
                                                const RootPopupReplyIdentity &server_identity,
                                                VerifierContextLookup &lookup) -> Result<void> {
    if (descriptor < 0 || expected_popup_uid == root_uid || server_identity.uid != root_uid ||
        server_identity.pid <= 0 || server_identity.start_identity == 0U) {
        return std::unexpected{Error::denied};
    }
    const auto before = peer_identity(descriptor, expected_popup_uid);
    if (!before.has_value()) {
        return std::unexpected{before.error()};
    }
    const auto packet = receive_packet(descriptor);
    const auto after = peer_identity(descriptor, expected_popup_uid);
    if (!packet.has_value() || !after.has_value() || before->pid != after->pid ||
        before->start_identity != after->start_identity) {
        return std::unexpected{Error::denied};
    }
    const auto request = decode_verifier_context_request(*packet);
    if (!request.has_value()) {
        return std::unexpected{request.error()};
    }
    const auto context = lookup.verifier_context({
        .admission_record = request->admission_record,
        .signature = request->signature,
        .card_record = request->card_record,
    });
    if (!context.has_value() || !valid_reply_identity(context->reply_receiver) ||
        context->reply_receiver.uid != server_identity.uid ||
        context->reply_receiver.pid != server_identity.pid ||
        context->reply_receiver.start_identity != server_identity.start_identity) {
        return std::unexpected{context.has_value() ? Error::denied : context.error()};
    }
    const auto response = encode_verifier_context_response(*context);
    if (!response.has_value()) {
        return std::unexpected{response.error()};
    }
    return send_packet(descriptor, *response);
}

} // namespace detail

SeatContextSocket::SeatContextSocket(const int listener, const UserId expected_popup_uid,
                                     const ProcessId server_pid,
                                     const ProcessStartIdentity server_start,
                                     SeatPopupAdmissionService &service,
                                     ConstructionToken) noexcept {
    impl_ = std::make_unique<Impl>(Descriptor{listener}, expected_popup_uid, server_pid,
                                   server_start, service);
}

SeatContextSocket::~SeatContextSocket() = default;

auto SeatContextSocket::create(const UserId expected_popup_uid, SeatPopupAdmissionService &service)
    -> Result<std::unique_ptr<SeatContextSocket>> {
    if (::geteuid() != root_uid || expected_popup_uid == root_uid || !safe_directory()) {
        return std::unexpected{Error::denied};
    }
    const auto kernel_pid = ::getpid();
    if (kernel_pid <= 0 || std::cmp_greater(kernel_pid, std::numeric_limits<ProcessId>::max())) {
        return std::unexpected{Error::unavailable};
    }
    const auto pid = static_cast<ProcessId>(kernel_pid);
    const auto start = process_start_identity(pid);
    if (!start.has_value()) {
        return std::unexpected{Error::unavailable};
    }
    struct stat existing{};
    if (::lstat(socket_path, &existing) == 0 || errno != ENOENT) {
        return std::unexpected{Error::denied};
    }
    Descriptor listener{::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0)};
    if (!listener.valid()) {
        return std::unexpected{Error::unavailable};
    }
    const sockaddr_un address = socket_address();
    if (::bind(listener.get(),
               // INVARIANT: sockaddr_un begins with sa_family_t and is fully initialized.
               reinterpret_cast<const sockaddr *>(&address), sizeof(address)) != 0) {
        return std::unexpected{Error::unavailable};
    }
    struct stat bound{};
    if (::lstat(socket_path, &bound) != 0 || !S_ISSOCK(bound.st_mode)) {
        return std::unexpected{Error::unavailable};
    }
    BoundSocketPath bound_path{std::filesystem::path{socket_path}, bound};
    if (::chown(socket_path, root_uid, root_uid) != 0 || ::chmod(socket_path, socket_mode) != 0 ||
        ::lstat(socket_path, &bound) != 0 || bound.st_uid != root_uid || bound.st_gid != root_uid ||
        (bound.st_mode & 0777U) != socket_mode || ::listen(listener.get(), 16) != 0) {
        return std::unexpected{Error::denied};
    }
    auto socket = std::make_unique<SeatContextSocket>(listener.release(), expected_popup_uid, pid,
                                                      *start, service, ConstructionToken{});
    socket->impl_->path_ = std::make_unique<BoundSocketPath>(std::move(bound_path));
    return socket;
}

auto SeatContextSocket::serve_once() -> Result<void> {
    if (impl_ == nullptr || ::geteuid() != root_uid ||
        process_start_identity(impl_->server_pid_) != std::optional{impl_->server_start_}) {
        return std::unexpected{Error::denied};
    }
    const Descriptor peer{
        ::accept4(impl_->listener_.get(), nullptr, nullptr, SOCK_CLOEXEC | SOCK_NONBLOCK)};
    if (!peer.valid()) {
        return std::unexpected{Error::unavailable};
    }
    SeatServiceLookup lookup{impl_->service_};
    const RootPopupReplyIdentity server_identity{
        .abstract_socket_address = {},
        .uid = root_uid,
        .pid = impl_->server_pid_,
        .start_identity = impl_->server_start_,
    };
    // The helper compares the complete listener address returned by the service and the immutable
    // PUA, then compares these root process facts before replying.
    const auto handled = detail::serve_verifier_context_connection_for_test(
        peer.get(), impl_->expected_popup_uid_, server_identity, lookup);
    if (!handled.has_value()) {
        // The accepted packet was refused or unavailable. It is not a listener failure, so a
        // composed server loop can continue accepting later verifier connections.
        return {};
    }
    return {};
}

} // namespace omarchy::privilege
