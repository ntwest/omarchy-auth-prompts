#include "launcher.hpp"

#include "protocol.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <fcntl.h>
#include <limits>
#include <spawn.h>
#include <string_view>
#include <sys/poll.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#include <utility>
#include <vector>

namespace omarchy::privilege {
namespace {
constexpr char helper_path[] = "/usr/libexec/omarchy-privilege/privilege-verify";
constexpr std::size_t maximum_signature_bytes = 65'536U;
constexpr std::size_t maximum_key_bytes = 8'192U;
constexpr std::size_t maximum_response_bytes =
    Limits::maximum_frame_bytes + maximum_key_bytes + 32U;

class Descriptor final {
  public:
    explicit Descriptor(const int value = -1) noexcept : value_{value} {}
    Descriptor(const Descriptor &) = delete;
    auto operator=(const Descriptor &) -> Descriptor & = delete;
    Descriptor(Descriptor &&) = delete;
    auto operator=(Descriptor &&) -> Descriptor & = delete;
    ~Descriptor() {
        if (value_ >= 0) {
            (void)::close(value_);
        }
    }
    [[nodiscard]] auto get() const noexcept -> int { return value_; }
    auto reset() noexcept -> void {
        if (value_ >= 0) {
            (void)::close(value_);
        }
        value_ = -1;
    }

  private:
    int value_;
};

auto append_u32(Bytes &target, const std::size_t value) -> bool {
    if (value > std::numeric_limits<std::uint32_t>::max()) {
        return false;
    }
    const auto narrow = static_cast<std::uint32_t>(value);
    for (int shift = 24; shift >= 0; shift -= 8) {
        target.push_back(static_cast<std::byte>(narrow >> static_cast<unsigned int>(shift)));
    }
    return true;
}

auto append_field(Bytes &target, const ByteView source) -> bool {
    if (!append_u32(target, source.size())) {
        return false;
    }
    target.insert(target.end(), source.begin(), source.end());
    return true;
}

auto write_exact(const int descriptor, const ByteView data) -> bool {
    std::size_t position{};
    while (position < data.size()) {
        const auto count = ::write(descriptor, data.data() + position, data.size() - position);
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count <= 0) {
            return false;
        }
        position += static_cast<std::size_t>(count);
    }
    return true;
}

auto read_response(const int descriptor) -> Result<Bytes> {
    Bytes response;
    response.reserve(4096U);
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{5};
    std::array<std::byte, 4096> chunk{};
    for (;;) {
        const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
            deadline - std::chrono::steady_clock::now());
        if (remaining <= std::chrono::milliseconds{0}) {
            return std::unexpected{Error::unavailable};
        }
        struct pollfd ready{.fd = descriptor, .events = POLLIN, .revents = 0};
        const auto polled = ::poll(&ready, 1U, static_cast<int>(remaining.count()));
        if (polled < 0 && errno == EINTR) {
            continue;
        }
        if (polled <= 0) {
            return std::unexpected{Error::unavailable};
        }
        const auto count = ::read(descriptor, chunk.data(), chunk.size());
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count < 0 ||
            response.size() + static_cast<std::size_t>(count) > maximum_response_bytes) {
            return std::unexpected{Error::denied};
        }
        if (count == 0) {
            return response;
        }
        response.insert(response.end(), chunk.begin(),
                        chunk.begin() + static_cast<std::ptrdiff_t>(count));
    }
}

auto verified_output_matches(const ByteView response, const ByteView key, const ByteView frame)
    -> bool {
    constexpr std::array<std::byte, 6> prefix{
        std::byte{'P'}, std::byte{'V'}, std::byte{'F'}, std::byte{'Y'}, std::byte{1}, std::byte{4},
    };
    if (response.size() != prefix.size() + 8U + key.size() + frame.size() ||
        !std::ranges::equal(response.first(prefix.size()), prefix)) {
        return false;
    }
    std::size_t cursor = prefix.size();
    const auto parse_field = [&response, &cursor](const ByteView expected) -> bool {
        std::uint32_t size{};
        for (unsigned int position{}; position < 4U; ++position) {
            size = (size << 8U) | std::to_integer<std::uint8_t>(response[cursor++]);
        }
        if (size != expected.size()) {
            return false;
        }
        const bool equal = std::ranges::equal(response.subspan(cursor, size), expected);
        cursor += size;
        return equal;
    };
    return parse_field(key) && parse_field(frame) && cursor == response.size();
}

auto call_offline_helper(const ByteView request, const ByteView key, const ByteView frame)
    -> Result<void> {
    std::array<int, 2> input{};
    std::array<int, 2> output{};
    if (::pipe2(input.data(), O_CLOEXEC) != 0) {
        return std::unexpected{Error::unavailable};
    }
    Descriptor input_read{input[0]};
    Descriptor input_write{input[1]};
    if (::pipe2(output.data(), O_CLOEXEC) != 0) {
        return std::unexpected{Error::unavailable};
    }
    Descriptor output_read{output[0]};
    Descriptor output_write{output[1]};
    posix_spawn_file_actions_t actions{};
    if (::posix_spawn_file_actions_init(&actions) != 0) {
        return std::unexpected{Error::unavailable};
    }
    const auto actions_ready =
        ::posix_spawn_file_actions_adddup2(&actions, input_read.get(), STDIN_FILENO) == 0 &&
        ::posix_spawn_file_actions_adddup2(&actions, output_write.get(), STDOUT_FILENO) == 0 &&
        ::posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, "/dev/null", O_WRONLY, 0) ==
            0 &&
        ::posix_spawn_file_actions_addclosefrom_np(&actions, 3) == 0;
    int child{};
    char executable[] = "/usr/libexec/omarchy-privilege/privilege-verify";
    char role_option[] = "--role";
    char role[] = "approval";
    char purpose_option[] = "--purpose";
    char purpose[] = "approval";
    char *const argv[] = {
        executable, role_option, role, purpose_option, purpose, nullptr,
    };
    char *const environment[] = {nullptr};
    const auto started = actions_ready && ::posix_spawn(&child, helper_path, &actions, nullptr,
                                                        argv, environment) == 0;
    (void)::posix_spawn_file_actions_destroy(&actions);
    if (!started) {
        return std::unexpected{Error::unavailable};
    }
    input_read.reset();
    output_write.reset();
    const bool sent = write_exact(input_write.get(), request);
    input_write.reset();
    auto response = sent ? read_response(output_read.get())
                         : Result<Bytes>{std::unexpected{Error::unavailable}};
    output_read.reset();
    if (!response.has_value()) {
        (void)::syscall(SYS_kill, child, 9);
    }
    int status{};
    if (::waitpid(child, &status, 0) != child || !response.has_value() || status != 0 ||
        !verified_output_matches(*response, key, frame)) {
        return std::unexpected{Error::denied};
    }
    return {};
}
} // namespace

auto OfflineApprovalVerifier::verify(const Challenge &signed_challenge, const ByteView signature,
                                     const ByteView enrolled_public_key, const Route &route,
                                     const std::chrono::steady_clock::time_point target_deadline)
    -> Result<ApprovalReceipt> {
    const auto now = std::chrono::steady_clock::now();
    if (::geteuid() != 0 || signed_challenge.protocol_version != 1U ||
        signed_challenge.purpose != SignedPurpose::approval ||
        signed_challenge.execution_uid != 0U || signed_challenge.caller.uid != 1000U ||
        signed_challenge.route_id.value != route.id.value ||
        signed_challenge.policy_generation != route.policy_generation ||
        signed_challenge.requester.pinned_key != route.requester.pinned_key ||
        signed_challenge.target.pinned_key != route.target.pinned_key ||
        signed_challenge.seat.pinned_key != route.seat.pinned_key ||
        signed_challenge.selected_key.value != route.selected_key.value ||
        !std::ranges::equal(signed_challenge.selected_key.value, enrolled_public_key) ||
        signature.empty() || signature.size() > maximum_signature_bytes ||
        enrolled_public_key.empty() || enrolled_public_key.size() > maximum_key_bytes ||
        signed_challenge.approval_deadline <= std::chrono::nanoseconds{0} ||
        signed_challenge.approval_deadline > Limits::maximum_approval_duration ||
        target_deadline <= now || target_deadline - now > Limits::maximum_approval_duration) {
        return std::unexpected{Error::denied};
    }
    auto frame = encode_challenge(signed_challenge);
    Bytes helper_bytes;
    helper_bytes.reserve(sizeof(helper_path) - 1U);
    for (const char value : std::string_view{helper_path}) {
        helper_bytes.push_back(static_cast<std::byte>(static_cast<unsigned char>(value)));
    }
    if (!frame.has_value() || !measure_executable_identity(helper_bytes, 1000U).has_value()) {
        return std::unexpected{Error::denied};
    }
    Bytes request{
        std::byte{'P'}, std::byte{'V'}, std::byte{'R'}, std::byte{'Q'}, std::byte{1}, std::byte{4},
    };
    if (!append_field(request, enrolled_public_key) || !append_field(request, *frame) ||
        !append_field(request, signature) ||
        !call_offline_helper(request, enrolled_public_key, *frame).has_value()) {
        return std::unexpected{Error::denied};
    }
    return ApprovalReceipt{signed_challenge.request_id,
                           signed_challenge.nonce,
                           route.id,
                           route.profile,
                           route.selected_key,
                           signed_challenge.invocation,
                           std::move(*frame),
                           target_deadline};
}

} // namespace omarchy::privilege
