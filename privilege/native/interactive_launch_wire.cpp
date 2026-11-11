#include "interactive_launch_wire.hpp"

#include "broker_wire.hpp"
#include "scope.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <limits>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace omarchy::privilege {
namespace {

constexpr std::array<std::byte, 5> launch_magic{
    std::byte{'P'}, std::byte{'I'}, std::byte{'L'}, std::byte{'S'}, std::byte{1},
};
constexpr std::array<std::byte, 5> prepared_magic{
    std::byte{'P'}, std::byte{'I'}, std::byte{'L'}, std::byte{'A'}, std::byte{1},
};
constexpr std::array<std::byte, 5> acknowledgement_magic{
    std::byte{'P'}, std::byte{'I'}, std::byte{'L'}, std::byte{'K'}, std::byte{1},
};
constexpr std::array<std::byte, 5> release_magic{
    std::byte{'P'}, std::byte{'I'}, std::byte{'L'}, std::byte{'R'}, std::byte{1},
};
constexpr std::array<std::byte, 5> query_magic{
    std::byte{'P'}, std::byte{'I'}, std::byte{'L'}, std::byte{'Q'}, std::byte{1},
};
constexpr std::array<std::byte, 5> exit_magic{
    std::byte{'P'}, std::byte{'I'}, std::byte{'L'}, std::byte{'X'}, std::byte{1},
};
constexpr std::size_t maximum_environment_entries{32U};
constexpr std::size_t maximum_environment_bytes{16'384U};
constexpr std::size_t maximum_path_bytes{4'096U};
constexpr UserId interactive_uid{1'000U};

template <std::size_t Size>
[[nodiscard]] auto starts_with(const ByteView frame, const std::array<std::byte, Size> &magic)
    -> bool {
    return frame.size() >= magic.size() && std::ranges::equal(frame.first(magic.size()), magic);
}

[[nodiscard]] auto valid_error(const Error error) noexcept -> bool {
    return error <= Error::unknown_execution_outcome;
}

[[nodiscard]] auto nonzero(const RequestId &value) noexcept -> bool {
    return std::ranges::any_of(value.value,
                               [](const std::byte byte) { return byte != std::byte{}; });
}

[[nodiscard]] auto nonzero(const RouteId &value) noexcept -> bool {
    return std::ranges::any_of(value.value,
                               [](const std::byte byte) { return byte != std::byte{}; });
}

[[nodiscard]] auto nonzero(const Nonce &value) noexcept -> bool {
    return std::ranges::any_of(value.value,
                               [](const std::byte byte) { return byte != std::byte{}; });
}

[[nodiscard]] auto valid_bytes(const Bytes &value, const std::size_t maximum) noexcept -> bool {
    return !value.empty() && value.size() <= maximum &&
           std::ranges::none_of(value, [](const std::byte byte) { return byte == std::byte{}; });
}

[[nodiscard]] auto valid_environment(const std::string_view value) -> bool {
    const auto separator = value.find('=');
    if (separator == std::string_view::npos || separator == 0U || value.contains('\0')) {
        return false;
    }
    const std::string_view name = value.substr(0U, separator);
    const bool valid_name = (name.front() == '_' || (name.front() >= 'A' && name.front() <= 'Z') ||
                             (name.front() >= 'a' && name.front() <= 'z')) &&
                            std::ranges::all_of(name.substr(1U), [](const char character) {
                                return character == '_' || (character >= 'A' && character <= 'Z') ||
                                       (character >= 'a' && character <= 'z') ||
                                       (character >= '0' && character <= '9');
                            });
    return valid_name &&
           (name == "HOME" || name == "USER" || name == "LOGNAME" || name == "SHELL" ||
            name == "TERM" || name == "COLORTERM" || name == "LANG" || name == "TZ" ||
            name == "PATH" || name.starts_with("LC_"));
}

[[nodiscard]] auto valid_working_directory(const std::string &value) -> bool {
    if (value.empty() || value.size() > maximum_path_bytes || value.front() != '/' ||
        value.contains('\0')) {
        return false;
    }
    std::size_t position{};
    while (position < value.size()) {
        const std::size_t next = value.find('/', position + 1U);
        const std::string_view component{value.data() + position + 1U, next - position - 1U};
        if (component == "." || component == "..") {
            return false;
        }
        if (next == std::string::npos) {
            break;
        }
        position = next;
    }
    return !value.contains("//") && (value == "/" || value.back() != '/');
}

[[nodiscard]] auto valid_launch(const RouteId &route_id, const InteractiveLaunchRequest &request)
    -> bool {
    if (!nonzero(route_id) || request.argv.size() > Limits::maximum_arguments ||
        request.environment.size() > maximum_environment_entries ||
        !valid_working_directory(request.working_directory)) {
        return false;
    }
    std::size_t argv_total{};
    for (const Bytes &argument : request.argv) {
        if (!valid_bytes(argument, Limits::maximum_argument_bytes) ||
            argument.size() > Limits::maximum_aggregate_argument_bytes - argv_total) {
            return false;
        }
        argv_total += argument.size();
    }
    std::size_t environment_total{};
    for (const std::string &entry : request.environment) {
        if (entry.empty() || entry.size() > Limits::maximum_argument_bytes ||
            entry.size() > maximum_environment_bytes - environment_total ||
            !valid_environment(entry)) {
            return false;
        }
        environment_total += entry.size();
    }
    return request.topology == InteractiveStdioTopology::pty ||
           request.topology == InteractiveStdioTopology::pipes;
}

class Writer final {
  public:
    explicit Writer(const std::array<std::byte, 5> &magic) : contents_{magic.begin(), magic.end()} {
        contents_.reserve(Limits::maximum_frame_bytes);
    }

    [[nodiscard]] auto byte(const std::byte value) -> bool {
        if (contents_.size() == Limits::maximum_frame_bytes) {
            return false;
        }
        contents_.push_back(value);
        return true;
    }
    [[nodiscard]] auto u16(const std::uint16_t value) -> bool {
        return byte(static_cast<std::byte>(value >> 8U)) && byte(static_cast<std::byte>(value));
    }
    [[nodiscard]] auto u32(const std::uint32_t value) -> bool {
        for (int shift{24}; shift >= 0; shift -= 8) {
            if (!byte(static_cast<std::byte>(value >> static_cast<unsigned int>(shift)))) {
                return false;
            }
        }
        return true;
    }
    [[nodiscard]] auto u64(const std::uint64_t value) -> bool {
        for (int shift{56}; shift >= 0; shift -= 8) {
            if (!byte(static_cast<std::byte>(value >> static_cast<unsigned int>(shift)))) {
                return false;
            }
        }
        return true;
    }
    [[nodiscard]] auto bytes(const ByteView value) -> bool {
        if (value.size() > Limits::maximum_frame_bytes - contents_.size()) {
            return false;
        }
        contents_.insert(contents_.end(), value.begin(), value.end());
        return true;
    }
    [[nodiscard]] auto string(const std::string_view value) -> bool {
        if (value.size() > std::numeric_limits<std::uint16_t>::max() ||
            !u16(static_cast<std::uint16_t>(value.size()))) {
            return false;
        }
        return std::ranges::all_of(value, [this](const char character) {
            return byte(static_cast<std::byte>(static_cast<unsigned char>(character)));
        });
    }
    template <std::size_t Size>
    [[nodiscard]] auto identifier(const std::array<std::byte, Size> &value) -> bool {
        return bytes(value);
    }
    [[nodiscard]] auto release() && -> Bytes { return std::move(contents_); }

  private:
    Bytes contents_;
};

class Reader final {
  public:
    explicit Reader(const ByteView input) : input_{input} {}
    [[nodiscard]] auto at_end() const noexcept -> bool { return position_ == input_.size(); }
    [[nodiscard]] auto byte() -> Result<std::byte> {
        if (position_ == input_.size()) {
            return std::unexpected{Error::invalid_input};
        }
        return input_[position_++];
    }
    [[nodiscard]] auto u16() -> Result<std::uint16_t> {
        const auto first = byte();
        const auto second = byte();
        if (!first.has_value() || !second.has_value()) {
            return std::unexpected{Error::invalid_input};
        }
        const auto upper = static_cast<std::uint16_t>(std::to_integer<std::uint16_t>(*first) << 8U);
        return static_cast<std::uint16_t>(upper + std::to_integer<std::uint16_t>(*second));
    }
    [[nodiscard]] auto u32() -> Result<std::uint32_t> {
        std::uint32_t value{};
        for (std::size_t index{}; index < 4U; ++index) {
            const auto next = byte();
            if (!next.has_value()) {
                return std::unexpected{Error::invalid_input};
            }
            value = (value << 8U) | std::to_integer<std::uint32_t>(*next);
        }
        return value;
    }
    [[nodiscard]] auto u64() -> Result<std::uint64_t> {
        std::uint64_t value{};
        for (std::size_t index{}; index < 8U; ++index) {
            const auto next = byte();
            if (!next.has_value()) {
                return std::unexpected{Error::invalid_input};
            }
            value = (value << 8U) | std::to_integer<std::uint64_t>(*next);
        }
        return value;
    }
    [[nodiscard]] auto string() -> Result<std::string> {
        const auto size = u16();
        if (!size.has_value() || *size == 0U || *size > input_.size() - position_) {
            return std::unexpected{Error::invalid_input};
        }
        const auto length = static_cast<std::size_t>(*size);
        std::string value;
        value.reserve(length);
        for (std::size_t index{}; index < length; ++index) {
            value.push_back(static_cast<char>(std::to_integer<unsigned char>(input_[position_++])));
        }
        return value;
    }
    template <std::size_t Size>
    [[nodiscard]] auto identifier() -> Result<std::array<std::byte, Size>> {
        if (input_.size() - position_ < Size) {
            return std::unexpected{Error::invalid_input};
        }
        std::array<std::byte, Size> result{};
        std::ranges::copy(input_.subspan(position_, Size), result.begin());
        position_ += Size;
        return result;
    }

  private:
    ByteView input_;
    std::size_t position_{};
};

[[nodiscard]] auto valid_metadata(const BrokerPacketMetadata &metadata,
                                  const std::size_t descriptors) noexcept -> bool {
    return !metadata.packet_truncated && !metadata.control_truncated &&
           metadata.received_file_descriptors == descriptors;
}

[[nodiscard]] auto valid_launcher(const ProcessIdentity &launcher) noexcept -> bool {
    return launcher.pid > 0 && launcher.start_identity != 0U;
}

[[nodiscard]] auto encode_refusal(const std::array<std::byte, 5> &magic,
                                  const InteractiveWireRefusal &refusal) -> Result<Bytes> {
    if (!valid_error(refusal.error)) {
        return std::unexpected{Error::invalid_input};
    }
    Writer writer{magic};
    if (!writer.byte(std::byte{1}) || !writer.byte(static_cast<std::byte>(refusal.error))) {
        return std::unexpected{Error::invalid_input};
    }
    return std::move(writer).release();
}

[[nodiscard]] auto decode_refusal(Reader &reader) -> Result<InteractiveWireRefusal> {
    const auto error_byte = reader.byte();
    if (!error_byte.has_value() || !reader.at_end()) {
        return std::unexpected{Error::invalid_input};
    }
    const auto error = static_cast<Error>(std::to_integer<std::uint8_t>(*error_byte));
    return valid_error(error)
               ? Result<InteractiveWireRefusal>{InteractiveWireRefusal{.error = error}}
               : Result<InteractiveWireRefusal>{std::unexpected{Error::invalid_input}};
}

} // namespace

auto is_interactive_launch_request(const ByteView frame) -> bool {
    return starts_with(frame, launch_magic);
}

auto is_interactive_launch_acknowledgement(const ByteView frame) -> bool {
    return starts_with(frame, acknowledgement_magic);
}

auto is_interactive_exit_query(const ByteView frame) -> bool {
    return starts_with(frame, query_magic);
}

auto encode_interactive_launch_request(const RouteId &route_id,
                                       const InteractiveLaunchRequest &request) -> Result<Bytes> {
    if (!valid_launch(route_id, request)) {
        return std::unexpected{Error::invalid_input};
    }
    Writer writer{launch_magic};
    if (!writer.identifier(route_id.value) ||
        !writer.byte(static_cast<std::byte>(request.topology)) ||
        !writer.byte(static_cast<std::byte>(request.argv.size()))) {
        return std::unexpected{Error::invalid_input};
    }
    for (const Bytes &argument : request.argv) {
        std::string text;
        text.reserve(argument.size());
        for (const std::byte byte : argument) {
            text.push_back(static_cast<char>(std::to_integer<unsigned char>(byte)));
        }
        if (!writer.string(text)) {
            return std::unexpected{Error::invalid_input};
        }
    }
    if (!writer.string(request.working_directory) ||
        !writer.byte(static_cast<std::byte>(request.environment.size()))) {
        return std::unexpected{Error::invalid_input};
    }
    for (const std::string &entry : request.environment) {
        if (!writer.string(entry)) {
            return std::unexpected{Error::invalid_input};
        }
    }
    return std::move(writer).release();
}

auto decode_interactive_launch_request(const ByteView frame, const BrokerPacketMetadata &metadata)
    -> Result<std::pair<RouteId, InteractiveLaunchRequest>> {
    if (!starts_with(frame, launch_magic) || metadata.packet_truncated ||
        metadata.control_truncated) {
        return std::unexpected{Error::invalid_input};
    }
    Reader reader{frame.subspan(launch_magic.size())};
    const auto route = reader.identifier<16U>();
    const auto topology_byte = reader.byte();
    const auto argv_count = reader.byte();
    if (!route.has_value() || !topology_byte.has_value() || !argv_count.has_value()) {
        return std::unexpected{Error::invalid_input};
    }
    const auto topology =
        static_cast<InteractiveStdioTopology>(std::to_integer<std::uint8_t>(*topology_byte));
    if ((topology != InteractiveStdioTopology::pty &&
         topology != InteractiveStdioTopology::pipes) ||
        !valid_metadata(metadata, topology == InteractiveStdioTopology::pty ? 1U : 3U)) {
        return std::unexpected{Error::invalid_input};
    }
    Argv argv;
    argv.reserve(std::to_integer<std::uint8_t>(*argv_count));
    for (std::uint8_t index{}; index < std::to_integer<std::uint8_t>(*argv_count); ++index) {
        const auto argument = reader.string();
        if (!argument.has_value()) {
            return std::unexpected{Error::invalid_input};
        }
        Bytes encoded_argument;
        encoded_argument.reserve(argument->size());
        for (const char character : *argument) {
            encoded_argument.push_back(
                static_cast<std::byte>(static_cast<unsigned char>(character)));
        }
        argv.push_back(std::move(encoded_argument));
    }
    const auto working_directory = reader.string();
    const auto environment_count = reader.byte();
    if (!working_directory.has_value() || !environment_count.has_value()) {
        return std::unexpected{Error::invalid_input};
    }
    std::vector<std::string> environment;
    environment.reserve(std::to_integer<std::uint8_t>(*environment_count));
    for (std::uint8_t index{}; index < std::to_integer<std::uint8_t>(*environment_count); ++index) {
        const auto entry = reader.string();
        if (!entry.has_value()) {
            return std::unexpected{Error::invalid_input};
        }
        environment.push_back(*entry);
    }
    const RouteId route_id{.value = *route};
    InteractiveLaunchRequest request{
        .topology = topology,
        .argv = std::move(argv),
        .working_directory = *working_directory,
        .environment = std::move(environment),
    };
    return reader.at_end() && valid_launch(route_id, request)
               ? Result<std::pair<RouteId, InteractiveLaunchRequest>>{{route_id,
                                                                       std::move(request)}}
               : Result<std::pair<RouteId, InteractiveLaunchRequest>>{
                     std::unexpected{Error::invalid_input}};
}

auto encode_interactive_launch_reply(const InteractiveLaunchReply &reply) -> Result<Bytes> {
    if (const auto *const refusal = std::get_if<InteractiveWireRefusal>(&reply)) {
        return encode_refusal(prepared_magic, *refusal);
    }
    const auto *const prepared = std::get_if<InteractiveLaunchPrepared>(&reply);
    if (prepared == nullptr || !nonzero(prepared->route_id) || !nonzero(prepared->scope_id) ||
        !nonzero(prepared->acknowledgement_nonce) || prepared->uid != interactive_uid ||
        !valid_launcher(prepared->launcher) || prepared->remaining_lifetime.count() < 0) {
        return std::unexpected{Error::invalid_input};
    }
    Writer writer{prepared_magic};
    if (!writer.byte(std::byte{0}) || !writer.identifier(prepared->route_id.value) ||
        !writer.identifier(prepared->scope_id.value) ||
        !writer.identifier(prepared->acknowledgement_nonce.value) || !writer.u32(prepared->uid) ||
        !writer.u32(static_cast<std::uint32_t>(prepared->launcher.pid)) ||
        !writer.u64(prepared->launcher.start_identity) ||
        !writer.u64(static_cast<std::uint64_t>(prepared->remaining_lifetime.count()))) {
        return std::unexpected{Error::invalid_input};
    }
    return std::move(writer).release();
}

auto decode_interactive_launch_reply(const ByteView frame, const BrokerPacketMetadata &metadata)
    -> Result<InteractiveLaunchReply> {
    if (!starts_with(frame, prepared_magic) || metadata.packet_truncated ||
        metadata.control_truncated) {
        return std::unexpected{Error::invalid_input};
    }
    Reader reader{frame.subspan(prepared_magic.size())};
    const auto tag = reader.byte();
    if (!tag.has_value()) {
        return std::unexpected{Error::invalid_input};
    }
    if (*tag == std::byte{1}) {
        if (!valid_metadata(metadata, 0U)) {
            return std::unexpected{Error::invalid_input};
        }
        const auto refusal = decode_refusal(reader);
        return refusal.has_value()
                   ? Result<InteractiveLaunchReply>{*refusal}
                   : Result<InteractiveLaunchReply>{std::unexpected{refusal.error()}};
    }
    if (*tag != std::byte{0} || !valid_metadata(metadata, 1U)) {
        return std::unexpected{Error::invalid_input};
    }
    const auto route = reader.identifier<16U>();
    const auto scope = reader.identifier<16U>();
    const auto nonce = reader.identifier<32U>();
    const auto uid = reader.u32();
    const auto pid = reader.u32();
    const auto start = reader.u64();
    const auto remaining = reader.u64();
    if (!route.has_value() || !scope.has_value() || !nonce.has_value() || !uid.has_value() ||
        !pid.has_value() || !start.has_value() || !remaining.has_value() || !reader.at_end() ||
        *pid > static_cast<std::uint32_t>(std::numeric_limits<ProcessId>::max()) ||
        *remaining > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) {
        return std::unexpected{Error::invalid_input};
    }
    InteractiveLaunchPrepared prepared{
        .route_id = {.value = *route},
        .scope_id = {.value = *scope},
        .acknowledgement_nonce = {.value = *nonce},
        .uid = *uid,
        .launcher = {.uid = *uid, .pid = static_cast<ProcessId>(*pid), .start_identity = *start},
        .remaining_lifetime = std::chrono::nanoseconds{*remaining},
    };
    return nonzero(prepared.route_id) && nonzero(prepared.scope_id) &&
                   nonzero(prepared.acknowledgement_nonce) && prepared.uid == interactive_uid &&
                   valid_launcher(prepared.launcher)
               ? Result<InteractiveLaunchReply>{prepared}
               : Result<InteractiveLaunchReply>{std::unexpected{Error::invalid_input}};
}

auto encode_interactive_launch_acknowledgement(
    const InteractiveLaunchAcknowledgement &acknowledgement) -> Result<Bytes> {
    if (!nonzero(acknowledgement.route_id) || !nonzero(acknowledgement.scope_id) ||
        !nonzero(acknowledgement.acknowledgement_nonce) ||
        !valid_launcher(acknowledgement.launcher)) {
        return std::unexpected{Error::invalid_input};
    }
    Writer writer{acknowledgement_magic};
    if (!writer.identifier(acknowledgement.scope_id.value) ||
        !writer.identifier(acknowledgement.route_id.value) ||
        !writer.identifier(acknowledgement.acknowledgement_nonce.value) ||
        !writer.u32(static_cast<std::uint32_t>(acknowledgement.launcher.pid)) ||
        !writer.u64(acknowledgement.launcher.start_identity)) {
        return std::unexpected{Error::invalid_input};
    }
    return std::move(writer).release();
}

auto decode_interactive_launch_acknowledgement(const ByteView frame,
                                               const BrokerPacketMetadata &metadata)
    -> Result<InteractiveLaunchAcknowledgement> {
    if (!starts_with(frame, acknowledgement_magic) || !valid_metadata(metadata, 0U)) {
        return std::unexpected{Error::invalid_input};
    }
    Reader reader{frame.subspan(acknowledgement_magic.size())};
    const auto scope = reader.identifier<16U>();
    const auto route = reader.identifier<16U>();
    const auto nonce = reader.identifier<32U>();
    const auto pid = reader.u32();
    const auto start = reader.u64();
    if (!scope.has_value() || !route.has_value() || !nonce.has_value() || !pid.has_value() ||
        !start.has_value() || !reader.at_end() ||
        *pid > static_cast<std::uint32_t>(std::numeric_limits<ProcessId>::max())) {
        return std::unexpected{Error::invalid_input};
    }
    const InteractiveLaunchAcknowledgement acknowledgement{
        .scope_id = {.value = *scope},
        .route_id = {.value = *route},
        .acknowledgement_nonce = {.value = *nonce},
        .launcher =
            {
                .uid = interactive_uid,
                .pid = static_cast<ProcessId>(*pid),
                .start_identity = *start,
            },
    };
    return nonzero(acknowledgement.scope_id) && nonzero(acknowledgement.route_id) &&
                   nonzero(acknowledgement.acknowledgement_nonce) &&
                   valid_launcher(acknowledgement.launcher)
               ? Result<InteractiveLaunchAcknowledgement>{acknowledgement}
               : Result<InteractiveLaunchAcknowledgement>{std::unexpected{Error::invalid_input}};
}

auto encode_interactive_release_reply(const InteractiveReleaseReply &reply) -> Result<Bytes> {
    if (const auto *const refusal = std::get_if<InteractiveWireRefusal>(&reply)) {
        return encode_refusal(release_magic, *refusal);
    }
    const auto *const confirmed = std::get_if<InteractiveReleaseConfirmed>(&reply);
    if (confirmed == nullptr || !nonzero(confirmed->route_id) || !nonzero(confirmed->scope_id) ||
        !nonzero(confirmed->acknowledgement_nonce) || !valid_launcher(confirmed->launcher)) {
        return std::unexpected{Error::invalid_input};
    }
    Writer writer{release_magic};
    if (!writer.byte(std::byte{0}) || !writer.identifier(confirmed->route_id.value) ||
        !writer.identifier(confirmed->scope_id.value) ||
        !writer.identifier(confirmed->acknowledgement_nonce.value) ||
        !writer.u32(static_cast<std::uint32_t>(confirmed->launcher.pid)) ||
        !writer.u64(confirmed->launcher.start_identity)) {
        return std::unexpected{Error::invalid_input};
    }
    return std::move(writer).release();
}

auto decode_interactive_release_reply(const ByteView frame, const BrokerPacketMetadata &metadata)
    -> Result<InteractiveReleaseReply> {
    if (!starts_with(frame, release_magic) || !valid_metadata(metadata, 0U)) {
        return std::unexpected{Error::invalid_input};
    }
    Reader reader{frame.subspan(release_magic.size())};
    const auto tag = reader.byte();
    if (!tag.has_value()) {
        return std::unexpected{Error::invalid_input};
    }
    if (*tag == std::byte{1}) {
        const auto refusal = decode_refusal(reader);
        return refusal.has_value()
                   ? Result<InteractiveReleaseReply>{*refusal}
                   : Result<InteractiveReleaseReply>{std::unexpected{refusal.error()}};
    }
    if (*tag != std::byte{0}) {
        return std::unexpected{Error::invalid_input};
    }
    const auto route = reader.identifier<16U>();
    const auto scope = reader.identifier<16U>();
    const auto nonce = reader.identifier<32U>();
    const auto pid = reader.u32();
    const auto start = reader.u64();
    if (!route.has_value() || !scope.has_value() || !nonce.has_value() || !pid.has_value() ||
        !start.has_value() || !reader.at_end() ||
        *pid > static_cast<std::uint32_t>(std::numeric_limits<ProcessId>::max())) {
        return std::unexpected{Error::invalid_input};
    }
    InteractiveReleaseConfirmed confirmed{
        .route_id = {.value = *route},
        .scope_id = {.value = *scope},
        .acknowledgement_nonce = {.value = *nonce},
        .launcher =
            {
                .uid = interactive_uid,
                .pid = static_cast<ProcessId>(*pid),
                .start_identity = *start,
            },
    };
    return nonzero(confirmed.route_id) && nonzero(confirmed.scope_id) &&
                   nonzero(confirmed.acknowledgement_nonce) && valid_launcher(confirmed.launcher)
               ? Result<InteractiveReleaseReply>{confirmed}
               : Result<InteractiveReleaseReply>{std::unexpected{Error::invalid_input}};
}

auto encode_interactive_exit_query(const InteractiveExitQuery &query) -> Result<Bytes> {
    if (!nonzero(query.route_id) || !nonzero(query.scope_id)) {
        return std::unexpected{Error::invalid_input};
    }
    Writer writer{query_magic};
    return writer.identifier(query.route_id.value) && writer.identifier(query.scope_id.value)
               ? Result<Bytes>{std::move(writer).release()}
               : Result<Bytes>{std::unexpected{Error::invalid_input}};
}

auto decode_interactive_exit_query(const ByteView frame, const BrokerPacketMetadata &metadata)
    -> Result<InteractiveExitQuery> {
    if (!starts_with(frame, query_magic) || !valid_metadata(metadata, 0U)) {
        return std::unexpected{Error::invalid_input};
    }
    Reader reader{frame.subspan(query_magic.size())};
    const auto route = reader.identifier<16U>();
    const auto scope = reader.identifier<16U>();
    if (!route.has_value() || !scope.has_value() || !reader.at_end()) {
        return std::unexpected{Error::invalid_input};
    }
    const InteractiveExitQuery query{.route_id = {.value = *route}, .scope_id = {.value = *scope}};
    return nonzero(query.route_id) && nonzero(query.scope_id)
               ? Result<InteractiveExitQuery>{query}
               : Result<InteractiveExitQuery>{std::unexpected{Error::invalid_input}};
}

auto encode_interactive_exit_reply(const InteractiveExitReply &reply) -> Result<Bytes> {
    if (const auto *const refusal = std::get_if<InteractiveWireRefusal>(&reply)) {
        return encode_refusal(exit_magic, *refusal);
    }
    const auto *const record = std::get_if<InteractiveExitRecord>(&reply);
    if (record == nullptr || !nonzero(record->route_id) || !nonzero(record->scope_id) ||
        !valid_launcher(record->launcher)) {
        return std::unexpected{Error::invalid_input};
    }
    Writer writer{exit_magic};
    if (!writer.byte(std::byte{0}) || !writer.identifier(record->route_id.value) ||
        !writer.identifier(record->scope_id.value) ||
        !writer.u32(static_cast<std::uint32_t>(record->launcher.pid)) ||
        !writer.u64(record->launcher.start_identity)) {
        return std::unexpected{Error::invalid_input};
    }
    if (std::holds_alternative<InteractiveExitRunning>(record->state)) {
        return writer.byte(std::byte{0}) ? Result<Bytes>{std::move(writer).release()}
                                         : Result<Bytes>{std::unexpected{Error::invalid_input}};
    }
    if (const auto *const exited = std::get_if<InteractiveExitExited>(&record->state)) {
        return writer.byte(std::byte{1}) && writer.byte(static_cast<std::byte>(exited->exit_code))
                   ? Result<Bytes>{std::move(writer).release()}
                   : Result<Bytes>{std::unexpected{Error::invalid_input}};
    }
    if (const auto *const signaled = std::get_if<InteractiveExitSignaled>(&record->state)) {
        return signaled->signal != 0U && writer.byte(std::byte{2}) &&
                       writer.byte(static_cast<std::byte>(signaled->signal))
                   ? Result<Bytes>{std::move(writer).release()}
                   : Result<Bytes>{std::unexpected{Error::invalid_input}};
    }
    return writer.byte(std::byte{3}) ? Result<Bytes>{std::move(writer).release()}
                                     : Result<Bytes>{std::unexpected{Error::invalid_input}};
}

auto decode_interactive_exit_reply(const ByteView frame, const BrokerPacketMetadata &metadata)
    -> Result<InteractiveExitReply> {
    if (!starts_with(frame, exit_magic) || !valid_metadata(metadata, 0U)) {
        return std::unexpected{Error::invalid_input};
    }
    Reader reader{frame.subspan(exit_magic.size())};
    const auto tag = reader.byte();
    if (!tag.has_value()) {
        return std::unexpected{Error::invalid_input};
    }
    if (*tag == std::byte{1}) {
        const auto refusal = decode_refusal(reader);
        return refusal.has_value() ? Result<InteractiveExitReply>{*refusal}
                                   : Result<InteractiveExitReply>{std::unexpected{refusal.error()}};
    }
    if (*tag != std::byte{0}) {
        return std::unexpected{Error::invalid_input};
    }
    const auto route = reader.identifier<16U>();
    const auto scope = reader.identifier<16U>();
    const auto pid = reader.u32();
    const auto start = reader.u64();
    const auto state_tag = reader.byte();
    if (!route.has_value() || !scope.has_value() || !pid.has_value() || !start.has_value() ||
        !state_tag.has_value() ||
        *pid > static_cast<std::uint32_t>(std::numeric_limits<ProcessId>::max())) {
        return std::unexpected{Error::invalid_input};
    }
    InteractiveExitState state;
    if (*state_tag == std::byte{0}) {
        state = InteractiveExitRunning{};
    } else if (*state_tag == std::byte{1}) {
        const auto exit_code = reader.byte();
        if (!exit_code.has_value()) {
            return std::unexpected{Error::invalid_input};
        }
        state = InteractiveExitExited{.exit_code = std::to_integer<std::uint8_t>(*exit_code)};
    } else if (*state_tag == std::byte{2}) {
        const auto signal = reader.byte();
        if (!signal.has_value() || *signal == std::byte{0}) {
            return std::unexpected{Error::invalid_input};
        }
        state = InteractiveExitSignaled{.signal = std::to_integer<std::uint8_t>(*signal)};
    } else if (*state_tag == std::byte{3}) {
        state = InteractiveExitUnknown{};
    } else {
        return std::unexpected{Error::invalid_input};
    }
    InteractiveExitRecord record{
        .route_id = {.value = *route},
        .scope_id = {.value = *scope},
        .launcher =
            {
                .uid = interactive_uid,
                .pid = static_cast<ProcessId>(*pid),
                .start_identity = *start,
            },
        .state = state,
    };
    return reader.at_end() && nonzero(record.route_id) && nonzero(record.scope_id) &&
                   valid_launcher(record.launcher)
               ? Result<InteractiveExitReply>{record}
               : Result<InteractiveExitReply>{std::unexpected{Error::invalid_input}};
}

} // namespace omarchy::privilege
