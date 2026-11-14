#include "broker_wire.hpp"
#include "broker.hpp"
#include "scope.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <limits>
#include <optional>
#include <span>
#include <utility>
#include <variant>

namespace omarchy::privilege {
namespace {

constexpr std::array<std::byte, 5> request_magic{
    std::byte{'P'}, std::byte{'R'}, std::byte{'P'}, std::byte{'C'}, std::byte{1},
};
constexpr std::array<std::byte, 5> response_magic{
    std::byte{'P'}, std::byte{'R'}, std::byte{'P'}, std::byte{'S'}, std::byte{1},
};
constexpr std::array<std::byte, 5> scoped_relay_magic{
    std::byte{'P'}, std::byte{'R'}, std::byte{'L'}, std::byte{'R'}, std::byte{1},
};
constexpr std::array<std::byte, 5> scoped_relay_response_magic{
    std::byte{'P'}, std::byte{'R'}, std::byte{'L'}, std::byte{'A'}, std::byte{1},
};
constexpr std::array<std::byte, 5> origin_relay_request_magic{
    std::byte{'P'}, std::byte{'R'}, std::byte{'A'}, std::byte{'Q'}, std::byte{1},
};
constexpr std::array<std::byte, 5> origin_relay_response_magic{
    std::byte{'P'}, std::byte{'R'}, std::byte{'A'}, std::byte{'A'}, std::byte{1},
};
constexpr std::size_t operation_offset{request_magic.size()};
constexpr std::size_t header_size{operation_offset + 1U};
constexpr std::size_t route_id_bytes{16U};
constexpr std::size_t scoped_relay_frame_size{scoped_relay_magic.size() + route_id_bytes};
constexpr std::size_t scoped_relay_success_frame_size{
    scoped_relay_response_magic.size() + 1U + route_id_bytes + route_id_bytes,
};
constexpr std::size_t scoped_relay_refusal_frame_size{scoped_relay_response_magic.size() + 2U};
constexpr std::byte scoped_relay_success_tag{0};
constexpr std::byte scoped_relay_refusal_tag{0xff};
constexpr std::byte origin_relay_activate_operation{0};
constexpr std::byte origin_relay_preflight_operation{1};
constexpr std::byte origin_relay_success_tag{0};
constexpr std::byte origin_relay_refusal_tag{0xff};

[[nodiscard]] auto has_nul(const ByteView value) -> bool {
    return std::ranges::find(value, std::byte{0}) != value.end();
}

[[nodiscard]] auto valid_field(const ByteView value) -> bool {
    return !value.empty() && value.size() <= Limits::maximum_frame_bytes && !has_nul(value);
}

[[nodiscard]] auto valid_route_id(const RouteId &route_id) -> bool {
    return std::ranges::any_of(route_id.value,
                               [](const std::byte value) { return value != std::byte{}; });
}

[[nodiscard]] auto valid_request_id(const RequestId &request_id) -> bool {
    return std::ranges::any_of(request_id.value,
                               [](const std::byte value) { return value != std::byte{}; });
}

[[nodiscard]] auto valid_origin_digest(const ChallengeDigest &digest) -> bool {
    return digest.value.size() == 32U;
}

[[nodiscard]] auto valid_origin_boot_identity(const BootIdentity &identity) -> bool {
    return !identity.value.empty() && identity.value.size() <= Limits::maximum_frame_bytes;
}

[[nodiscard]] auto valid_origin_operation(const std::byte operation) noexcept -> bool {
    return operation == origin_relay_activate_operation ||
           operation == origin_relay_preflight_operation;
}

[[nodiscard]] auto valid_error(const Error error) noexcept -> bool {
    return error <= Error::unknown_execution_outcome;
}

[[nodiscard]] auto valid_operation(const BrokerOperation operation) -> bool {
    switch (operation) {
    case BrokerOperation::open:
    case BrokerOperation::launch:
    case BrokerOperation::classify:
    case BrokerOperation::prepare:
    case BrokerOperation::approve:
    case BrokerOperation::cancel:
    case BrokerOperation::list:
    case BrokerOperation::status:
    case BrokerOperation::close:
        return true;
    }
    return false;
}

[[nodiscard]] auto operation_to_wire(const BrokerOperation operation) -> Result<std::byte> {
    switch (operation) {
    case BrokerOperation::open:
        return std::byte{1};
    case BrokerOperation::launch:
        return std::byte{2};
    case BrokerOperation::classify:
        return std::byte{3};
    case BrokerOperation::prepare:
        return std::byte{4};
    case BrokerOperation::approve:
        return std::byte{5};
    case BrokerOperation::cancel:
        return std::byte{6};
    case BrokerOperation::list:
        return std::byte{7};
    case BrokerOperation::status:
        return std::byte{8};
    case BrokerOperation::close:
        return std::byte{9};
    }
    return std::unexpected{Error::unsupported_operation};
}

class Writer final {
  public:
    Writer() { contents_.reserve(header_size); }

    [[nodiscard]] auto append_byte(const std::byte value) -> bool {
        if (contents_.size() == Limits::maximum_frame_bytes) {
            return false;
        }
        contents_.push_back(value);
        return true;
    }

    [[nodiscard]] auto append_u32(const std::uint32_t value) -> bool {
        for (int shift{24}; shift >= 0; shift -= 8) {
            if (!append_byte(static_cast<std::byte>(value >> static_cast<unsigned int>(shift)))) {
                return false;
            }
        }
        return true;
    }

    [[nodiscard]] auto append_u64(const std::uint64_t value) -> bool {
        for (int shift{56}; shift >= 0; shift -= 8) {
            if (!append_byte(static_cast<std::byte>(value >> static_cast<unsigned int>(shift)))) {
                return false;
            }
        }
        return true;
    }

    [[nodiscard]] auto append_bytes(const ByteView value) -> bool {
        if (value.size() > Limits::maximum_frame_bytes - contents_.size()) {
            return false;
        }
        contents_.insert(contents_.end(), value.begin(), value.end());
        return true;
    }

    [[nodiscard]] auto append_blob(const ByteView value) -> bool {
        if (!valid_field(value) || value.size() > std::numeric_limits<std::uint32_t>::max()) {
            return false;
        }
        return append_u32(static_cast<std::uint32_t>(value.size())) && append_bytes(value);
    }

    [[nodiscard]] auto append_binary_blob(const ByteView value) -> bool {
        if (value.empty() || value.size() > Limits::maximum_frame_bytes ||
            value.size() > std::numeric_limits<std::uint32_t>::max()) {
            return false;
        }
        return append_u32(static_cast<std::uint32_t>(value.size())) && append_bytes(value);
    }

    template <std::size_t Size>
    [[nodiscard]] auto append_identifier(const std::array<std::byte, Size> &value) -> bool {
        return append_bytes(value);
    }

    [[nodiscard]] auto release() && -> Bytes { return std::move(contents_); }

  private:
    Bytes contents_;
};

class Reader final {
  public:
    explicit Reader(const ByteView input) : input_{input} {}

    [[nodiscard]] auto at_end() const noexcept -> bool { return position_ == input_.size(); }

    [[nodiscard]] auto read_byte() -> Result<std::byte> {
        if (position_ == input_.size()) {
            return std::unexpected{Error::invalid_input};
        }
        return input_[position_++];
    }

    [[nodiscard]] auto read_u32() -> Result<std::uint32_t> {
        std::uint32_t value{};
        for (unsigned int index{}; index < 4U; ++index) {
            const auto byte = read_byte();
            if (!byte.has_value()) {
                return std::unexpected{byte.error()};
            }
            value = (value << 8U) | std::to_integer<std::uint8_t>(*byte);
        }
        return value;
    }

    [[nodiscard]] auto read_u64() -> Result<std::uint64_t> {
        std::uint64_t value{};
        for (unsigned int index{}; index < 8U; ++index) {
            const auto byte = read_byte();
            if (!byte.has_value()) {
                return std::unexpected{byte.error()};
            }
            value = (value << 8U) | std::to_integer<std::uint8_t>(*byte);
        }
        return value;
    }

    [[nodiscard]] auto read_blob() -> Result<Bytes> {
        const auto size = read_u32();
        if (!size.has_value() || *size == 0U || *size > Limits::maximum_frame_bytes ||
            *size > input_.size() - position_) {
            return std::unexpected{Error::invalid_input};
        }
        const auto length = static_cast<std::size_t>(*size);
        const ByteView value = input_.subspan(position_, length);
        position_ += length;
        if (!valid_field(value)) {
            return std::unexpected{Error::invalid_input};
        }
        return Bytes{value.begin(), value.end()};
    }

    [[nodiscard]] auto read_binary_blob() -> Result<Bytes> {
        const auto size = read_u32();
        if (!size.has_value() || *size == 0U || *size > Limits::maximum_frame_bytes ||
            *size > input_.size() - position_) {
            return std::unexpected{Error::invalid_input};
        }
        const auto length = static_cast<std::size_t>(*size);
        const ByteView value = input_.subspan(position_, length);
        position_ += length;
        return Bytes{value.begin(), value.end()};
    }

    template <std::size_t Size>
    [[nodiscard]] auto read_identifier() -> Result<std::array<std::byte, Size>> {
        if (input_.size() - position_ < Size) {
            return std::unexpected{Error::invalid_input};
        }
        std::array<std::byte, Size> value{};
        std::ranges::copy(input_.subspan(position_, Size), value.begin());
        position_ += Size;
        return value;
    }

  private:
    ByteView input_;
    std::size_t position_{};
};

[[nodiscard]] auto write_argv(Writer &writer, const Argv &argv) -> bool {
    if (argv.empty() || argv.size() > Limits::maximum_arguments ||
        argv.size() > std::numeric_limits<std::uint32_t>::max() ||
        !writer.append_u32(static_cast<std::uint32_t>(argv.size()))) {
        return false;
    }
    std::size_t aggregate{};
    for (const Bytes &argument : argv) {
        if (argument.size() > Limits::maximum_argument_bytes ||
            argument.size() > Limits::maximum_aggregate_argument_bytes - aggregate ||
            !writer.append_blob(argument)) {
            return false;
        }
        aggregate += argument.size();
    }
    return true;
}

[[nodiscard]] auto read_argv(Reader &reader) -> Result<Argv> {
    const auto count = reader.read_u32();
    if (!count.has_value() || *count == 0U || *count > Limits::maximum_arguments) {
        return std::unexpected{Error::invalid_input};
    }
    Argv argv;
    argv.reserve(*count);
    std::size_t aggregate{};
    for (std::uint32_t index{}; index < *count; ++index) {
        auto argument = reader.read_blob();
        if (!argument.has_value() || argument->size() > Limits::maximum_argument_bytes ||
            argument->size() > Limits::maximum_aggregate_argument_bytes - aggregate) {
            return std::unexpected{Error::invalid_input};
        }
        aggregate += argument->size();
        argv.push_back(std::move(*argument));
    }
    return argv;
}

[[nodiscard]] auto write_invocation(Writer &writer, const Invocation &invocation) -> bool {
    return write_argv(writer, invocation.argv) && writer.append_blob(invocation.executable.path) &&
           writer.append_blob(invocation.executable.file_identity) &&
           writer.append_blob(invocation.working_directory) &&
           writer.append_blob(invocation.environment_policy.digest) &&
           invocation.stdin_policy == StdinPolicy::closed && writer.append_byte(std::byte{0}) &&
           writer.append_blob(invocation.output_recipient.machine.pinned_key) &&
           writer.append_u32(invocation.output_recipient.uid);
}

[[nodiscard]] auto read_invocation(Reader &reader) -> Result<Invocation> {
    auto argv = read_argv(reader);
    auto executable_path = reader.read_blob();
    auto executable_identity = reader.read_blob();
    auto working_directory = reader.read_blob();
    auto environment_policy = reader.read_blob();
    const auto stdin_policy = reader.read_byte();
    auto output_machine = reader.read_blob();
    const auto output_uid = reader.read_u32();
    if (!argv.has_value() || !executable_path.has_value() || !executable_identity.has_value() ||
        !working_directory.has_value() || !environment_policy.has_value() ||
        !stdin_policy.has_value() || *stdin_policy != std::byte{0} || !output_machine.has_value() ||
        !output_uid.has_value()) {
        return std::unexpected{Error::invalid_input};
    }
    return Invocation{
        .argv = std::move(*argv),
        .executable =
            {
                .path = std::move(*executable_path),
                .file_identity = std::move(*executable_identity),
            },
        .working_directory = std::move(*working_directory),
        .environment_policy = {.digest = std::move(*environment_policy)},
        .stdin_policy = StdinPolicy::closed,
        .output_recipient =
            {
                .machine = {.pinned_key = std::move(*output_machine)},
                .uid = *output_uid,
            },
    };
}

[[nodiscard]] auto write_approval(Writer &writer, const Approval &approval) -> bool {
    if (approval.protocol_version != 1U || approval.purpose != SignedPurpose::approval ||
        !approval.user_present || !approval.user_verified) {
        return false;
    }
    return writer.append_u32(approval.protocol_version) &&
           writer.append_identifier(approval.request_id.value) &&
           writer.append_identifier(approval.route_id.value) &&
           writer.append_identifier(approval.nonce.value) &&
           writer.append_blob(approval.challenge_digest.value) &&
           writer.append_blob(approval.selected_key.value) &&
           writer.append_blob(approval.signature) && writer.append_byte(std::byte{1}) &&
           writer.append_byte(std::byte{1});
}

[[nodiscard]] auto read_approval(Reader &reader) -> Result<Approval> {
    const auto protocol_version = reader.read_u32();
    const auto request_id = reader.read_identifier<16>();
    const auto route_id = reader.read_identifier<16>();
    const auto nonce = reader.read_identifier<32>();
    auto digest = reader.read_blob();
    auto selected_key = reader.read_blob();
    auto signature = reader.read_blob();
    const auto user_present = reader.read_byte();
    const auto user_verified = reader.read_byte();
    if (!protocol_version.has_value() || *protocol_version != 1U || !request_id.has_value() ||
        !route_id.has_value() || !nonce.has_value() || !digest.has_value() ||
        !selected_key.has_value() || !signature.has_value() || !user_present.has_value() ||
        !user_verified.has_value() || *user_present != std::byte{1} ||
        *user_verified != std::byte{1}) {
        return std::unexpected{Error::invalid_input};
    }
    return Approval{
        .protocol_version = *protocol_version,
        .purpose = SignedPurpose::approval,
        .request_id = {.value = *request_id},
        .route_id = {.value = *route_id},
        .nonce = {.value = *nonce},
        .challenge_digest = {.value = std::move(*digest)},
        .selected_key = {.value = std::move(*selected_key)},
        .signature = std::move(*signature),
        .user_present = true,
        .user_verified = true,
    };
}

[[nodiscard]] auto encode_payload(Writer &writer, const Request &request) -> bool {
    switch (request.operation) {
    case BrokerOperation::open: {
        const auto *const payload = std::get_if<OpenRequest>(&request.payload);
        return payload != nullptr && payload->requested_lifetime > std::chrono::nanoseconds{0} &&
               payload->requested_lifetime.count() <= std::numeric_limits<std::int64_t>::max() &&
               writer.append_identifier(payload->route_id.value) &&
               writer.append_u64(static_cast<std::uint64_t>(payload->requested_lifetime.count())) &&
               writer.append_blob(payload->selected_key.value) &&
               (payload->key_scope == LeaseKeyScope::route_set || writer.append_byte(std::byte{1}));
    }
    case BrokerOperation::launch: {
        const auto *const payload = std::get_if<LaunchRequest>(&request.payload);
        return payload != nullptr && writer.append_identifier(payload->route_id.value) &&
               write_argv(writer, payload->argv);
    }
    case BrokerOperation::classify:
        return std::holds_alternative<ClassifyRequest>(request.payload);
    case BrokerOperation::prepare: {
        const auto *const payload = std::get_if<PrepareRequest>(&request.payload);
        return payload != nullptr && writer.append_identifier(payload->request_id.value) &&
               write_invocation(writer, payload->invocation);
    }
    case BrokerOperation::approve: {
        const auto *const payload = std::get_if<ApproveRequest>(&request.payload);
        return payload != nullptr && write_approval(writer, payload->approval);
    }
    case BrokerOperation::cancel: {
        const auto *const payload = std::get_if<CancelRequest>(&request.payload);
        return payload != nullptr && writer.append_identifier(payload->request_id.value);
    }
    case BrokerOperation::list:
        return std::holds_alternative<ListRequest>(request.payload);
    case BrokerOperation::status: {
        const auto *const payload = std::get_if<StatusRequest>(&request.payload);
        return payload != nullptr && writer.append_identifier(payload->request_id.value);
    }
    case BrokerOperation::close: {
        const auto *const payload = std::get_if<CloseRequest>(&request.payload);
        return payload != nullptr && writer.append_identifier(payload->route_id.value);
    }
    }
    return false;
}

[[nodiscard]] auto decode_payload(Reader &reader, const BrokerOperation operation)
    -> Result<Request> {
    switch (operation) {
    case BrokerOperation::open: {
        const auto route_id = reader.read_identifier<16>();
        const auto lifetime = reader.read_u64();
        auto selected_key = reader.read_blob();
        if (!route_id.has_value() || !lifetime.has_value() || *lifetime == 0U ||
            *lifetime > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()) ||
            !selected_key.has_value()) {
            return std::unexpected{Error::invalid_input};
        }
        // One optional trailing byte narrows the lease; absent means the whole route set.
        auto key_scope = LeaseKeyScope::route_set;
        if (!reader.at_end()) {
            const auto scope_byte = reader.read_byte();
            if (!scope_byte.has_value() || *scope_byte != std::byte{1}) {
                return std::unexpected{Error::invalid_input};
            }
            key_scope = LeaseKeyScope::selected_only;
        }
        return Request{
            .operation = operation,
            .payload =
                OpenRequest{
                    .route_id = {.value = *route_id},
                    .requested_lifetime =
                        std::chrono::nanoseconds{static_cast<std::int64_t>(*lifetime)},
                    .selected_key = {.value = std::move(*selected_key)},
                    .key_scope = key_scope,
                },
        };
    }
    case BrokerOperation::launch: {
        const auto route_id = reader.read_identifier<16>();
        auto argv = read_argv(reader);
        if (!route_id.has_value() || !argv.has_value()) {
            return std::unexpected{Error::invalid_input};
        }
        return Request{
            .operation = operation,
            .payload = LaunchRequest{.route_id = {.value = *route_id}, .argv = std::move(*argv)},
        };
    }
    case BrokerOperation::classify:
        return Request{.operation = operation, .payload = ClassifyRequest{}};
    case BrokerOperation::prepare: {
        const auto request_id = reader.read_identifier<16>();
        auto invocation = read_invocation(reader);
        if (!request_id.has_value() || !invocation.has_value()) {
            return std::unexpected{Error::invalid_input};
        }
        return Request{
            .operation = operation,
            .payload =
                PrepareRequest{
                    .request_id = {.value = *request_id},
                    .invocation = std::move(*invocation),
                },
        };
    }
    case BrokerOperation::approve: {
        auto approval = read_approval(reader);
        if (!approval.has_value()) {
            return std::unexpected{approval.error()};
        }
        return Request{
            .operation = operation,
            .payload = ApproveRequest{.approval = std::move(*approval)},
        };
    }
    case BrokerOperation::cancel: {
        const auto request_id = reader.read_identifier<16>();
        if (!request_id.has_value()) {
            return std::unexpected{request_id.error()};
        }
        return Request{
            .operation = operation,
            .payload = CancelRequest{.request_id = {.value = *request_id}},
        };
    }
    case BrokerOperation::list:
        return Request{.operation = operation, .payload = ListRequest{}};
    case BrokerOperation::status: {
        const auto request_id = reader.read_identifier<16>();
        if (!request_id.has_value()) {
            return std::unexpected{request_id.error()};
        }
        return Request{
            .operation = operation,
            .payload = StatusRequest{.request_id = {.value = *request_id}},
        };
    }
    case BrokerOperation::close: {
        const auto route_id = reader.read_identifier<16>();
        if (!route_id.has_value()) {
            return std::unexpected{route_id.error()};
        }
        return Request{
            .operation = operation,
            .payload = CloseRequest{.route_id = {.value = *route_id}},
        };
    }
    }
    return std::unexpected{Error::invalid_input};
}

[[nodiscard]] auto operation_from_wire(const std::byte value) -> Result<BrokerOperation> {
    switch (std::to_integer<std::uint8_t>(value)) {
    case 1U:
        return BrokerOperation::open;
    case 2U:
        return BrokerOperation::launch;
    case 3U:
        return BrokerOperation::classify;
    case 4U:
        return BrokerOperation::prepare;
    case 5U:
        return BrokerOperation::approve;
    case 6U:
        return BrokerOperation::cancel;
    case 7U:
        return BrokerOperation::list;
    case 8U:
        return BrokerOperation::status;
    case 9U:
        return BrokerOperation::close;
    default:
        return std::unexpected{Error::unsupported_operation};
    }
}

[[nodiscard]] auto route_reply_operation(const BrokerOperation operation) -> bool {
    return operation == BrokerOperation::open || operation == BrokerOperation::launch ||
           operation == BrokerOperation::classify || operation == BrokerOperation::list ||
           operation == BrokerOperation::close;
}

[[nodiscard]] auto lifetime_count(const std::chrono::nanoseconds value) -> std::uint64_t {
    return value.count() > 0 ? static_cast<std::uint64_t>(value.count()) : 0U;
}

[[nodiscard]] auto write_lease(Writer &writer, const RouteLease &lease,
                               const std::chrono::steady_clock::time_point now, const bool closed)
    -> bool {
    const auto remaining =
        closed ? std::chrono::nanoseconds{0}
               : std::chrono::duration_cast<std::chrono::nanoseconds>(lease.deadline - now);
    return writer.append_identifier(lease.route.id.value) &&
           writer.append_u64(lifetime_count(remaining)) &&
           writer.append_blob(lease.route.selected_key.value);
}

[[nodiscard]] auto read_lease(Reader &reader) -> Result<BrokerRouteLeaseInfo> {
    const auto id = reader.read_identifier<16>();
    const auto lifetime = reader.read_u64();
    auto key = reader.read_blob();
    if (!id.has_value() || !lifetime.has_value() ||
        *lifetime > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()) ||
        !key.has_value()) {
        return std::unexpected{Error::invalid_input};
    }
    return BrokerRouteLeaseInfo{
        .route_id = {.value = *id},
        .remaining_lifetime = std::chrono::nanoseconds{static_cast<std::int64_t>(*lifetime)},
        .selected_key = {.value = std::move(*key)},
    };
}

[[nodiscard]] auto write_route_payload(Writer &writer, const BrokerOperation operation,
                                       const Response &response,
                                       const std::chrono::steady_clock::time_point now) -> bool {
    switch (operation) {
    case BrokerOperation::open:
    case BrokerOperation::close: {
        const auto *const lease = std::get_if<RouteLease>(&response);
        return lease != nullptr &&
               write_lease(writer, *lease, now, operation == BrokerOperation::close);
    }
    case BrokerOperation::launch: {
        const auto *const scope = std::get_if<Scope>(&response);
        if (scope == nullptr) {
            return false;
        }
        const auto now_ns =
            std::chrono::duration_cast<std::chrono::nanoseconds>(now.time_since_epoch());
        return writer.append_identifier(scope->route_id.value) &&
               writer.append_identifier(scope->request_id.value) &&
               writer.append_u64(lifetime_count(scope->deadline - now_ns));
    }
    case BrokerOperation::classify: {
        const auto *const classification = std::get_if<ScopeClassification>(&response);
        if (classification == nullptr) {
            return false;
        }
        switch (classification->disposition) {
        case ScopeDisposition::local:
            return !classification->route_id.has_value() && writer.append_byte(std::byte{0});
        case ScopeDisposition::remote:
            return classification->route_id.has_value() && writer.append_byte(std::byte{1}) &&
                   writer.append_identifier(classification->route_id->value);
        case ScopeDisposition::refuse:
            return writer.append_byte(std::byte{2}) &&
                   (!classification->route_id.has_value() ||
                    writer.append_identifier(classification->route_id->value));
        }
        return false;
    }
    case BrokerOperation::list: {
        const auto *const list = std::get_if<RouteList>(&response);
        if (list == nullptr || list->leases.size() > Limits::maximum_active_routes_per_uid ||
            !writer.append_u32(static_cast<std::uint32_t>(list->leases.size()))) {
            return false;
        }
        for (const RouteLease &lease : list->leases) {
            if (!write_lease(writer, lease, now, false)) {
                return false;
            }
        }
        return true;
    }
    case BrokerOperation::prepare:
    case BrokerOperation::approve:
    case BrokerOperation::cancel:
    case BrokerOperation::status:
        return false;
    }
    return false;
}

[[nodiscard]] auto read_classification(Reader &reader) -> Result<BrokerRouteReply> {
    const auto disposition = reader.read_byte();
    if (!disposition.has_value()) {
        return std::unexpected{Error::invalid_input};
    }
    if (*disposition == std::byte{1}) {
        const auto route = reader.read_identifier<16>();
        if (!route.has_value()) {
            return std::unexpected{Error::invalid_input};
        }
        return BrokerRouteReply{ScopeClassification{
            .disposition = ScopeDisposition::remote,
            .route_id = RouteId{.value = *route},
        }};
    }
    if (*disposition == std::byte{0}) {
        return BrokerRouteReply{ScopeClassification{
            .disposition = ScopeDisposition::local,
            .route_id = std::nullopt,
        }};
    }
    if (*disposition == std::byte{2}) {
        if (reader.at_end()) {
            return BrokerRouteReply{ScopeClassification{
                .disposition = ScopeDisposition::refuse,
                .route_id = std::nullopt,
            }};
        }
        const auto route = reader.read_identifier<16>();
        if (!route.has_value()) {
            return std::unexpected{Error::invalid_input};
        }
        return BrokerRouteReply{ScopeClassification{
            .disposition = ScopeDisposition::refuse,
            .route_id = RouteId{.value = *route},
        }};
    }
    return std::unexpected{Error::invalid_input};
}

[[nodiscard]] auto read_route_list(Reader &reader) -> Result<BrokerRouteReply> {
    const auto count = reader.read_u32();
    if (!count.has_value() || *count > Limits::maximum_active_routes_per_uid) {
        return std::unexpected{Error::invalid_input};
    }
    BrokerRouteList list;
    list.leases.reserve(*count);
    for (std::uint32_t index{}; index < *count; ++index) {
        auto lease = read_lease(reader);
        if (!lease.has_value()) {
            return std::unexpected{Error::invalid_input};
        }
        list.leases.push_back(std::move(*lease));
    }
    return BrokerRouteReply{std::move(list)};
}

[[nodiscard]] auto read_route_payload(Reader &reader, const BrokerOperation operation)
    -> Result<BrokerRouteReply> {
    switch (operation) {
    case BrokerOperation::open:
    case BrokerOperation::close: {
        auto lease = read_lease(reader);
        if (!lease.has_value() ||
            (operation == BrokerOperation::close && lease->remaining_lifetime.count() != 0)) {
            return std::unexpected{Error::invalid_input};
        }
        return BrokerRouteReply{std::move(*lease)};
    }
    case BrokerOperation::launch: {
        const auto route = reader.read_identifier<16>();
        const auto scope = reader.read_identifier<16>();
        const auto lifetime = reader.read_u64();
        if (!route.has_value() || !scope.has_value() || !lifetime.has_value() ||
            *lifetime > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) {
            return std::unexpected{Error::invalid_input};
        }
        return BrokerRouteReply{BrokerScopeRef{
            .route_id = {.value = *route},
            .scope_id = {.value = *scope},
            .remaining_lifetime = std::chrono::nanoseconds{static_cast<std::int64_t>(*lifetime)},
        }};
    }
    case BrokerOperation::classify:
        return read_classification(reader);
    case BrokerOperation::list:
        return read_route_list(reader);
    case BrokerOperation::prepare:
    case BrokerOperation::approve:
    case BrokerOperation::cancel:
    case BrokerOperation::status:
        return std::unexpected{Error::unsupported_operation};
    }
    return std::unexpected{Error::invalid_input};
}

} // namespace

auto encode_broker_route_response(const BrokerOperation operation, const Response &response,
                                  const std::chrono::steady_clock::time_point now)
    -> Result<Bytes> {
    if (!route_reply_operation(operation)) {
        return std::unexpected{Error::unsupported_operation};
    }
    const auto wire = operation_to_wire(operation);
    Writer payload;
    if (!wire.has_value() || !write_route_payload(payload, operation, response, now)) {
        return std::unexpected{Error::invalid_input};
    }
    Bytes contents = std::move(payload).release();
    Writer writer;
    if (!writer.append_bytes(response_magic) || !writer.append_byte(*wire) ||
        !writer.append_u32(static_cast<std::uint32_t>(contents.size())) ||
        !writer.append_bytes(contents)) {
        return std::unexpected{Error::invalid_input};
    }
    return std::move(writer).release();
}

auto decode_broker_route_response(const ByteView frame, const BrokerOperation expected)
    -> Result<BrokerRouteReply> {
    if (!route_reply_operation(expected) || frame.size() < header_size + 4U ||
        frame.size() > Limits::maximum_frame_bytes ||
        !std::ranges::equal(frame.first(response_magic.size()), response_magic)) {
        return std::unexpected{Error::invalid_input};
    }
    const auto operation = operation_from_wire(frame[operation_offset]);
    if (!operation.has_value() || *operation != expected) {
        return std::unexpected{Error::invalid_input};
    }
    Reader length_reader{frame.subspan(header_size)};
    const auto length = length_reader.read_u32();
    if (!length.has_value() || *length != frame.size() - header_size - 4U) {
        return std::unexpected{Error::invalid_input};
    }
    if (*length == 2U && frame[header_size + 4U] == std::byte{0xff}) {
        const auto code = std::to_integer<std::uint8_t>(frame[header_size + 5U]);
        if (code <= static_cast<std::uint8_t>(Error::unknown_execution_outcome)) {
            return std::unexpected{static_cast<Error>(code)};
        }
        return std::unexpected{Error::invalid_input};
    }
    Reader reader{frame.subspan(header_size + 4U)};
    auto reply = read_route_payload(reader, expected);
    if (!reply.has_value() || !reader.at_end()) {
        return std::unexpected{Error::invalid_input};
    }
    return reply;
}

auto encode_broker_error_response(const BrokerOperation operation, const Error error)
    -> Result<Bytes> {
    const auto wire = operation_to_wire(operation);
    if (!wire.has_value() || error > Error::unknown_execution_outcome) {
        return std::unexpected{Error::invalid_input};
    }
    Writer writer;
    if (!writer.append_bytes(response_magic) || !writer.append_byte(*wire) ||
        !writer.append_u32(2U) || !writer.append_byte(std::byte{0xff}) ||
        !writer.append_byte(static_cast<std::byte>(error))) {
        return std::unexpected{Error::invalid_input};
    }
    return std::move(writer).release();
}

auto encode_broker_request(const Request &request) -> Result<Bytes> {
    if (!request_payload_matches_operation(request) || !valid_operation(request.operation)) {
        return std::unexpected{Error::invalid_input};
    }
    const auto operation = operation_to_wire(request.operation);
    if (!operation.has_value()) {
        return std::unexpected{operation.error()};
    }
    Writer writer;
    if (!writer.append_bytes(request_magic) || !writer.append_byte(*operation) ||
        !encode_payload(writer, request)) {
        return std::unexpected{Error::invalid_input};
    }
    return std::move(writer).release();
}

auto is_origin_relay_request(const ByteView frame) -> bool {
    return frame.size() >= origin_relay_request_magic.size() &&
           std::ranges::equal(frame.first(origin_relay_request_magic.size()),
                              origin_relay_request_magic);
}

auto is_origin_relay_response(const ByteView frame) -> bool {
    return frame.size() >= origin_relay_response_magic.size() &&
           std::ranges::equal(frame.first(origin_relay_response_magic.size()),
                              origin_relay_response_magic);
}

auto encode_origin_relay_request(const OriginRelayRequest &request) -> Result<Bytes> {
    Writer writer;
    if (!writer.append_bytes(origin_relay_request_magic)) {
        return std::unexpected{Error::invalid_input};
    }
    if (const auto *const activate = std::get_if<OriginRelayActivateRequest>(&request);
        activate != nullptr) {
        if (!valid_route_id(activate->route_id) ||
            !writer.append_byte(origin_relay_activate_operation) ||
            !writer.append_identifier(activate->route_id.value)) {
            return std::unexpected{Error::invalid_input};
        }
        return std::move(writer).release();
    }
    const auto *const preflight = std::get_if<OriginRelayPreflightRequest>(&request);
    if (preflight == nullptr || !valid_request_id(preflight->request_id) ||
        !valid_origin_digest(preflight->invocation_digest) ||
        !writer.append_byte(origin_relay_preflight_operation) ||
        !writer.append_identifier(preflight->request_id.value) ||
        !writer.append_bytes(preflight->invocation_digest.value)) {
        return std::unexpected{Error::invalid_input};
    }
    return std::move(writer).release();
}

auto decode_origin_relay_request(const ByteView frame, const BrokerPacketMetadata &metadata)
    -> Result<OriginRelayRequest> {
    if (metadata.packet_truncated || metadata.control_truncated ||
        metadata.received_file_descriptors != 0U || !is_origin_relay_request(frame) ||
        frame.size() < origin_relay_request_magic.size() + 1U) {
        return std::unexpected{Error::invalid_input};
    }
    Reader reader{frame.subspan(origin_relay_request_magic.size())};
    const auto operation = reader.read_byte();
    if (!operation.has_value() || !valid_origin_operation(*operation)) {
        return std::unexpected{Error::invalid_input};
    }
    if (*operation == origin_relay_activate_operation) {
        const auto route_id = reader.read_identifier<16>();
        if (!route_id.has_value() || !reader.at_end()) {
            return std::unexpected{Error::invalid_input};
        }
        OriginRelayActivateRequest request{.route_id = {.value = *route_id}};
        return valid_route_id(request.route_id)
                   ? Result<OriginRelayRequest>{request}
                   : Result<OriginRelayRequest>{std::unexpected{Error::invalid_input}};
    }
    const auto request_id = reader.read_identifier<16>();
    const auto digest = reader.read_identifier<32>();
    if (!request_id.has_value() || !digest.has_value() || !reader.at_end()) {
        return std::unexpected{Error::invalid_input};
    }
    OriginRelayPreflightRequest request{
        .request_id = {.value = *request_id},
        .invocation_digest = {.value = Bytes{digest->begin(), digest->end()}},
    };
    return valid_request_id(request.request_id) && valid_origin_digest(request.invocation_digest)
               ? Result<OriginRelayRequest>{std::move(request)}
               : Result<OriginRelayRequest>{std::unexpected{Error::invalid_input}};
}

auto encode_origin_relay_response(const OriginRelayReply &reply) -> Result<Bytes> {
    Writer writer;
    if (!writer.append_bytes(origin_relay_response_magic)) {
        return std::unexpected{Error::invalid_input};
    }
    if (const auto *const activate = std::get_if<OriginRelayActivateSuccess>(&reply);
        activate != nullptr) {
        if (!valid_route_id(activate->route_id) ||
            !writer.append_byte(origin_relay_activate_operation) ||
            !writer.append_byte(origin_relay_success_tag) ||
            !writer.append_identifier(activate->route_id.value)) {
            return std::unexpected{Error::invalid_input};
        }
        return std::move(writer).release();
    }
    if (const auto *const preflight = std::get_if<OriginRelayPreflightSuccess>(&reply);
        preflight != nullptr) {
        if (!valid_request_id(preflight->request_id) || !valid_route_id(preflight->route_id) ||
            !std::ranges::any_of(preflight->target_nonce.value,
                                 [](const std::byte value) { return value != std::byte{}; }) ||
            !valid_origin_boot_identity(preflight->target_boot_identity) ||
            preflight->policy_generation == 0U ||
            !valid_origin_digest(preflight->invocation_digest) ||
            !writer.append_byte(origin_relay_preflight_operation) ||
            !writer.append_byte(origin_relay_success_tag) ||
            !writer.append_identifier(preflight->request_id.value) ||
            !writer.append_identifier(preflight->route_id.value) ||
            !writer.append_identifier(preflight->target_nonce.value) ||
            !writer.append_binary_blob(preflight->target_boot_identity.value) ||
            !writer.append_u64(preflight->policy_generation) ||
            !writer.append_bytes(preflight->invocation_digest.value)) {
            return std::unexpected{Error::invalid_input};
        }
        return std::move(writer).release();
    }
    const auto *const refusal = std::get_if<OriginRelayRefusal>(&reply);
    if (refusal == nullptr || !valid_origin_operation(static_cast<std::byte>(refusal->operation)) ||
        !valid_error(refusal->error) ||
        !writer.append_byte(static_cast<std::byte>(refusal->operation)) ||
        !writer.append_byte(origin_relay_refusal_tag) ||
        !writer.append_byte(static_cast<std::byte>(refusal->error))) {
        return std::unexpected{Error::invalid_input};
    }
    return std::move(writer).release();
}

auto decode_origin_relay_response(const ByteView frame, const BrokerPacketMetadata &metadata)
    -> Result<OriginRelayReply> {
    if (metadata.packet_truncated || metadata.control_truncated ||
        metadata.received_file_descriptors != 0U || !is_origin_relay_response(frame) ||
        frame.size() < origin_relay_response_magic.size() + 2U) {
        return std::unexpected{Error::invalid_input};
    }
    Reader reader{frame.subspan(origin_relay_response_magic.size())};
    const auto operation = reader.read_byte();
    const auto tag = reader.read_byte();
    if (!operation.has_value() || !tag.has_value() || !valid_origin_operation(*operation)) {
        return std::unexpected{Error::invalid_input};
    }
    if (*tag == origin_relay_refusal_tag) {
        const auto error = reader.read_byte();
        if (!error.has_value() || !reader.at_end()) {
            return std::unexpected{Error::invalid_input};
        }
        const auto value = static_cast<Error>(std::to_integer<std::uint8_t>(*error));
        return valid_error(value) ? Result<OriginRelayReply>{OriginRelayRefusal{
                                        .operation = std::to_integer<std::uint8_t>(*operation),
                                        .error = value,
                                    }}
                                  : Result<OriginRelayReply>{std::unexpected{Error::invalid_input}};
    }
    if (*tag != origin_relay_success_tag) {
        return std::unexpected{Error::invalid_input};
    }
    if (*operation == origin_relay_activate_operation) {
        const auto route_id = reader.read_identifier<16>();
        if (!route_id.has_value() || !reader.at_end()) {
            return std::unexpected{Error::invalid_input};
        }
        OriginRelayActivateSuccess reply{.route_id = {.value = *route_id}};
        return valid_route_id(reply.route_id)
                   ? Result<OriginRelayReply>{reply}
                   : Result<OriginRelayReply>{std::unexpected{Error::invalid_input}};
    }
    const auto request_id = reader.read_identifier<16>();
    const auto route_id = reader.read_identifier<16>();
    const auto nonce = reader.read_identifier<32>();
    auto boot_identity = reader.read_binary_blob();
    const auto policy_generation = reader.read_u64();
    const auto digest = reader.read_identifier<32>();
    if (!request_id.has_value() || !route_id.has_value() || !nonce.has_value() ||
        !boot_identity.has_value() || !policy_generation.has_value() || !digest.has_value() ||
        !reader.at_end()) {
        return std::unexpected{Error::invalid_input};
    }
    OriginRelayPreflightSuccess reply{
        .request_id = {.value = *request_id},
        .route_id = {.value = *route_id},
        .target_nonce = {.value = *nonce},
        .target_boot_identity = {.value = std::move(*boot_identity)},
        .policy_generation = *policy_generation,
        .invocation_digest = {.value = Bytes{digest->begin(), digest->end()}},
    };
    const bool nonce_nonzero = std::ranges::any_of(
        reply.target_nonce.value, [](const std::byte value) { return value != std::byte{}; });
    return valid_request_id(reply.request_id) && valid_route_id(reply.route_id) && nonce_nonzero &&
                   valid_origin_boot_identity(reply.target_boot_identity) &&
                   reply.policy_generation != 0U && valid_origin_digest(reply.invocation_digest)
               ? Result<OriginRelayReply>{std::move(reply)}
               : Result<OriginRelayReply>{std::unexpected{Error::invalid_input}};
}

auto is_scoped_relay_launch_request(const ByteView frame) -> bool {
    return frame.size() >= scoped_relay_magic.size() &&
           std::ranges::equal(frame.first(scoped_relay_magic.size()), scoped_relay_magic);
}

auto encode_scoped_relay_launch_request(const ScopedRelayLaunchRequest &request) -> Result<Bytes> {
    if (!valid_route_id(request.route_id)) {
        return std::unexpected{Error::invalid_input};
    }
    Writer writer;
    if (!writer.append_bytes(scoped_relay_magic) ||
        !writer.append_identifier(request.route_id.value)) {
        return std::unexpected{Error::invalid_input};
    }
    return std::move(writer).release();
}

auto decode_scoped_relay_launch_request(const ByteView frame, const BrokerPacketMetadata &metadata)
    -> Result<ScopedRelayLaunchRequest> {
    if (metadata.packet_truncated || metadata.control_truncated ||
        metadata.received_file_descriptors != 2U || frame.size() != scoped_relay_frame_size ||
        !is_scoped_relay_launch_request(frame)) {
        return std::unexpected{Error::invalid_input};
    }
    Reader reader{frame.subspan(scoped_relay_magic.size())};
    const auto route_id = reader.read_identifier<16>();
    if (!route_id.has_value() || !reader.at_end()) {
        return std::unexpected{Error::invalid_input};
    }
    const ScopedRelayLaunchRequest request{.route_id = {.value = *route_id}};
    if (!valid_route_id(request.route_id)) {
        return std::unexpected{Error::invalid_input};
    }
    return request;
}

auto is_scoped_relay_launch_response(const ByteView frame) -> bool {
    return frame.size() >= scoped_relay_response_magic.size() &&
           std::ranges::equal(frame.first(scoped_relay_response_magic.size()),
                              scoped_relay_response_magic);
}

auto encode_scoped_relay_launch_response(const ScopedRelayLaunchReply &reply) -> Result<Bytes> {
    Writer writer;
    if (!writer.append_bytes(scoped_relay_response_magic)) {
        return std::unexpected{Error::invalid_input};
    }
    if (const auto *const success = std::get_if<ScopedRelayLaunchSuccess>(&reply);
        success != nullptr) {
        if (!valid_route_id(success->route_id) || !valid_request_id(success->scope_id) ||
            !writer.append_byte(scoped_relay_success_tag) ||
            !writer.append_identifier(success->route_id.value) ||
            !writer.append_identifier(success->scope_id.value)) {
            return std::unexpected{Error::invalid_input};
        }
        return std::move(writer).release();
    }
    const auto *const refusal = std::get_if<ScopedRelayLaunchRefusal>(&reply);
    if (refusal == nullptr || !valid_error(refusal->error) ||
        !writer.append_byte(scoped_relay_refusal_tag) ||
        !writer.append_byte(static_cast<std::byte>(refusal->error))) {
        return std::unexpected{Error::invalid_input};
    }
    return std::move(writer).release();
}

auto decode_scoped_relay_launch_response(const ByteView frame, const BrokerPacketMetadata &metadata)
    -> Result<ScopedRelayLaunchReply> {
    if (metadata.packet_truncated || metadata.control_truncated ||
        !is_scoped_relay_launch_response(frame) ||
        frame.size() < scoped_relay_response_magic.size() + 1U) {
        return std::unexpected{Error::invalid_input};
    }
    const std::byte tag = frame[scoped_relay_response_magic.size()];
    if (tag == scoped_relay_success_tag) {
        if (metadata.received_file_descriptors != 1U ||
            frame.size() != scoped_relay_success_frame_size) {
            return std::unexpected{Error::invalid_input};
        }
        Reader reader{frame.subspan(scoped_relay_response_magic.size() + 1U)};
        const auto route_id = reader.read_identifier<16>();
        const auto scope_id = reader.read_identifier<16>();
        if (!route_id.has_value() || !scope_id.has_value() || !reader.at_end()) {
            return std::unexpected{Error::invalid_input};
        }
        ScopedRelayLaunchSuccess success{
            .route_id = {.value = *route_id},
            .scope_id = {.value = *scope_id},
        };
        if (!valid_route_id(success.route_id) || !valid_request_id(success.scope_id)) {
            return std::unexpected{Error::invalid_input};
        }
        return ScopedRelayLaunchReply{success};
    }
    if (tag != scoped_relay_refusal_tag || metadata.received_file_descriptors != 0U ||
        frame.size() != scoped_relay_refusal_frame_size) {
        return std::unexpected{Error::invalid_input};
    }
    const auto error = static_cast<Error>(
        std::to_integer<std::uint8_t>(frame[scoped_relay_response_magic.size() + 1U]));
    if (!valid_error(error)) {
        return std::unexpected{Error::invalid_input};
    }
    return ScopedRelayLaunchReply{ScopedRelayLaunchRefusal{.error = error}};
}

auto encode_broker_status_response(const ExecutionResult &result) -> Result<Bytes> {
    std::byte tag{};
    std::int32_t code{};
    bool has_code{false};
    if (std::holds_alternative<Unknown>(result.outcome)) {
        tag = std::byte{0};
    } else if (std::holds_alternative<NotStarted>(result.outcome)) {
        tag = std::byte{1};
    } else if (std::holds_alternative<Committed>(result.outcome)) {
        tag = std::byte{2};
    } else if (const auto *const finished = std::get_if<Finished>(&result.outcome);
               finished != nullptr) {
        has_code = true;
        if (const auto *const exited = std::get_if<Exited>(&finished->termination());
            exited != nullptr) {
            if (exited->status < 0 || exited->status > 255) {
                return std::unexpected{Error::invalid_input};
            }
            tag = std::byte{3};
            code = exited->status;
        } else if (const auto *const signaled = std::get_if<Signaled>(&finished->termination());
                   signaled != nullptr) {
            if (signaled->signal < 1 || signaled->signal > 64) {
                return std::unexpected{Error::invalid_input};
            }
            tag = std::byte{4};
            code = signaled->signal;
        } else {
            return std::unexpected{Error::invalid_input};
        }
    } else {
        return std::unexpected{Error::invalid_input};
    }
    Writer writer;
    if (!writer.append_bytes(response_magic) || !writer.append_byte(std::byte{8}) ||
        !writer.append_identifier(result.request_id.value) ||
        !writer.append_u32(has_code ? 5U : 1U) || !writer.append_byte(tag) ||
        (has_code && !writer.append_u32(static_cast<std::uint32_t>(code)))) {
        return std::unexpected{Error::invalid_input};
    }
    return std::move(writer).release();
}

auto decode_broker_request(const ByteView frame, const BrokerPacketMetadata &metadata)
    -> Result<Request> {
    if (metadata.packet_truncated || metadata.control_truncated ||
        metadata.received_file_descriptors != 0U || frame.size() < header_size ||
        frame.size() > Limits::maximum_frame_bytes ||
        !std::ranges::equal(frame.first(request_magic.size()), request_magic)) {
        return std::unexpected{Error::invalid_input};
    }
    const auto operation = operation_from_wire(frame[operation_offset]);
    if (!operation.has_value()) {
        return std::unexpected{operation.error()};
    }
    Reader reader{frame.subspan(header_size)};
    auto request = decode_payload(reader, *operation);
    if (!request.has_value() || !reader.at_end() || !request_payload_matches_operation(*request)) {
        return std::unexpected{Error::invalid_input};
    }
    return request;
}

} // namespace omarchy::privilege
