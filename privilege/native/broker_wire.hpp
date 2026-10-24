#pragma once

#include "broker.hpp"
#include "types.hpp"

#include <cstddef>

namespace omarchy::privilege {

struct BrokerPacketMetadata final {
    std::size_t received_file_descriptors{};
    bool packet_truncated{};
    bool control_truncated{};
};

// The caller supplies kernel-reported packet metadata. Credential and process identity data are
// deliberately absent: the broker obtains those from SO_PASSCRED and pidfds, never this frame.
[[nodiscard]] auto decode_broker_request(ByteView frame, const BrokerPacketMetadata &metadata)
    -> Result<Request>;
[[nodiscard]] auto encode_broker_request(const Request &request) -> Result<Bytes>;
// PRPS v1 status replies retain the request ID and encode one canonical outcome tag.
[[nodiscard]] auto encode_broker_status_response(const ExecutionResult &result) -> Result<Bytes>;

} // namespace omarchy::privilege
