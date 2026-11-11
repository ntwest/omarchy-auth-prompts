#pragma once

#include "status_session.hpp"
#include "types.hpp"

#include <cstdint>
#include <variant>

namespace omarchy::privilege {

// PSRQ/PSRS v1 is a detached, two-stage recovery-status codec. It is intentionally distinct
// from both PRPC/PRPS route packets and the signed PST records it carries.
enum class StatusWireOperation : std::uint8_t {
    issue = 1U,
    answer = 2U,
};

struct StatusIssueWireRequest final {
    RequestId request_id;
};

struct StatusAnswerWireRequest final {
    StatusProofSubmission proof;
};

using StatusWireRequest = std::variant<StatusIssueWireRequest, StatusAnswerWireRequest>;

struct StatusIssueWireResponse final {
    SignedStatusChallenge challenge;
};

struct StatusAnswerWireResponse final {
    SignedStatusOutcome outcome;
};

struct StatusWireRefusal final {
    StatusWireOperation operation{StatusWireOperation::issue};
    Error error{Error::denied};
};

using StatusWireResponse =
    std::variant<StatusIssueWireResponse, StatusAnswerWireResponse, StatusWireRefusal>;

[[nodiscard]] auto encode_status_wire_request(const StatusWireRequest &request) -> Result<Bytes>;
[[nodiscard]] auto decode_status_wire_request(ByteView frame) -> Result<StatusWireRequest>;

[[nodiscard]] auto encode_status_wire_response(const StatusWireResponse &response) -> Result<Bytes>;
[[nodiscard]] auto decode_status_wire_response(ByteView frame, StatusWireOperation expected)
    -> Result<StatusWireResponse>;

} // namespace omarchy::privilege
