#pragma once

#include "types.hpp"

#include <cstddef>
#include <memory>

namespace omarchy::privilege {

class OutcomeStore;

// A worker never reports successful execution through this primitive. Later broker code supplies
// the approved launcher work and must publish its own durable outcome before success is visible.
enum class ExecutorStatus : std::uint8_t {
    pending,
    cancellation_pending,
    not_started,
    unknown,
};

// Root owns this supervisor. Every worker begins after clone3() in a single-threaded process and
// has only a private SOCK_SEQPACKET control channel plus a pidfd held by the supervisor.
class BrokerExecutorSupervisor final {
  private:
    struct Impl;

  public:
    [[nodiscard]] static auto create(std::size_t maximum_workers)
        -> Result<std::unique_ptr<BrokerExecutorSupervisor>>;

    BrokerExecutorSupervisor(const BrokerExecutorSupervisor &) = delete;
    auto operator=(const BrokerExecutorSupervisor &) -> BrokerExecutorSupervisor & = delete;
    BrokerExecutorSupervisor(BrokerExecutorSupervisor &&) = delete;
    auto operator=(BrokerExecutorSupervisor &&) -> BrokerExecutorSupervisor & = delete;
    ~BrokerExecutorSupervisor();

    explicit BrokerExecutorSupervisor(std::unique_ptr<Impl> impl);

    [[nodiscard]] auto spawn(const RequestId &request_id) -> Result<void>;
    [[nodiscard]] auto cancel(const RequestId &request_id) -> Result<void>;
    // Terminate a worker that cannot acknowledge cancellation. This never uses a numeric PID.
    [[nodiscard]] auto terminate_unresponsive(const RequestId &request_id) -> Result<void>;
    [[nodiscard]] auto status(const RequestId &request_id) -> Result<ExecutorStatus>;
    // Retires only when this store confirms a non-unknown durable result for the exact request.
    // This releases the supervisor's bounded request record after the durable outcome takes over.
    [[nodiscard]] auto retire_after_outcome_persisted(const RequestId &request_id,
                                                      OutcomeStore &outcomes) -> Result<void>;
    [[nodiscard]] auto active_count() const noexcept -> std::size_t;

  private:
    std::unique_ptr<Impl> impl_;
};

} // namespace omarchy::privilege
