#pragma once

#include "types.hpp"

#include <atomic>
#include <chrono>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

struct sd_bus_message;

namespace omarchy::privilege {

struct AgentBinding final {
    std::string authority_bus_owner;
    std::string action;
    std::string program;
    RequestId request_id;
    UserId subject_uid{};
    std::vector<UserId> permitted_administrator_uids;
    ProcessId parent_pid{};
    ProcessStartIdentity parent_start{};
    ProcessId child_pid{};
    ProcessStartIdentity child_start{};
    int parent_pidfd{-1};
    int child_pidfd{-1};
    std::chrono::steady_clock::time_point deadline;
    std::mutex *coordinator_mutex{};
    std::atomic<bool> *stop_authentication{};
};

struct AgentChallenge final {
    std::string sender;
    std::string object_path;
    std::string action;
    std::string program;
    std::string cookie;
    ProcessId caller_pid{};
    ProcessId subject_pid{};
    std::vector<UserId> offered_administrator_uids;
};

[[nodiscard]] auto validate_agent_challenge(const AgentBinding &binding,
                                            const AgentChallenge &challenge) -> Result<UserId>;

namespace detail {
[[nodiscard]] auto parse_agent_challenge(sd_bus_message *message) -> Result<AgentChallenge>;
}

class PolkitAgent final {
  private:
    struct Impl;

  public:
    [[nodiscard]] static auto register_parent(const AuthorityInstance &instance,
                                              AgentBinding binding)
        -> Result<std::unique_ptr<PolkitAgent>>;
    PolkitAgent(const PolkitAgent &) = delete;
    auto operator=(const PolkitAgent &) -> PolkitAgent & = delete;
    PolkitAgent(PolkitAgent &&) = delete;
    auto operator=(PolkitAgent &&) -> PolkitAgent & = delete;
    ~PolkitAgent();

    // Impl owns the stable D-Bus callback userdata address.
    explicit PolkitAgent(std::unique_ptr<Impl> impl);

    [[nodiscard]] auto poll(std::chrono::milliseconds timeout) -> Result<bool>;
    // True only after the same authority acknowledges removal of this agent.
    [[nodiscard]] auto poll_retirement() -> Result<bool>;
    [[nodiscard]] auto authenticated() const noexcept -> bool;
    [[nodiscard]] auto callback_observed() const noexcept -> bool;
    [[nodiscard]] auto authenticated_at() const noexcept -> std::chrono::steady_clock::time_point;
    [[nodiscard]] auto identity_refused() const noexcept -> bool;

  private:
    std::unique_ptr<Impl> impl_;
};

} // namespace omarchy::privilege
