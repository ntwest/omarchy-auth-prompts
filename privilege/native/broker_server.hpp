#pragma once

#include "broker.hpp"
#include "types.hpp"

#include <filesystem>
#include <memory>
#include <sys/types.h>

namespace omarchy::privilege {

struct BrokerSocketEndpoint final {
    std::filesystem::path path;
    uid_t owner{};
    gid_t group{};
    mode_t mode{};
};

// Status is deliberately ID-only Unknown. Route operations require a verified active authority.
class BrokerStatusServer final {
  private:
    struct Impl;

  public:
    [[nodiscard]] static auto create(const BrokerSocketEndpoint &endpoint)
        -> Result<std::unique_ptr<BrokerStatusServer>>;
    [[nodiscard]] static auto create_with_routes(const BrokerSocketEndpoint &endpoint,
                                                 RootPolicy policy, AuthorityInstance authority,
                                                 std::filesystem::path policy_path)
        -> Result<std::unique_ptr<BrokerStatusServer>>;

    BrokerStatusServer(const BrokerStatusServer &) = delete;
    auto operator=(const BrokerStatusServer &) -> BrokerStatusServer & = delete;
    BrokerStatusServer(BrokerStatusServer &&) = delete;
    auto operator=(BrokerStatusServer &&) -> BrokerStatusServer & = delete;
    ~BrokerStatusServer();

    explicit BrokerStatusServer(std::unique_ptr<Impl> impl);

    [[nodiscard]] auto accept_client() -> Result<void>;
    [[nodiscard]] auto serve_request() -> Result<void>;
    [[nodiscard]] auto has_client() const noexcept -> bool;

  private:
    std::unique_ptr<Impl> impl_;
};

} // namespace omarchy::privilege
