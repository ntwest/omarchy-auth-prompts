#pragma once

#include "interactive_launch_wire.hpp"

#include <map>

namespace omarchy::privilege {

class InteractiveExitStore final {
  public:
    InteractiveExitStore() = default;
    InteractiveExitStore(const InteractiveExitStore &) = delete;
    auto operator=(const InteractiveExitStore &) -> InteractiveExitStore & = delete;
    InteractiveExitStore(InteractiveExitStore &&) = delete;
    auto operator=(InteractiveExitStore &&) -> InteractiveExitStore & = delete;
    ~InteractiveExitStore();

    [[nodiscard]] auto retain(const RouteId &route_id, const RequestId &scope_id,
                              const ProcessIdentity &launcher, int launcher_pidfd) -> Result<void>;
    [[nodiscard]] auto query(const RouteId &route_id, const RequestId &scope_id,
                             const ProcessIdentity &launcher) -> Result<InteractiveExitRecord>;

  private:
    struct Key final {
        std::array<std::byte, 16> route_id{};
        std::array<std::byte, 16> scope_id{};
        ProcessId pid{};
        ProcessStartIdentity start_identity{};
        auto operator<=>(const Key &) const = default;
    };
    struct Entry final {
        int pidfd{-1};
        bool waitid_called{};
        InteractiveExitState state{InteractiveExitRunning{}};
    };

    [[nodiscard]] static auto key_for(const RouteId &route_id, const RequestId &scope_id,
                                      const ProcessIdentity &launcher) -> Key;

    std::map<Key, Entry> entries_;
};

} // namespace omarchy::privilege
