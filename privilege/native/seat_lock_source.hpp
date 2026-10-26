#pragma once

#include "seat_observation_signer.hpp"
#include "seat_popup_service.hpp"
#include "types.hpp"

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>

namespace omarchy::privilege {

// This is the root-owned policy input for the one local desktop allowed to approve a request.
// The configured Omarchy path is compared with the active session's environment before either
// user-session helper runs. It is never accepted from an incoming approval request.
struct SeatLockSourceConfiguration final {
    UserId uid{};
    std::string seat;
    std::string omarchy_path;
};

namespace detail {

struct SeatLockSession final {
    UserId uid{};
    std::uint32_t gid{};
    std::string runtime_directory;
    std::string wayland_display;
    std::string hyprland_instance_signature;
    std::string omarchy_path;
};

enum class SeatLockProbe : std::uint8_t {
    shell_status,
    compositor_status,
};

struct SeatLockProbeResult final {
    int exit_status{};
    std::string standard_output;
};

struct HyprlandSessionBinding final {
    std::optional<std::string> session;
    bool has_no_process_session{};
    std::optional<UserId> owner_uid;
    std::optional<std::string> user_unit;
};

[[nodiscard]] auto hyprland_matches_active_session(std::string_view active_session,
                                                   UserId active_uid,
                                                   const HyprlandSessionBinding &binding) -> bool;

// The production system finds exactly one active, local Wayland logind session and invokes
// fixed helpers in its explicitly reconstructed environment. Tests provide deterministic data.
class SeatLockSystem {
  public:
    virtual ~SeatLockSystem() = default;
    [[nodiscard]] virtual auto
    active_session(const SeatLockSourceConfiguration &configuration) const
        -> Result<SeatLockSession> = 0;
    [[nodiscard]] virtual auto probe(const SeatLockSession &session, SeatLockProbe probe) const
        -> Result<SeatLockProbeResult> = 0;
};

} // namespace detail

// Requires both the shell's complete lock state and Hyprland's compositor state to report
// unlocked. Every unavailable, malformed, ambiguous, locked, or stale result becomes uncertain.
class SystemSeatLockSource final : public SeatObservationSeatLockSource {
  public:
    [[nodiscard]] static auto create_root_owned(SeatLockSourceConfiguration configuration)
        -> Result<std::unique_ptr<SystemSeatLockSource>>;
    [[nodiscard]] static auto create_for_testing(SeatLockSourceConfiguration configuration,
                                                 std::unique_ptr<detail::SeatLockSystem> system)
        -> Result<std::unique_ptr<SystemSeatLockSource>>;

    SystemSeatLockSource(const SystemSeatLockSource &) = delete;
    auto operator=(const SystemSeatLockSource &) -> SystemSeatLockSource & = delete;
    SystemSeatLockSource(SystemSeatLockSource &&) = delete;
    auto operator=(SystemSeatLockSource &&) -> SystemSeatLockSource & = delete;
    ~SystemSeatLockSource() override = default;

    // Factories validate both members before construction.
    SystemSeatLockSource(SeatLockSourceConfiguration configuration,
                         std::unique_ptr<detail::SeatLockSystem> system) noexcept;

    [[nodiscard]] auto state() const -> Result<SeatObservationSeatLockState> override;
    [[nodiscard]] auto popup_state() const -> Result<SeatPopupLockState>;

  private:
    [[nodiscard]] auto observed_state() const -> Result<bool>;

    SeatLockSourceConfiguration configuration_;
    std::unique_ptr<detail::SeatLockSystem> system_;
};

// The root service owns the SystemSeatLockSource for longer than this non-owning facade. C++
// cannot implement two unrelated `state()` interfaces whose return types differ in one class.
class SeatPopupLockAdapter final : public SeatPopupLockSource {
  public:
    explicit SeatPopupLockAdapter(const SystemSeatLockSource &source) noexcept : source_{source} {}

    [[nodiscard]] auto state() const -> Result<SeatPopupLockState> override {
        return source_.popup_state();
    }

  private:
    const SystemSeatLockSource &source_;
};

} // namespace omarchy::privilege
