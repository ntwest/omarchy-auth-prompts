#include "seat_lock_source.hpp"
#include "seat_observation_signer.hpp"
#include "seat_popup_service.hpp"
#include "types.hpp"

#include <expected>
#include <iostream>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

namespace privilege = omarchy::privilege;

namespace {

[[nodiscard]] auto check(const bool condition, const std::string_view label) -> bool {
    if (!condition) {
        std::cerr << "failed: " << label << '\n';
    }
    return condition;
}

class FixtureSystem final : public privilege::detail::SeatLockSystem {
  public:
    [[nodiscard]] auto
    active_session(const privilege::SeatLockSourceConfiguration &configuration) const
        -> privilege::Result<privilege::detail::SeatLockSession> override {
        ++session_calls;
        if (configuration.uid != expected_uid || configuration.seat != expected_seat ||
            configuration.omarchy_path != expected_path) {
            return std::unexpected{privilege::Error::denied};
        }
        if (session_unavailable) {
            return std::unexpected{privilege::Error::unavailable};
        }
        return session;
    }

    [[nodiscard]] auto probe(const privilege::detail::SeatLockSession &provided,
                             const privilege::detail::SeatLockProbe probe_kind) const
        -> privilege::Result<privilege::detail::SeatLockProbeResult> override {
        ++probe_calls;
        if (provided.uid != session.uid) {
            return std::unexpected{privilege::Error::denied};
        }
        return probe_kind == privilege::detail::SeatLockProbe::shell_status ? shell : compositor;
    }

    mutable unsigned int session_calls{};
    mutable unsigned int probe_calls{};
    bool session_unavailable{};
    privilege::UserId expected_uid{1000U};
    std::string expected_seat{"seat0"};
    std::string expected_path{"/home/ntw/.config/omarchy"};
    privilege::detail::SeatLockSession session{
        .uid = 1000U,
        .gid = 1000U,
        .runtime_directory = "/run/user/1000",
        .wayland_display = "wayland-1",
        .hyprland_instance_signature = "fixture",
        .omarchy_path = "/home/ntw/.config/omarchy",
    };
    privilege::detail::SeatLockProbeResult shell{
        .exit_status = 0,
        .standard_output =
            R"({"locked":false,"requested":false,"pending":false,"sessionLocked":false,"secure":false})",
    };
    privilege::detail::SeatLockProbeResult compositor{.exit_status = 1, .standard_output = ""};
};

[[nodiscard]] auto configuration() -> privilege::SeatLockSourceConfiguration {
    return {.uid = 1000U, .seat = "seat0", .omarchy_path = "/home/ntw/.config/omarchy"};
}

auto test_both_authorities_must_report_unlocked() -> bool {
    auto fixture = std::make_unique<FixtureSystem>();
    const FixtureSystem *const raw = fixture.get();
    const auto source =
        privilege::SystemSeatLockSource::create_for_testing(configuration(), std::move(fixture));
    if (!check(source.has_value(), "fixture source constructs")) {
        return false;
    }
    const auto observation = (*source)->state();
    const auto popup = (*source)->popup_state();
    const privilege::SeatPopupLockAdapter popup_adapter{**source};
    const auto popup_interface = popup_adapter.state();
    return check(observation.has_value() &&
                     *observation == privilege::SeatObservationSeatLockState::unlocked,
                 "observation sees two unlocked authorities") &&
           check(popup.has_value() && *popup == privilege::SeatPopupLockState::unlocked,
                 "popup sees two unlocked authorities") &&
           check(popup_interface.has_value() &&
                     *popup_interface == privilege::SeatPopupLockState::unlocked,
                 "popup interface uses the same root source") &&
           check(raw->session_calls == 3U && raw->probe_calls == 6U,
                 "each query binds a fresh session");
}

auto test_any_untrusted_result_is_uncertain() -> bool {
    const auto state_for = [](const privilege::detail::SeatLockProbeResult &shell,
                              const privilege::detail::SeatLockProbeResult &compositor)
        -> privilege::Result<privilege::SeatObservationSeatLockState> {
        auto fixture = std::make_unique<FixtureSystem>();
        fixture->shell = shell;
        fixture->compositor = compositor;
        const auto source = privilege::SystemSeatLockSource::create_for_testing(configuration(),
                                                                                std::move(fixture));
        return source.has_value() ? (*source)->state()
                                  : privilege::Result<privilege::SeatObservationSeatLockState>{
                                        std::unexpected{source.error()}};
    };
    const privilege::detail::SeatLockProbeResult clean_shell{
        .exit_status = 0,
        .standard_output =
            R"({"locked":false,"requested":false,"pending":false,"sessionLocked":false,"secure":false})",
    };
    const auto locked_shell = state_for(
        {
            .exit_status = 0,
            .standard_output =
                R"({"locked":true,"requested":false,"pending":false,"sessionLocked":false,"secure":false})",
        },
        {.exit_status = 1, .standard_output = ""});
    const auto duplicate_shell = state_for(
        {
            .exit_status = 0,
            .standard_output =
                R"({"locked":false,"locked":false,"requested":false,"pending":false,"sessionLocked":false,"secure":false})",
        },
        {.exit_status = 1, .standard_output = ""});
    const auto missing_shell = state_for(
        {
            .exit_status = 0,
            .standard_output =
                R"({"locked":false,"requested":false,"pending":false,"secure":false})",
        },
        {.exit_status = 1, .standard_output = ""});
    const auto malformed_unknown_value = state_for(
        {
            .exit_status = 0,
            .standard_output =
                R"({"locked":false,"requested":false,"pending":false,"sessionLocked":false,"secure":false,"extra":-})",
        },
        {.exit_status = 1, .standard_output = ""});
    const auto locked_compositor =
        state_for(clean_shell, {.exit_status = 0, .standard_output = ""});
    const auto unknown_compositor =
        state_for(clean_shell, {.exit_status = 2, .standard_output = ""});
    return check(locked_shell.has_value() &&
                     *locked_shell == privilege::SeatObservationSeatLockState::locked,
                 "shell lock is locked") &&
           check(duplicate_shell.has_value() &&
                     *duplicate_shell == privilege::SeatObservationSeatLockState::uncertain,
                 "duplicate shell field is uncertain") &&
           check(missing_shell.has_value() &&
                     *missing_shell == privilege::SeatObservationSeatLockState::uncertain,
                 "missing shell field is uncertain") &&
           check(malformed_unknown_value.has_value() &&
                     *malformed_unknown_value == privilege::SeatObservationSeatLockState::uncertain,
                 "malformed unknown shell field is uncertain") &&
           check(locked_compositor.has_value() &&
                     *locked_compositor == privilege::SeatObservationSeatLockState::locked,
                 "compositor lock is locked") &&
           check(unknown_compositor.has_value() &&
                     *unknown_compositor == privilege::SeatObservationSeatLockState::uncertain,
                 "compositor uncertainty is uncertain");
}

auto test_shell_status_accepts_trailing_json_whitespace_and_rejects_extra_document() -> bool {
    constexpr std::string_view status =
        R"({"locked":false,"requested":false,"pending":false,"sessionLocked":false,"secure":false})";
    const auto state_for = [](const std::string_view output)
        -> privilege::Result<privilege::SeatObservationSeatLockState> {
        auto fixture = std::make_unique<FixtureSystem>();
        fixture->shell.standard_output = output;
        const auto source = privilege::SystemSeatLockSource::create_for_testing(configuration(),
                                                                                std::move(fixture));
        return source.has_value() ? (*source)->state()
                                  : privilege::Result<privilege::SeatObservationSeatLockState>{
                                        std::unexpected{source.error()}};
    };
    const auto newline = state_for(std::string{status} + "\n");
    const auto json_whitespace = state_for(std::string{status} + "\r\n\t");
    const auto extra_document = state_for(std::string{status} + "\n{} ");
    return check(newline.has_value() &&
                     *newline == privilege::SeatObservationSeatLockState::unlocked,
                 "shell JSON ending in newline is unlocked") &&
           check(json_whitespace.has_value() &&
                     *json_whitespace == privilege::SeatObservationSeatLockState::unlocked,
                 "shell JSON ending in JSON whitespace is unlocked") &&
           check(extra_document.has_value() &&
                     *extra_document == privilege::SeatObservationSeatLockState::uncertain,
                 "shell JSON followed by another document is uncertain");
}

auto test_invalid_configuration_refuses_before_session_lookup() -> bool {
    auto fixture = std::make_unique<FixtureSystem>();
    const auto source = privilege::SystemSeatLockSource::create_for_testing(
        {.uid = 0U, .seat = "seat0", .omarchy_path = "/home/ntw/.config/omarchy"},
        std::move(fixture));
    return check(!source.has_value() && source.error() == privilege::Error::invalid_input,
                 "root cannot be approval seat");
}

auto test_missing_active_wayland_session_is_uncertain() -> bool {
    auto fixture = std::make_unique<FixtureSystem>();
    fixture->session_unavailable = true;
    const auto source =
        privilege::SystemSeatLockSource::create_for_testing(configuration(), std::move(fixture));
    if (!check(source.has_value(), "fixture source constructs")) {
        return false;
    }
    const auto state = (*source)->state();
    return check(state.has_value() && *state == privilege::SeatObservationSeatLockState::uncertain,
                 "missing active session is uncertain");
}

auto test_uwsm_hyprland_binding_requires_owner_and_exact_unit() -> bool {
    constexpr std::string_view active_session{"8"};
    constexpr privilege::UserId active_uid{1000U};
    constexpr std::string_view uwsm_unit{"wayland-wm@hyprland.desktop.service"};
    const privilege::detail::HyprlandSessionBinding direct{
        .session = std::string{active_session},
        .has_no_process_session = false,
        .owner_uid = std::nullopt,
        .user_unit = std::nullopt,
    };
    const privilege::detail::HyprlandSessionBinding uwsm{
        .session = std::nullopt,
        .has_no_process_session = true,
        .owner_uid = active_uid,
        .user_unit = std::string{uwsm_unit},
    };
    const privilege::detail::HyprlandSessionBinding foreign_owner{
        .session = std::nullopt,
        .has_no_process_session = true,
        .owner_uid = 1001U,
        .user_unit = std::string{uwsm_unit},
    };
    const privilege::detail::HyprlandSessionBinding wrong_unit{
        .session = std::nullopt,
        .has_no_process_session = true,
        .owner_uid = active_uid,
        .user_unit = std::string{"app-foreign.service"},
    };
    const privilege::detail::HyprlandSessionBinding lookup_error{
        .session = std::nullopt,
        .has_no_process_session = false,
        .owner_uid = active_uid,
        .user_unit = std::string{uwsm_unit},
    };
    const privilege::detail::HyprlandSessionBinding mismatched_session{
        .session = std::string{"other"},
        .has_no_process_session = false,
        .owner_uid = active_uid,
        .user_unit = std::string{uwsm_unit},
    };
    return check(privilege::detail::hyprland_matches_active_session(active_session, active_uid,
                                                                    direct),
                 "direct Hyprland session remains accepted") &&
           check(
               privilege::detail::hyprland_matches_active_session(active_session, active_uid, uwsm),
               "UWSM Hyprland binds through its managed user unit") &&
           check(!privilege::detail::hyprland_matches_active_session(active_session, active_uid,
                                                                     foreign_owner),
                 "foreign UWSM owner is refused") &&
           check(!privilege::detail::hyprland_matches_active_session(active_session, active_uid,
                                                                     wrong_unit),
                 "wrong UWSM unit is refused") &&
           check(!privilege::detail::hyprland_matches_active_session(active_session, active_uid,
                                                                     lookup_error),
                 "session lookup errors cannot use UWSM fallback") &&
           check(!privilege::detail::hyprland_matches_active_session(active_session, active_uid,
                                                                     mismatched_session),
                 "nonempty mismatched session cannot use UWSM fallback");
}

} // namespace

auto main() -> int {
    return test_both_authorities_must_report_unlocked() &&
                   test_any_untrusted_result_is_uncertain() &&
                   test_shell_status_accepts_trailing_json_whitespace_and_rejects_extra_document() &&
                   test_invalid_configuration_refuses_before_session_lookup() &&
                   test_missing_active_wayland_session_is_uncertain() &&
                   test_uwsm_hyprland_binding_requires_owner_and_exact_unit()
               ? 0
               : 1;
}
