#include "seat_inbox_process_supervisor.hpp"

#include "broker.hpp"
#include "seat_inbox_management_wire.hpp"
#include "seat_inbox_master_backend.hpp"
#include "seat_inbox_master_verifier.hpp"
#include "seat_inbox_runtime.hpp"
#include "seat_inbox_supervisor.hpp"
#include "seat_service_configuration.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <expected>
#include <filesystem>
#include <iostream>
#include <map>
#include <memory>
#include <optional>
#include <poll.h>
#include <string>
#include <sys/poll.h>
#include <sys/socket.h>
#include <unistd.h>
#include <utility>
#include <vector>

namespace omarchy::privilege {
namespace {
namespace runtime = inbox_runtime;
constexpr char controller_path[]{"/usr/libexec/omarchy-privilege/privilege-seat-inbox-controller"};
constexpr char helper_path[]{"/usr/libexec/omarchy-privilege/privilege-inbox-approval"};
constexpr char relay_path[]{"/usr/libexec/omarchy-privilege/privilege-seat-inbox-relay"};

[[nodiscard]] auto same(const ProcessIdentity &left, const ProcessIdentity &right) -> bool {
    return left.uid == right.uid && left.pid == right.pid &&
           left.start_identity == right.start_identity;
}
[[nodiscard]] auto passenger_is_live(const std::optional<runtime::Child> &passenger) -> bool {
    return !passenger || passenger->live();
}
[[nodiscard]] auto inspect_controller(const runtime::Child &child, const UserId uid,
                                      const std::array<std::byte, 32U> &digest)
    -> Result<SeatInboxControllerLease> {
    const auto start = runtime::start_identity(child.pid());
    const auto actual =
        runtime::executable_digest("/proc/" + std::to_string(child.pid()) + "/exe", false);
    if (!start || !actual || *actual != digest ||
        !runtime::same_process(child.pid(), uid, *start)) {
        return std::unexpected{Error::denied};
    }
    return SeatInboxControllerLease{
        .controller = {.uid = uid, .pid = child.pid(), .start_identity = *start},
        .controller_executable_sha256 = digest,
    };
}
[[nodiscard]] auto inspect_passenger(const std::optional<runtime::Child> &passenger,
                                     const UserId uid) -> Result<std::optional<ProcessIdentity>> {
    if (!passenger) {
        return std::optional<ProcessIdentity>{};
    }
    const auto start = runtime::start_identity(passenger->pid());
    if (!start) {
        return std::unexpected{Error::unavailable};
    }
    return ProcessIdentity{.uid = uid, .pid = passenger->pid(), .start_identity = *start};
}
struct Retained final {
    runtime::Child controller;
    std::optional<runtime::Child> passenger;
    runtime::Descriptor channel;
    SeatInboxControllerLease lease;
    std::optional<ProcessIdentity> passenger_identity;
};

// Failure lines name the check that failed. They carry no path, frame, key or command text.
auto log_inbox(const char *const event) -> void {
    std::cerr << "omarchy-privilege seat-inbox event=" << event << '\n';
}
auto log_inbox_revents(const char *const event, const int revents) -> void {
    std::cerr << "omarchy-privilege seat-inbox event=" << event << " revents=" << revents << '\n';
}
// nullptr means the passenger still matches the retained identity.
[[nodiscard]] auto passenger_failure(const Retained &entry) -> const char * {
    if (!entry.passenger) {
        return entry.passenger_identity ? "passenger_identity" : nullptr;
    }
    if (!entry.passenger_identity || !entry.passenger->live()) {
        return "passenger_not_live";
    }
    const auto &identity = *entry.passenger_identity;
    const auto installed = runtime::executable_digest("/usr/bin/ssh", true);
    const auto executable =
        runtime::executable_digest("/proc/" + std::to_string(identity.pid) + "/exe", false);
    if (!installed || !executable || *installed != *executable) {
        return "passenger_exe";
    }
    if (!runtime::same_process(identity.pid, identity.uid, identity.start_identity)) {
        return "passenger_identity";
    }
    return nullptr;
}

class Processes final : public SeatInboxProcessSupervisor {
  public:
    Processes(SeatInboxProcessConfiguration configuration,
              std::unique_ptr<SeatInboxRuntimeRecordSource> records,
              std::array<std::byte, 32U> digest, std::array<std::byte, 32U> helper_digest)
        : configuration_{std::move(configuration)}, records_{std::move(records)}, digest_{digest},
          helper_digest_{helper_digest} {}
    explicit Processes(detail::SeatInboxChildFixture fixture, std::array<std::byte, 32U> digest)
        : fixture_{std::move(fixture)}, digest_{digest} {}
    [[nodiscard]] auto launch(const SeatInboxMasterLease &master)
        -> Result<SeatInboxControllerLease> override {
        if (active_.contains(master.route_id.value)) {
            return std::unexpected{Error::denied};
        }
        std::array<int, 2U> sockets{-1, -1};
        if (::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sockets.data()) != 0) {
            return std::unexpected{Error::unavailable};
        }
        runtime::Descriptor parent{sockets[0]};
        runtime::Descriptor endpoint{sockets[1]};
        std::vector<std::pair<int, int>> descriptors{{endpoint.get(), 3}};
        runtime::Descriptor passenger_endpoint;
        std::optional<runtime::Child> passenger;
        std::filesystem::path executable{controller_path};
        std::vector<std::string> arguments{controller_path};
        UserId uid{1000U};
        auto initialization = seat_inbox_child_readiness(master);
        if (!initialization) {
            return std::unexpected{initialization.error()};
        }
        if (fixture_) {
            if (fixture_->route_id.value != master.route_id.value) {
                return std::unexpected{Error::denied};
            }
            executable = fixture_->executable;
            arguments = fixture_->arguments;
            initialization = fixture_->readiness;
            uid = fixture_->uid;
        } else {
            const auto mapping =
                std::ranges::find_if(configuration_.mappings, [&master](const auto &candidate) {
                    return candidate.route_id.value == master.route_id.value &&
                           candidate.selected_key.value == master.selected_key.value &&
                           candidate.generation == master.common_generation;
                });
            if (mapping == configuration_.mappings.end()) {
                return std::unexpected{Error::denied};
            }
            const auto record = records_->load(*mapping);
            if (!record || !same(record->master, master.master)) {
                return std::unexpected{Error::denied};
            }
            if (!runtime::append_field(*initialization, mapping->target_broker.pinned_key)) {
                return std::unexpected{Error::denied};
            }
            initialization->insert(initialization->end(), helper_digest_.begin(),
                                   helper_digest_.end());
            std::array<int, 2U> transport{-1, -1};
            if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, transport.data()) != 0) {
                return std::unexpected{Error::unavailable};
            }
            passenger_endpoint = runtime::Descriptor{transport[0]};
            runtime::Descriptor const ssh_endpoint{transport[1]};
            auto started = runtime::spawn("/usr/bin/ssh",
                                          {
                                              "/usr/bin/ssh",
                                              "-F",
                                              (record->root / "config").string(),
                                              "-S",
                                              record->control.string(),
                                              "-oControlMaster=no",
                                              "-oProxyCommand=/usr/bin/false",
                                              "-oBatchMode=yes",
                                              "-oPasswordAuthentication=no",
                                              "-oKbdInteractiveAuthentication=no",
                                              "-oPubkeyAuthentication=no",
                                              "-oGSSAPIAuthentication=no",
                                              "-oHostbasedAuthentication=no",
                                              "-oNumberOfPasswordPrompts=0",
                                              "-oConnectionAttempts=1",
                                              "-oConnectTimeout=2",
                                              "-T",
                                              mapping->host.id,
                                              relay_path,
                                          },
                                          {{ssh_endpoint.get(), 0}, {ssh_endpoint.get(), 1}}, uid);
            if (!started) {
                return std::unexpected{started.error()};
            }
            passenger.emplace(std::move(*started));
            descriptors.emplace_back(passenger_endpoint.get(), 4);
        }
        auto child = runtime::spawn(executable, std::move(arguments), descriptors, uid);
        if (!child) {
            return std::unexpected{child.error()};
        }
        endpoint = runtime::Descriptor{};
        passenger_endpoint = runtime::Descriptor{};
        if (!runtime::send_packet(parent.get(), *initialization)) {
            return std::unexpected{Error::unavailable};
        }
        const auto ready = runtime::receive_packet(parent.get());
        if (!ready || *ready != *initialization || !child->live() ||
            !passenger_is_live(passenger)) {
            return std::unexpected{Error::unavailable};
        }
        const auto lease = inspect_controller(*child, uid, digest_);
        const auto passenger_identity = inspect_passenger(passenger, uid);
        if (!lease || !passenger_identity) {
            return std::unexpected{Error::denied};
        }
        active_.emplace(master.route_id.value, Retained{
                                                   .controller = std::move(*child),
                                                   .passenger = std::move(passenger),
                                                   .channel = std::move(parent),
                                                   .lease = *lease,
                                                   .passenger_identity = *passenger_identity,
                                               });
        return *lease;
    }
    [[nodiscard]] auto current(const SeatInboxControllerLease &controller)
        -> Result<void> override {
        const auto found = std::ranges::find_if(active_, [&controller](const auto &entry) {
            return same(entry.second.lease.controller, controller.controller);
        });
        if (found == active_.end() || controller.controller_executable_sha256 != digest_) {
            log_inbox("controller_lease");
            return std::unexpected{Error::denied};
        }
        Retained const &entry = found->second;
        pollfd channel{.fd = entry.channel.get(), .events = POLLIN, .revents = 0};
        const auto actual = runtime::executable_digest(
            "/proc/" + std::to_string(controller.controller.pid) + "/exe", false);
        const int polled = ::poll(&channel, 1U, 0);
        if (polled != 0) {
            const int revents = polled > 0 ? static_cast<int>(channel.revents) : -1;
            log_inbox_revents("channel_not_idle", revents);
            return std::unexpected{Error::unavailable};
        }
        if (!entry.controller.live()) {
            log_inbox("controller_dead");
            return std::unexpected{Error::unavailable};
        }
        if (const char *const failure = passenger_failure(entry)) {
            log_inbox(failure);
            return std::unexpected{Error::unavailable};
        }
        if (!actual || *actual != digest_) {
            log_inbox("controller_exe");
            return std::unexpected{Error::unavailable};
        }
        if (!runtime::same_process(controller.controller.pid, controller.controller.uid,
                                   controller.controller.start_identity)) {
            log_inbox("controller_identity");
            return std::unexpected{Error::unavailable};
        }
        if (!fixture_) {
            const auto installed = runtime::executable_digest(controller_path, true);
            const auto helper = runtime::executable_digest(helper_path, true);
            if (!installed || *installed != digest_) {
                log_inbox("controller_installed");
                return std::unexpected{Error::denied};
            }
            if (!helper || *helper != helper_digest_) {
                log_inbox("installed_helper_mismatch");
                return std::unexpected{Error::denied};
            }
        }
        return {};
    }
    auto close(const SeatInboxControllerLease &controller) -> void override {
        const auto found = std::ranges::find_if(active_, [&controller](const auto &entry) {
            return same(entry.second.lease.controller, controller.controller) &&
                   entry.second.lease.controller_executable_sha256 ==
                       controller.controller_executable_sha256;
        });
        if (found != active_.end()) {
            active_.erase(found);
        }
    }

  private:
    std::optional<detail::SeatInboxChildFixture> fixture_;
    SeatInboxProcessConfiguration configuration_;
    std::unique_ptr<SeatInboxRuntimeRecordSource> records_;
    std::array<std::byte, 32U> digest_{};
    std::array<std::byte, 32U> helper_digest_{};
    std::map<std::array<std::byte, 16U>, Retained> active_;
};
} // namespace

auto seat_inbox_child_readiness(const SeatInboxMasterLease &master) -> Result<Bytes> {
    const auto selector = encode_seat_inbox_management_request({
        .operation = SeatInboxManagementOperation::open,
        .route_id = master.route_id,
        .selected_key = master.selected_key,
    });
    if (!selector || master.common_generation == 0U) {
        return std::unexpected{Error::invalid_input};
    }
    Bytes result{std::byte{'S'}, std::byte{'I'}, std::byte{'R'}, std::byte{'H'}, std::byte{1}};
    if (!inbox_runtime::append_field(result, *selector)) {
        return std::unexpected{Error::invalid_input};
    }
    for (unsigned int index{}; index < 8U; ++index) {
        // INVARIANT: each shifted value is masked to one byte.
        result.push_back(
            static_cast<std::byte>((master.common_generation >> ((7U - index) * 8U)) & 0xffU));
    }
    if (!inbox_runtime::append_field(result, master.requester_broker.pinned_key) ||
        !inbox_runtime::append_field(result, master.seat_broker.pinned_key)) {
        return std::unexpected{Error::invalid_input};
    }
    return result;
}
auto detail::create_seat_inbox_process_supervisor_for_testing(SeatInboxChildFixture fixture)
    -> Result<std::unique_ptr<SeatInboxProcessSupervisor>> {
    const auto digest = inbox_runtime::executable_digest(fixture.executable, false);
    if (!digest || fixture.arguments.empty() || fixture.readiness.empty()) {
        return std::unexpected{Error::invalid_input};
    }
    return std::make_unique<Processes>(std::move(fixture), *digest);
}
auto create_root_owned_seat_inbox_process_supervisor(SeatInboxProcessConfiguration configuration)
    -> Result<std::unique_ptr<SeatInboxProcessSupervisor>> {
    if (::geteuid() != 0U || configuration.mappings.empty()) {
        return std::unexpected{Error::denied};
    }
    const auto digest = inbox_runtime::executable_digest(controller_path, true);
    const auto helper = inbox_runtime::executable_digest(helper_path, true);
    const auto ssh = inbox_runtime::executable_digest("/usr/bin/ssh", true);
    auto backend = create_root_owned_seat_inbox_master_backend(
        {.runtime_base = configuration.runtime_base, .mappings = configuration.mappings});
    if (!digest || !helper || !ssh || !backend) {
        return std::unexpected{Error::unavailable};
    }
    return std::make_unique<Processes>(std::move(configuration), std::move(backend->records),
                                       *digest, *helper);
}
auto create_root_owned_seat_inbox_supervisor(const std::vector<RouteEnrollment> &routes,
                                             SeatInboxConfiguration configuration)
    -> Result<std::unique_ptr<SeatInboxSupervisor>> {
    auto inbox_routes = bind_seat_inbox_target_generations(routes, configuration);
    if (!inbox_routes.has_value()) {
        return std::unexpected{inbox_routes.error()};
    }
    auto backend = create_root_owned_seat_inbox_master_backend(
        {.runtime_base = configuration.runtime_base, .mappings = configuration.routes});
    if (!backend) {
        return std::unexpected{backend.error()};
    }
    auto masters =
        RootSeatInboxMasterVerifier::create_for_testing(configuration.routes, std::move(*backend));
    auto processes = create_root_owned_seat_inbox_process_supervisor({
        .runtime_base = std::move(configuration.runtime_base),
        .mappings = std::move(configuration.routes),
    });
    if (!masters || !processes) {
        return std::unexpected{Error::unavailable};
    }
    return SeatInboxSupervisor::create_for_testing(std::move(*inbox_routes), std::move(*masters),
                                                   std::move(*processes));
}
} // namespace omarchy::privilege
