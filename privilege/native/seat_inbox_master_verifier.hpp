#pragma once

#include "seat_inbox_supervisor.hpp"
#include "seat_service_configuration.hpp"

#include <map>
#include <memory>
#include <vector>

namespace omarchy::privilege {

// The cache provides this locator only after the root mapping selected the exact route/key.
struct SeatInboxRuntimeRecord final {
    ProcessIdentity master;
    std::filesystem::path root;
    std::filesystem::path control;
    std::uint64_t control_device{};
    std::uint64_t control_inode{};
    std::chrono::nanoseconds deadline_monotonic{};
    bool borrowed{};
};

class SeatInboxRuntimeRecordSource {
  public:
    virtual ~SeatInboxRuntimeRecordSource() = default;
    [[nodiscard]] virtual auto load(const SeatInboxMappedRoute &mapping)
        -> Result<SeatInboxRuntimeRecord> = 0;
};

class SeatInboxMasterProcessInspector {
  public:
    virtual ~SeatInboxMasterProcessInspector() = default;
    [[nodiscard]] virtual auto retain_and_validate(const SeatInboxMappedRoute &mapping,
                                                   const SeatInboxRuntimeRecord &record)
        -> Result<void> = 0;
    [[nodiscard]] virtual auto current(const ProcessIdentity &master) -> Result<void> = 0;
};

class SeatInboxControlChecker {
  public:
    virtual ~SeatInboxControlChecker() = default;
    [[nodiscard]] virtual auto check(const SeatInboxMappedRoute &mapping,
                                     const SeatInboxRuntimeRecord &record) -> Result<void> = 0;
};

struct SeatInboxMasterVerifierDependencies final {
    std::unique_ptr<SeatInboxRuntimeRecordSource> records;
    std::unique_ptr<SeatInboxMasterProcessInspector> processes;
    std::unique_ptr<SeatInboxControlChecker> control;
};

// `open_existing` cannot create a master. It first chooses the root mapping, then checks all
// mutable runtime data against that mapping before the fixed control check is permitted.
class RootSeatInboxMasterVerifier final : public SeatInboxMasterVerifier {
  public:
    [[nodiscard]] static auto create_for_testing(std::vector<SeatInboxMappedRoute> mappings,
                                                 SeatInboxMasterVerifierDependencies dependencies)
        -> Result<std::unique_ptr<RootSeatInboxMasterVerifier>>;

    [[nodiscard]] auto open_existing(const RouteEnrollment &route,
                                     const HardwareKeyFingerprint &selected_key)
        -> Result<SeatInboxMasterLease> override;
    [[nodiscard]] auto current(const SeatInboxMasterLease &lease) -> Result<void> override;

  private:
    class ConstructionToken final {
      private:
        friend class RootSeatInboxMasterVerifier;
        ConstructionToken() = default;
    };

  public:
    RootSeatInboxMasterVerifier(std::vector<SeatInboxMappedRoute> mappings,
                                SeatInboxMasterVerifierDependencies dependencies,
                                ConstructionToken) noexcept;

  private:
    [[nodiscard]] auto mapping_for(const RouteEnrollment &route,
                                   const HardwareKeyFingerprint &selected_key) const
        -> const SeatInboxMappedRoute *;

    std::vector<SeatInboxMappedRoute> mappings_;
    SeatInboxMasterVerifierDependencies dependencies_;
    std::map<std::array<std::byte, 16U>, SeatInboxRuntimeRecord> opened_;
};

} // namespace omarchy::privilege
