#include "upgrade_legacy_runtime.hpp"

#include "types.hpp"
#include "upgrade_records.hpp"

#include <algorithm>
#include <array>
#include <bits/types/struct_iovec.h>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <sys/poll.h>
#include <sys/wait.h>
#include <system_error>

#ifndef OMARCHY_PRIVILEGE_UPGRADE_LEGACY_RUNTIME_TEST_HARNESS
#include "broker.hpp"
#include "lifecycle_cold_runtime.hpp"
#include "outcomes.hpp"
#include "policy_image.hpp"
#include "stale_socket_retirement.hpp"

#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <limits>
#include <memory>
#include <set>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <unistd.h>
#include <utility>
#include <vector>
#endif

namespace omarchy::privilege {
namespace {

constexpr std::array<std::byte, 5U> pmna{
    std::byte{'P'}, std::byte{'M'}, std::byte{'N'}, std::byte{'A'}, std::byte{1},
};

#ifdef OMARCHY_PRIVILEGE_UPGRADE_LEGACY_RUNTIME_TEST_HARNESS
auto use_test_harness_platform_types() -> void {
    const pollfd pending{};
    const iovec payload{};
    static_cast<void>(pending);
    static_cast<void>(payload);
    static_cast<void>(POLLIN | POLLOUT | POLLERR | POLLNVAL);
    static_cast<void>(&::waitpid);
}
#endif

[[nodiscard]] auto pmna_zero_jobs(const std::span<const std::byte> frame)
    -> std::optional<std::uint32_t> {
    if (frame.size() != 11U || !std::ranges::equal(frame.first(pmna.size()), pmna) ||
        frame[5U] != std::byte{1} || frame[6U] != std::byte{1}) {
        return std::nullopt;
    }
    std::uint32_t jobs{};
    for (std::size_t index{7U}; index < frame.size(); ++index) {
        jobs = (jobs << 8U) | std::to_integer<std::uint8_t>(frame[index]);
    }
    return jobs;
}

[[nodiscard]] auto canonical_u64(const std::string_view value) -> std::optional<std::uint64_t> {
    if (value.empty() || (value.size() > 1U && value.front() == '0')) {
        return std::nullopt;
    }
    std::uint64_t parsed{};
    const auto [end, error] = std::from_chars(value.data(), value.data() + value.size(), parsed);
    return error == std::errc{} && end == value.data() + value.size()
               ? std::optional<std::uint64_t>{parsed}
               : std::nullopt;
}

[[nodiscard]] auto lower_hex_digest(const std::string_view value) -> bool {
    return value.size() == 64U && std::ranges::all_of(value, [](const char character) {
               return (character >= '0' && character <= '9') ||
                      (character >= 'a' && character <= 'f');
           });
}

struct RuntimeDocumentDigests final {
    std::string_view root_policy;
    std::string_view public_enrollment;
    std::string_view profile_image;
};

[[nodiscard]] auto selected_digest(const LegacyRuntimeDocumentSource source,
                                   const std::string_view original, const std::string_view target,
                                   const bool completed_advance_chain_verified)
    -> std::optional<std::string_view> {
    if (source == LegacyRuntimeDocumentSource::original) {
        return lower_hex_digest(original) ? std::optional<std::string_view>{original}
                                          : std::nullopt;
    }
    return completed_advance_chain_verified && lower_hex_digest(target)
               ? std::optional<std::string_view>{target}
               : std::nullopt;
}

[[nodiscard]] auto
selected_runtime_document_digests(const UpgradePlan &plan,
                                  const LegacyRuntimePublicationBindings &publication)
    -> std::optional<RuntimeDocumentDigests> {
    const auto root_policy = selected_digest(publication.root_policy, plan.old_policy_sha256,
                                             publication.target_root_policy_sha256,
                                             publication.completed_advance_chain_verified);
    const auto public_enrollment = selected_digest(
        publication.public_enrollment, plan.old_public_sha256,
        publication.target_public_enrollment_sha256, publication.completed_advance_chain_verified);
    const auto profile_image = selected_digest(publication.profile_image, plan.old_profile_sha256,
                                               publication.target_profile_image_sha256,
                                               publication.completed_advance_chain_verified);
    if (!root_policy.has_value() || !public_enrollment.has_value() || !profile_image.has_value()) {
        return std::nullopt;
    }
    return RuntimeDocumentDigests{
        .root_policy = *root_policy,
        .public_enrollment = *public_enrollment,
        .profile_image = *profile_image,
    };
}

#ifdef OMARCHY_PRIVILEGE_UPGRADE_LEGACY_RUNTIME_TEST_HARNESS
[[nodiscard]] auto runtime_publication_matches(const UpgradePlan &plan,
                                               const LegacyRuntimePublicationBindings &publication,
                                               const std::string_view policy_digest,
                                               const std::string_view public_digest,
                                               const std::string_view profile_digest) -> bool {
    const auto selected = selected_runtime_document_digests(plan, publication);
    return selected.has_value() && policy_digest == selected->root_policy &&
           public_digest == selected->public_enrollment &&
           profile_digest == selected->profile_image;
}
#endif

[[nodiscard]] auto evidence_value(const std::string_view contents, std::size_t &offset,
                                  const std::string_view key) -> std::optional<std::string_view> {
    std::string prefix;
    prefix.reserve(key.size() + 1U);
    prefix.append(key);
    prefix.push_back('=');
    if (!contents.substr(offset).starts_with(prefix)) {
        return std::nullopt;
    }
    const std::size_t value_begin = offset + prefix.size();
    const std::size_t line_end = contents.find('\n', value_begin);
    if (line_end == std::string_view::npos) {
        return std::nullopt;
    }
    offset = line_end + 1U;
    return contents.substr(value_begin, line_end - value_begin);
}

[[nodiscard]] auto evidence_matches_plan(const std::string_view contents, const UpgradePlan &plan,
                                         const std::string_view plan_sha256) -> bool {
    if (contents.empty() || contents.size() > maximum_upgrade_record_bytes ||
        !contents.ends_with('\n') || !lower_hex_digest(plan_sha256)) {
        return false;
    }
    std::size_t offset{};
    const auto version = evidence_value(contents, offset, "version");
    const auto kind = evidence_value(contents, offset, "kind");
    const auto observed_plan = evidence_value(contents, offset, "plan_sha256");
    const auto inventory = evidence_value(contents, offset, "inventory_sha256");
    const auto boot = evidence_value(contents, offset, "boot_sha256");
    const auto epoch = evidence_value(contents, offset, "old_epoch");
    const auto broker_pid = evidence_value(contents, offset, "broker_pid");
    const auto broker_start = evidence_value(contents, offset, "broker_start");
    const auto broker_dead = evidence_value(contents, offset, "broker_pidfd_dead");
    const auto seat_pid = evidence_value(contents, offset, "seat_pid");
    const auto seat_start = evidence_value(contents, offset, "seat_start");
    const auto seat_dead = evidence_value(contents, offset, "seat_pidfd_dead");
    const auto broker_descendants = evidence_value(contents, offset, "broker_descendants_dead");
    const auto seat_descendants = evidence_value(contents, offset, "seat_descendants_dead");
    const auto managed_scopes = evidence_value(contents, offset, "managed_scopes_dead");
    const auto cgroups = evidence_value(contents, offset, "cgroups_empty");
    const auto listener = evidence_value(contents, offset, "listener_absent");
    const auto lock_device = evidence_value(contents, offset, "outcome_lock_device");
    const auto lock_inode = evidence_value(contents, offset, "outcome_lock_inode");
    const auto terminal = evidence_value(contents, offset, "outcomes_terminal");
    const auto jobs = evidence_value(contents, offset, "active_committed_jobs");
    const auto authority_pid = evidence_value(contents, offset, "authority_pid");
    const auto authority_start = evidence_value(contents, offset, "authority_start");
    const auto authority_owner = evidence_value(contents, offset, "authority_bus_owner");
    const auto authority_device = evidence_value(contents, offset, "authority_namespace_device");
    const auto authority_inode = evidence_value(contents, offset, "authority_namespace_inode");
    const auto authority_verified = evidence_value(contents, offset, "authority_identity_verified");
    const auto canonical = [](const std::optional<std::string_view> &value,
                              const std::uint64_t expected) {
        return value.has_value() && canonical_u64(*value) == expected;
    };
    const auto canonical_pid = [](const std::optional<std::string_view> &value,
                                  const ProcessId expected) {
        return expected >= 0 && value.has_value() &&
               canonical_u64(*value) == static_cast<std::uint64_t>(expected);
    };
    return version == "1" && kind == "legacy_closure" && observed_plan == plan_sha256 &&
           inventory == plan.legacy_inventory_sha256 && boot == plan.boot_sha256 &&
           canonical(epoch, plan.old_epoch) && canonical_pid(broker_pid, plan.old_broker_pid) &&
           canonical(broker_start, plan.old_broker_start) && broker_dead == "1" &&
           canonical_pid(seat_pid, plan.old_seat_pid) &&
           canonical(seat_start, plan.old_seat_start) && seat_dead == "1" &&
           broker_descendants == "1" && seat_descendants == "1" && managed_scopes == "1" &&
           cgroups == "1" && listener == "1" && lock_device.has_value() &&
           canonical_u64(*lock_device).value_or(0U) != 0U && lock_inode.has_value() &&
           canonical_u64(*lock_inode).value_or(0U) != 0U && terminal == "1" && jobs == "0" &&
           canonical_pid(authority_pid, plan.old_authority_pid) &&
           canonical(authority_start, plan.old_authority_start) &&
           authority_owner == plan.old_authority_bus_owner &&
           canonical(authority_device, plan.old_authority_namespace_device) &&
           canonical(authority_inode, plan.old_authority_namespace_inode) &&
           authority_verified == "1" && offset == contents.size();
}

} // namespace

auto LegacyClosureEvidence::validate_encoded(const std::string_view contents,
                                             const UpgradePlan &plan,
                                             const std::string_view plan_sha256) -> Result<void> {
    return evidence_matches_plan(contents, plan, plan_sha256)
               ? Result<void>{}
               : Result<void>{std::unexpected{Error::denied}};
}

#ifndef OMARCHY_PRIVILEGE_UPGRADE_LEGACY_RUNTIME_TEST_HARNESS
namespace {

// Diagnostics are fixed labels only; they never include policy or key data.
auto emit_legacy_close_diagnostic(const std::string_view message) noexcept -> void {
    static_cast<void>(std::fwrite(message.data(), sizeof(char), message.size(), stderr));
}

constexpr char broker_socket[]{"/run/omarchy-privilege-broker/broker.sock"};
constexpr char broker_executable[]{"/usr/libexec/omarchy-privilege/privilege-broker"};
constexpr char seat_executable[]{"/usr/libexec/omarchy-privilege/privilege-seat-popup-service"};
constexpr char broker_unit[]{"omarchy-privilege-broker.service"};
constexpr char seat_unit[]{"omarchy-privilege-seat.service"};
constexpr char systemctl[]{"/usr/bin/systemctl"};
constexpr char busctl[]{"/usr/bin/busctl"};
constexpr char outcomes_path[]{"/var/lib/omarchy-privilege/outcomes"};
constexpr char staging_root[]{"/var/lib/omarchy-privilege-staging/upgrades"};
constexpr char root_policy_path[]{"/etc/omarchy-privilege/root-policy-v1.json"};
constexpr char public_enrollment_path[]{"/etc/omarchy-privilege/public-enrollment-v2.json"};
constexpr char profile_path[]{"/var/lib/omarchy-privilege/policy/profile.squashfs"};
constexpr std::size_t maximum_current_artifact_bytes{std::size_t{128U} * 1024U * 1024U};
constexpr std::array<std::byte, 5U> pmnt{
    std::byte{'P'}, std::byte{'M'}, std::byte{'N'}, std::byte{'T'}, std::byte{1},
};
// Linux UAPI socket level and peer-credential option. The fixed PMNT endpoint is Linux-only.
constexpr int linux_sol_socket{1};
constexpr int linux_so_peercred{17};
constexpr auto timeout{std::chrono::milliseconds{250}};

class Descriptor final {
  public:
    explicit Descriptor(const int value = -1) noexcept : value_{value} {}
    Descriptor(const Descriptor &) = delete;
    auto operator=(const Descriptor &) -> Descriptor & = delete;
    Descriptor(Descriptor &&other) noexcept : value_{std::exchange(other.value_, -1)} {}
    auto operator=(Descriptor &&other) noexcept -> Descriptor & {
        if (this != &other) {
            reset(std::exchange(other.value_, -1));
        }
        return *this;
    }
    ~Descriptor() { reset(); }
    [[nodiscard]] auto get() const noexcept -> int { return value_; }

  private:
    auto reset(const int replacement = -1) noexcept -> void {
        if (value_ >= 0) {
            static_cast<void>(::close(value_));
        }
        value_ = replacement;
    }
    int value_;
};

struct PinnedProcess final {
    ProcessId pid{};
    ProcessStartIdentity start{};
    Descriptor pidfd;
};

[[nodiscard]] auto secure_directory(const std::filesystem::path &path) -> Result<Descriptor> {
    if (!path.is_absolute() || path != path.lexically_normal()) {
        return std::unexpected{Error::denied};
    }
    Descriptor current{::open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)};
    if (current.get() < 0) {
        return std::unexpected{Error::unavailable};
    }
    for (const std::filesystem::path &part : path.relative_path()) {
        if (part.empty() || part == "." || part == "..") {
            return std::unexpected{Error::denied};
        }
        Descriptor next{
            ::openat(current.get(), part.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)};
        struct stat metadata{};
        if (next.get() < 0 || ::fstat(next.get(), &metadata) != 0 || !S_ISDIR(metadata.st_mode) ||
            metadata.st_uid != 0U || (metadata.st_mode & 0022U) != 0U) {
            return std::unexpected{Error::denied};
        }
        current = std::move(next);
    }
    return current;
}

[[nodiscard]] auto hex_digest(const std::string_view value) -> bool {
    return value.size() == 64U && std::ranges::all_of(value, [](const char character) {
               return (character >= '0' && character <= '9') ||
                      (character >= 'a' && character <= 'f');
           });
}

[[nodiscard]] auto expected_inventory(const UpgradePlan &plan, const std::string_view plan_sha256)
    -> Result<LegacyInventory> {
    if (!hex_digest(plan_sha256) || !hex_digest(plan.legacy_inventory_sha256)) {
        return std::unexpected{Error::denied};
    }
    const std::string_view machine = plan.machine == UpgradeMachine::main ? "main" : "laptop";
    const std::filesystem::path directory =
        std::filesystem::path{staging_root} / machine / std::string{plan_sha256};
    const auto parent = secure_directory(directory);
    if (!parent.has_value()) {
        return std::unexpected{parent.error()};
    }
    const Descriptor file{
        ::openat(parent->get(), "inventory", O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)};
    struct stat metadata{};
    if (file.get() < 0 || ::fstat(file.get(), &metadata) != 0 || !S_ISREG(metadata.st_mode) ||
        metadata.st_uid != 0U || metadata.st_nlink != 1U || (metadata.st_mode & 0777U) != 0600U ||
        metadata.st_size <= 0 ||
        std::cmp_greater(metadata.st_size, maximum_legacy_inventory_bytes)) {
        return std::unexpected{Error::denied};
    }
    std::string contents(static_cast<std::size_t>(metadata.st_size), '\0');
    std::size_t offset{};
    while (offset < contents.size()) {
        const auto count = ::read(file.get(), contents.data() + offset, contents.size() - offset);
        if (count <= 0) {
            return std::unexpected{Error::unavailable};
        }
        offset += static_cast<std::size_t>(count);
    }
    if (sha256_hex(contents) != plan.legacy_inventory_sha256) {
        return std::unexpected{Error::denied};
    }
    return parse_legacy_inventory(contents);
}

[[nodiscard]] auto root_regular_digest_matches(const std::filesystem::path &path,
                                               const std::string_view expected) -> bool {
    const auto parent = secure_directory(path.parent_path());
    if (!parent.has_value() || !hex_digest(expected) || path.filename().empty()) {
        return false;
    }
    const Descriptor file{::openat(parent->get(), path.filename().c_str(),
                                   O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)};
    struct stat metadata{};
    if (file.get() < 0 || ::fstat(file.get(), &metadata) != 0 || !S_ISREG(metadata.st_mode) ||
        metadata.st_uid != 0U || metadata.st_nlink != 1U || (metadata.st_mode & 0022U) != 0U ||
        metadata.st_size < 0 ||
        std::cmp_greater(metadata.st_size, maximum_current_artifact_bytes)) {
        return false;
    }
    std::string contents(static_cast<std::size_t>(metadata.st_size), '\0');
    std::size_t offset{};
    while (offset < contents.size()) {
        const auto count = ::read(file.get(), contents.data() + offset, contents.size() - offset);
        if (count <= 0) {
            return false;
        }
        offset += static_cast<std::size_t>(count);
    }
    struct stat after{};
    return ::fstat(file.get(), &after) == 0 && metadata.st_dev == after.st_dev &&
           metadata.st_ino == after.st_ino && metadata.st_size == after.st_size &&
           metadata.st_mtim.tv_sec == after.st_mtim.tv_sec &&
           metadata.st_mtim.tv_nsec == after.st_mtim.tv_nsec && sha256_hex(contents) == expected;
}

[[nodiscard]] auto boot_sha256(const BootIdentity &boot) -> std::string {
    constexpr std::string_view digits{"0123456789abcdef"};
    if (boot.value.size() != 32U) {
        return {};
    }
    std::string encoded;
    encoded.reserve(boot.value.size() * 2U);
    for (const std::byte value : boot.value) {
        const auto byte = std::to_integer<unsigned char>(value);
        encoded.push_back(digits[byte >> 4U]);
        encoded.push_back(digits[byte & 0x0fU]);
    }
    return encoded;
}

[[nodiscard]] auto profile_image_matches(const std::string_view expected) -> bool {
    constexpr std::size_t maximum_profile_image_bytes{std::size_t{64U} * 1024U * 1024U};
    constexpr std::uint64_t maximum_profile_image_links{64U};
    struct stat before{};
    if (!hex_digest(expected) || ::lstat(profile_path, &before) != 0 || !S_ISREG(before.st_mode) ||
        before.st_uid != 0U || before.st_nlink == 0U ||
        std::cmp_greater(before.st_nlink, maximum_profile_image_links) || before.st_size <= 0 ||
        std::cmp_greater(before.st_size, maximum_profile_image_bytes) ||
        (before.st_mode & 0022U) != 0U) {
        return false;
    }
    const auto measured = measure_profile_image(std::filesystem::path{profile_path});
    struct stat after{};
    if (!measured.has_value() || ::lstat(profile_path, &after) != 0 ||
        after.st_dev != before.st_dev || after.st_ino != before.st_ino ||
        after.st_size != before.st_size || after.st_nlink != before.st_nlink ||
        after.st_mtim.tv_sec != before.st_mtim.tv_sec ||
        after.st_mtim.tv_nsec != before.st_mtim.tv_nsec || measured->digest.size() != 32U ||
        measured->verity_digest.size() != 32U ||
        measured->device != static_cast<std::uint64_t>(before.st_dev) ||
        measured->inode != static_cast<std::uint64_t>(before.st_ino)) {
        return false;
    }
    constexpr std::string_view digits{"0123456789abcdef"};
    std::string digest;
    digest.reserve(measured->digest.size() * 2U);
    for (const std::byte value : measured->digest) {
        const auto byte = std::to_integer<unsigned char>(value);
        digest.push_back(digits[byte >> 4U]);
        digest.push_back(digits[byte & 0x0fU]);
    }
    return digest == expected;
}

[[nodiscard]] auto current_plan_fence_matches(const UpgradePlan &plan) -> bool {
    const auto policy = RootPolicy::load_root_owned(std::filesystem::path{root_policy_path});
    const auto epoch = current_profile_epoch();
    return policy.has_value() && epoch.has_value() && *epoch != 0U && *epoch == plan.old_epoch &&
           policy->policy_generation() != 0U && policy->policy_generation() <= *epoch &&
           boot_sha256(policy->boot_identity()) == plan.boot_sha256 &&
           root_regular_digest_matches(root_policy_path, plan.old_policy_sha256) &&
           root_regular_digest_matches(public_enrollment_path, plan.old_public_sha256) &&
           profile_image_matches(plan.old_profile_sha256);
}

[[nodiscard]] auto artifact(const LegacyInventory &inventory, const std::string_view role,
                            const std::string_view path) -> const LegacyArtifact * {
    const auto found = std::ranges::find_if(inventory.artifacts, [&](const LegacyArtifact &item) {
        return item.role == role && item.path == path && item.present;
    });
    return found == inventory.artifacts.end() ? nullptr : std::addressof(*found);
}

[[nodiscard]] auto inventory_file_matches(const LegacyArtifact &item) -> bool {
    constexpr std::size_t maximum_inventory_file_bytes{std::size_t{64U} * 1024U * 1024U};
    const Descriptor file{::open(item.path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW)};
    struct stat before{};
    if (file.get() < 0 || ::fstat(file.get(), &before) != 0 || !S_ISREG(before.st_mode) ||
        before.st_uid != item.uid || before.st_gid != item.gid || before.st_nlink != 1U ||
        before.st_size < 0 || std::cmp_greater(before.st_size, maximum_inventory_file_bytes)) {
        return false;
    }
    std::string contents(static_cast<std::size_t>(before.st_size), '\0');
    std::size_t offset{};
    while (offset < contents.size()) {
        const auto count = ::read(file.get(), contents.data() + offset, contents.size() - offset);
        if (count <= 0) {
            return false;
        }
        offset += static_cast<std::size_t>(count);
    }
    struct stat after{};
    return ::fstat(file.get(), &after) == 0 && before.st_dev == after.st_dev &&
           before.st_ino == after.st_ino && before.st_size == after.st_size &&
           before.st_mtim.tv_sec == after.st_mtim.tv_sec &&
           before.st_mtim.tv_nsec == after.st_mtim.tv_nsec && sha256_hex(contents) == item.sha256;
}

[[nodiscard]] auto process_start(const ProcessId pid) -> std::optional<ProcessStartIdentity> {
    const std::filesystem::path path =
        std::filesystem::path{"/proc"} / std::to_string(pid) / "stat";
    const Descriptor file{::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)};
    std::array<char, 4097U> contents{};
    const auto count =
        file.get() < 0 ? -1 : ::read(file.get(), contents.data(), contents.size() - 1U);
    const std::string_view text{contents.data(), count > 0 ? static_cast<std::size_t>(count) : 0U};
    const std::size_t end_command = text.rfind(')');
    if (count <= 0 || end_command == std::string_view::npos || end_command + 2U >= text.size()) {
        return std::nullopt;
    }
    std::string_view fields = text.substr(end_command + 2U);
    for (std::size_t index{}; index < 19U; ++index) {
        const std::size_t separator = fields.find(' ');
        if (separator == std::string_view::npos) {
            return std::nullopt;
        }
        fields.remove_prefix(separator + 1U);
    }
    const std::size_t separator = fields.find(' ');
    ProcessStartIdentity start{};
    const std::string start_text{fields.substr(0U, separator)};
    const auto [end, error] =
        std::from_chars(start_text.data(), start_text.data() + start_text.size(), start);
    return error == std::errc{} && end == start_text.data() + start_text.size() && start != 0U
               ? std::optional<ProcessStartIdentity>{start}
               : std::nullopt;
}

[[nodiscard]] auto pinned_executable(const ProcessIdentity &process, const LegacyArtifact &item)
    -> bool {
    struct stat expected{};
    struct stat observed{};
    return process.uid == 0U && process.pid > 0 && process.start_identity != 0U &&
           process_start(process.pid) == process.start_identity &&
           ::lstat(item.path.c_str(), &expected) == 0 && S_ISREG(expected.st_mode) &&
           expected.st_uid == item.uid && expected.st_gid == item.gid &&
           ::stat((std::filesystem::path{"/proc"} / std::to_string(process.pid) / "exe").c_str(),
                  &observed) == 0 &&
           expected.st_dev == observed.st_dev && expected.st_ino == observed.st_ino;
}

[[nodiscard]] auto live_pidfd(const ProcessIdentity &process) -> Result<Descriptor> {
    const long raw = ::syscall(SYS_pidfd_open, process.pid, 0U);
    if (raw < 0 || raw > std::numeric_limits<int>::max()) {
        return std::unexpected{Error::unavailable};
    }
    Descriptor value{static_cast<int>(raw)};
    pollfd pending{.fd = value.get(), .events = POLLIN, .revents = 0};
    return ::poll(&pending, 1U, 0) == 0 ? Result<Descriptor>{std::move(value)}
                                        : Result<Descriptor>{std::unexpected{Error::denied}};
}

[[nodiscard]] auto wait_ready(const int descriptor, const short events,
                              const std::chrono::steady_clock::time_point deadline) -> bool {
    while (std::chrono::steady_clock::now() < deadline) {
        const auto remaining = deadline - std::chrono::steady_clock::now();
        const auto milliseconds = std::chrono::duration_cast<std::chrono::milliseconds>(remaining);
        if (milliseconds.count() <= 0) {
            return false;
        }
        pollfd pending{.fd = descriptor, .events = events, .revents = 0};
        const int result = ::poll(&pending, 1U, static_cast<int>(milliseconds.count()));
        if (result == 1) {
            return (static_cast<unsigned int>(pending.revents) &
                    static_cast<unsigned int>(POLLERR | POLLNVAL)) == 0U &&
                   (static_cast<unsigned int>(pending.revents) &
                    static_cast<unsigned int>(events)) != 0U;
        }
        if (result == 0 || errno != EINTR) {
            return false;
        }
    }
    return false;
}

auto close_ancillary_descriptors(msghdr &message) -> bool {
    const bool no_ancillary = message.msg_controllen == 0U;
    for (cmsghdr *header = CMSG_FIRSTHDR(&message); header != nullptr;
         header = CMSG_NXTHDR(&message, header)) {
        if (header->cmsg_level != linux_sol_socket || header->cmsg_type != SCM_RIGHTS ||
            header->cmsg_len < CMSG_LEN(0U)) {
            continue;
        }
        const std::size_t bytes = header->cmsg_len - CMSG_LEN(0U);
        if (bytes == 0U || bytes % sizeof(int) != 0U) {
            continue;
        }
        const auto *const descriptors = CMSG_DATA(header);
        for (std::size_t index{}; index < bytes / sizeof(int); ++index) {
            int descriptor{};
            // INVARIANT: the checked cmsg payload contains complete int descriptors.
            std::memcpy(&descriptor, descriptors + index * sizeof(descriptor), sizeof(descriptor));
            static_cast<void>(::close(descriptor));
        }
    }
    return no_ancillary;
}

[[nodiscard]] auto pmnt_closure(const UpgradePlan &plan, const LegacyArtifact &broker_artifact,
                                const PinnedStaleSocket &pinned_socket) -> Result<Descriptor> {
    if (!pinned_socket.matches_named_endpoint()) {
        return std::unexpected{Error::denied};
    }
    const Descriptor socket{::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0)};
    if (socket.get() < 0) {
        return std::unexpected{Error::unavailable};
    }
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    static_assert(sizeof(broker_socket) <= sizeof(address.sun_path));
    // INVARIANT: the fixed broker socket path fits sun_path and address is zero initialized.
    std::memcpy(address.sun_path, broker_socket, sizeof(broker_socket));
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    if (::connect(socket.get(),
                  // INVARIANT: sockaddr_un begins with sa_family_t and address is initialized.
                  reinterpret_cast<const sockaddr *>(&address), sizeof(address)) != 0 &&
        (errno != EINPROGRESS || !wait_ready(socket.get(), POLLOUT, deadline))) {
        return std::unexpected{Error::unavailable};
    }
    ucred credentials{};
    socklen_t credentials_size{sizeof(credentials)};
    if (::getsockopt(socket.get(), linux_sol_socket, linux_so_peercred, &credentials,
                     &credentials_size) != 0 ||
        credentials_size != sizeof(credentials) || credentials.uid != 0U ||
        credentials.pid != plan.old_broker_pid) {
        return std::unexpected{Error::denied};
    }
    const ProcessIdentity peer{
        .uid = 0U,
        .pid = static_cast<ProcessId>(credentials.pid),
        .start_identity = plan.old_broker_start,
    };
    auto pidfd = live_pidfd(peer);
    if (!pidfd.has_value() || !pinned_executable(peer, broker_artifact) ||
        !wait_ready(socket.get(), POLLOUT, deadline)) {
        return std::unexpected{Error::denied};
    }
    const auto sent = ::send(socket.get(), pmnt.data(), pmnt.size(), MSG_NOSIGNAL);
    if (!std::cmp_equal(sent, pmnt.size()) || !wait_ready(socket.get(), POLLIN, deadline)) {
        return std::unexpected{Error::denied};
    }
    std::array<std::byte, 11U> response{};
    alignas(cmsghdr) std::array<std::byte, CMSG_SPACE(sizeof(int))> control{};
    iovec payload{.iov_base = response.data(), .iov_len = response.size()};
    msghdr message{};
    message.msg_iov = &payload;
    message.msg_iovlen = 1U;
    message.msg_control = control.data();
    message.msg_controllen = control.size();
    const auto count = ::recvmsg(socket.get(), &message, MSG_CMSG_CLOEXEC | MSG_DONTWAIT);
    const auto flags = static_cast<unsigned int>(message.msg_flags);
    const auto jobs = std::cmp_equal(count, response.size()) &&
                              (flags & static_cast<unsigned int>(MSG_TRUNC | MSG_CTRUNC)) == 0U &&
                              close_ancillary_descriptors(message)
                          ? pmna_zero_jobs(response)
                          : std::optional<std::uint32_t>{};
    if (!jobs.has_value() || *jobs != 0U || !pinned_executable(peer, broker_artifact)) {
        return std::unexpected{Error::denied};
    }
    return std::move(*pidfd);
}

[[nodiscard]] auto wait_success(const ProcessId child) -> bool {
    int status{};
    return ::waitpid(child, &status, 0) == child && status == 0;
}

[[nodiscard]] auto dead(int pidfd) -> bool;

[[nodiscard]] auto read_child_output(const int descriptor, const ProcessId child)
    -> Result<std::string> {
    std::string output;
    std::array<char, 256U> buffer{};
    for (;;) {
        const auto count = ::read(descriptor, buffer.data(), buffer.size());
        if (count < 0) {
            static_cast<void>(::close(descriptor));
            return std::unexpected{Error::unavailable};
        }
        if (count == 0) {
            break;
        }
        output.append(buffer.data(), static_cast<std::size_t>(count));
        if (output.size() > 512U) {
            static_cast<void>(::close(descriptor));
            return std::unexpected{Error::denied};
        }
    }
    return ::close(descriptor) == 0 && wait_success(child)
               ? Result<std::string>{std::move(output)}
               : Result<std::string>{std::unexpected{Error::unavailable}};
}

[[nodiscard]] auto busctl_output(std::array<std::string, 11U> words) -> Result<std::string> {
    std::array<int, 2U> pipe{};
    if (::pipe2(pipe.data(), O_CLOEXEC) != 0) {
        return std::unexpected{Error::unavailable};
    }
    const ProcessId child = ::fork();
    if (child < 0) {
        static_cast<void>(::close(pipe[0U]));
        static_cast<void>(::close(pipe[1U]));
        return std::unexpected{Error::unavailable};
    }
    if (child == 0) {
        if (::dup2(pipe[1U], STDOUT_FILENO) != STDOUT_FILENO) {
            _exit(127);
        }
        static_cast<void>(::close(pipe[0U]));
        static_cast<void>(::close(pipe[1U]));
        std::array<char *, 12U> command{};
        for (std::size_t index{}; index < words.size(); ++index) {
            command[index] = words[index].data();
        }
        ::execv(busctl, command.data());
        _exit(127);
    }
    static_cast<void>(::close(pipe[1U]));
    return read_child_output(pipe[0U], child);
}

[[nodiscard]] auto current_authority_owner() -> Result<std::string> {
    const std::array<std::string, 11U> command{
        "busctl",
        "--system",
        "--no-pager",
        "--no-legend",
        "call",
        "org.freedesktop.DBus",
        "/org/freedesktop/DBus",
        "org.freedesktop.DBus",
        "GetNameOwner",
        "s",
        "org.freedesktop.PolicyKit1",
    };
    const auto output = busctl_output(command);
    if (!output.has_value()) {
        return std::unexpected{output.error()};
    }
    const std::size_t first_quote = output->find('"');
    const std::size_t second_quote =
        first_quote == std::string::npos ? first_quote : output->find('"', first_quote + 1U);
    if (first_quote == std::string::npos || second_quote == std::string::npos ||
        output->find('"', second_quote + 1U) != std::string::npos || !output->ends_with("\n")) {
        return std::unexpected{Error::denied};
    }
    return output->substr(first_quote + 1U, second_quote - first_quote - 1U);
}

[[nodiscard]] auto authority_owner_pid(const std::string_view owner) -> Result<ProcessId> {
    const std::array<std::string, 11U> command{
        "busctl",
        "--system",
        "--no-pager",
        "--no-legend",
        "call",
        "org.freedesktop.DBus",
        "/org/freedesktop/DBus",
        "org.freedesktop.DBus",
        "GetConnectionUnixProcessID",
        "s",
        std::string{owner},
    };
    const auto output = busctl_output(command);
    if (!output.has_value() || !output->starts_with("u ") || !output->ends_with("\n")) {
        return std::unexpected{Error::denied};
    }
    std::string_view parsed{*output};
    parsed.remove_prefix(2U);
    parsed.remove_suffix(1U);
    std::uint64_t pid{};
    const auto [end, error] = std::from_chars(parsed.data(), parsed.data() + parsed.size(), pid);
    return error == std::errc{} && end == parsed.data() + parsed.size() && pid > 0U &&
                   pid <= static_cast<std::uint64_t>(std::numeric_limits<ProcessId>::max())
               ? Result<ProcessId>{static_cast<ProcessId>(pid)}
               : Result<ProcessId>{std::unexpected{Error::denied}};
}

[[nodiscard]] auto authority_namespace_matches(const ProcessId pid, const UpgradePlan &plan)
    -> bool {
    const std::filesystem::path path =
        std::filesystem::path{"/proc"} / std::to_string(pid) / "ns/mnt";
    struct stat metadata{};
    return ::stat(path.c_str(), &metadata) == 0 && metadata.st_dev != 0U && metadata.st_ino != 0U &&
           static_cast<NamespaceIdentity>(metadata.st_dev) == plan.old_authority_namespace_device &&
           static_cast<NamespaceIdentity>(metadata.st_ino) == plan.old_authority_namespace_inode;
}

[[nodiscard]] auto pin_authority(const UpgradePlan &plan) -> Result<std::optional<PinnedProcess>> {
    const bool absent = plan.old_authority_pid == 0 && plan.old_authority_start == 0U &&
                        plan.old_authority_bus_owner == "-" &&
                        plan.old_authority_namespace_device == 0U &&
                        plan.old_authority_namespace_inode == 0U;
    if (absent) {
        return std::optional<PinnedProcess>{};
    }
    const ProcessIdentity authority{
        .uid = 0U,
        .pid = plan.old_authority_pid,
        .start_identity = plan.old_authority_start,
    };
    auto pidfd = live_pidfd(authority);
    const auto owner = current_authority_owner();
    const auto owner_pid = owner.has_value() ? authority_owner_pid(*owner)
                                             : Result<ProcessId>{std::unexpected{owner.error()}};
    if (!pidfd.has_value() || process_start(authority.pid) != authority.start_identity ||
        !authority_namespace_matches(authority.pid, plan) || !owner.has_value() ||
        *owner != plan.old_authority_bus_owner || !owner_pid.has_value() ||
        *owner_pid != authority.pid || process_start(authority.pid) != authority.start_identity ||
        dead(pidfd->get())) {
        return std::unexpected{Error::denied};
    }
    return std::optional<PinnedProcess>{PinnedProcess{
        .pid = authority.pid,
        .start = authority.start_identity,
        .pidfd = std::move(*pidfd),
    }};
}

[[nodiscard]] auto stop_unit(const std::string_view unit) -> bool {
    const ProcessId child = ::fork();
    if (child < 0) {
        return false;
    }
    if (child == 0) {
        std::string executable{systemctl};
        std::string operation{"stop"};
        std::string selected_unit{unit};
        std::array<char *, 4U> command{
            executable.data(),
            operation.data(),
            selected_unit.data(),
            nullptr,
        };
        ::execv(executable.c_str(), command.data());
        _exit(127);
    }
    return wait_success(child);
}

[[nodiscard]] auto runtime_mask_absent(const std::string_view unit) -> bool {
    const std::filesystem::path path =
        std::filesystem::path{"/run/systemd/system"} / std::string{unit};
    struct stat metadata{};
    return ::lstat(path.c_str(), &metadata) != 0 && errno == ENOENT;
}

struct RuntimeMaskIdentity final {
    std::uint64_t device{};
    std::uint64_t inode{};
};

[[nodiscard]] auto exact_runtime_mask(const std::string_view unit)
    -> std::optional<RuntimeMaskIdentity> {
    const std::filesystem::path path =
        std::filesystem::path{"/run/systemd/system"} / std::string{unit};
    struct stat link{};
    std::array<char, 32U> target{};
    const auto count = ::readlink(path.c_str(), target.data(), target.size());
    struct stat null_device{};
    if (::lstat(path.c_str(), &link) != 0 || !S_ISLNK(link.st_mode) || link.st_uid != 0U ||
        count != 9 || std::string_view{target.data(), 9U} != "/dev/null" ||
        ::stat(path.c_str(), &null_device) != 0 || !S_ISCHR(null_device.st_mode) ||
        null_device.st_uid != 0U || link.st_dev == 0U || link.st_ino == 0U) {
        return std::nullopt;
    }
    return RuntimeMaskIdentity{
        .device = static_cast<std::uint64_t>(link.st_dev),
        .inode = static_cast<std::uint64_t>(link.st_ino),
    };
}

[[nodiscard]] auto record_legacy_runtime_mask(const std::string_view unit, const UpgradePlan &plan)
    -> Result<void> {
    const auto policy = RootPolicy::load_root_owned(std::filesystem::path{root_policy_path});
    const auto mask = exact_runtime_mask(unit);
    if (!policy.has_value() || !mask.has_value() || policy->policy_generation() == 0U ||
        policy->policy_generation() > plan.old_epoch ||
        boot_sha256(policy->boot_identity()) != plan.boot_sha256) {
        return std::unexpected{Error::denied};
    }
    return record_runtime_mask_ownership(unit, mask->device, mask->inode, policy->boot_identity(),
                                         plan.old_epoch, policy->policy_generation(),
                                         plan.old_policy_sha256);
}

[[nodiscard]] auto
current_revalidation_fence_matches(const UpgradePlan &plan,
                                   const LegacyRuntimePublicationBindings &publication,
                                   const PolicyGeneration current_epoch) -> bool {
    const auto policy = RootPolicy::load_root_owned(std::filesystem::path{root_policy_path});
    const auto epoch = current_profile_epoch();
    const auto selected = selected_runtime_document_digests(plan, publication);
    return current_epoch >= plan.old_epoch && current_epoch <= plan.target_generation &&
           policy.has_value() && epoch.has_value() && *epoch == current_epoch &&
           selected.has_value() && policy->policy_generation() != 0U &&
           policy->policy_generation() <= current_epoch &&
           boot_sha256(policy->boot_identity()) == plan.boot_sha256 &&
           root_regular_digest_matches(root_policy_path, selected->root_policy) &&
           root_regular_digest_matches(public_enrollment_path, selected->public_enrollment) &&
           profile_image_matches(selected->profile_image);
}

[[nodiscard]] auto mask_unit(const std::string_view unit) -> bool {
    const ProcessId child = ::fork();
    if (child < 0) {
        return false;
    }
    if (child == 0) {
        std::string executable{systemctl};
        std::string operation{"mask"};
        std::string runtime{"--runtime"};
        std::string selected_unit{unit};
        std::array<char *, 5U> command{
            executable.data(), operation.data(), runtime.data(), selected_unit.data(), nullptr,
        };
        ::execv(executable.c_str(), command.data());
        _exit(127);
    }
    return wait_success(child);
}

[[nodiscard]] auto main_pid(const std::string_view unit) -> std::optional<ProcessId> {
    std::array<int, 2U> pipe{};
    if (::pipe2(pipe.data(), O_CLOEXEC) != 0) {
        return std::nullopt;
    }
    const ProcessId child = ::fork();
    if (child < 0) {
        static_cast<void>(::close(pipe[0U]));
        static_cast<void>(::close(pipe[1U]));
        return std::nullopt;
    }
    if (child == 0) {
        static_cast<void>(::close(pipe[0U]));
        if (::dup2(pipe[1U], STDOUT_FILENO) != STDOUT_FILENO) {
            _exit(127);
        }
        static_cast<void>(::close(pipe[1U]));
        std::string executable{systemctl};
        std::string operation{"show"};
        std::string property{"--property=MainPID"};
        std::string value{"--value"};
        std::string selected_unit{unit};
        std::array<char *, 6U> command{
            executable.data(), operation.data(),     property.data(),
            value.data(),      selected_unit.data(), nullptr,
        };
        ::execv(executable.c_str(), command.data());
        _exit(127);
    }
    static_cast<void>(::close(pipe[1U]));
    std::array<char, 32U> output{};
    const auto count = ::read(pipe[0U], output.data(), output.size());
    static_cast<void>(::close(pipe[0U]));
    if (count <= 0 || !wait_success(child)) {
        return std::nullopt;
    }
    std::string_view text{output.data(), static_cast<std::size_t>(count)};
    if (!text.ends_with('\n')) {
        return std::nullopt;
    }
    text.remove_suffix(1U);
    ProcessId pid{};
    const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), pid);
    return error == std::errc{} && end == text.data() + text.size() && pid >= 0
               ? std::optional<ProcessId>{pid}
               : std::nullopt;
}

[[nodiscard]] auto dead(const int pidfd) -> bool {
    pollfd pending{.fd = pidfd, .events = POLLIN, .revents = 0};
    return ::poll(&pending, 1U, 0) == 1 &&
           (static_cast<unsigned int>(pending.revents) & static_cast<unsigned int>(POLLIN)) != 0U;
}

[[nodiscard]] auto read_pids(const std::filesystem::path &path) -> Result<std::vector<ProcessId>> {
    const Descriptor file{::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)};
    if (file.get() < 0) {
        return std::unexpected{Error::unavailable};
    }
    std::array<char, 65'536U> contents{};
    const auto count = ::read(file.get(), contents.data(), contents.size());
    if (count < 0 || std::cmp_equal(count, contents.size())) {
        return std::unexpected{Error::unavailable};
    }
    std::vector<ProcessId> result;
    std::string_view remaining{contents.data(), static_cast<std::size_t>(count)};
    while (!remaining.empty()) {
        const std::size_t separator = remaining.find_first_of(" \n\t");
        const std::string_view value = remaining.substr(0U, separator);
        if (!value.empty()) {
            ProcessId pid{};
            const auto [end, error] =
                std::from_chars(value.data(), value.data() + value.size(), pid);
            if (error != std::errc{} || end != value.data() + value.size() || pid <= 0) {
                return std::unexpected{Error::denied};
            }
            result.push_back(pid);
        }
        if (separator == std::string_view::npos) {
            break;
        }
        remaining.remove_prefix(separator + 1U);
    }
    return result;
}

auto pin_process_and_children(const ProcessId root, std::set<ProcessId> &seen,
                              std::vector<PinnedProcess> &pidfds) -> Result<void> {
    std::vector<ProcessId> pending{root};
    while (!pending.empty()) {
        const ProcessId pid = pending.back();
        pending.pop_back();
        if (!seen.insert(pid).second) {
            continue;
        }
        if (seen.size() > 4'096U) {
            return std::unexpected{Error::denied};
        }
        const auto start = process_start(pid);
        if (!start.has_value()) {
            return std::unexpected{Error::unavailable};
        }
        const ProcessIdentity process{.uid = 0U, .pid = pid, .start_identity = *start};
        auto pidfd = live_pidfd(process);
        if (!pidfd.has_value() || process_start(pid) != *start) {
            return std::unexpected{pidfd.has_value() ? Error::denied : pidfd.error()};
        }
        pidfds.push_back(PinnedProcess{.pid = pid, .start = *start, .pidfd = std::move(*pidfd)});
        std::error_code error;
        const std::filesystem::path task =
            std::filesystem::path{"/proc"} / std::to_string(pid) / "task";
        for (std::filesystem::directory_iterator entry{task, error};
             !error && entry != std::filesystem::directory_iterator{}; entry.increment(error)) {
            const auto children = read_pids(entry->path() / "children");
            if (!children.has_value()) {
                return std::unexpected{children.error()};
            }
            pending.insert(pending.end(), children->begin(), children->end());
        }
        if (error) {
            return std::unexpected{Error::unavailable};
        }
    }
    return {};
}

auto pin_cgroup_tree(const std::filesystem::path &root, std::set<ProcessId> &seen,
                     std::vector<PinnedProcess> &pidfds) -> Result<void> {
    std::error_code error;
    if (!std::filesystem::exists(root, error) || error) {
        return error ? Result<void>{std::unexpected{Error::unavailable}} : Result<void>{};
    }
    const auto capture = [&](const std::filesystem::path &path) -> Result<void> {
        const auto pids = read_pids(path / "cgroup.procs");
        if (!pids.has_value()) {
            return std::unexpected{pids.error()};
        }
        for (const ProcessId pid : *pids) {
            const auto pinned = pin_process_and_children(pid, seen, pidfds);
            if (!pinned.has_value()) {
                return std::unexpected{pinned.error()};
            }
        }
        return {};
    };
    const auto root_pinned = capture(root);
    if (!root_pinned.has_value()) {
        return root_pinned;
    }
    for (std::filesystem::recursive_directory_iterator entry{root, error};
         !error && entry != std::filesystem::recursive_directory_iterator{};
         entry.increment(error)) {
        if (entry->is_directory(error) && !error) {
            const auto pinned = capture(entry->path());
            if (!pinned.has_value()) {
                return pinned;
            }
        }
    }
    return error ? Result<void>{std::unexpected{Error::unavailable}} : Result<void>{};
}

[[nodiscard]] auto all_dead(const std::vector<PinnedProcess> &pidfds) -> bool {
    return std::ranges::all_of(
        pidfds, [](const PinnedProcess &process) { return dead(process.pidfd.get()); });
}

[[nodiscard]] auto empty_cgroup_tree(const std::filesystem::path &root) -> bool {
    std::error_code error;
    if (!std::filesystem::exists(root, error) || error) {
        return !error;
    }
    const auto empty = [](const std::filesystem::path &path) {
        const Descriptor file{
            ::open((path / "cgroup.procs").c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW)};
        std::array<char, 1U> byte{};
        return file.get() >= 0 && ::read(file.get(), byte.data(), byte.size()) == 0;
    };
    if (!empty(root)) {
        return false;
    }
    for (std::filesystem::recursive_directory_iterator entry{root, error};
         !error && entry != std::filesystem::recursive_directory_iterator{};
         entry.increment(error)) {
        if (entry->is_directory(error) && !error && !empty(entry->path())) {
            return false;
        }
    }
    return !error;
}

[[nodiscard]] auto listener_absent() -> bool {
    struct stat metadata{};
    return ::lstat(broker_socket, &metadata) != 0 && errno == ENOENT;
}

struct VerifiedLegacyArtifacts final {
    LegacyArtifact broker;
    LegacyArtifact seat;
};

struct PinnedLegacyServices final {
    Descriptor broker;
    std::optional<Descriptor> seat;
    PinnedStaleSocket socket;
};

struct AuditedOutcomes final {
    OutcomeStoreLockIdentity lock;
    std::unique_ptr<OutcomeStore> store;
};

[[nodiscard]] auto valid_closure_request(const UpgradePlan &plan) -> bool {
    const bool seat_absent = plan.old_seat_pid == 0 && plan.old_seat_start == 0U;
    const bool seat_present = plan.old_seat_pid > 0 && plan.old_seat_start != 0U;
    return ::getuid() == 0U && ::geteuid() == 0U && plan.old_broker_pid > 0 &&
           plan.old_broker_start != 0U && (seat_absent || seat_present) &&
           encode_upgrade_plan(plan).has_value() && current_plan_fence_matches(plan);
}

[[nodiscard]] auto verified_legacy_artifacts(const UpgradePlan &plan,
                                             const std::string_view plan_sha256)
    -> Result<VerifiedLegacyArtifacts> {
    const auto inventory = expected_inventory(plan, plan_sha256);
    if (!inventory.has_value()) {
        return std::unexpected{inventory.error()};
    }
    const LegacyArtifact *const broker = artifact(*inventory, "native_broker", broker_executable);
    const LegacyArtifact *const seat =
        artifact(*inventory, "root_seat_popup_service", seat_executable);
    if (broker == nullptr || seat == nullptr || !inventory_file_matches(*broker) ||
        !inventory_file_matches(*seat)) {
        return std::unexpected{Error::denied};
    }
    return VerifiedLegacyArtifacts{
        .broker = *broker,
        .seat = *seat,
    };
}

[[nodiscard]] auto pin_legacy_services(const UpgradePlan &plan,
                                       const VerifiedLegacyArtifacts &artifacts)
    -> Result<PinnedLegacyServices> {
    auto socket = PinnedStaleSocket::pin(broker_socket);
    if (!socket.has_value()) {
        return std::unexpected{socket.error()};
    }
    auto broker = pmnt_closure(plan, artifacts.broker, *socket);
    if (!broker.has_value() || main_pid(broker_unit) != plan.old_broker_pid) {
        return std::unexpected{Error::denied};
    }
    const bool seat_present = plan.old_seat_pid > 0;
    std::optional<Descriptor> seat;
    if (!seat_present) {
        if (main_pid(seat_unit) != 0) {
            return std::unexpected{Error::denied};
        }
        return PinnedLegacyServices{
            .broker = std::move(*broker),
            .seat = std::nullopt,
            .socket = std::move(*socket),
        };
    }
    const ProcessIdentity identity{
        .uid = 0U,
        .pid = plan.old_seat_pid,
        .start_identity = plan.old_seat_start,
    };
    auto opened = live_pidfd(identity);
    if (!opened.has_value() || main_pid(seat_unit) != plan.old_seat_pid ||
        !pinned_executable(identity, artifacts.seat)) {
        return std::unexpected{Error::denied};
    }
    seat.emplace(std::move(*opened));
    return PinnedLegacyServices{
        .broker = std::move(*broker),
        .seat = std::move(seat),
        .socket = std::move(*socket),
    };
}

[[nodiscard]] auto mask_legacy_services(const UpgradePlan &plan, const bool seat_present)
    -> Result<void> {
    if (!runtime_mask_absent(broker_unit) || !runtime_mask_absent(seat_unit) ||
        !mask_unit(broker_unit)) {
        return std::unexpected{Error::denied};
    }
    const auto broker_recorded = record_legacy_runtime_mask(broker_unit, plan);
    if (!broker_recorded.has_value()) {
        return std::unexpected{broker_recorded.error()};
    }
    if (!mask_unit(seat_unit)) {
        return std::unexpected{Error::denied};
    }
    const auto seat_recorded = record_legacy_runtime_mask(seat_unit, plan);
    if (!seat_recorded.has_value() || main_pid(broker_unit) != plan.old_broker_pid ||
        (seat_present && main_pid(seat_unit) != plan.old_seat_pid)) {
        return std::unexpected{Error::denied};
    }
    return {};
}

[[nodiscard]] auto retire_legacy_services(const UpgradePlan &plan, const bool seat_present,
                                          const Descriptor &broker,
                                          const std::optional<Descriptor> &seat)
    -> Result<std::vector<PinnedProcess>> {
    std::set<ProcessId> observed_pids;
    std::vector<PinnedProcess> descendants;
    const auto broker_descendants =
        pin_process_and_children(plan.old_broker_pid, observed_pids, descendants);
    const auto seat_descendants =
        seat_present ? pin_process_and_children(plan.old_seat_pid, observed_pids, descendants)
                     : Result<void>{};
    const auto broker_scope = pin_cgroup_tree(
        "/sys/fs/cgroup/system.slice/omarchy-privilege-broker.service", observed_pids, descendants);
    const auto seat_scope = pin_cgroup_tree(
        "/sys/fs/cgroup/system.slice/omarchy-privilege-seat.service", observed_pids, descendants);
    const auto managed_scope =
        pin_cgroup_tree("/sys/fs/cgroup/omarchy-privilege", observed_pids, descendants);
    if (!broker_descendants.has_value() || !seat_descendants.has_value() ||
        !broker_scope.has_value() || !seat_scope.has_value() || !managed_scope.has_value()) {
        return std::unexpected{Error::denied};
    }
    if (!stop_unit(seat_unit) || !stop_unit(broker_unit) || !dead(broker.get()) ||
        (seat.has_value() && !dead(seat->get())) || main_pid(broker_unit) != 0 ||
        main_pid(seat_unit) != 0 || !all_dead(descendants) ||
        !empty_cgroup_tree("/sys/fs/cgroup/system.slice/omarchy-privilege-broker.service") ||
        !empty_cgroup_tree("/sys/fs/cgroup/system.slice/omarchy-privilege-seat.service") ||
        !empty_cgroup_tree("/sys/fs/cgroup/omarchy-privilege")) {
        return std::unexpected{Error::denied};
    }
    return descendants;
}

[[nodiscard]] auto retire_legacy_socket(const PinnedStaleSocket &socket) -> Result<void> {
    if (!socket.remove_if_stale().has_value() || !listener_absent()) {
        return std::unexpected{Error::denied};
    }
    return {};
}

[[nodiscard]] auto audited_terminal_outcomes() -> Result<AuditedOutcomes> {
    auto outcomes = OutcomeStore::open_audit_for_lifecycle(std::filesystem::path{outcomes_path});
    if (!outcomes.has_value()) {
        return std::unexpected{outcomes.error()};
    }
    const auto terminal = (*outcomes)->validate_terminal_for_lifecycle();
    const auto lock = (*outcomes)->lifecycle_lock_identity();
    if (!terminal.has_value() || terminal->active_committed_jobs != 0U || !lock.has_value()) {
        return std::unexpected{terminal.has_value() ? Error::denied : terminal.error()};
    }
    return AuditedOutcomes{
        .lock = *lock,
        .store = std::move(*outcomes),
    };
}

} // namespace

struct LegacyClosureEvidence::Impl final {
    UpgradePlan plan;
    std::string plan_sha256;
    OutcomeStoreLockIdentity outcome_lock;
    std::unique_ptr<OutcomeStore> outcomes;
    Descriptor broker_pidfd;
    std::optional<Descriptor> seat_pidfd;
    std::optional<PinnedProcess> authority;
    std::vector<PinnedProcess> descendants;
};

LegacyClosureEvidence::LegacyClosureEvidence(std::unique_ptr<Impl> implementation) noexcept
    : implementation_{std::move(implementation)} {}

LegacyClosureEvidence::LegacyClosureEvidence(LegacyClosureEvidence &&) noexcept = default;

auto LegacyClosureEvidence::operator=(LegacyClosureEvidence &&) noexcept
    -> LegacyClosureEvidence & = default;

LegacyClosureEvidence::~LegacyClosureEvidence() = default;

static auto append_evidence_value(std::string &output, const std::string_view key,
                                  const std::string_view value) -> void {
    output.append(key);
    output.push_back('=');
    output.append(value);
    output.push_back('\n');
}

[[nodiscard]] static auto authority_still_matches(const UpgradePlan &plan,
                                                  const std::optional<PinnedProcess> &authority)
    -> bool {
    const bool absent = plan.old_authority_pid == 0 && plan.old_authority_start == 0U &&
                        plan.old_authority_bus_owner == "-" &&
                        plan.old_authority_namespace_device == 0U &&
                        plan.old_authority_namespace_inode == 0U;
    if (absent) {
        return !authority.has_value();
    }
    const auto owner = current_authority_owner();
    const auto owner_pid = owner.has_value() ? authority_owner_pid(*owner)
                                             : Result<ProcessId>{std::unexpected{owner.error()}};
    return authority.has_value() && !dead(authority->pidfd.get()) &&
           authority->pid == plan.old_authority_pid &&
           authority->start == plan.old_authority_start &&
           process_start(authority->pid) == authority->start &&
           authority_namespace_matches(authority->pid, plan) && owner.has_value() &&
           *owner == plan.old_authority_bus_owner && owner_pid.has_value() &&
           *owner_pid == authority->pid;
}

auto LegacyClosureEvidence::encode(const UpgradePlan &plan,
                                   const std::string_view plan_sha256) const
    -> Result<std::string> {
    if (implementation_ == nullptr || plan_sha256 != implementation_->plan_sha256 ||
        !current_plan_fence_matches(plan) || !dead(implementation_->broker_pidfd.get()) ||
        (implementation_->seat_pidfd.has_value() && !dead(implementation_->seat_pidfd->get())) ||
        !all_dead(implementation_->descendants) ||
        !authority_still_matches(plan, implementation_->authority) ||
        !empty_cgroup_tree("/sys/fs/cgroup/system.slice/omarchy-privilege-broker.service") ||
        !empty_cgroup_tree("/sys/fs/cgroup/system.slice/omarchy-privilege-seat.service") ||
        !empty_cgroup_tree("/sys/fs/cgroup/omarchy-privilege") || !listener_absent()) {
        return std::unexpected{Error::denied};
    }
    const auto captured_plan = encode_upgrade_plan(implementation_->plan);
    const auto current_plan = encode_upgrade_plan(plan);
    const auto outcomes = implementation_->outcomes->validate_terminal_for_lifecycle();
    const auto lock = implementation_->outcomes->lifecycle_lock_identity();
    if (!captured_plan.has_value() || !current_plan.has_value() ||
        *captured_plan != *current_plan || !outcomes.has_value() ||
        outcomes->active_committed_jobs != 0U || !lock.has_value() ||
        lock->device != implementation_->outcome_lock.device ||
        lock->inode != implementation_->outcome_lock.inode) {
        return std::unexpected{Error::denied};
    }
    std::string encoded;
    encoded.reserve(1'200U);
    append_evidence_value(encoded, "version", "1");
    append_evidence_value(encoded, "kind", "legacy_closure");
    append_evidence_value(encoded, "plan_sha256", plan_sha256);
    append_evidence_value(encoded, "inventory_sha256", plan.legacy_inventory_sha256);
    append_evidence_value(encoded, "boot_sha256", plan.boot_sha256);
    append_evidence_value(encoded, "old_epoch", std::to_string(plan.old_epoch));
    append_evidence_value(encoded, "broker_pid", std::to_string(plan.old_broker_pid));
    append_evidence_value(encoded, "broker_start", std::to_string(plan.old_broker_start));
    append_evidence_value(encoded, "broker_pidfd_dead", "1");
    append_evidence_value(encoded, "seat_pid", std::to_string(plan.old_seat_pid));
    append_evidence_value(encoded, "seat_start", std::to_string(plan.old_seat_start));
    append_evidence_value(encoded, "seat_pidfd_dead", "1");
    append_evidence_value(encoded, "broker_descendants_dead", "1");
    append_evidence_value(encoded, "seat_descendants_dead", "1");
    append_evidence_value(encoded, "managed_scopes_dead", "1");
    append_evidence_value(encoded, "cgroups_empty", "1");
    append_evidence_value(encoded, "listener_absent", "1");
    append_evidence_value(encoded, "outcome_lock_device", std::to_string(lock->device));
    append_evidence_value(encoded, "outcome_lock_inode", std::to_string(lock->inode));
    append_evidence_value(encoded, "outcomes_terminal", "1");
    append_evidence_value(encoded, "active_committed_jobs", "0");
    append_evidence_value(encoded, "authority_pid", std::to_string(plan.old_authority_pid));
    append_evidence_value(encoded, "authority_start", std::to_string(plan.old_authority_start));
    append_evidence_value(encoded, "authority_bus_owner", plan.old_authority_bus_owner);
    append_evidence_value(encoded, "authority_namespace_device",
                          std::to_string(plan.old_authority_namespace_device));
    append_evidence_value(encoded, "authority_namespace_inode",
                          std::to_string(plan.old_authority_namespace_inode));
    append_evidence_value(encoded, "authority_identity_verified", "1");
    return validate_encoded(encoded, plan, plan_sha256).has_value()
               ? Result<std::string>{std::move(encoded)}
               : Result<std::string>{std::unexpected{Error::denied}};
}

auto close_legacy_runtime(const UpgradePlan &plan, const std::string_view plan_sha256)
    -> Result<LegacyClosureEvidence> {
    if (!valid_closure_request(plan)) {
        emit_legacy_close_diagnostic("OMARCHY_UPGRADE_GUARD close_stage=legacy-fence\n");
        return std::unexpected{Error::denied};
    }
    const bool seat_present = plan.old_seat_pid > 0;
    const auto artifacts = verified_legacy_artifacts(plan, plan_sha256);
    if (!artifacts.has_value()) {
        emit_legacy_close_diagnostic("OMARCHY_UPGRADE_GUARD close_stage=legacy-artifacts\n");
        return std::unexpected{artifacts.error()};
    }
    auto services = pin_legacy_services(plan, *artifacts);
    if (!services.has_value()) {
        emit_legacy_close_diagnostic("OMARCHY_UPGRADE_GUARD close_stage=legacy-services\n");
        return std::unexpected{services.error()};
    }
    auto authority = pin_authority(plan);
    if (!authority.has_value()) {
        emit_legacy_close_diagnostic("OMARCHY_UPGRADE_GUARD close_stage=legacy-authority\n");
        return std::unexpected{Error::denied};
    }
    const auto masked = mask_legacy_services(plan, seat_present);
    if (!masked.has_value()) {
        emit_legacy_close_diagnostic("OMARCHY_UPGRADE_GUARD close_stage=legacy-masks\n");
        return std::unexpected{masked.error()};
    }
    auto descendants = retire_legacy_services(plan, seat_present, services->broker, services->seat);
    if (!descendants.has_value()) {
        emit_legacy_close_diagnostic("OMARCHY_UPGRADE_GUARD close_stage=legacy-retirement\n");
        return std::unexpected{descendants.error()};
    }
    auto outcomes = audited_terminal_outcomes();
    if (!outcomes.has_value()) {
        emit_legacy_close_diagnostic("OMARCHY_UPGRADE_GUARD close_stage=legacy-outcomes\n");
        return std::unexpected{outcomes.error()};
    }
    const auto listener = retire_legacy_socket(services->socket);
    if (!listener.has_value()) {
        emit_legacy_close_diagnostic("OMARCHY_UPGRADE_GUARD close_stage=legacy-retirement\n");
        return std::unexpected{listener.error()};
    }
    auto implementation = std::make_unique<LegacyClosureEvidence::Impl>();
    implementation->plan = plan;
    implementation->plan_sha256 = std::string{plan_sha256};
    implementation->outcome_lock = outcomes->lock;
    implementation->outcomes = std::move(outcomes->store);
    implementation->broker_pidfd = std::move(services->broker);
    implementation->seat_pidfd = std::move(services->seat);
    implementation->authority = std::move(*authority);
    implementation->descendants = std::move(*descendants);
    return LegacyClosureEvidence{std::move(implementation)};
}

[[nodiscard]] static auto evidence_u64(const std::string_view evidence, const std::string_view key)
    -> std::optional<std::uint64_t> {
    std::string prefix;
    prefix.reserve(key.size() + 2U);
    prefix.push_back('\n');
    prefix.append(key);
    prefix.push_back('=');
    const std::size_t begin = evidence.find(prefix);
    if (begin == std::string_view::npos) {
        return std::nullopt;
    }
    const std::size_t value_begin = begin + prefix.size();
    const std::size_t end = evidence.find('\n', value_begin);
    return end == std::string_view::npos
               ? std::nullopt
               : canonical_u64(evidence.substr(value_begin, end - value_begin));
}

auto revalidate_legacy_closure(const std::string_view encoded_evidence, const UpgradePlan &plan,
                               const std::string_view plan_sha256,
                               const LegacyRuntimePublicationBindings &publication,
                               const PolicyGeneration current_epoch,
                               const bool require_authority_retired)
    -> Result<LegacyClosureEvidence> {
    const auto policy = RootPolicy::load_root_owned(std::filesystem::path{root_policy_path});
    const auto masks =
        policy.has_value()
            ? verify_owned_runtime_masks(policy->boot_identity(), current_epoch,
                                         policy->policy_generation(), plan.old_policy_sha256)
            : Result<void>{std::unexpected{policy.error()}};
    if (!LegacyClosureEvidence::validate_encoded(encoded_evidence, plan, plan_sha256).has_value() ||
        !current_revalidation_fence_matches(plan, publication, current_epoch) ||
        !masks.has_value() || main_pid(broker_unit) != 0 || main_pid(seat_unit) != 0 ||
        !empty_cgroup_tree("/sys/fs/cgroup/system.slice/omarchy-privilege-broker.service") ||
        !empty_cgroup_tree("/sys/fs/cgroup/system.slice/omarchy-privilege-seat.service") ||
        !empty_cgroup_tree("/sys/fs/cgroup/omarchy-privilege") || !listener_absent()) {
        return std::unexpected{Error::denied};
    }
    auto authority = require_authority_retired
                         ? Result<std::optional<PinnedProcess>>{std::optional<PinnedProcess>{}}
                         : pin_authority(plan);
    if (!authority.has_value()) {
        return std::unexpected{authority.error()};
    }
    auto outcomes = OutcomeStore::open_audit_for_lifecycle(std::filesystem::path{outcomes_path});
    if (!outcomes.has_value()) {
        return std::unexpected{outcomes.error()};
    }
    const auto terminal = (*outcomes)->validate_terminal_for_lifecycle();
    const auto lock = (*outcomes)->lifecycle_lock_identity();
    const auto evidence_device = evidence_u64(encoded_evidence, "outcome_lock_device");
    const auto evidence_inode = evidence_u64(encoded_evidence, "outcome_lock_inode");
    if (!terminal.has_value() || terminal->active_committed_jobs != 0U || !lock.has_value() ||
        !evidence_device.has_value() || !evidence_inode.has_value() ||
        lock->device != *evidence_device || lock->inode != *evidence_inode) {
        return std::unexpected{Error::denied};
    }
    auto implementation = std::make_unique<LegacyClosureEvidence::Impl>();
    implementation->plan = plan;
    implementation->plan_sha256 = std::string{plan_sha256};
    implementation->outcome_lock = *lock;
    implementation->outcomes = std::move(*outcomes);
    implementation->authority = std::move(*authority);
    return LegacyClosureEvidence{std::move(implementation)};
}
#endif

#ifdef OMARCHY_PRIVILEGE_UPGRADE_LEGACY_RUNTIME_TEST_HARNESS
auto LegacyRuntimeTestAccess::publication_matches(
    const UpgradePlan &plan, const LegacyRuntimePublicationBindings &publication,
    const std::string_view policy_digest, const std::string_view public_digest,
    const std::string_view profile_digest) -> bool {
    return runtime_publication_matches(plan, publication, policy_digest, public_digest,
                                       profile_digest);
}

auto LegacyRuntimeTestAccess::close(LegacyRuntimeTestBackend &backend) -> Result<void> {
    use_test_harness_platform_types();
    if (!backend.root_peer || !backend.boot_matches_plan || !backend.epoch_matches_plan ||
        !backend.policy_digest_matches_plan || !backend.public_digest_matches_plan ||
        !backend.profile_digest_matches_plan || !backend.profile_image_aliases_measured ||
        !backend.broker_matches_plan || !backend.broker_executable_matches_inventory ||
        !backend.broker_pidfd_alive || !backend.seat_matches_plan ||
        !backend.seat_executable_matches_inventory || !backend.seat_pidfd_alive) {
        return std::unexpected{Error::denied};
    }
    ++backend.maintenance_requests;
    const auto jobs = pmna_zero_jobs(backend.maintenance_reply);
    if (!jobs.has_value() || *jobs != 0U) {
        return std::unexpected{Error::denied};
    }
    if (!backend.broker_mask_absent || !backend.seat_mask_absent || !backend.broker_mask_succeeds ||
        !backend.seat_mask_succeeds || !backend.broker_mask_metadata_matches ||
        !backend.seat_mask_metadata_matches) {
        return std::unexpected{Error::denied};
    }
    ++backend.broker_mask_calls;
    ++backend.seat_mask_calls;
    backend.descendant_pin_checks += 3U;
    if (!backend.broker_descendants_pinned || !backend.seat_descendants_pinned ||
        !backend.managed_scopes_pinned) {
        return std::unexpected{Error::denied};
    }
    ++backend.seat_stop_calls;
    ++backend.broker_stop_calls;
    backend.pidfd_dead_checks += 2U;
    ++backend.cgroup_checks;
    ++backend.listener_checks;
    ++backend.outcome_lock_checks;
    ++backend.outcome_checks;
    return backend.seat_stop_succeeds && backend.broker_stop_succeeds &&
                   backend.broker_pidfd_dead && backend.seat_pidfd_dead &&
                   backend.broker_descendants_dead && backend.seat_descendants_dead &&
                   backend.managed_scopes_dead && backend.cgroups_empty &&
                   backend.listener_absent && backend.outcome_lock_matches &&
                   backend.outcomes_terminal
               ? Result<void>{}
               : Result<void>{std::unexpected{Error::denied}};
}
#endif

} // namespace omarchy::privilege
