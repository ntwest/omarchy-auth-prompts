#include "recovery_admission.hpp"
#include "scope.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstddef>
#include <expected>
#include <fcntl.h>
#include <filesystem>
#include <iostream>
#include <optional>
#include <pwd.h>
#include <span>
#include <string>
#include <string_view>
#include <sys/random.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <system_error>
#include <unistd.h>
#include <utility>
#include <vector>

namespace privilege = omarchy::privilege;

namespace {

class CountingAuthorization final : public privilege::RecoveryAuthorization {
  public:
    explicit CountingAuthorization(const bool allowed) : allowed_{allowed} {}

    auto authorize() -> privilege::Result<void> override {
        ++calls_;
        if (!allowed_) {
            return std::unexpected{privilege::Error::denied};
        }
        return {};
    }

    [[nodiscard]] auto calls() const noexcept -> unsigned int { return calls_; }

  private:
    bool allowed_;
    unsigned int calls_{};
};

class CountingSettler final : public privilege::RecoverySettler {
  public:
    explicit CountingSettler(const bool succeeds) : succeeds_{succeeds} {}

    auto recover_to_disabled() -> privilege::Result<void> override {
        ++calls_;
        if (!succeeds_) {
            return std::unexpected{privilege::Error::denied};
        }
        return {};
    }

    [[nodiscard]] auto calls() const noexcept -> unsigned int { return calls_; }

  private:
    bool succeeds_;
    unsigned int calls_{};
};

class ChannelLossSettler final : public privilege::RecoverySettler {
  public:
    auto recover_to_disabled() -> privilege::Result<void> override {
        return std::unexpected{privilege::Error::unknown_execution_outcome};
    }
};

[[nodiscard]] auto equals(const privilege::Bytes &left, const privilege::ByteView right) -> bool {
    return left.size() == right.size() && std::equal(left.begin(), left.end(), right.begin());
}

[[nodiscard]] auto fixed_frames_are_exact() -> bool {
    constexpr std::array<std::byte, 5> request{
        std::byte{'P'}, std::byte{'R'}, std::byte{'C'}, std::byte{'R'}, std::byte{1},
    };
    constexpr std::array<std::byte, 5> success{
        std::byte{'P'}, std::byte{'R'}, std::byte{'C'}, std::byte{'A'}, std::byte{1},
    };
    constexpr std::array<std::byte, 6> refusal{
        std::byte{'P'}, std::byte{'R'}, std::byte{'C'},
        std::byte{'R'}, std::byte{1},   static_cast<std::byte>(privilege::Error::denied),
    };
    return privilege::is_recovery_request(request) &&
           !privilege::is_recovery_request(std::span{request}.first(4U)) &&
           std::equal(privilege::recovery_success_frame().begin(),
                      privilege::recovery_success_frame().end(), success.begin()) &&
           std::equal(privilege::recovery_refusal_frame().begin(),
                      privilege::recovery_refusal_frame().end(), refusal.begin());
}

[[nodiscard]] auto refusal_vectors_never_reach_polkit() -> bool {
    constexpr std::array<std::string_view, 8> refusal_cases{
        "non-ntw", "active",    "expired",         "closed",
        "missing", "malformed", "cgroup-mismatch", "pid-reuse",
    };
    for (const std::string_view name : refusal_cases) {
        CountingAuthorization polkit{true};
        CountingSettler settler{true};
        const auto result =
            privilege::complete_recovery(privilege::RecoveryAdmission::refuse, polkit, settler);
        if (!result.has_value() || !equals(*result, privilege::recovery_refusal_frame()) ||
            polkit.calls() != 0U || settler.calls() != 0U || name.empty()) {
            return false;
        }
    }
    return true;
}

[[nodiscard]] auto broker_down_unscoped_still_uses_stock_polkit() -> bool {
    CountingAuthorization polkit{true};
    CountingSettler settler{true};
    const auto result =
        privilege::complete_recovery(privilege::RecoveryAdmission::admit, polkit, settler);
    return result.has_value() && equals(*result, privilege::recovery_success_frame()) &&
           polkit.calls() == 1U && settler.calls() == 1U;
}

[[nodiscard]] auto polkit_refusal_never_starts_the_settler() -> bool {
    CountingAuthorization polkit{false};
    CountingSettler settler{true};
    const auto result =
        privilege::complete_recovery(privilege::RecoveryAdmission::admit, polkit, settler);
    return result.has_value() && equals(*result, privilege::recovery_refusal_frame()) &&
           polkit.calls() == 1U && settler.calls() == 0U;
}

[[nodiscard]] auto settler_failure_returns_the_fixed_refusal() -> bool {
    CountingAuthorization polkit{true};
    CountingSettler settler{false};
    const auto result =
        privilege::complete_recovery(privilege::RecoveryAdmission::admit, polkit, settler);
    return result.has_value() && equals(*result, privilege::recovery_refusal_frame()) &&
           polkit.calls() == 1U && settler.calls() == 1U;
}

[[nodiscard]] auto unresolved_helper_cleanup_closes_the_channel() -> bool {
    CountingAuthorization polkit{true};
    ChannelLossSettler settler;
    const auto result =
        privilege::complete_recovery(privilege::RecoveryAdmission::admit, polkit, settler);
    return !result.has_value() && result.error() == privilege::Error::unknown_execution_outcome &&
           polkit.calls() == 1U;
}

#if defined(OMARCHY_PRIVILEGE_RECOVERY_TEST_ACCESS)
[[nodiscard]] auto interrupted_helper_wait_retries_then_cleans_up() -> bool {
    const auto result = privilege::RecoveryAdmissionTestAccess::interrupted_helper_wait();
    return result.settled && result.wait_calls == 2U && result.cleanup_calls == 1U;
}

[[nodiscard]] auto pending_helper_wait_times_out_with_unknown_outcome() -> bool {
    const auto result = privilege::RecoveryAdmissionTestAccess::pending_helper_wait();
    return result.unknown && !result.settled && result.wait_calls == 1U &&
           result.cleanup_calls == 1U;
}

[[nodiscard]] auto failed_helper_wait_terminates_and_reaps() -> bool {
    const auto result = privilege::RecoveryAdmissionTestAccess::failed_helper_wait();
    return !result.settled && result.wait_calls == 1U && result.cleanup_calls == 1U;
}

[[nodiscard]] auto failed_pidfd_cancels_unreleased_helper() -> bool {
    return privilege::RecoveryAdmissionTestAccess::failed_pidfd_cancels_unreleased_helper();
}

[[nodiscard]] auto recovery_containment_releases_only_after_cgroup_enrollment() -> bool {
    return privilege::RecoveryAdmissionTestAccess::containment_orders_gate_and_cleanup();
}

[[nodiscard]] auto failed_recovery_containment_cleans_up_without_touching_jobs() -> bool {
    return privilege::RecoveryAdmissionTestAccess::
        failed_containment_never_releases_or_targets_jobs();
}

[[nodiscard]] auto cleanup_failures_retry_before_the_channel_can_reply() -> bool {
    return privilege::RecoveryAdmissionTestAccess::
        cleanup_failures_retry_before_the_channel_can_reply();
}

[[nodiscard]] auto unresolved_cleanup_blocks_the_channel_reply() -> bool {
    return privilege::RecoveryAdmissionTestAccess::unresolved_cleanup_blocks_the_channel_reply();
}

[[nodiscard]] auto populated_owned_cgroup_blocks_restart_release() -> bool {
    return privilege::RecoveryAdmissionTestAccess::populated_owned_cgroup_blocks_restart_release();
}

[[nodiscard]] auto idle_receive_deadline_refuses_and_closes() -> bool {
    return privilege::RecoveryAdmissionTestAccess::idle_receive_is_rejected();
}
#endif

#if defined(OMARCHY_PRIVILEGE_RECOVERY_TEST_ACCESS)
class DirectoryDescriptor final {
  public:
    explicit DirectoryDescriptor(const int descriptor = -1) noexcept : descriptor_{descriptor} {}
    DirectoryDescriptor(const DirectoryDescriptor &) = delete;
    auto operator=(const DirectoryDescriptor &) -> DirectoryDescriptor & = delete;
    DirectoryDescriptor(DirectoryDescriptor &&other) noexcept
        : descriptor_{std::exchange(other.descriptor_, -1)} {}
    auto operator=(DirectoryDescriptor &&other) noexcept -> DirectoryDescriptor & {
        if (this != &other) {
            reset(std::exchange(other.descriptor_, -1));
        }
        return *this;
    }
    ~DirectoryDescriptor() { reset(); }

    [[nodiscard]] auto get() const noexcept -> int { return descriptor_; }

  private:
    auto reset(const int descriptor = -1) noexcept -> void {
        if (descriptor_ >= 0) {
            (void)::close(descriptor_);
        }
        descriptor_ = descriptor;
    }

    int descriptor_;
};

[[nodiscard]] auto secure_fixture_directory(const int descriptor, const uid_t secure_owner)
    -> bool {
    struct stat metadata{};
    return descriptor >= 0 && ::fstat(descriptor, &metadata) == 0 && S_ISDIR(metadata.st_mode) &&
           (metadata.st_uid == 0U || metadata.st_uid == secure_owner) &&
           (metadata.st_mode & 0022U) == 0U;
}

[[nodiscard]] auto secure_fixture_path(const std::filesystem::path &path, const uid_t secure_owner,
                                       const bool private_final) -> bool {
    if (!path.is_absolute() || path != path.lexically_normal()) {
        return false;
    }
    DirectoryDescriptor current{::open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)};
    if (!secure_fixture_directory(current.get(), secure_owner)) {
        return false;
    }
    for (const auto &component : path.relative_path()) {
        if (component.empty() || component == "." || component == "..") {
            return false;
        }
        DirectoryDescriptor next{::openat(current.get(), component.c_str(),
                                          O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)};
        if (!secure_fixture_directory(next.get(), secure_owner)) {
            return false;
        }
        current = std::move(next);
    }
    if (!private_final) {
        return true;
    }
    struct stat metadata{};
    return ::fstat(current.get(), &metadata) == 0 && (metadata.st_mode & 0777U) == 0700U;
}

[[nodiscard]] auto current_user_home() -> std::optional<std::filesystem::path> {
    constexpr std::size_t fallback_size{static_cast<std::size_t>(16U) * 1024U};
    const long configured_size = ::sysconf(_SC_GETPW_R_SIZE_MAX);
    const std::size_t storage_size =
        configured_size > 0 ? static_cast<std::size_t>(configured_size) : fallback_size;
    std::vector<char> storage(storage_size);
    passwd entry{};
    passwd *result{};
    if (::getpwuid_r(::getuid(), &entry, storage.data(), storage.size(), &result) != 0 ||
        result == nullptr || result->pw_dir == nullptr || result->pw_dir[0] == '\0') {
        return std::nullopt;
    }
    const std::filesystem::path home{result->pw_dir};
    return home.is_absolute() && home == home.lexically_normal()
               ? std::optional<std::filesystem::path>{home}
               : std::nullopt;
}

[[nodiscard]] auto random_fixture_leaf() -> std::optional<std::string> {
    constexpr std::string_view digits{"0123456789abcdef"};
    std::array<std::byte, 16> nonce{};
    if (::getrandom(nonce.data(), nonce.size(), 0) != static_cast<ssize_t>(nonce.size())) {
        return std::nullopt;
    }
    std::string leaf{".recovery-admission-"};
    leaf.reserve(leaf.size() + nonce.size() * 2U);
    for (const std::byte value : nonce) {
        const auto number = std::to_integer<unsigned int>(value);
        leaf.push_back(digits[number >> 4U]);
        leaf.push_back(digits[number & 0x0fU]);
    }
    return leaf;
}

class SecureFixtureDirectory final {
  public:
    static auto create() -> std::optional<SecureFixtureDirectory> {
        const auto home = current_user_home();
        const uid_t secure_owner = ::getuid();
        if (!home.has_value() || !secure_fixture_path(*home, secure_owner, false)) {
            return std::nullopt;
        }
        for (unsigned int attempt{}; attempt != 64U; ++attempt) {
            const auto leaf = random_fixture_leaf();
            if (!leaf.has_value()) {
                return std::nullopt;
            }
            SecureFixtureDirectory fixture{*home / *leaf};
            if (::mkdir(fixture.path_.c_str(), 0700) == 0) {
                return secure_fixture_path(fixture.path_, secure_owner, true)
                           ? std::optional<SecureFixtureDirectory>{std::move(fixture)}
                           : std::nullopt;
            }
            if (errno != EEXIST) {
                return std::nullopt;
            }
        }
        return std::nullopt;
    }

    SecureFixtureDirectory(const SecureFixtureDirectory &) = delete;
    auto operator=(const SecureFixtureDirectory &) -> SecureFixtureDirectory & = delete;
    SecureFixtureDirectory(SecureFixtureDirectory &&other) noexcept
        : path_{std::exchange(other.path_, {})} {}
    auto operator=(SecureFixtureDirectory &&other) noexcept -> SecureFixtureDirectory & {
        if (this != &other) {
            cleanup();
            path_ = std::exchange(other.path_, {});
        }
        return *this;
    }
    ~SecureFixtureDirectory() { cleanup(); }

    [[nodiscard]] auto path() const noexcept -> const std::filesystem::path & { return path_; }

  private:
    explicit SecureFixtureDirectory(std::filesystem::path path) : path_{std::move(path)} {}

    auto cleanup() noexcept -> void {
        if (!path_.empty()) {
            std::error_code error;
            std::filesystem::remove_all(path_, error);
            path_.clear();
        }
    }

    std::filesystem::path path_;
};

[[nodiscard]] auto write_file(const std::filesystem::path &path, const std::string_view contents)
    -> bool {
    const int descriptor = ::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (descriptor < 0) {
        return false;
    }
    const bool written = ::write(descriptor, contents.data(), contents.size()) ==
                         static_cast<ssize_t>(contents.size());
    (void)::close(descriptor);
    return written;
}

[[nodiscard]] auto actual_reader_exercises_every_recovery_vector() -> bool {
    auto fixture = SecureFixtureDirectory::create();
    if (!fixture.has_value()) {
        std::cerr << "recovery admission fixture requires a secure current-user home\n";
        return false;
    }
    const auto &base = fixture->path();
    const auto no_backup = base / ".nobackup";
    const auto scopes = base / "scopes";
    const auto cgroups = base / "cgroups";
    const auto enrollment = base / "administrator-enrollment-v1";
    if (::mkdir(scopes.c_str(), 0700) != 0 || ::mkdir(cgroups.c_str(), 0700) != 0 ||
        !write_file(no_backup, "\n") || !write_file(enrollment, "version=1\nuid=1000\n")) {
        return false;
    }
    const privilege::ProcessIdentity peer_identity{.uid = 1000U, .pid = 7, .start_identity = 11U};
    privilege::RecoveryAdmissionTestAccess::install({
        .enrollment_path = enrollment,
        .secure_owner = static_cast<privilege::UserId>(::getuid()),
        .ntw_uid = 1000U,
    });
    privilege::OfflineScopeTestAccess::install({
        .scope_root = scopes,
        .cgroup_root = cgroups,
        .secure_owner = static_cast<privilege::UserId>(::getuid()),
        .observed_peer = peer_identity,
        .observed_cgroup = 1U,
        .boot_identity = "00000000-0000-0000-0000-000000000000",
        .pidfd_live = true,
    });
    const auto configure = [&scopes, &cgroups](const privilege::ProcessIdentity observed,
                                               const privilege::CgroupIdentity cgroup) {
        privilege::OfflineScopeTestAccess::install({
            .scope_root = scopes,
            .cgroup_root = cgroups,
            .secure_owner = static_cast<privilege::UserId>(::getuid()),
            .observed_peer = observed,
            .observed_cgroup = cgroup,
            .boot_identity = "00000000-0000-0000-0000-000000000000",
            .pidfd_live = true,
        });
        return privilege::OfflineScopeTestAccess::peer(observed, cgroup);
    };
    const auto no_polkit = [](const privilege::Result<privilege::RecoveryAdmission> &admission) {
        CountingAuthorization polkit{true};
        CountingSettler settler{true};
        const auto result = privilege::complete_recovery(
            admission.value_or(privilege::RecoveryAdmission::refuse), polkit, settler);
        return result.has_value() && equals(*result, privilege::recovery_refusal_frame()) &&
               polkit.calls() == 0U && settler.calls() == 0U;
    };
    auto peer = configure(peer_identity, 1U);
    const auto unscoped = privilege::classify_recovery_peer(peer);
    CountingAuthorization broker_down_polkit{true};
    CountingSettler broker_down_settler{true};
    const auto broker_down =
        privilege::complete_recovery(unscoped.value_or(privilege::RecoveryAdmission::refuse),
                                     broker_down_polkit, broker_down_settler);
    const auto add_record = [&scopes](const std::string_view request, const std::string_view route,
                                      const privilege::CgroupIdentity cgroup, const char state,
                                      const char deadline) {
        const std::string record = "OAPR-S1\n" + std::string{request} + '\n' + std::string{route} +
                                   '\n' + std::to_string(cgroup) + "\n1000\n1\n1\n" +
                                   std::string(1U, deadline) +
                                   "\n00000000-0000-0000-0000-000000000000\n"
                                   "33333333333333333333333333333333\n1000\n1\n1\n" +
                                   std::string(1U, state) + '\n';
        return write_file(scopes / ("s-" + std::string{request}), record);
    };
    const auto add_scope =
        [&cgroups, &add_record](const std::string_view request, const std::string_view route,
                                const char state,
                                const char deadline) -> std::optional<privilege::CgroupIdentity> {
        const auto cgroup = cgroups / ("s-" + std::string{request});
        if (::mkdir(cgroup.c_str(), 0700) != 0) {
            return std::nullopt;
        }
        struct stat metadata{};
        if (::stat(cgroup.c_str(), &metadata) != 0) {
            return std::nullopt;
        }
        return add_record(request, route, metadata.st_ino, state, deadline)
                   ? std::optional<privilege::CgroupIdentity>{metadata.st_ino}
                   : std::nullopt;
    };
    const auto active =
        add_scope("11111111111111111111111111111111", "22222222222222222222222222222222", '1', '9');
    peer = active.has_value() ? configure(peer_identity, *active) : std::move(peer);
    const auto active_result = privilege::classify_recovery_peer(peer);
    const auto expired =
        add_scope("44444444444444444444444444444444", "55555555555555555555555555555555", '1', '1');
    peer = expired.has_value() ? configure(peer_identity, *expired) : std::move(peer);
    const auto expired_result = privilege::classify_recovery_peer(peer);
    const auto closed =
        add_scope("66666666666666666666666666666666", "77777777777777777777777777777777", '2', '9');
    peer = closed.has_value() ? configure(peer_identity, *closed) : std::move(peer);
    const auto closed_result = privilege::classify_recovery_peer(peer);
    const auto ambiguous_path = scopes / "s-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const bool ambiguous =
        active.has_value() && add_record("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                                         "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", *active, '1', '9');
    const auto ambiguous_result = privilege::classify_recovery_peer(peer);
    const bool ambiguous_removed = ambiguous && ::unlink(ambiguous_path.c_str()) == 0;
    const auto unreadable =
        add_scope("cccccccccccccccccccccccccccccccc", "dddddddddddddddddddddddddddddddd", '1', '9');
    const auto unreadable_path = scopes / "s-cccccccccccccccccccccccccccccccc";
    const bool unreadable_mode =
        unreadable.has_value() && ::chmod(unreadable_path.c_str(), 0000) == 0;
    const auto unreadable_result = privilege::classify_recovery_peer(peer);
    const bool unreadable_removed = unreadable_mode && ::unlink(unreadable_path.c_str()) == 0;
    const bool malformed = write_file(scopes / "s-88888888888888888888888888888888", "bad\n");
    const auto malformed_result = privilege::classify_recovery_peer(peer);
    const auto missing_scopes = scopes / "missing";
    privilege::OfflineScopeTestAccess::install({
        .scope_root = missing_scopes,
        .cgroup_root = cgroups,
        .secure_owner = static_cast<privilege::UserId>(::getuid()),
        .observed_peer = peer_identity,
        .observed_cgroup = 1U,
        .boot_identity = "00000000-0000-0000-0000-000000000000",
        .pidfd_live = true,
    });
    peer = privilege::OfflineScopeTestAccess::peer(peer_identity, 1U);
    const auto missing_result = privilege::classify_recovery_peer(peer);
    privilege::OfflineScopeTestAccess::install({
        .scope_root = scopes,
        .cgroup_root = cgroups,
        .secure_owner = static_cast<privilege::UserId>(::getuid()),
        .observed_peer = {.uid = 1000U, .pid = 7, .start_identity = 12U},
        .observed_cgroup = 1U,
        .boot_identity = "00000000-0000-0000-0000-000000000000",
        .pidfd_live = true,
    });
    peer = privilege::OfflineScopeTestAccess::peer(peer_identity, 1U);
    const auto pid_reuse_result = privilege::classify_recovery_peer(peer);
    peer = configure(peer_identity, 1U);
    privilege::OfflineScopeTestAccess::install({
        .scope_root = scopes,
        .cgroup_root = cgroups,
        .secure_owner = static_cast<privilege::UserId>(::getuid()),
        .observed_peer = peer_identity,
        .observed_cgroup = 2U,
        .boot_identity = "00000000-0000-0000-0000-000000000000",
        .pidfd_live = true,
    });
    const auto cgroup_mismatch_result = privilege::classify_recovery_peer(peer);
    const privilege::ProcessIdentity non_ntw{.uid = 1001U, .pid = 7, .start_identity = 11U};
    peer = configure(non_ntw, 1U);
    const auto non_ntw_result = privilege::classify_recovery_peer(peer);
    privilege::OfflineScopeTestAccess::clear();
    privilege::RecoveryAdmissionTestAccess::clear();
    return unscoped.has_value() && *unscoped == privilege::RecoveryAdmission::admit &&
           broker_down.has_value() && equals(*broker_down, privilege::recovery_success_frame()) &&
           broker_down_polkit.calls() == 1U && broker_down_settler.calls() == 1U &&
           no_polkit(active_result) && no_polkit(expired_result) && no_polkit(closed_result) &&
           ambiguous && no_polkit(ambiguous_result) && ambiguous_removed && unreadable_mode &&
           no_polkit(unreadable_result) && unreadable_removed && malformed &&
           no_polkit(malformed_result) && no_polkit(missing_result) &&
           no_polkit(pid_reuse_result) && no_polkit(cgroup_mismatch_result) &&
           no_polkit(non_ntw_result);
}
#endif

} // namespace

auto main() -> int {
    if (!fixed_frames_are_exact() || !refusal_vectors_never_reach_polkit() ||
        !broker_down_unscoped_still_uses_stock_polkit() ||
        !polkit_refusal_never_starts_the_settler() ||
        !settler_failure_returns_the_fixed_refusal() ||
        !unresolved_helper_cleanup_closes_the_channel()
#if defined(OMARCHY_PRIVILEGE_RECOVERY_TEST_ACCESS)
        || !interrupted_helper_wait_retries_then_cleans_up() ||
        !failed_helper_wait_terminates_and_reaps() ||
        !pending_helper_wait_times_out_with_unknown_outcome() ||
        !failed_pidfd_cancels_unreleased_helper() ||
        !recovery_containment_releases_only_after_cgroup_enrollment() ||
        !failed_recovery_containment_cleans_up_without_touching_jobs() ||
        !cleanup_failures_retry_before_the_channel_can_reply() ||
        !unresolved_cleanup_blocks_the_channel_reply() ||
        !populated_owned_cgroup_blocks_restart_release() ||
        !idle_receive_deadline_refuses_and_closes()
#endif
#if defined(OMARCHY_PRIVILEGE_RECOVERY_TEST_ACCESS)
        || !actual_reader_exercises_every_recovery_vector()
#endif
    ) {
        std::cerr << "recovery admission test failed\n";
        return 1;
    }
    return 0;
}
