// Disposable-guest native authority proof. Never stage this fixture in
// production.
#include "authority_instance.hpp"
#include "launcher.hpp"
#include "outcomes.hpp"
#include "policy_image.hpp"
#include "scope.hpp"
#include "types.hpp"

#include <array>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdlib>
#include <expected>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <memory>
#include <string>
#include <string_view>
#include <sys/random.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <system_error>
#include <unistd.h>
#include <utility>
#include <variant>

namespace privilege = omarchy::privilege;

namespace omarchy::privilege {
class GuestApprovalVerifier final {
  public:
    [[nodiscard]] static auto mint(const RequestId &request_id, const Route &route,
                                   const Invocation &invocation,
                                   const std::chrono::steady_clock::time_point deadline)
        -> ApprovalReceipt {
        return ApprovalReceipt{request_id,         route.id,   route.profile,
                               route.selected_key, invocation, deadline};
    }
};
} // namespace omarchy::privilege

namespace {
constexpr char guest_marker_path[] = "/etc/omarchy-privilege-lab-guest";
constexpr char guest_state_root[] = "/var/lib/omarchy-privilege-lab-authority";
constexpr char guest_program[] = "/usr/local/libexec/privilege_authority_suite";
constexpr char guest_executable_root[] = "/run/omarchy-privilege-lab-exec";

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
    [[nodiscard]] auto valid() const noexcept -> bool { return value_ >= 0; }
    auto reset(const int next = -1) noexcept -> void {
        if (value_ >= 0) {
            (void)::close(value_);
        }
        value_ = next;
    }

  private:
    int value_;
};

auto guest_only() -> bool {
    std::ifstream dmi{"/sys/class/dmi/id/product_name"};
    std::ifstream marker{guest_marker_path};
    std::string product;
    std::string sentinel;
    std::getline(dmi, product);
    std::getline(marker, sentinel);
    return product == "PrivilegeLab" && sentinel == "omarchy-privilege-lab-v1";
}

auto bytes(const std::string_view value) -> privilege::Bytes {
    privilege::Bytes result;
    result.reserve(value.size());
    for (const char character : value) {
        result.push_back(static_cast<std::byte>(character));
    }
    return result;
}

auto hex(const privilege::RequestId &id) -> std::string {
    constexpr std::string_view digits{"0123456789abcdef"};
    std::string result;
    for (const std::byte value : id.value) {
        const auto number = std::to_integer<unsigned char>(value);
        result.push_back(digits[number >> 4U]);
        result.push_back(digits[number & 0x0fU]);
    }
    return result;
}

auto random_id() -> privilege::RequestId {
    privilege::RequestId id;
    const auto count = ::getrandom(id.value.data(), id.value.size(), 0U);
    if (std::cmp_not_equal(count, id.value.size())) {
        return {};
    }
    return id;
}

auto check(const bool condition, const std::string_view name) -> bool {
    if (!condition) {
        std::cerr << "authority check failed: " << name << '\n';
        return false;
    }
    std::cout << "OMARCHY_PRIVILEGE_LAB " << name << " passed\n" << std::flush;
    return true;
}

auto make_directory(const std::filesystem::path &path) -> bool {
    std::error_code error;
    (void)std::filesystem::create_directories(path, error);
    if (error || ::chmod(path.c_str(), 0700) != 0) {
        return false;
    }
    std::ofstream marker{path / ".nobackup"};
    marker.close();
    return !marker.fail();
}

auto make_executable_directory() -> bool {
    const std::filesystem::path path{guest_executable_root};
    std::error_code error;
    (void)std::filesystem::create_directory(path, error);
    if (error || ::chmod(path.c_str(), 0755) != 0) {
        return false;
    }
    std::ofstream marker{path / ".nobackup"};
    marker.close();
    return !marker.fail();
}

auto observation_path(const privilege::RequestId &id) -> std::filesystem::path {
    return std::filesystem::path{guest_state_root} / "observations" / hex(id);
}

auto observe_command(const int argc, char *const *const argv) -> int {
    if (argc != 3 || std::string_view{argv[1]} != "observe-command" ||
        std::string_view{argv[2]}.size() != 32U || ::geteuid() != 0 || ::getuid() != 0) {
        return 1;
    }
    for (const char character : std::string_view{argv[2]}) {
        if ((character < '0' || character > '9') && (character < 'a' || character > 'f')) {
            return 1;
        }
    }
    std::array<char, 4096> cwd{};
    struct stat input{};
    struct stat null_device{};
    const bool input_closed = ::fstat(STDIN_FILENO, &input) == 0 &&
                              ::stat("/dev/null", &null_device) == 0 &&
                              input.st_rdev == null_device.st_rdev && S_ISCHR(input.st_mode);
    const bool fd9_closed = ::fcntl(9, F_GETFD) < 0 && errno == EBADF;
    const bool cwd_root =
        ::getcwd(cwd.data(), cwd.size()) != nullptr && std::string_view{cwd.data()} == "/";
    const bool env_clean = ::getenv("OMARCHY_PRIVILEGE_ATTACK") == nullptr;
    const std::filesystem::path path =
        std::filesystem::path{guest_state_root} / "observations" / argv[2];
    Descriptor const output{
        ::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600)};
    if (!output.valid()) {
        return 1;
    }
    const std::string report =
        "uid=" + std::to_string(::getuid()) + "\n" + "euid=" + std::to_string(::geteuid()) + "\n" +
        "cwd_root=" + (cwd_root ? "1\n" : "0\n") + "stdin_null=" + (input_closed ? "1\n" : "0\n") +
        "fd9_closed=" + (fd9_closed ? "1\n" : "0\n") + "env_clean=" + (env_clean ? "1\n" : "0\n");
    if (::write(output.get(), report.data(), report.size()) !=
            static_cast<ssize_t>(report.size()) ||
        ::fsync(output.get()) != 0) {
        return 1;
    }
    return 0;
}

auto sources(const std::filesystem::path &image, const std::filesystem::path &enrollment,
             const std::filesystem::path &review) -> privilege::ProfileSources {
    return {
        .source_directories =
            {
                "/etc/polkit-1/actions",
                "/etc/polkit-1/rules.d",
                "/run/polkit-1/actions",
                "/run/polkit-1/rules.d",
                "/usr/local/share/polkit-1/actions",
                "/usr/local/share/polkit-1/rules.d",
                "/usr/share/polkit-1/actions",
                "/usr/share/polkit-1/rules.d",
            },
        .compiled_action_directory = "/usr/share/polkit-1/actions",
        .compiled_rules_directory = "/usr/share/polkit-1/rules.d",
        .source_build_path = "/usr/lib/polkit-1/polkitd",
        .image_path = image,
        .enrollment_path = enrollment,
        .review_evidence_path = review,
    };
}

class ScopeGuard final {
  public:
    explicit ScopeGuard(privilege::Scope scope) : scope_{scope} {}
    ScopeGuard(const ScopeGuard &) = delete;
    auto operator=(const ScopeGuard &) -> ScopeGuard & = delete;
    ~ScopeGuard() {
        const auto closed = privilege::close_scope(scope_.request_id);
        if (!closed.has_value()) {
            std::cerr << "scope closure failed\n";
        }
        (void)::syscall(SYS_kill, scope_.launcher.pid, 15);
        (void)::waitpid(scope_.launcher.pid, nullptr, 0);
    }
    [[nodiscard]] auto get() const -> const privilege::Scope & { return scope_; }

  private:
    privilege::Scope scope_;
};

auto route_for(const privilege::AuthorityInstance &instance) -> privilege::Route {
    const auto random = random_id();
    return {
        .id = {.value = random.value},
        .profile = instance.profile,
        .requester = {.pinned_key = bytes("guest-requester")},
        .target = {.pinned_key = bytes("guest-target")},
        .seat = {.pinned_key = bytes("guest-seat")},
        .selected_key = {.value = bytes("guest-key")},
        .policy_generation = instance.policy_generation,
        .remaining_lifetime = std::chrono::minutes{10},
    };
}

auto invocation_for(const privilege::RequestId &id, const std::string_view program = guest_program)
    -> privilege::Result<privilege::Invocation> {
    auto executable = privilege::measure_executable_identity(bytes(program), 1000U);
    if (!executable.has_value()) {
        return std::unexpected{executable.error()};
    }
    return privilege::Invocation{
        .argv = {bytes(program), bytes("observe-command"), bytes(hex(id))},
        .executable = *executable,
        .working_directory = bytes("/"),
        .environment_policy = {.digest = privilege::Bytes(32U, std::byte{0x42})},
        .stdin_policy = privilege::StdinPolicy::closed,
        .output_recipient =
            {
                .machine = {.pinned_key = bytes("guest-output")},
                .uid = 1000U,
            },
    };
}

auto finished_zero(const privilege::ExecutionResult &result) -> bool {
    const auto *finished = std::get_if<privilege::Finished>(&result.outcome);
    if (finished == nullptr) {
        return false;
    }
    const auto *exited = std::get_if<privilege::Exited>(&finished->termination());
    return exited != nullptr && exited->status == 0;
}

auto prove_reuse(privilege::Launcher &launcher, const privilege::Route &route,
                 const privilege::Scope &scope, const privilege::RequestId &request_id,
                 const privilege::ApprovalReceipt &receipt) -> bool {
    const auto second_output = random_id();
    auto second_invocation = invocation_for(second_output);
    if (!second_invocation.has_value()) {
        return false;
    }
    auto second_job = launcher.prepare_job(*second_invocation, scope);
    if (!second_job.has_value() ||
        !check(second_job->request_id.value != request_id.value &&
                   second_job->request_id.value != scope.request_id.value,
               "two_jobs_one_scope_fresh_ids")) {
        return false;
    }
    auto const replay = launcher.commit_job(*second_job, receipt);
    auto replay_outcome = launcher.query_outcome(second_job->request_id);
    if (!check(!replay.has_value() && replay_outcome.has_value() &&
                   std::holds_alternative<privilege::NotStarted>(replay_outcome->outcome) &&
                   !std::filesystem::exists(observation_path(second_output)),
               "old_receipt_refused_for_new_job")) {
        return false;
    }
    const auto third_output = random_id();
    auto third_invocation = invocation_for(third_output);
    if (!third_invocation.has_value()) {
        return false;
    }
    auto third_job = launcher.prepare_job(*third_invocation, scope);
    if (!third_job.has_value() || third_job->request_id.value == second_job->request_id.value) {
        return false;
    }
    auto third_deadline = launcher.target_deadline(third_job->request_id);
    if (!third_deadline.has_value()) {
        return false;
    }
    auto const third_receipt = privilege::GuestApprovalVerifier::mint(
        third_job->request_id, route, *third_invocation, *third_deadline);
    auto third_result = launcher.commit_job(*third_job, third_receipt);
    return check(third_result.has_value() && finished_zero(*third_result) &&
                     std::filesystem::exists(observation_path(third_output)),
                 "second_fresh_approval_required");
}

auto prove_disallowed(const privilege::AuthorityInstance &instance, const privilege::Route &route,
                      const privilege::Scope &scope, privilege::OutcomeStore &outcomes) -> bool {
    const std::filesystem::path disallowed_enrollment =
        std::filesystem::path{guest_state_root} / "disallowed-administrator";
    {
        std::ofstream output{disallowed_enrollment};
        output << "version=1\nuid=65534\n";
    }
    if (::chmod(disallowed_enrollment.c_str(), 0600) != 0) {
        return false;
    }
    auto restricted_launcher =
        privilege::Launcher::create(instance, route, outcomes, disallowed_enrollment,
                                    privilege::LauncherOptions{
                                        .pending_approval_timeout = std::chrono::seconds{3},
                                    });
    if (!restricted_launcher.has_value()) {
        return false;
    }
    const auto disallowed_output = random_id();
    auto disallowed_invocation = invocation_for(disallowed_output);
    if (!disallowed_invocation.has_value()) {
        return false;
    }
    auto disallowed_job = (*restricted_launcher)->prepare_job(*disallowed_invocation, scope);
    if (!disallowed_job.has_value()) {
        return false;
    }
    auto disallowed_deadline = (*restricted_launcher)->target_deadline(disallowed_job->request_id);
    if (!disallowed_deadline.has_value()) {
        return false;
    }
    auto const disallowed_receipt = privilege::GuestApprovalVerifier::mint(
        disallowed_job->request_id, route, *disallowed_invocation, *disallowed_deadline);
    auto const disallowed_result =
        (*restricted_launcher)->commit_job(*disallowed_job, disallowed_receipt);
    auto identity_refused =
        (*restricted_launcher)->identity_refusal_observed(disallowed_job->request_id);
    return check(disallowed_result.has_value() && identity_refused.has_value() &&
                     *identity_refused &&
                     !std::filesystem::exists(observation_path(disallowed_output)),
                 "disallowed_identity_rejected");
}

auto prove_forms_and_paths(privilege::Launcher &launcher, const privilege::Route &route,
                           const privilege::Scope &scope,
                           const privilege::Invocation &original_invocation) -> bool {
    auto malformed = original_invocation;
    malformed.executable.path = bytes("usr/local/libexec/privilege_authority_suite");
    malformed.argv.front() = malformed.executable.path;
    if (!check(!launcher.prepare_job(malformed, scope, random_id()).has_value(),
               "relative_path_refused")) {
        return false;
    }
    malformed = original_invocation;
    malformed.working_directory = bytes("/tmp");
    if (!check(!launcher.prepare_job(malformed, scope, random_id()).has_value(),
               "unsupported_form_refused")) {
        return false;
    }

    const std::filesystem::path writable =
        std::filesystem::path{guest_executable_root} / "writable";
    {
        std::ofstream output{writable};
        output << "#!/bin/sh\nexit 0\n";
    }
    if (::chmod(writable.c_str(), 0757) != 0 ||
        !check(!privilege::measure_executable_identity(bytes(writable.native()), 1000U).has_value(),
               "writable_executable_refused")) {
        return false;
    }
    const std::filesystem::path writable_parent =
        std::filesystem::path{guest_executable_root} / "writable-parent";
    if (!std::filesystem::create_directory(writable_parent) ||
        ::chmod(writable_parent.c_str(), 0777) != 0) {
        return false;
    }
    {
        std::ofstream const marker{writable_parent / ".nobackup"};
    }
    const std::filesystem::path inside = writable_parent / "command";
    {
        std::ofstream output{inside};
        output << "#!/bin/sh\nexit 0\n";
    }
    if (::chmod(inside.c_str(), 0755) != 0 ||
        !check(!privilege::measure_executable_identity(bytes(inside.native()), 1000U).has_value(),
               "writable_ancestor_refused")) {
        return false;
    }
    const std::filesystem::path nonexecutable =
        std::filesystem::path{guest_executable_root} / "nonexecutable";
    {
        std::ofstream output{nonexecutable};
        output << "test\n";
    }
    if (::chmod(nonexecutable.c_str(), 0644) != 0 ||
        !check(!privilege::measure_executable_identity(bytes(nonexecutable.native()), 1000U)
                    .has_value(),
               "invalid_permissions_refused")) {
        return false;
    }

    const std::filesystem::path replaceable =
        std::filesystem::path{guest_executable_root} / "replaceable";
    std::error_code copy_error;
    std::filesystem::copy_file(guest_program, replaceable,
                               std::filesystem::copy_options::overwrite_existing, copy_error);
    if (copy_error || ::chmod(replaceable.c_str(), 0755) != 0) {
        return false;
    }
    const auto replaced_output = random_id();
    auto replaceable_invocation = invocation_for(replaced_output, replaceable.native());
    if (!replaceable_invocation.has_value()) {
        return false;
    }
    auto replacement_job = launcher.prepare_job(*replaceable_invocation, scope, random_id());
    if (!replacement_job.has_value()) {
        return false;
    }
    const std::filesystem::path old_binary = replaceable.string() + ".old";
    std::filesystem::rename(replaceable, old_binary, copy_error);
    std::filesystem::copy_file(guest_program, replaceable,
                               std::filesystem::copy_options::overwrite_existing, copy_error);
    if (copy_error || ::chmod(replaceable.c_str(), 0755) != 0) {
        return false;
    }
    auto replacement_deadline = launcher.target_deadline(replacement_job->request_id);
    if (!replacement_deadline.has_value()) {
        return false;
    }
    auto const replacement_receipt = privilege::GuestApprovalVerifier::mint(
        replacement_job->request_id, route, *replaceable_invocation, *replacement_deadline);
    auto const replacement_result = launcher.commit_job(*replacement_job, replacement_receipt);
    return check(!replacement_result.has_value() &&
                     !std::filesystem::exists(observation_path(replaced_output)),
                 "executable_replacement_refused");
}

auto run(const std::filesystem::path &image, const std::filesystem::path &enrollment,
         const std::filesystem::path &review, const std::filesystem::path &administrator_enrollment)
    -> int {
    if (!make_directory(guest_state_root) ||
        !make_directory(std::filesystem::path{guest_state_root} / "outcomes") ||
        !make_directory(std::filesystem::path{guest_state_root} / "observations") ||
        !make_executable_directory()) {
        return 1;
    }
    auto profile = privilege::capture_profile(sources(image, enrollment, review));
    if (!profile.has_value()) {
        std::cerr << "capture error=" << static_cast<int>(profile.error()) << '\n';
        return 1;
    }
    auto instance = privilege::activate_profile(*profile);
    if (!instance.has_value()) {
        std::cerr << "activation error=" << static_cast<int>(instance.error()) << '\n';
        return 1;
    }
    auto outcomes =
        privilege::OutcomeStore::open(std::filesystem::path{guest_state_root} / "outcomes");
    if (!outcomes.has_value()) {
        return 1;
    }
    const auto route = route_for(*instance);
    auto scope = privilege::launch_scope(route, {bytes("/usr/bin/sleep"), bytes("300")});
    if (!scope.has_value()) {
        std::cerr << "scope error=" << static_cast<int>(scope.error()) << '\n';
        return 1;
    }
    ScopeGuard const held_scope{*scope};
    auto launcher =
        privilege::Launcher::create(*instance, route, **outcomes, administrator_enrollment);
    if (!launcher.has_value()) {
        std::cerr << "launcher error=" << static_cast<int>(launcher.error()) << '\n';
        return 1;
    }

    const auto request_id = random_id();
    auto invocation = invocation_for(request_id);
    if (!invocation.has_value()) {
        return 1;
    }
    auto job = (*launcher)->prepare_job(*invocation, held_scope.get(), request_id);
    if (!job.has_value()) {
        std::cerr << "prepare error=" << static_cast<int>(job.error()) << '\n';
        return 1;
    }
    auto deadline = (*launcher)->target_deadline(request_id);
    if (!deadline.has_value()) {
        return 1;
    }
    auto const receipt =
        privilege::GuestApprovalVerifier::mint(request_id, route, *invocation, *deadline);
    auto result = (*launcher)->commit_job(*job, receipt);
    if (!result.has_value() || !finished_zero(*result)) {
        std::cerr << "commit error or nonzero exit\n";
        return 1;
    }
    auto authenticated = (*launcher)->authentication_observed(request_id);
    if (!check(authenticated.has_value() && *authenticated, "root_sender_subject_uid_accepted")) {
        return 1;
    }
    std::ifstream observation{observation_path(request_id)};
    std::string const contents{std::istreambuf_iterator<char>{observation},
                               std::istreambuf_iterator<char>{}};
    if (!check(contents.contains("uid=0\neuid=0\n") && contents.contains("env_clean=1\n") &&
                   contents.contains("stdin_null=1\n"),
               "real_uid_and_environment") ||
        !check(contents.contains("cwd_root=1\n"), "command_cwd_is_root") ||
        !check(contents.contains("fd9_closed=1\n"), "fd9_released_at_command_start")) {
        return 1;
    }

    if (!prove_reuse(**launcher, route, held_scope.get(), request_id, receipt) ||
        !prove_disallowed(*instance, route, held_scope.get(), **outcomes) ||
        !prove_forms_and_paths(**launcher, route, held_scope.get(), *invocation)) {
        return 1;
    }
    return 0;
}
} // namespace

auto main(const int argc, char *const *const argv) -> int {
    if (!guest_only()) {
        return 69;
    }
    if (argc == 3 && std::string_view{argv[1]} == "observe-command") {
        return observe_command(argc, argv);
    }
    if (argc == 6 && std::string_view{argv[1]} == "run" && ::geteuid() == 0) {
        return run(argv[2], argv[3], argv[4], argv[5]);
    }
    std::cerr << "usage: privilege_authority_suite run <image> <enrollment> <review> "
                 "<administrator-enrollment>\n";
    return 64;
}
