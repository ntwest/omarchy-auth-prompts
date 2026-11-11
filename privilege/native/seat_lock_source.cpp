#include "seat_lock_source.hpp"

#include "seat_observation_signer.hpp"
#include "seat_popup_service.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <dirent.h>
#include <expected>
#include <fcntl.h>
#include <filesystem>
#include <memory>
#include <optional>
#include <pwd.h>
#include <spawn.h>
#include <string>
#include <string_view>
#include <sys/poll.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <system_error>
#include <systemd/sd-login.h>
#include <unistd.h>
#include <utility>

namespace omarchy::privilege {
namespace {

constexpr std::size_t maximum_environment_bytes{16'384U};
constexpr std::size_t maximum_probe_bytes{16'384U};
constexpr auto probe_timeout = std::chrono::milliseconds{200};
// /usr/share/omarchy/bin contains compatibility symlinks. These canonical, regular files let
// the root service prove the entire executed path has no user-controlled indirection.
constexpr char shell_path[] = "/usr/bin/omarchy-shell";
constexpr char compositor_path[] = "/usr/bin/omarchy-hyprland-session-locked";
constexpr char setpriv_path[] = "/usr/bin/setpriv";

enum class ShellState : std::uint8_t {
    unlocked,
    locked,
};

using CFree = decltype(&std::free);
using CString = std::unique_ptr<char, CFree>;
using ProcessId = decltype(::getpid());
using CStringArray = std::unique_ptr<void, CFree>;

[[nodiscard]] auto safe_component(const std::string_view value) noexcept -> bool {
    return !value.empty() && value.size() <= 255U &&
           std::ranges::all_of(value, [](const unsigned char character) {
               return (character >= 'a' && character <= 'z') ||
                      (character >= 'A' && character <= 'Z') ||
                      (character >= '0' && character <= '9') || character == '-' ||
                      character == '_' || character == '.';
           });
}

[[nodiscard]] auto valid_configuration(const SeatLockSourceConfiguration &configuration) noexcept
    -> bool {
    const std::string_view path{configuration.omarchy_path};
    return configuration.uid != 0U && safe_component(configuration.seat) && path.size() > 1U &&
           path.front() == '/' && !path.contains("//") && !path.contains("/../") &&
           !path.ends_with("/..") && !path.contains('\0');
}

class JsonCursor final {
  public:
    explicit JsonCursor(const std::string_view contents) noexcept : contents_{contents} {}

    [[nodiscard]] auto object_start() noexcept -> bool {
        whitespace();
        return consume('{');
    }

    [[nodiscard]] auto object_end() noexcept -> bool {
        whitespace();
        if (!consume('}')) {
            return false;
        }
        whitespace();
        return at_end();
    }

    [[nodiscard]] auto separator() noexcept -> bool {
        whitespace();
        return consume(',');
    }

    [[nodiscard]] auto empty_object() noexcept -> bool {
        whitespace();
        return peek() == '}';
    }

    [[nodiscard]] auto string() noexcept -> std::optional<std::string_view> {
        whitespace();
        if (!consume('"')) {
            return std::nullopt;
        }
        const std::size_t begin = position_;
        while (position_ < contents_.size() && contents_[position_] != '"') {
            const auto character = static_cast<unsigned char>(contents_[position_]);
            if (character < 0x20U || contents_[position_] == '\\') {
                return std::nullopt;
            }
            ++position_;
        }
        if (!consume('"')) {
            return std::nullopt;
        }
        return contents_.substr(begin, position_ - begin - 1U);
    }

    [[nodiscard]] auto colon() noexcept -> bool {
        whitespace();
        return consume(':');
    }

    [[nodiscard]] auto boolean() noexcept -> std::optional<bool> {
        whitespace();
        if (contents_.substr(position_).starts_with("true")) {
            position_ += 4U;
            return true;
        }
        if (contents_.substr(position_).starts_with("false")) {
            position_ += 5U;
            return false;
        }
        return std::nullopt;
    }

    [[nodiscard]] auto skip_value() noexcept -> bool {
        whitespace();
        if (position_ == contents_.size()) {
            return false;
        }
        if (contents_[position_] == '"') {
            return string().has_value();
        }
        if (contents_[position_] == '{' || contents_[position_] == '[') {
            // The installed status contract exposes only scalar supplementary fields. Refusing
            // nested unknown values keeps a malformed response from consuming parser stack.
            return false;
        }
        const std::array<std::string_view, 3> literals{"true", "false", "null"};
        for (const std::string_view literal : literals) {
            if (contents_.substr(position_).starts_with(literal)) {
                position_ += literal.size();
                return true;
            }
        }
        const std::size_t start = position_;
        if (peek() == '-') {
            ++position_;
        }
        const std::size_t digits = position_;
        while (position_ < contents_.size() && contents_[position_] >= '0' &&
               contents_[position_] <= '9') {
            ++position_;
        }
        return position_ != digits && position_ > start;
    }

  private:
    auto whitespace() noexcept -> void {
        while (position_ < contents_.size() &&
               (contents_[position_] == ' ' || contents_[position_] == '\n' ||
                contents_[position_] == '\r' || contents_[position_] == '\t')) {
            ++position_;
        }
    }

    [[nodiscard]] auto consume(const char value) noexcept -> bool {
        if (position_ == contents_.size() || contents_[position_] != value) {
            return false;
        }
        ++position_;
        return true;
    }

    [[nodiscard]] auto peek() const noexcept -> char {
        return position_ == contents_.size() ? '\0' : contents_[position_];
    }

    [[nodiscard]] auto at_end() const noexcept -> bool { return position_ == contents_.size(); }

    std::string_view contents_;
    std::size_t position_{};
};

[[nodiscard]] auto parse_shell_state(const std::string_view output) -> Result<ShellState> {
    constexpr std::array<std::string_view, 5> names{
        "locked", "requested", "pending", "sessionLocked", "secure",
    };
    std::array<std::optional<bool>, names.size()> fields{};
    JsonCursor cursor{output};
    if (!cursor.object_start() || cursor.empty_object()) {
        return std::unexpected{Error::invalid_input};
    }
    for (;;) {
        const auto key = cursor.string();
        if (!key.has_value() || !cursor.colon()) {
            return std::unexpected{Error::invalid_input};
        }
        const auto found = std::ranges::find(names, *key);
        if (found == names.end()) {
            if (!cursor.skip_value()) {
                return std::unexpected{Error::invalid_input};
            }
        } else {
            const auto index = static_cast<std::size_t>(found - names.begin());
            const auto value = cursor.boolean();
            if (!value.has_value() || fields[index].has_value()) {
                return std::unexpected{Error::invalid_input};
            }
            fields[index] = value;
        }
        if (cursor.object_end()) {
            break;
        }
        if (!cursor.separator()) {
            return std::unexpected{Error::invalid_input};
        }
    }
    if (std::ranges::any_of(fields,
                            [](const std::optional<bool> field) { return !field.has_value(); })) {
        return std::unexpected{Error::invalid_input};
    }
    return std::ranges::all_of(fields, [](const std::optional<bool> field) { return !*field; })
               ? Result<ShellState>{ShellState::unlocked}
               : Result<ShellState>{ShellState::locked};
}

[[nodiscard]] auto read_bounded(const int descriptor, const std::size_t maximum)
    -> Result<std::string> {
    std::string result;
    std::array<char, 1024> chunk{};
    for (;;) {
        const ssize_t received = ::read(descriptor, chunk.data(), chunk.size());
        if (received < 0 && errno == EINTR) {
            continue;
        }
        if (received < 0) {
            return std::unexpected{Error::unavailable};
        }
        if (received == 0) {
            return result;
        }
        const auto size = static_cast<std::size_t>(received);
        if (size > maximum - result.size()) {
            return std::unexpected{Error::unavailable};
        }
        result.append(chunk.data(), size);
    }
}

[[nodiscard]] auto environment_value(const std::string_view environment,
                                     const std::string_view name) -> Result<std::string> {
    const std::string prefix{std::string{name} + "="};
    std::optional<std::string> result;
    std::size_t offset{};
    while (offset < environment.size()) {
        const std::size_t end = environment.find('\0', offset);
        if (end == std::string_view::npos) {
            return std::unexpected{Error::invalid_input};
        }
        const std::string_view item = environment.substr(offset, end - offset);
        if (item.starts_with(prefix)) {
            if (result.has_value()) {
                return std::unexpected{Error::invalid_input};
            }
            result = std::string{item.substr(prefix.size())};
        }
        offset = end + 1U;
    }
    return result.has_value() ? Result<std::string>{std::move(*result)}
                              : Result<std::string>{std::unexpected{Error::invalid_input}};
}

[[nodiscard]] auto exact_runtime_directory(const UserId uid) -> std::string {
    return "/run/user/" + std::to_string(uid);
}

[[nodiscard]] auto process_environment(const ProcessId process, const UserId uid)
    -> Result<std::string> {
    if (process <= 1) {
        return std::unexpected{Error::invalid_input};
    }
    const std::string proc = "/proc/" + std::to_string(process);
    struct stat metadata{};
    if (::stat(proc.c_str(), &metadata) != 0 || metadata.st_uid != uid) {
        return std::unexpected{Error::invalid_input};
    }
    const std::string path = proc + "/environ";
    const int descriptor = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (descriptor < 0) {
        return std::unexpected{Error::unavailable};
    }
    const auto result = read_bounded(descriptor, maximum_environment_bytes);
    (void)::close(descriptor);
    return result;
}

[[nodiscard]] auto process_start_identity(const ProcessId process) -> Result<std::uint64_t> {
    if (process <= 1) {
        return std::unexpected{Error::invalid_input};
    }
    const std::string path = "/proc/" + std::to_string(process) + "/stat";
    const int descriptor = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (descriptor < 0) {
        return std::unexpected{Error::unavailable};
    }
    const auto contents = read_bounded(descriptor, 4096U);
    (void)::close(descriptor);
    if (!contents.has_value()) {
        return std::unexpected{contents.error()};
    }
    const std::size_t executable_end = contents->rfind(')');
    if (executable_end == std::string::npos || executable_end + 2U >= contents->size()) {
        return std::unexpected{Error::invalid_input};
    }
    std::string_view fields{*contents};
    fields.remove_prefix(executable_end + 2U);
    for (unsigned int field = 3U; field < 22U; ++field) {
        const std::size_t separator = fields.find(' ');
        if (separator == std::string_view::npos) {
            return std::unexpected{Error::invalid_input};
        }
        fields.remove_prefix(separator + 1U);
    }
    const std::size_t separator = fields.find_first_of(" \n");
    const std::string_view value = fields.substr(0U, separator);
    std::uint64_t identity{};
    const auto [at, error] = std::from_chars(value.data(), value.data() + value.size(), identity);
    if (error != std::errc{} || at != value.data() + value.size() || identity == 0U) {
        return std::unexpected{Error::invalid_input};
    }
    return identity;
}

[[nodiscard]] auto root_owned_hyprland(const ProcessId process) -> bool {
    constexpr char expected[] = "/usr/bin/Hyprland";
    std::array<char, 4096> path{};
    const std::string proc = "/proc/" + std::to_string(process) + "/exe";
    const ssize_t length = ::readlink(proc.c_str(), path.data(), path.size());
    if (length <= 0 || static_cast<std::size_t>(length) == path.size() ||
        std::string_view{path.data(), static_cast<std::size_t>(length)} != expected) {
        return false;
    }
    struct stat metadata{};
    return ::stat(expected, &metadata) == 0 && S_ISREG(metadata.st_mode) && metadata.st_uid == 0 &&
           (static_cast<unsigned int>(metadata.st_mode) &
            (static_cast<unsigned int>(S_IWGRP) | static_cast<unsigned int>(S_IWOTH))) == 0U;
}

[[nodiscard]] auto root_owned_non_writable(const struct stat &metadata) noexcept -> bool {
    return metadata.st_uid == 0 &&
           (static_cast<unsigned int>(metadata.st_mode) &
            (static_cast<unsigned int>(S_IWGRP) | static_cast<unsigned int>(S_IWOTH))) == 0U;
}

[[nodiscard]] auto secure_root_executable(const char *const value) -> bool {
    const std::filesystem::path path{value};
    if (!path.is_absolute()) {
        return false;
    }

    int descriptor = ::open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (descriptor < 0) {
        return false;
    }
    struct stat root_metadata{};
    if (::fstat(descriptor, &root_metadata) != 0 || !S_ISDIR(root_metadata.st_mode) ||
        !root_owned_non_writable(root_metadata)) {
        (void)::close(descriptor);
        return false;
    }

    const std::filesystem::path parent = path.parent_path();
    for (const std::filesystem::path &component : parent.relative_path()) {
        const std::string name = component.string();
        const int child =
            ::openat(descriptor, name.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
        (void)::close(descriptor);
        if (child < 0) {
            return false;
        }
        struct stat metadata{};
        if (::fstat(child, &metadata) != 0 || !S_ISDIR(metadata.st_mode) ||
            !root_owned_non_writable(metadata)) {
            (void)::close(child);
            return false;
        }
        descriptor = child;
    }

    const std::string leaf = path.filename().string();
    const int executable = ::openat(descriptor, leaf.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    (void)::close(descriptor);
    if (executable < 0) {
        return false;
    }
    struct stat metadata{};
    const bool secure =
        ::fstat(executable, &metadata) == 0 && S_ISREG(metadata.st_mode) &&
        root_owned_non_writable(metadata) &&
        (static_cast<unsigned int>(metadata.st_mode) & static_cast<unsigned int>(S_IXUSR)) != 0U;
    (void)::close(executable);
    return secure;
}

[[nodiscard]] auto primary_gid(const UserId uid) -> Result<std::uint32_t> {
    passwd result{};
    passwd *entry{};
    std::array<char, 16'384> storage{};
    if (::getpwuid_r(uid, &result, storage.data(), storage.size(), &entry) != 0 ||
        entry == nullptr) {
        return std::unexpected{Error::unavailable};
    }
    if (!std::in_range<std::uint32_t>(entry->pw_gid)) {
        return std::unexpected{Error::unavailable};
    }
    return static_cast<std::uint32_t>(entry->pw_gid);
}

[[nodiscard]] auto hyprland_session_binding(const ProcessId process)
    -> detail::HyprlandSessionBinding {
    char *candidate_raw{};
    const int session_result = ::sd_pid_get_session(process, &candidate_raw);
    const CString candidate{candidate_raw, &std::free};
    detail::HyprlandSessionBinding binding{};
    if (session_result >= 0 && candidate != nullptr) {
        binding.session = std::string{candidate.get()};
        return binding;
    }
    if (session_result != -ENODATA || candidate != nullptr) {
        return binding;
    }
    binding.has_no_process_session = true;
    uid_t owner{};
    if (::sd_pid_get_owner_uid(process, &owner) >= 0 && std::in_range<UserId>(owner)) {
        binding.owner_uid = static_cast<UserId>(owner);
    }
    char *unit_raw{};
    const int unit_result = ::sd_pid_get_user_unit(process, &unit_raw);
    const CString unit{unit_raw, &std::free};
    if (unit_result >= 0 && unit != nullptr) {
        binding.user_unit = std::string{unit.get()};
    }
    return binding;
}

[[nodiscard]] auto hyprland_process_for_session(const std::string_view session, const UserId uid)
    -> Result<ProcessId> {
    DIR *const directory = ::opendir("/proc");
    if (directory == nullptr) {
        return std::unexpected{Error::unavailable};
    }
    std::optional<ProcessId> selected;
    while (dirent *const item = ::readdir(directory)) {
        ProcessId process{};
        const std::string_view name{item->d_name};
        const auto [at, error] = std::from_chars(name.data(), name.data() + name.size(), process);
        if (error != std::errc{} || at != name.data() + name.size() || process <= 1) {
            continue;
        }
        const std::string proc = "/proc/" + std::to_string(process);
        struct stat metadata{};
        if (::stat(proc.c_str(), &metadata) != 0 || metadata.st_uid != uid ||
            !root_owned_hyprland(process)) {
            continue;
        }
        const detail::HyprlandSessionBinding binding = hyprland_session_binding(process);
        if (!detail::hyprland_matches_active_session(session, uid, binding)) {
            continue;
        }
        if (selected.has_value()) {
            (void)::closedir(directory);
            return std::unexpected{Error::unavailable};
        }
        selected = process;
    }
    (void)::closedir(directory);
    return selected.has_value() ? Result<ProcessId>{*selected}
                                : Result<ProcessId>{std::unexpected{Error::unavailable}};
}

struct HyprlandRuntime final {
    std::string instance_signature;
    std::string wayland_display;
};

[[nodiscard]] auto parse_hyprland_lock(const std::string_view contents)
    -> Result<std::pair<ProcessId, std::string>> {
    const std::size_t first_newline = contents.find('\n');
    if (first_newline == std::string_view::npos) {
        return std::unexpected{Error::invalid_input};
    }
    const std::size_t second_newline = contents.find('\n', first_newline + 1U);
    if (second_newline == std::string_view::npos || second_newline + 1U != contents.size()) {
        return std::unexpected{Error::invalid_input};
    }
    ProcessId process{};
    const std::string_view pid = contents.substr(0U, first_newline);
    const auto [at, error] = std::from_chars(pid.data(), pid.data() + pid.size(), process);
    const std::string_view display =
        contents.substr(first_newline + 1U, second_newline - first_newline - 1U);
    if (error != std::errc{} || at != pid.data() + pid.size() || process <= 1 ||
        !display.starts_with("wayland-") || !safe_component(display)) {
        return std::unexpected{Error::invalid_input};
    }
    return std::pair<ProcessId, std::string>{process, std::string{display}};
}

[[nodiscard]] auto private_owned_directory(const int descriptor, const UserId uid) noexcept
    -> bool {
    struct stat metadata{};
    return ::fstat(descriptor, &metadata) == 0 && S_ISDIR(metadata.st_mode) &&
           metadata.st_uid == uid &&
           (static_cast<unsigned int>(metadata.st_mode) &
            (static_cast<unsigned int>(S_IRWXG) | static_cast<unsigned int>(S_IRWXO))) == 0U;
}

[[nodiscard]] auto open_private_directory(const std::string &path, const UserId uid) noexcept
    -> int {
    const int descriptor = ::open(path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (descriptor < 0 || !private_owned_directory(descriptor, uid)) {
        if (descriptor >= 0) {
            (void)::close(descriptor);
        }
        return -1;
    }
    return descriptor;
}

[[nodiscard]] auto owned_socket(const int directory, const char *const name,
                                const UserId uid) noexcept -> bool {
    struct stat metadata{};
    return ::fstatat(directory, name, &metadata, AT_SYMLINK_NOFOLLOW) == 0 &&
           S_ISSOCK(metadata.st_mode) && metadata.st_uid == uid;
}

[[nodiscard]] auto hyprland_runtime(const std::string_view runtime_directory,
                                    const ProcessId process, const UserId uid)
    -> Result<HyprlandRuntime> {
    const std::string runtime_path{runtime_directory};
    const int runtime =
        ::open(runtime_path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (runtime < 0) {
        return std::unexpected{Error::unavailable};
    }
    const std::string root_path{std::string{runtime_directory} + "/hypr"};
    const int root = open_private_directory(root_path, uid);
    if (root < 0) {
        (void)::close(runtime);
        return std::unexpected{Error::unavailable};
    }
    DIR *const directory = ::fdopendir(root);
    if (directory == nullptr) {
        (void)::close(root);
        (void)::close(runtime);
        return std::unexpected{Error::unavailable};
    }
    std::optional<HyprlandRuntime> result;
    while (dirent *const item = ::readdir(directory)) {
        const std::string_view instance{item->d_name};
        if (!safe_component(instance)) {
            continue;
        }
        const int child =
            ::openat(root, item->d_name, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
        if (child < 0) {
            continue;
        }
        const bool valid_child = private_owned_directory(child, uid);
        const int lock =
            valid_child ? ::openat(child, "hyprland.lock", O_RDONLY | O_CLOEXEC | O_NOFOLLOW) : -1;
        struct stat lock_metadata{};
        const bool valid_lock = lock >= 0 && ::fstat(lock, &lock_metadata) == 0 &&
                                S_ISREG(lock_metadata.st_mode) && lock_metadata.st_uid == uid;
        const auto contents = valid_lock ? read_bounded(lock, 512U)
                                         : Result<std::string>{std::unexpected{Error::unavailable}};
        if (lock >= 0) {
            (void)::close(lock);
        }
        const auto parsed =
            contents.has_value()
                ? parse_hyprland_lock(*contents)
                : Result<std::pair<ProcessId, std::string>>{std::unexpected{contents.error()}};
        const bool valid_socket = parsed.has_value() && parsed->first == process &&
                                  owned_socket(child, ".socket.sock", uid) &&
                                  owned_socket(runtime, parsed->second.c_str(), uid);
        (void)::close(child);
        if (!valid_socket) {
            continue;
        }
        if (result.has_value()) {
            (void)::closedir(directory);
            (void)::close(runtime);
            return std::unexpected{Error::unavailable};
        }
        result = HyprlandRuntime{
            .instance_signature = std::string{instance},
            .wayland_display = parsed->second,
        };
    }
    (void)::closedir(directory);
    (void)::close(runtime);
    return result.has_value() ? Result<HyprlandRuntime>{std::move(*result)}
                              : Result<HyprlandRuntime>{std::unexpected{Error::unavailable}};
}

class CStringVector final {
  public:
    explicit CStringVector(char **const values) noexcept
        : values_{static_cast<void *>(values), &std::free} {}
    CStringVector(const CStringVector &) = delete;
    auto operator=(const CStringVector &) -> CStringVector & = delete;
    ~CStringVector() {
        if (values_ == nullptr) {
            return;
        }
        const auto *const strings = static_cast<char *const *>(values_.get());
        for (char *const *at = strings; *at != nullptr; ++at) {
            const CString item{*at, &std::free};
        }
    }

  private:
    CStringArray values_;
};

struct SpawnedProbe final {
    ProcessId process{};
    int output_descriptor{};
};

constexpr long kill_system_call = SYS_kill;
constexpr int force_terminate_signal{9}; // Linux SIGKILL ABI, applied only to this child process.
constexpr int wait_without_blocking{1};  // Linux WNOHANG ABI.
constexpr unsigned int terminating_signal_mask{0x7FU};
constexpr unsigned int exit_status_shift{8U};

auto stop_probe(const SpawnedProbe probe) noexcept -> void {
    (void)::syscall(kill_system_call, probe.process, force_terminate_signal);
    int ignored_status{};
    (void)::waitpid(probe.process, &ignored_status, 0);
    (void)::close(probe.output_descriptor);
}

[[nodiscard]] auto append_probe_output(const int descriptor, std::string &output) -> Result<void> {
    std::array<char, 1024> chunk{};
    for (;;) {
        const ssize_t count = ::read(descriptor, chunk.data(), chunk.size());
        if (count > 0) {
            const auto size = static_cast<std::size_t>(count);
            if (size > maximum_probe_bytes - output.size()) {
                return std::unexpected{Error::unavailable};
            }
            output.append(chunk.data(), size);
            continue;
        }
        if (count == 0 || (count < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))) {
            return {};
        }
        if (errno != EINTR) {
            return std::unexpected{Error::unavailable};
        }
    }
}

[[nodiscard]] auto collect_probe_output(const SpawnedProbe probe)
    -> Result<detail::SeatLockProbeResult> {
    std::string output;
    const auto deadline = std::chrono::steady_clock::now() + probe_timeout;
    int status{};
    for (;;) {
        const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
            deadline - std::chrono::steady_clock::now());
        if (remaining <= std::chrono::milliseconds::zero()) {
            stop_probe(probe);
            return std::unexpected{Error::unavailable};
        }
        pollfd descriptor{.fd = probe.output_descriptor, .events = POLLIN, .revents = 0};
        const int polled = ::poll(&descriptor, 1U, static_cast<int>(remaining.count()));
        if (polled < 0 && errno == EINTR) {
            continue;
        }
        if (polled <= 0 || !append_probe_output(probe.output_descriptor, output).has_value()) {
            stop_probe(probe);
            return std::unexpected{Error::unavailable};
        }
        const ProcessId waited = ::waitpid(probe.process, &status, wait_without_blocking);
        if (waited == 0) {
            continue;
        }
        if (waited != probe.process) {
            (void)::close(probe.output_descriptor);
            return std::unexpected{Error::unavailable};
        }
        (void)::close(probe.output_descriptor);
        const auto unsigned_status = static_cast<unsigned int>(status);
        if ((unsigned_status & terminating_signal_mask) != 0U) {
            return std::unexpected{Error::unavailable};
        }
        return detail::SeatLockProbeResult{
            .exit_status = static_cast<int>(unsigned_status >> exit_status_shift),
            .standard_output = std::move(output),
        };
    }
}

[[nodiscard]] auto spawn_probe(const detail::SeatLockSession &session,
                               const detail::SeatLockProbe kind) -> Result<SpawnedProbe> {
    const char *const executable =
        kind == detail::SeatLockProbe::shell_status ? shell_path : compositor_path;
    if (!secure_root_executable(setpriv_path) || !secure_root_executable(executable)) {
        return std::unexpected{Error::unavailable};
    }
    std::array<int, 2> pipe{};
    if (::pipe2(pipe.data(), O_CLOEXEC | O_NONBLOCK) != 0) {
        return std::unexpected{Error::unavailable};
    }
    std::string uid_option{"--reuid=" + std::to_string(session.uid)};
    std::string gid_option{"--regid=" + std::to_string(session.gid)};
    std::string runtime{"XDG_RUNTIME_DIR=" + session.runtime_directory};
    std::string display{"WAYLAND_DISPLAY=" + session.wayland_display};
    std::string signature{"HYPRLAND_INSTANCE_SIGNATURE=" + session.hyprland_instance_signature};
    std::string omarchy{"OMARCHY_PATH=" + session.omarchy_path};
    char program[] = "/usr/bin/setpriv";
    char shell_program[] = "/usr/bin/omarchy-shell";
    char compositor_program[] = "/usr/bin/omarchy-hyprland-session-locked";
    char clear_groups[] = "--clear-groups";
    char no_new_privileges[] = "--no-new-privs";
    char separator[] = "--";
    char lock[] = "lock";
    char status_command[] = "status";
    char *const target =
        kind == detail::SeatLockProbe::shell_status ? shell_program : compositor_program;
    char *const argv[] = {
        program,
        uid_option.data(),
        gid_option.data(),
        clear_groups,
        no_new_privileges,
        separator,
        target,
        kind == detail::SeatLockProbe::shell_status ? lock : nullptr,
        kind == detail::SeatLockProbe::shell_status ? status_command : nullptr,
        nullptr,
    };
    char path[] = "PATH=/usr/bin:/bin";
    char language[] = "LANG=C.UTF-8";
    char locale[] = "LC_ALL=C.UTF-8";
    char *const environment[] = {
        runtime.data(), display.data(), signature.data(), omarchy.data(),
        path,           language,       locale,           nullptr,
    };
    posix_spawn_file_actions_t actions{};
    const bool initialized = ::posix_spawn_file_actions_init(&actions) == 0;
    const bool actions_ready =
        initialized &&
        ::posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0) == 0 &&
        ::posix_spawn_file_actions_adddup2(&actions, pipe[1], STDOUT_FILENO) == 0 &&
        ::posix_spawn_file_actions_adddup2(&actions, STDOUT_FILENO, STDERR_FILENO) == 0 &&
        ::posix_spawn_file_actions_addclosefrom_np(&actions, 3) == 0;
    ProcessId child{};
    const int spawned =
        actions_ready ? ::posix_spawn(&child, setpriv_path, &actions, nullptr, argv, environment)
                      : -1;
    if (initialized) {
        (void)::posix_spawn_file_actions_destroy(&actions);
    }
    if (spawned != 0) {
        (void)::close(pipe[0]);
        (void)::close(pipe[1]);
        return std::unexpected{Error::unavailable};
    }
    (void)::close(pipe[1]);
    return SpawnedProbe{.process = child, .output_descriptor = pipe[0]};
}

class NativeSeatLockSystem final : public detail::SeatLockSystem {
  public:
    [[nodiscard]] auto active_session(const SeatLockSourceConfiguration &configuration) const
        -> Result<detail::SeatLockSession> override {
        char **sessions{};
        const int count = ::sd_uid_get_sessions(configuration.uid, 1, &sessions);
        const CStringVector owned_sessions{sessions};
        if (count < 1 || sessions == nullptr) {
            return std::unexpected{Error::unavailable};
        }
        std::optional<std::string> selected_session;
        for (int index{}; index < count; ++index) {
            char *type{};
            char *seat{};
            uid_t session_uid{};
            const bool match =
                ::sd_session_is_remote(sessions[index]) == 0 &&
                ::sd_session_get_type(sessions[index], &type) >= 0 &&
                ::sd_session_get_seat(sessions[index], &seat) >= 0 &&
                ::sd_session_get_uid(sessions[index], &session_uid) >= 0 && type != nullptr &&
                seat != nullptr && std::string_view{type} == "wayland" &&
                std::string_view{seat} == configuration.seat && session_uid == configuration.uid;
            const CString type_owner{type, &std::free};
            const CString seat_owner{seat, &std::free};
            if (match) {
                if (selected_session.has_value()) {
                    return std::unexpected{Error::unavailable};
                }
                selected_session = sessions[index];
            }
        }
        if (!selected_session.has_value()) {
            return std::unexpected{Error::unavailable};
        }
        const auto hyprland = hyprland_process_for_session(*selected_session, configuration.uid);
        if (!hyprland.has_value()) {
            return std::unexpected{hyprland.error()};
        }
        const auto process_identity = process_start_identity(*hyprland);
        if (!process_identity.has_value()) {
            return std::unexpected{process_identity.error()};
        }
        const auto environment = process_environment(*hyprland, configuration.uid);
        const auto environment_identity = process_start_identity(*hyprland);
        if (!environment.has_value() || !environment_identity.has_value() ||
            *environment_identity != *process_identity) {
            return std::unexpected{Error::unavailable};
        }
        const auto runtime = environment_value(*environment, "XDG_RUNTIME_DIR");
        const auto path = environment_value(*environment, "OMARCHY_PATH");
        if (!runtime.has_value() || !path.has_value() ||
            *runtime != exact_runtime_directory(configuration.uid) ||
            *path != configuration.omarchy_path) {
            return std::unexpected{Error::invalid_input};
        }
        const auto instance = hyprland_runtime(*runtime, *hyprland, configuration.uid);
        if (!instance.has_value()) {
            return std::unexpected{instance.error()};
        }
        const auto gid = primary_gid(configuration.uid);
        const auto final_identity = process_start_identity(*hyprland);
        if (!gid.has_value() || !final_identity.has_value() ||
            *final_identity != *process_identity) {
            return std::unexpected{Error::unavailable};
        }
        return detail::SeatLockSession{
            .uid = configuration.uid,
            .gid = *gid,
            .runtime_directory = *runtime,
            .wayland_display = instance->wayland_display,
            .hyprland_instance_signature = instance->instance_signature,
            .omarchy_path = *path,
        };
    }

    [[nodiscard]] auto probe(const detail::SeatLockSession &session,
                             const detail::SeatLockProbe kind) const
        -> Result<detail::SeatLockProbeResult> override {
        const auto spawned = spawn_probe(session, kind);
        return spawned.has_value()
                   ? collect_probe_output(*spawned)
                   : Result<detail::SeatLockProbeResult>{std::unexpected{spawned.error()}};
    }
};

[[nodiscard]] auto native_system() -> std::unique_ptr<detail::SeatLockSystem> {
    return std::make_unique<NativeSeatLockSystem>();
}

[[nodiscard]] auto valid_session(const SeatLockSourceConfiguration &configuration,
                                 const detail::SeatLockSession &session) noexcept -> bool {
    return session.uid == configuration.uid &&
           session.runtime_directory == exact_runtime_directory(configuration.uid) &&
           session.omarchy_path == configuration.omarchy_path &&
           session.wayland_display.starts_with("wayland-") &&
           safe_component(session.wayland_display) &&
           safe_component(session.hyprland_instance_signature);
}

} // namespace

SystemSeatLockSource::SystemSeatLockSource(SeatLockSourceConfiguration configuration,
                                           std::unique_ptr<detail::SeatLockSystem> system) noexcept
    : configuration_{std::move(configuration)}, system_{std::move(system)} {}

auto SystemSeatLockSource::create_root_owned(SeatLockSourceConfiguration configuration)
    -> Result<std::unique_ptr<SystemSeatLockSource>> {
    return create_for_testing(std::move(configuration), native_system());
}

auto SystemSeatLockSource::create_for_testing(SeatLockSourceConfiguration configuration,
                                              std::unique_ptr<detail::SeatLockSystem> system)
    -> Result<std::unique_ptr<SystemSeatLockSource>> {
    if (!valid_configuration(configuration) || !system) {
        return std::unexpected{Error::invalid_input};
    }
    return std::make_unique<SystemSeatLockSource>(std::move(configuration), std::move(system));
}

auto SystemSeatLockSource::observed_state() const -> Result<bool> {
    const auto session = system_->active_session(configuration_);
    if (!session.has_value() || !valid_session(configuration_, *session)) {
        return std::unexpected{Error::unavailable};
    }
    const auto shell = system_->probe(*session, detail::SeatLockProbe::shell_status);
    if (!shell.has_value() || shell->exit_status != 0 ||
        shell->standard_output.size() > maximum_probe_bytes) {
        return std::unexpected{Error::unavailable};
    }
    const auto shell_state = parse_shell_state(shell->standard_output);
    if (!shell_state.has_value()) {
        return std::unexpected{Error::unavailable};
    }
    if (*shell_state == ShellState::locked) {
        return false;
    }
    const auto compositor = system_->probe(*session, detail::SeatLockProbe::compositor_status);
    if (!compositor.has_value() || !compositor->standard_output.empty()) {
        return std::unexpected{Error::unavailable};
    }
    if (compositor->exit_status == 0) {
        return false;
    }
    return compositor->exit_status == 1 ? Result<bool>{true}
                                        : Result<bool>{std::unexpected{Error::unavailable}};
}

auto SystemSeatLockSource::state() const -> Result<SeatObservationSeatLockState> {
    const auto observed = observed_state();
    if (!observed.has_value()) {
        return SeatObservationSeatLockState::uncertain;
    }
    return *observed ? SeatObservationSeatLockState::unlocked
                     : SeatObservationSeatLockState::locked;
}

auto SystemSeatLockSource::popup_state() const -> Result<SeatPopupLockState> {
    const auto observed = observed_state();
    if (!observed.has_value()) {
        return SeatPopupLockState::uncertain;
    }
    return *observed ? SeatPopupLockState::unlocked : SeatPopupLockState::locked;
}

} // namespace omarchy::privilege

auto omarchy::privilege::detail::hyprland_matches_active_session(
    const std::string_view active_session, const UserId active_uid,
    const HyprlandSessionBinding &binding) -> bool {
    constexpr std::string_view uwsm_hyprland_unit{"wayland-wm@hyprland.desktop.service"};
    if (binding.session.has_value()) {
        return *binding.session == active_session;
    }
    return binding.has_no_process_session && binding.owner_uid == active_uid &&
           binding.user_unit == uwsm_hyprland_unit;
}
