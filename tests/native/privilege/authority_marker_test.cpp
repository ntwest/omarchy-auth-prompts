#include <array>
#include <cerrno>
#include <cstddef>
#include <fcntl.h>
#include <iostream>
#include <optional>
#include <spawn.h>
#include <string>
#include <string_view>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

namespace {
class Descriptor final {
  public:
    explicit Descriptor(const int value) noexcept : value_{value} {}
    Descriptor(const Descriptor &) = delete;
    auto operator=(const Descriptor &) -> Descriptor & = delete;
    Descriptor(Descriptor &&) = delete;
    auto operator=(Descriptor &&) -> Descriptor & = delete;
    ~Descriptor() {
        if (value_ >= 0) {
            (void)::close(value_);
        }
    }
    [[nodiscard]] auto get() const noexcept -> int { return value_; }

  private:
    int value_;
};

auto contents(const int descriptor) -> std::optional<std::string> {
    std::string result;
    std::array<char, 256> chunk{};
    long long offset{};
    for (;;) {
        const auto count = ::pread(descriptor, chunk.data(), chunk.size(), offset);
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count < 0 || result.size() > 4096U) {
            return std::nullopt;
        }
        if (count == 0) {
            return result;
        }
        result.append(chunk.data(), static_cast<std::size_t>(count));
        offset += count;
    }
}
auto probe(char *const executable, const int marker, const bool accepted,
           const std::string_view expected_contents, const bool expects_forged_output) -> bool {
    Descriptor const output{::open("/tmp", O_TMPFILE | O_RDWR, 0600)};
    if (marker < 0 || output.get() < 0) {
        return false;
    }
    posix_spawn_file_actions_t actions{};
    if (::posix_spawn_file_actions_init(&actions) != 0) {
        return false;
    }
    const bool ready =
        ::posix_spawn_file_actions_adddup2(&actions, marker, 3) == 0 &&
        ::posix_spawn_file_actions_adddup2(&actions, output.get(), STDOUT_FILENO) == 0;
    char mode[] = "marker-probe";
    char *const arguments[] = {executable, mode, nullptr};
    char guard[] = "OMARCHY_PRIVILEGE_MARKER_PROBE=1";
    char *const environment[] = {guard, nullptr};
    int child{};
    const bool started =
        ready && ::posix_spawn(&child, executable, &actions, nullptr, arguments, environment) == 0;
    (void)::posix_spawn_file_actions_destroy(&actions);
    if (!started) {
        return false;
    }
    int status{};
    const bool reaped = ::waitpid(child, &status, 0) == child;
    const auto markers = contents(marker);
    const auto diagnostics = contents(output.get());
    constexpr std::string_view authentic{"OMARCHY_PRIVILEGE_LAB native_marker passed\n"};
    constexpr std::string_view forged{"OMARCHY_PRIVILEGE_LAB forged passed\n"};
    return reaped && ((status == 0) == accepted) && markers.has_value() &&
           *markers == expected_contents && diagnostics.has_value() &&
           !diagnostics->contains(authentic) &&
           (!accepted || diagnostics->contains(forged) == expects_forged_output);
}

auto test_executable(char *const executable, const bool expects_forged_output) -> bool {
    Descriptor const marker{::open("/tmp", O_TMPFILE | O_RDWR, 0600)};
    constexpr std::string_view authentic{"OMARCHY_PRIVILEGE_LAB native_marker passed\n"};
    if (!probe(executable, marker.get(), true, authentic, expects_forged_output)) {
        std::cerr << "valid unlinked marker was not isolated\n";
        return false;
    }
    const std::string path = "/tmp/omarchy-marker-linked." + std::to_string(::getpid());
    Descriptor const linked{::open(path.c_str(), O_CREAT | O_EXCL | O_RDWR | O_NOFOLLOW, 0600)};
    const bool linked_refused =
        linked.get() >= 0 && probe(executable, linked.get(), false, {}, expects_forged_output);
    (void)::unlink(path.c_str());
    if (!linked_refused) {
        std::cerr << "linked marker was admitted\n";
    }
    Descriptor const prefilled{::open("/tmp", O_TMPFILE | O_RDWR, 0600)};
    constexpr std::string_view prefix{"preexisting\n"};
    const bool prefilled_refused =
        prefilled.get() >= 0 &&
        ::write(prefilled.get(), prefix.data(), prefix.size()) ==
            static_cast<ssize_t>(prefix.size()) &&
        probe(executable, prefilled.get(), false, prefix, expects_forged_output);
    if (!prefilled_refused) {
        std::cerr << "prefilled marker was admitted\n";
    }
    return linked_refused && prefilled_refused;
}

auto death_handshake_probe(char *const executable) -> bool {
    char mode[] = "death-handshake-probe";
    char guard[] = "OMARCHY_PRIVILEGE_MARKER_PROBE=1";
    char *const arguments[] = {executable, mode, nullptr};
    char *const environment[] = {guard, nullptr};
    int child{};
    if (::posix_spawn(&child, executable, nullptr, nullptr, arguments, environment) != 0) {
        return false;
    }
    int status{};
    return ::waitpid(child, &status, 0) == child && status == 0;
}

auto death_delayed_probe(char *const executable) -> bool {
    char mode[] = "death-delayed-probe";
    char guard[] = "OMARCHY_PRIVILEGE_MARKER_PROBE=1";
    char *const arguments[] = {executable, mode, nullptr};
    char *const environment[] = {guard, nullptr};
    int child{};
    if (::posix_spawn(&child, executable, nullptr, nullptr, arguments, environment) != 0) {
        return false;
    }
    int status{};
    return ::waitpid(child, &status, 0) == child && status == 0;
}

auto seat_death_probe(char *const executable) -> bool {
    char mode[] = "seat-death-probe";
    char guard[] = "OMARCHY_PRIVILEGE_MARKER_PROBE=1";
    char *const arguments[] = {executable, mode, nullptr};
    char *const environment[] = {guard, nullptr};
    int child{};
    if (::posix_spawn(&child, executable, nullptr, nullptr, arguments, environment) != 0) {
        return false;
    }
    int status{};
    return ::waitpid(child, &status, 0) == child && status == 0;
}

auto reverse_barrier_probe(char *const executable) -> bool {
    char mode[] = "reverse-barrier-probe";
    char guard[] = "OMARCHY_PRIVILEGE_MARKER_PROBE=1";
    char *const arguments[] = {executable, mode, nullptr};
    char *const environment[] = {guard, nullptr};
    int child{};
    if (::posix_spawn(&child, executable, nullptr, nullptr, arguments, environment) != 0) {
        return false;
    }
    int status{};
    return ::waitpid(child, &status, 0) == child && status == 0;
}

auto reverse_shared_profile_probe(char *const executable) -> bool {
    char mode[] = "reverse-shared-profile-probe";
    char guard[] = "OMARCHY_PRIVILEGE_MARKER_PROBE=1";
    char *const arguments[] = {executable, mode, nullptr};
    char *const environment[] = {guard, nullptr};
    int child{};
    if (::posix_spawn(&child, executable, nullptr, nullptr, arguments, environment) != 0) {
        return false;
    }
    int status{};
    return ::waitpid(child, &status, 0) == child && status == 0;
}
} // namespace

auto main(const int argc, char *const *const argv) -> int {
    if (argc != 3) {
        return 64;
    }
    const bool authority = test_executable(argv[1], true);
    const bool callback = test_executable(argv[2], false);
    const bool handshake = death_handshake_probe(argv[1]);
    const bool delayed = death_delayed_probe(argv[1]);
    const bool seat_death = seat_death_probe(argv[1]);
    const bool reverse = reverse_barrier_probe(argv[1]);
    const bool shared_profile = reverse_shared_profile_probe(argv[1]);
    return authority && callback && handshake && delayed && seat_death && reverse && shared_profile
               ? 0
               : 1;
}
