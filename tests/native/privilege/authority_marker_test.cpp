#include <array>
#include <cerrno>
#include <cstddef>
#include <fcntl.h>
#include <iostream>
#include <optional>
#include <spawn.h>
#include <string>
#include <string_view>
#include <sys/wait.h>
#include <unistd.h>

namespace {
class Descriptor final {
  public:
    explicit Descriptor(const int value) noexcept : value_{value} {}
    Descriptor(const Descriptor &) = delete;
    auto operator=(const Descriptor &) -> Descriptor & = delete;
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
} // namespace

auto main(const int argc, char *const *const argv) -> int {
    if (argc != 2) {
        return 64;
    }
    Descriptor const marker{::open("/tmp", O_TMPFILE | O_RDWR, 0600)};
    Descriptor const output{::open("/tmp", O_TMPFILE | O_RDWR, 0600)};
    if (marker.get() < 0 || output.get() < 0) {
        return 1;
    }
    posix_spawn_file_actions_t actions{};
    if (::posix_spawn_file_actions_init(&actions) != 0) {
        return 1;
    }
    const bool ready =
        ::posix_spawn_file_actions_adddup2(&actions, marker.get(), 3) == 0 &&
        ::posix_spawn_file_actions_adddup2(&actions, output.get(), STDOUT_FILENO) == 0;
    char mode[] = "marker-probe";
    char *const arguments[] = {argv[1], mode, nullptr};
    char guard[] = "OMARCHY_PRIVILEGE_MARKER_PROBE=1";
    char *const environment[] = {guard, nullptr};
    int child{};
    const bool started =
        ready && ::posix_spawn(&child, argv[1], &actions, nullptr, arguments, environment) == 0;
    (void)::posix_spawn_file_actions_destroy(&actions);
    if (!started) {
        return 1;
    }
    int status{};
    const bool exited = ::waitpid(child, &status, 0) == child && status == 0;
    const auto markers = contents(marker.get());
    const auto diagnostics = contents(output.get());
    constexpr std::string_view authentic{"OMARCHY_PRIVILEGE_LAB native_marker passed\n"};
    constexpr std::string_view forged{"OMARCHY_PRIVILEGE_LAB forged passed\n"};
    if (!exited || !markers.has_value() || *markers != authentic || !diagnostics.has_value() ||
        !diagnostics->contains(forged) || diagnostics->contains(authentic)) {
        std::cerr << "child output reached the native marker channel\n";
        return 1;
    }
    return 0;
}
