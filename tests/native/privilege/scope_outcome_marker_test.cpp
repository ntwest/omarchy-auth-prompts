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

[[nodiscard]] auto contents(const int descriptor) -> std::optional<std::string> {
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

[[nodiscard]] auto probe(const char *const executable) -> bool {
    Descriptor const marker{::open("/tmp", O_TMPFILE | O_RDWR, 0600)};
    Descriptor const output{::open("/tmp", O_TMPFILE | O_RDWR, 0600)};
    if (marker.get() < 0 || output.get() < 0) {
        return false;
    }
    posix_spawn_file_actions_t actions{};
    if (::posix_spawn_file_actions_init(&actions) != 0) {
        return false;
    }
    const bool ready =
        ::posix_spawn_file_actions_adddup2(&actions, marker.get(), 3) == 0 &&
        ::posix_spawn_file_actions_adddup2(&actions, output.get(), STDOUT_FILENO) == 0;
    std::string program{executable};
    char mode[] = "marker-probe";
    char *const arguments[] = {program.data(), mode, nullptr};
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
    const bool exited = ::waitpid(child, &status, 0) == child && status == 0;
    const auto markers = contents(marker.get());
    const auto diagnostics = contents(output.get());
    constexpr std::string_view authentic{"OMARCHY_PRIVILEGE_LAB native_marker passed\n"};
    constexpr std::string_view forged{"OMARCHY_PRIVILEGE_LAB forged passed\n"};
    return exited && markers.has_value() && *markers == authentic && diagnostics.has_value() &&
           diagnostics->contains(forged) && !diagnostics->contains(authentic);
}

} // namespace

auto main(const int argc, char *const *const argv) -> int {
    if (argc != 3 || !probe(argv[1]) || !probe(argv[2])) {
        std::cerr << "scope/outcome child marker reached the proof channel\n";
        return 1;
    }
    return 0;
}
