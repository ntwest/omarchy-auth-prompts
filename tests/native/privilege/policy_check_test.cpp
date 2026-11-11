#include "policy_check.hpp"

#include <array>
#include <cerrno>
#include <cstddef>
#include <fcntl.h>
#include <optional>
#include <string>
#include <string_view>
#include <sys/wait.h>
#include <unistd.h>
#include <utility>

namespace {

struct Result final {
    int status{};
    std::string output;
};

[[nodiscard]] auto policy() -> std::string {
    constexpr std::string_view broker{
        "ssh-ed25519 "
        "AAAAC3NzaC1lZDI1NTE5AAAAIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g"};
    constexpr std::string_view key_0406{"SHA256:NSsP0D2efcQ6gimZM7mZa71eiN8u76JkBjZZLFRZtm0"};
    constexpr std::string_view key_0407{"SHA256:GBmoDzK3NO7B87jSZsG6+XwJCo9E3SsrNkl6vsQ95WY"};
    constexpr std::string_view public_0406{
        "sk-ssh-ed25519@openssh.com "
        "AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIAECAwQFBgcICQoLDA0ODxAREhMU"
        "FRYXGBkaGxwdHh8gAAAAB3NzaDpudHc="};
    constexpr std::string_view public_0407{
        "sk-ssh-ed25519@openssh.com "
        "AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAICEiIyQlJicoKSorLC0uLzAxMjM0"
        "NTY3ODk6Ozw9Pj9AAAAAB3NzaDpudHc="};
    return R"json({"version":1,"boot_identity":")json" + std::string(64U, '1') +
           R"json(","profile":")json" + std::string(128U, '2') +
           R"json(","policy_generation":1,"limits":{"maximum_route_seconds":600,"maximum_approval_seconds":120,"maximum_pending_jobs_per_uid":16,"maximum_active_routes_per_uid":8},"routes":[{"id":"01000000000000000000000000000000","requester":"requester-host","target":"target-host","seat":"seat-host","requester_broker":")json" +
           std::string(broker) + R"json(","target_broker":")json" + std::string(broker) +
           R"json(","seat_broker":")json" + std::string(broker) + R"json(","selected_key":")json" +
           std::string(key_0406) + R"json(","allowed_keys":[")json" + std::string(key_0406) +
           R"json(",")json" + std::string(key_0407) +
           R"json("],"caller_uids":[1000],"administrator_uids":[1000],"route_seconds":600}],"displayed_keys":[{"label":"0406","fingerprint":")json" +
           std::string(key_0406) + R"json(","public_key":")json" + std::string(public_0406) +
           R"json("},{"label":"0407","fingerprint":")json" + std::string(key_0407) +
           R"json(","public_key":")json" + std::string(public_0407) + R"json("}]})json";
}

[[nodiscard]] auto run(const std::string_view input, const bool extra_argument = false)
    -> std::optional<Result> {
    std::array<int, 2U> input_pipe{};
    std::array<int, 2U> output_pipe{};
    if (::pipe2(input_pipe.data(), O_CLOEXEC) != 0 || ::pipe2(output_pipe.data(), O_CLOEXEC) != 0) {
        return std::nullopt;
    }
    const pid_t child = ::fork();
    if (child < 0) {
        (void)::close(input_pipe[0]);
        (void)::close(input_pipe[1]);
        (void)::close(output_pipe[0]);
        (void)::close(output_pipe[1]);
        return std::nullopt;
    }
    if (child == 0) {
        (void)::dup2(input_pipe[0], STDIN_FILENO);
        (void)::dup2(output_pipe[1], STDOUT_FILENO);
        (void)::close(input_pipe[0]);
        (void)::close(input_pipe[1]);
        (void)::close(output_pipe[0]);
        (void)::close(output_pipe[1]);
        char program[] = "privilege-policy-check";
        char argument[] = "unexpected";
        char *const arguments[] = {program, extra_argument ? argument : nullptr, nullptr};
        _exit(omarchy::privilege::policy_check_main(extra_argument ? 2 : 1, arguments));
    }
    (void)::close(input_pipe[0]);
    (void)::close(output_pipe[1]);
    std::size_t written{};
    while (written < input.size()) {
        const auto count = ::write(input_pipe[1], input.data() + written, input.size() - written);
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count <= 0) {
            (void)::close(input_pipe[1]);
            (void)::close(output_pipe[0]);
            (void)::waitpid(child, nullptr, 0);
            return std::nullopt;
        }
        written += static_cast<std::size_t>(count);
    }
    (void)::close(input_pipe[1]);
    std::string output;
    std::array<char, 256U> buffer{};
    while (true) {
        const auto count = ::read(output_pipe[0], buffer.data(), buffer.size());
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count < 0) {
            (void)::close(output_pipe[0]);
            (void)::waitpid(child, nullptr, 0);
            return std::nullopt;
        }
        if (count == 0) {
            break;
        }
        output.append(buffer.data(), static_cast<std::size_t>(count));
    }
    (void)::close(output_pipe[0]);
    int status{};
    return ::waitpid(child, &status, 0) == child
               ? std::optional<Result>{{status, std::move(output)}}
               : std::nullopt;
}

[[nodiscard]] auto successful(const std::optional<Result> &result) -> bool {
    return result.has_value() && result->status == 0 && result->output == "policy=verified\n";
}

[[nodiscard]] auto refused(const std::optional<Result> &result) -> bool {
    return result.has_value() && result->status != 0 && result->output.empty();
}

} // namespace

auto main(const int argc, char *const *const argv) -> int {
    if (argc != 1 || argv == nullptr || argv[0] == nullptr) {
        return 1;
    }
    const auto valid = policy();
    const auto malformed = valid + " trailing";
    return successful(run(valid)) && refused(run(malformed)) && refused(run(valid, true)) ? 0 : 1;
}
