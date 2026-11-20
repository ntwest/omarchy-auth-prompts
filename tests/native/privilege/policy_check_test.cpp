#include "broker.hpp"
#include "policy_check.hpp"
#include "types.hpp"

#include <array>
#include <cerrno>
#include <cstddef>
#include <fcntl.h>
#include <iostream>
#include <optional>
#include <span>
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
    const auto child = ::fork();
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

struct ShownKey {
    std::string_view label;
    std::string_view fingerprint;
    std::string_view public_key;
    std::string_view approval;
};

constexpr ShownKey generated_keys[] = {
    {
        "k1",
        "SHA256:NSsP0D2efcQ6gimZM7mZa71eiN8u76JkBjZZLFRZtm0",
        "sk-ssh-ed25519@openssh.com "
        "AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gAA"
        "AA"
        "B3NzaDpudHc=",
        "",
    },
    {
        "k2",
        "SHA256:uCFAvDG2vth1K7ZnNOdQfCzSuaOelEJOMrQS2+aaa88",
        "sk-ssh-ed25519@openssh.com "
        "AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIAIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyAhAA"
        "AA"
        "B3NzaDpudHc=",
        "",
    },
    {
        "k3",
        "SHA256:/SLRMw1esbW82swqHpSHznM7tCsqb3KYdr7XM00K/M8",
        "sk-ssh-ed25519@openssh.com "
        "AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIAMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4fICEiAA"
        "AA"
        "B3NzaDpudHc=",
        "",
    },
    {
        "k4",
        "SHA256:oXvbsW07IYa6stWHr9HwbqmR2SMh8q0yYGNBI3fPWzA",
        "sk-ssh-ed25519@openssh.com "
        "AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIAQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjAA"
        "AA"
        "B3NzaDpudHc=",
        "",
    },
    {
        "k5",
        "SHA256:67wd3m+9T87vLOTXxMugialWnWfX+dMOoWcSsCbkEHQ",
        "sk-ssh-ed25519@openssh.com "
        "AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyAhIiMkAA"
        "AA"
        "B3NzaDpudHc=",
        "",
    },
    {
        "k6",
        "SHA256:phMObv5Nd/TVABWqTe2IMPnVLKBE5BavaMilNungsMY",
        "sk-ssh-ed25519@openssh.com "
        "AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIAYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4fICEiIyQlAA"
        "AA"
        "B3NzaDpudHc=",
        "",
    },
    {
        "k7",
        "SHA256:ByyPQxBPm8PFyrwnWP6QyEifll9iQooY8nCTH7mezm4",
        "sk-ssh-ed25519@openssh.com "
        "AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIAcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmAA"
        "AA"
        "B3NzaDpudHc=",
        "",
    },
    {
        "k8",
        "SHA256:wjcjd6VAFszdNiVwBIn7bnYU3qdREuACN6HRi5ycZgw",
        "sk-ssh-ed25519@openssh.com "
        "AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIAgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyAhIiMkJSYnAA"
        "AA"
        "B3NzaDpudHc=",
        "",
    },
    {
        "k9",
        "SHA256:9262UsShxhBy8iqYPdAr2QkBceBH5dgZp9CkrvV1uUY",
        "sk-ssh-ed25519@openssh.com "
        "AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIAkKCwwNDg8QERITFBUWFxgZGhscHR4fICEiIyQlJicoAA"
        "AA"
        "B3NzaDpudHc=",
        "",
    },
};

[[nodiscard]] auto policy_for(const std::span<const ShownKey> keys) -> std::string {
    constexpr std::string_view broker{
        "ssh-ed25519 "
        "AAAAC3NzaC1lZDI1NTE5AAAAIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g"};
    std::string allowed;
    std::string displayed;
    for (std::size_t index = 0; index < keys.size(); ++index) {
        if (index != 0U) {
            allowed += ',';
            displayed += ',';
        }
        allowed += '"';
        allowed += keys[index].fingerprint;
        allowed += '"';
        displayed += R"({"label":")";
        displayed += keys[index].label;
        displayed += R"(","fingerprint":")";
        displayed += keys[index].fingerprint;
        displayed += R"(","public_key":")";
        displayed += keys[index].public_key;
        displayed += '"';
        if (!keys[index].approval.empty()) {
            displayed += R"(,"approval":")";
            displayed += keys[index].approval;
            displayed += '"';
        }
        displayed += '}';
    }
    return R"json({"version":1,"boot_identity":")json" + std::string(64U, '1') +
           R"json(","profile":")json" + std::string(128U, '2') +
           R"json(","policy_generation":1,"limits":{"maximum_route_seconds":600,"maximum_approval_seconds":120,"maximum_pending_jobs_per_uid":16,"maximum_active_routes_per_uid":8},"routes":[{"id":"01000000000000000000000000000000","requester":"requester-host","target":"target-host","seat":"seat-host","requester_broker":")json" +
           std::string(broker) + R"json(","target_broker":")json" + std::string(broker) +
           R"json(","seat_broker":")json" + std::string(broker) + R"json(","selected_key":")json" +
           std::string(keys[0].fingerprint) + R"json(","allowed_keys":[)json" + allowed +
           R"json(],"caller_uids":[1000],"administrator_uids":[1000],"route_seconds":600}],"displayed_keys":[)json" +
           displayed + "]}";
}

[[nodiscard]] auto expect(const std::string_view name, const bool passed) -> bool {
    if (!passed) {
        std::cerr << name << " failed\n";
    }
    return passed;
}

[[nodiscard]] auto factor_at(const std::string_view document, const std::size_t index)
    -> std::optional<omarchy::privilege::ApprovalFactor> {
    omarchy::privilege::Bytes raw;
    raw.reserve(document.size());
    for (const char character : document) {
        raw.push_back(static_cast<std::byte>(static_cast<unsigned char>(character)));
    }
    const auto parsed = omarchy::privilege::parse_root_policy_document(raw);
    if (!parsed.has_value() || index >= parsed->displayed_keys().size()) {
        return std::nullopt;
    }
    return parsed->displayed_keys()[index].approval;
}

} // namespace

auto main(const int argc, char *const *const argv) -> int {
    if (argc != 1 || argv == nullptr || argv[0] == nullptr) {
        return 1;
    }
    const auto valid = policy();
    const auto malformed = valid + " trailing";
    auto touch = std::array{generated_keys[0], generated_keys[1]};
    touch[0].label = "0406-touch";
    touch[0].approval = "touch";
    auto space = std::array{generated_keys[0], generated_keys[1]};
    space[0].label = "0406 touch";
    auto off = std::array{generated_keys[0], generated_keys[1]};
    off[0].label = "0406";
    off[0].approval = "off";
    bool ok = true;
    ok = expect("current", successful(run(valid))) && ok;
    const auto touch_document = policy_for(touch);
    ok = expect("touch", successful(run(touch_document))) && ok;
    ok = expect("touch stores touch",
                factor_at(touch_document, 0) == omarchy::privilege::ApprovalFactor::touch &&
                    factor_at(touch_document, 1) == omarchy::privilege::ApprovalFactor::pin) &&
         ok;
    ok = expect("six", successful(run(policy_for(std::span{generated_keys, 6})))) && ok;
    ok = expect("nine", refused(run(policy_for(generated_keys)))) && ok;
    ok = expect("space", refused(run(policy_for(space)))) && ok;
    ok = expect("off", refused(run(policy_for(off)))) && ok;
    ok = expect("missing", successful(run(valid))) && ok;
    ok = expect("missing stores pin",
                factor_at(valid, 0) == omarchy::privilege::ApprovalFactor::pin &&
                    factor_at(valid, 1) == omarchy::privilege::ApprovalFactor::pin) &&
         ok;
    ok = expect("malformed", refused(run(malformed))) && ok;
    ok = expect("argument", refused(run(valid, true))) && ok;
    return ok ? 0 : 1;
}
