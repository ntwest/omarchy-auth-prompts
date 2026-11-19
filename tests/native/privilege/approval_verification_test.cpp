#include "approval_verification.hpp"

#include <filesystem>
#include <fstream>
#include <iostream>
#include <string_view>
#include <system_error>

namespace {

auto fail(const std::string_view name) -> int {
    std::cerr << name << " failed\n";
    return 1;
}

auto write_text(const std::filesystem::path &path, const std::string_view text) -> bool {
    std::ofstream output{path, std::ios::binary};
    output.write(text.data(), static_cast<std::streamsize>(text.size()));
    return static_cast<bool>(output);
}

auto read_mode(const std::filesystem::path &path) -> omarchy::privilege::ApprovalVerification {
    return omarchy::privilege::approval_verification_from_shell_toml(path);
}

} // namespace

auto main() -> int {
    namespace fs = std::filesystem;
    const fs::path root{"/tmp/approval-verification-native"};
    std::error_code error;
    fs::remove_all(root, error);
    if (!fs::create_directories(root, error)) {
        return fail("directory");
    }
    std::ofstream marker{root / ".nobackup", std::ios::binary};
    if (!marker) {
        return fail("marker");
    }
    marker.close();
    const fs::path shell = root / "shell.toml";
    using omarchy::privilege::ApprovalVerification;
    if (!write_text(shell, "[privilege]\napproval = \"touch\"\n") ||
        read_mode(shell) != ApprovalVerification::touch) {
        return fail("touch");
    }
    if (!write_text(shell, "[privilege]\napproval = \"pin\"\n") ||
        read_mode(shell) != ApprovalVerification::pin) {
        return fail("pin");
    }
    if (!write_text(shell, "[privilege]\napproval = \"off\"\n") ||
        read_mode(shell) != ApprovalVerification::pin) {
        return fail("off");
    }
    if (!write_text(shell, "[privilege]\n") || read_mode(shell) != ApprovalVerification::pin) {
        return fail("missing key");
    }
    if (!write_text(shell, "[\n") || read_mode(shell) != ApprovalVerification::pin) {
        return fail("malformed");
    }
    if (read_mode(root / "missing.toml") != ApprovalVerification::pin) {
        return fail("missing file");
    }
    struct Sample {
        std::string_view name;
        std::string_view text;
        ApprovalVerification expected;
    };
    const Sample samples[] = {
        {"single quotes", "[privilege]\napproval = 'touch'\n", ApprovalVerification::touch},
        {"comment", "[privilege]\napproval = \"touch\" # note\n", ApprovalVerification::touch},
        {"other table", "[other]\napproval = \"touch\"\n", ApprovalVerification::pin},
        {
            "later table",
            "[privilege]\napproval = \"touch\"\n[other]\napproval = \"pin\"\n",
            ApprovalVerification::touch,
        },
        {
            "duplicate",
            "[privilege]\napproval = \"touch\"\napproval = \"pin\"\n",
            ApprovalVerification::pin,
        },
        {"unquoted", "[privilege]\napproval = touch\n", ApprovalVerification::pin},
        {"spaced table", "[ privilege ]\napproval = \"touch\"\n", ApprovalVerification::touch},
        {"dotted table", "[privilege.extra]\napproval = \"touch\"\n", ApprovalVerification::pin},
        {"integer", "[privilege]\napproval = 1\n", ApprovalVerification::pin},
        {"bool", "[privilege]\napproval = true\n", ApprovalVerification::pin},
        {
            "bare other",
            "[polkit]\nlabel-style = reverse\n[privilege]\napproval = \"touch\"\n",
            ApprovalVerification::pin,
        },
        {
            "quoted other",
            "[polkit]\nlabel-style = \"reverse\"\n[font]\nbase-size = 12\n[privilege]\napproval = "
            "\"touch\"\n",
            ApprovalVerification::touch,
        },
        {"trailing space", "[privilege]\napproval = \"touch \"\n", ApprovalVerification::pin},
        {"capital", "[privilege]\napproval = \"Touch\"\n", ApprovalVerification::pin},
        {"array table", "[[privilege]]\napproval = \"touch\"\n", ApprovalVerification::pin},
        {
            "reopened table",
            "[privilege]\napproval = \"touch\"\n[privilege]\napproval = \"touch\"\n",
            ApprovalVerification::pin,
        },
        {
            "dotted key then header",
            "privilege.extra = \"x\"\n[privilege]\napproval = \"touch\"\n",
            ApprovalVerification::pin,
        },
        {
            "array then header",
            "[[privilege]]\nname = \"a\"\n[privilege]\napproval = \"touch\"\n",
            ApprovalVerification::pin,
        },
        {
            "header then array",
            "[privilege]\napproval = \"touch\"\n[[privilege]]\nname = \"a\"\n",
            ApprovalVerification::pin,
        },
        {
            "other table twice",
            "[font]\nbase-size = 12\n[font]\nbase-size = 13\n[privilege]\napproval = \"touch\"\n",
            ApprovalVerification::pin,
        },
        {
            "child header then parent",
            "[privilege.extra]\nname = \"x\"\n[privilege]\napproval = \"touch\"\n",
            ApprovalVerification::touch,
        },
        {
            "parent then child header",
            "[privilege]\napproval = \"touch\"\n[privilege.extra]\nname = \"x\"\n",
            ApprovalVerification::touch,
        },
        {
            "repeated array table",
            "[[products]]\nname = \"a\"\n[[products]]\nname = \"b\"\n[privilege]\napproval = "
            "\"touch\"\n",
            ApprovalVerification::touch,
        },
        {"dotted approval", "privilege.approval = \"touch\"\n", ApprovalVerification::touch},
        {
            "two-level dotted key then header",
            "privilege.extra.child = \"x\"\n[privilege]\napproval = \"touch\"\n",
            ApprovalVerification::pin,
        },
        {
            "dotted key defines the child table",
            "[privilege]\nextra.child = \"x\"\napproval = \"touch\"\n[privilege.extra]\nname = "
            "\"y\"\n",
            ApprovalVerification::pin,
        },
        {
            "dotted key inside privilege",
            "[privilege]\nextra.child = \"x\"\napproval = \"touch\"\n",
            ApprovalVerification::touch,
        },
        {
            "quoted dotted key",
            "\"privilege.approval\" = \"touch\"\n",
            ApprovalVerification::pin,
        },
        {
            "single quoted dotted key",
            "'privilege.approval' = 'touch'\n",
            ApprovalVerification::pin,
        },
        {
            "quoted key does not define a table",
            "\"privilege.extra\" = \"x\"\n[privilege]\napproval = \"touch\"\n",
            ApprovalVerification::touch,
        },
        {
            "quoted privilege header",
            "[\"privilege\"]\napproval = \"touch\"\n",
            ApprovalVerification::touch,
        },
    };
    for (const Sample &sample : samples) {
        if (!write_text(shell, sample.text) || read_mode(shell) != sample.expected) {
            return fail(sample.name);
        }
    }
    fs::remove_all(root, error);
    return 0;
}
