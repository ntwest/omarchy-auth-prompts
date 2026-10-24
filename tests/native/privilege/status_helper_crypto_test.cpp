#include "status_helper_crypto.hpp"

#include "status_session.hpp"
#include "types.hpp"

#include <cstddef>
#include <expected>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <linux/sched.h>
#include <sched.h>
#include <string>
#include <string_view>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <system_error>
#include <unistd.h>

namespace privilege = omarchy::privilege;

namespace {

[[nodiscard]] auto check(const bool condition, const std::string_view message) -> bool {
    if (!condition) {
        std::cerr << "FAIL: " << message << '\n';
    }
    return condition;
}

[[nodiscard]] auto bytes(const std::string_view value) -> privilege::Bytes {
    privilege::Bytes result;
    result.reserve(value.size());
    for (const char character : value) {
        result.push_back(static_cast<std::byte>(character));
    }
    return result;
}

[[nodiscard]] auto write_text_file(const std::filesystem::path &path,
                                   const std::string_view contents) -> bool {
    std::ofstream output{path};
    output << contents;
    return output.good();
}

[[nodiscard]] auto write_namespace_mapping(const char *const path, const unsigned long identifier)
    -> bool {
    return write_text_file(path, "0 " + std::to_string(identifier) + " 1\n");
}

[[nodiscard]] auto enter_isolated_root(const std::filesystem::path &root) -> bool {
    const unsigned long uid = ::getuid();
    const unsigned long gid = ::getgid();
    if (::unshare(CLONE_NEWUSER) != 0 || !write_text_file("/proc/self/setgroups", "deny\n") ||
        !write_namespace_mapping("/proc/self/uid_map", uid) ||
        !write_namespace_mapping("/proc/self/gid_map", gid) || ::unshare(CLONE_NEWNS) != 0 ||
        ::mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr) != 0 ||
        ::mount("tmpfs", root.c_str(), "tmpfs", MS_NOSUID | MS_NODEV, "mode=0755") != 0) {
        return false;
    }
    const std::filesystem::path bin = root / "bin";
    const std::filesystem::path dev = root / "dev";
    const std::filesystem::path null_device = dev / "null";
    const std::filesystem::path lib64 = root / "lib64";
    const std::filesystem::path usr = root / "usr";
    const std::filesystem::path usr_lib = usr / "lib";
    const std::filesystem::path helper_directory = usr / "libexec/omarchy-privilege";
    std::error_code error;
    std::filesystem::create_directories(helper_directory, error);
    std::filesystem::create_directory(dev, error);
    const bool setup_failed =
        error || !std::filesystem::create_directory(bin, error) || error ||
        !std::filesystem::create_directory(usr_lib, error) || error ||
        !write_text_file(null_device, "") || ::symlink("usr/lib", lib64.c_str()) != 0 ||
        ::mount("/usr/bin", bin.c_str(), nullptr, MS_BIND, nullptr) != 0 ||
        ::mount("/usr/lib", usr_lib.c_str(), nullptr, MS_BIND, nullptr) != 0 ||
        ::mount("/dev/null", null_device.c_str(), nullptr, MS_BIND, nullptr) != 0 ||
        ::chroot(root.c_str()) != 0 || ::chdir("/") != 0;
    return !setup_failed;
}

[[nodiscard]] auto adapter_refuses_nonroot_caller() -> bool {
    const auto adapter = privilege::StatusHelperCrypto::create(
        {.signing_key = "/var/lib/omarchy-privilege/target-status"});
    const auto result =
        adapter.has_value()
            ? (*adapter)->sign_status(privilege::StatusSignaturePurpose::recovery_status_v1,
                                      bytes("status-record"))
            : privilege::Result<privilege::Bytes>{std::unexpected{privilege::Error::unavailable}};
    return check(adapter.has_value(), "absolute signing-key configuration is accepted") &&
           check(!result.has_value() && result.error() == privilege::Error::denied,
                 "nonroot caller cannot invoke the status helper");
}

[[nodiscard]] auto adapter_uses_status_domain_in_isolated_root() -> bool {
    const std::filesystem::path root =
        std::filesystem::current_path() / ("status-helper-fixture-" + std::to_string(::getpid()));
    std::error_code create_error;
    if (!std::filesystem::create_directory(root, create_error) ||
        !write_text_file(root / ".nobackup", "")) {
        return false;
    }
    const int child = ::fork();
    if (child == 0) {
        if (!enter_isolated_root(root)) {
            _exit(1);
        }
        std::error_code error;
        const bool directories =
            std::filesystem::create_directories("/var/lib/omarchy-privilege", error) && !error;
        constexpr std::string_view signer =
            "#!/bin/sh\n"
            "[ \"$1\" = --purpose ] && [ \"$2\" = status ] && [ \"$3\" = --key ] || exit 64\n"
            "[ \"$4\" = /var/lib/omarchy-privilege/target-status ] || exit 64\n"
            "printf fixture-status-signature:; /bin/cat\n";
        constexpr std::string_view verifier =
            "#!/bin/python3\n"
            "import sys\n"
            "request = sys.stdin.buffer.read()\n"
            "if not request.startswith(b'PVRQ\\x01\\x05'):\n"
            "    sys.exit(64)\n"
            "offset = 6\n"
            "def field():\n"
            "    global offset\n"
            "    if offset + 4 > len(request):\n"
            "        sys.exit(64)\n"
            "    size = int.from_bytes(request[offset:offset + 4], 'big')\n"
            "    offset += 4\n"
            "    if offset + size > len(request):\n"
            "        sys.exit(64)\n"
            "    value = request[offset:offset + size]\n"
            "    offset += size\n"
            "    return value\n"
            "key = field()\n"
            "record = field()\n"
            "signature = field()\n"
            "if offset != len(request) or key != b'fixture-broker-key' or "
            "signature != b'fixture-status-signature:' + record:\n"
            "    sys.exit(64)\n"
            "sys.stdout.buffer.write(b'PVFY\\x01\\x05' + len(key).to_bytes(4, 'big') + key + "
            "len(record).to_bytes(4, 'big') + record)\n";
        const bool files =
            directories && write_text_file("/var/lib/omarchy-privilege/target-status", "fixture") &&
            ::chmod("/var/lib/omarchy-privilege/target-status", 0600) == 0 &&
            write_text_file("/usr/libexec/omarchy-privilege/privilege-broker-sign", signer) &&
            ::chmod("/usr/libexec/omarchy-privilege/privilege-broker-sign", 0755) == 0 &&
            write_text_file("/usr/libexec/omarchy-privilege/privilege-verify", verifier) &&
            ::chmod("/usr/libexec/omarchy-privilege/privilege-verify", 0755) == 0;
        const auto adapter = privilege::StatusHelperCrypto::create(
            {.signing_key = "/var/lib/omarchy-privilege/target-status"});
        const auto record = bytes("canonical-status-record");
        const auto signature =
            adapter.has_value() ? (*adapter)->sign_status(
                                      privilege::StatusSignaturePurpose::recovery_status_v1, record)
                                : privilege::Result<privilege::Bytes>{
                                      std::unexpected{privilege::Error::unavailable}};
        const privilege::MachineIdentity identity{.pinned_key = bytes("fixture-broker-key")};
        const auto verified =
            signature.has_value()
                ? (*adapter)->verify_status(privilege::StatusSignaturePurpose::recovery_status_v1,
                                            identity, record, *signature)
                : privilege::Result<void>{std::unexpected{privilege::Error::unavailable}};
        auto changed = signature.value_or(privilege::Bytes{});
        if (!changed.empty()) {
            changed.back() ^= std::byte{1};
        }
        const auto modified =
            !changed.empty()
                ? (*adapter)->verify_status(privilege::StatusSignaturePurpose::recovery_status_v1,
                                            identity, record, changed)
                : privilege::Result<void>{std::unexpected{privilege::Error::unavailable}};
        _exit(files && adapter.has_value() && signature.has_value() && verified.has_value() &&
                      !modified.has_value() && modified.error() == privilege::Error::denied
                  ? 0
                  : 1);
    }
    int status{};
    const bool waited = child > 0 && ::waitpid(child, &status, 0) == child;
    std::error_code remove_error;
    std::filesystem::remove_all(root, remove_error);
    return waited && status == 0 && !remove_error;
}

} // namespace

auto main() -> int {
    return adapter_refuses_nonroot_caller() && adapter_uses_status_domain_in_isolated_root() ? 0
                                                                                             : 1;
}
