#include "lifecycle_lock.hpp"

#include <filesystem>
#include <fstream>
#include <random>
#include <string>
#include <sys/stat.h>
#include <system_error>
#include <unistd.h>

namespace privilege = omarchy::privilege;

namespace {

[[nodiscard]] auto validates_safe_ancestors_and_private_leaf() -> bool {
    std::random_device random;
    const std::filesystem::path root{"/tmp/omarchy-lifecycle-lock-" + std::to_string(random()) +
                                     "-" + std::to_string(random())};
    std::error_code root_creation_error;
    if (!std::filesystem::create_directory(root, root_creation_error) || root_creation_error) {
        return false;
    }
    const std::filesystem::path safe_ancestor = root / "safe";
    const std::filesystem::path private_leaf = safe_ancestor / "leaf";
    const std::filesystem::path writable_ancestor = root / "writable";
    const std::filesystem::path writable_leaf = writable_ancestor / "leaf";
    const std::filesystem::path symlink_ancestor = root / "symlink";
    const std::filesystem::path public_leaf = root / "public";
    const bool created = std::filesystem::create_directory(safe_ancestor) &&
                         std::filesystem::create_directory(private_leaf) &&
                         std::filesystem::create_directory(writable_ancestor) &&
                         std::filesystem::create_directory(writable_leaf) &&
                         std::filesystem::create_directory(public_leaf);
    std::ofstream marker{root / ".nobackup"};
    marker.close();
    const bool configured =
        marker.good() && ::chmod(root.c_str(), 0755U) == 0 &&
        ::chmod(safe_ancestor.c_str(), 0755U) == 0 && ::chmod(private_leaf.c_str(), 0700U) == 0 &&
        ::chmod(writable_ancestor.c_str(), 0775U) == 0 &&
        ::chmod(writable_leaf.c_str(), 0700U) == 0 && ::chmod(public_leaf.c_str(), 0755U) == 0 &&
        ::symlink(safe_ancestor.c_str(), symlink_ancestor.c_str()) == 0;
    const bool safe_ancestors_accepted =
        privilege::LifecycleLockTestAccess::directory_is_safe_for_test(root, "safe/leaf");
    const bool writable_ancestor_refused =
        !privilege::LifecycleLockTestAccess::directory_is_safe_for_test(root, "writable/leaf");
    const bool symlink_ancestor_refused =
        !privilege::LifecycleLockTestAccess::directory_is_safe_for_test(root, "symlink/leaf");
    const bool unowned_ancestor_refused =
        !privilege::LifecycleLockTestAccess::directory_is_safe_for_test("/", root.relative_path());
    const bool public_leaf_refused =
        !privilege::LifecycleLockTestAccess::directory_is_safe_for_test(root, "public");
    std::error_code cleanup_error;
    const bool removed = std::filesystem::remove_all(root, cleanup_error) > 0U && !cleanup_error;
    return created && configured && safe_ancestors_accepted && writable_ancestor_refused &&
           symlink_ancestor_refused && unowned_ancestor_refused && public_leaf_refused && removed;
}

} // namespace

auto main() -> int { return validates_safe_ancestors_and_private_leaf() ? 0 : 1; }
