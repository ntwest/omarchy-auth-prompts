#pragma once

#include "types.hpp"

#include <cstdint>
#include <string>
#include <string_view>
#include <sys/types.h>

namespace omarchy::privilege {

namespace test {
struct PinnedStaleSocketTestAccess;
}

// Retains an O_PATH endpoint and its root-owned parent until a stopped service can prove that
// the named socket is the original stale endpoint. The caller must prove process retirement first.
class PinnedStaleSocket final {
  public:
    PinnedStaleSocket(const PinnedStaleSocket &) = delete;
    auto operator=(const PinnedStaleSocket &) -> PinnedStaleSocket & = delete;
    PinnedStaleSocket(PinnedStaleSocket &&) noexcept;
    auto operator=(PinnedStaleSocket &&) noexcept -> PinnedStaleSocket &;
    ~PinnedStaleSocket();

    [[nodiscard]] static auto pin(std::string_view path) -> Result<PinnedStaleSocket>;
    [[nodiscard]] auto matches_named_endpoint() const -> bool;
    // Accepts an absent pathname only when the retained endpoint still proves it was the pinned
    // original. A live, changed, or replacement endpoint is always refused.
    [[nodiscard]] auto remove_if_stale() const -> Result<void>;

  private:
    friend struct test::PinnedStaleSocketTestAccess;

    PinnedStaleSocket(int directory, int endpoint, std::string name, std::string path,
                      std::uint64_t device, std::uint64_t inode, uid_t owner) noexcept;

    [[nodiscard]] static auto pin_for_owner(std::string_view path, uid_t owner)
        -> Result<PinnedStaleSocket>;

    int directory_;
    int endpoint_;
    std::string name_;
    std::string path_;
    std::uint64_t device_;
    std::uint64_t inode_;
    uid_t owner_;
};

#ifdef OMARCHY_PRIVILEGE_STALE_SOCKET_RETIREMENT_TEST_HARNESS
namespace test {

// Test-only owner injection keeps real callers pinned to root-owned endpoints.
struct PinnedStaleSocketTestAccess final {
    [[nodiscard]] static auto pin(std::string_view path, uid_t owner) -> Result<PinnedStaleSocket>;
};

} // namespace test
#endif

} // namespace omarchy::privilege
