#include "policy_check.hpp"

auto main(const int argc, char *const *const argv) -> int {
    return omarchy::privilege::policy_check_main(argc, argv);
}
