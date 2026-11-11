#include "scope.hpp"

int main() {
    const auto instance = omarchy::privilege::current_interactive_broker_instance();
    return instance.has_value() ? 1 : 0;
}
