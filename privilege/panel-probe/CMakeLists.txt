cmake_minimum_required(VERSION 3.28)
project(omarchy_privilege_panel_probe LANGUAGES CXX)

find_package(Qt6 REQUIRED COMPONENTS Core Gui Qml Quick)
qt_standard_project_setup()
qt_add_executable(omarchy_privilege_panel_probe panel_probe.cpp)
qt_add_resources(omarchy_privilege_panel_probe "embedded-panel"
    PREFIX "/panel"
    FILES ApprovalCard.qml PanelModel.js)
target_compile_features(omarchy_privilege_panel_probe PRIVATE cxx_std_23)
target_compile_options(omarchy_privilege_panel_probe PRIVATE
    -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion)
target_link_libraries(omarchy_privilege_panel_probe PRIVATE
    Qt6::Core Qt6::Gui Qt6::Qml Qt6::Quick)

enable_testing()
add_test(NAME immutable_panel_probe
    COMMAND "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/panel-probe/check.sh"
            "$<TARGET_FILE:omarchy_privilege_panel_probe>")
