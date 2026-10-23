cmake_minimum_required(VERSION 3.25)

project(omarchy_privilege_native LANGUAGES CXX)

include(CTest)

add_library(omarchy_privilege_types INTERFACE)
add_library(omarchy::privilege_types ALIAS omarchy_privilege_types)
target_include_directories(omarchy_privilege_types INTERFACE "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_types INTERFACE cxx_std_23)
set_target_properties(omarchy_privilege_types PROPERTIES CXX_EXTENSIONS OFF)

add_library(omarchy_privilege_policy
    "${CMAKE_CURRENT_SOURCE_DIR}/authority_instance.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/policy_image.cpp"
)
add_library(omarchy::privilege_policy ALIAS omarchy_privilege_policy)
target_link_libraries(omarchy_privilege_policy PUBLIC omarchy::privilege_types)
target_include_directories(omarchy_privilege_policy PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_policy PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_policy PROPERTIES CXX_EXTENSIONS OFF)

add_library(omarchy_privilege_protocol "${CMAKE_CURRENT_SOURCE_DIR}/protocol.cpp")
add_library(omarchy::privilege_protocol ALIAS omarchy_privilege_protocol)
target_link_libraries(omarchy_privilege_protocol PUBLIC omarchy::privilege_types)
target_include_directories(omarchy_privilege_protocol PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_protocol PUBLIC cxx_std_23)
set_target_properties(omarchy_privilege_protocol PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_types_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/types_test.cpp"
)
target_link_libraries(privilege_types_test PRIVATE omarchy::privilege_types)
set_target_properties(privilege_types_test PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_policy_image_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/policy_image_test.cpp"
)
target_link_libraries(privilege_policy_image_test PRIVATE omarchy::privilege_policy)
set_target_properties(privilege_policy_image_test PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_policy_suite
    "${CMAKE_CURRENT_SOURCE_DIR}/../lab/policy_suite.cpp"
)
target_link_libraries(privilege_policy_suite PRIVATE omarchy::privilege_policy)
set_target_properties(privilege_policy_suite PROPERTIES CXX_EXTENSIONS OFF)

find_package(PkgConfig REQUIRED)
pkg_check_modules(SYSTEMD REQUIRED IMPORTED_TARGET libsystemd)
add_executable(privilege_pending_auth_agent "${CMAKE_CURRENT_SOURCE_DIR}/../lab/pending_auth_agent.cpp")
target_link_libraries(privilege_pending_auth_agent PRIVATE omarchy::privilege_types PkgConfig::SYSTEMD)
set_target_properties(privilege_pending_auth_agent PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_protocol_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/protocol_test.cpp"
)
target_link_libraries(privilege_protocol_test PRIVATE omarchy::privilege_protocol)
set_target_properties(privilege_protocol_test PROPERTIES CXX_EXTENSIONS OFF)

if(CMAKE_CXX_COMPILER_ID MATCHES "Clang|GNU")
    foreach(target omarchy_privilege_policy omarchy_privilege_protocol privilege_types_test
                   privilege_policy_image_test privilege_policy_suite privilege_protocol_test privilege_pending_auth_agent)
        target_compile_options(${target} PRIVATE
            -Wall
            -Wextra
            -Wpedantic
            -Wconversion
            -Wsign-conversion
            -Wshadow
            -Wold-style-cast
            -Wnon-virtual-dtor
            -Woverloaded-virtual
            -Wnull-dereference
            -Wdouble-promotion
            -Wformat=2
            -Wcast-align
        )
    endforeach()
endif()

if(CMAKE_CXX_COMPILER_ID STREQUAL "Clang")
    foreach(target omarchy_privilege_policy omarchy_privilege_protocol privilege_types_test
                   privilege_policy_image_test privilege_policy_suite privilege_protocol_test privilege_pending_auth_agent)
        target_compile_options(${target} PRIVATE -Wimplicit-fallthrough)
    endforeach()
endif()

if(BUILD_TESTING)
    add_test(NAME privilege_types_test COMMAND privilege_types_test)
    add_test(NAME privilege_policy_image_test COMMAND privilege_policy_image_test)
    add_test(NAME privilege_protocol_test COMMAND privilege_protocol_test)
endif()
