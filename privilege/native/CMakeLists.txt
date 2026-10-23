cmake_minimum_required(VERSION 3.25)

project(omarchy_privilege_native LANGUAGES CXX)

include(CTest)

add_library(omarchy_privilege_types INTERFACE)
add_library(omarchy::privilege_types ALIAS omarchy_privilege_types)
target_include_directories(omarchy_privilege_types INTERFACE "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(omarchy_privilege_types INTERFACE cxx_std_23)
set_target_properties(omarchy_privilege_types PROPERTIES CXX_EXTENSIONS OFF)

add_executable(privilege_types_test
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/native/privilege/types_test.cpp"
)

target_link_libraries(privilege_types_test PRIVATE omarchy::privilege_types)
set_target_properties(privilege_types_test PROPERTIES CXX_EXTENSIONS OFF)

if(CMAKE_CXX_COMPILER_ID MATCHES "Clang|GNU")
    target_compile_options(privilege_types_test PRIVATE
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
endif()

if(CMAKE_CXX_COMPILER_ID STREQUAL "Clang")
    target_compile_options(privilege_types_test PRIVATE -Wimplicit-fallthrough)
endif()

if(BUILD_TESTING)
    add_test(NAME privilege_types_test COMMAND privilege_types_test)
endif()
