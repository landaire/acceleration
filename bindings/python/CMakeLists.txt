cmake_minimum_required(VERSION 3.20)
project(xex2_python LANGUAGES CXX)

find_package(Python 3.10 COMPONENTS Interpreter Development.Module REQUIRED)
find_package(nanobind CONFIG REQUIRED)

set(WORKSPACE_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../..")
# Written by prepare.py: the static library from `cargo build -p acceleration_ffi --release`
# and the extension sources from `diplomat-tool nanobind`.
set(FFI_LIB_DIR "${WORKSPACE_ROOT}/target/release")
set(GENERATED_DIR "${WORKSPACE_ROOT}/crates/ffi/bindings/nanobind")

if(NOT EXISTS "${GENERATED_DIR}/xex2_ext.cpp")
    message(FATAL_ERROR "No generated bindings at ${GENERATED_DIR}. Run bindings/python/prepare.py first.")
endif()

# The wheel links the Rust code statically so it needs no other native library.
if(MSVC)
    set(FFI_LIB "${FFI_LIB_DIR}/acceleration_ffi.lib")
else()
    set(FFI_LIB "${FFI_LIB_DIR}/libacceleration_ffi.a")
endif()
if(NOT EXISTS "${FFI_LIB}")
    message(FATAL_ERROR "No FFI library at ${FFI_LIB}. Run bindings/python/prepare.py first.")
endif()

file(GLOB_RECURSE GENERATED_SOURCES CONFIGURE_DEPENDS "${GENERATED_DIR}/*.cpp")
nanobind_add_module(xex2 NB_STATIC ${GENERATED_SOURCES})
target_compile_features(xex2 PRIVATE cxx_std_20)
# The generated module shims nanobind internals, which include robin_map.
target_include_directories(xex2 PRIVATE "${GENERATED_DIR}/include" "${nanobind_DIR}/../ext/robin_map/include")
target_link_libraries(xex2 PRIVATE "${FFI_LIB}")

# Native libraries the Rust standard library needs (`cargo rustc --print native-static-libs`).
if(APPLE)
    target_link_libraries(xex2 PRIVATE "-framework CoreFoundation" "-framework Security" iconv)
elseif(UNIX)
    target_link_libraries(xex2 PRIVATE pthread dl m)
elseif(MSVC)
    target_link_libraries(xex2 PRIVATE bcrypt userenv advapi32 ws2_32 ntdll)
    target_compile_options(xex2 PRIVATE /Zc:__cplusplus)
endif()

install(TARGETS xex2 LIBRARY DESTINATION .)
