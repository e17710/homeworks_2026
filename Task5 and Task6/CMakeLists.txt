cmake_minimum_required(VERSION 3.22)

project(fhe_packed_convolution LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/third_party/SEAL/CMakeLists.txt")
    # Keep the vendored SEAL build small and completely offline.
    set(SEAL_BUILD_DEPS OFF CACHE BOOL "" FORCE)
    set(SEAL_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
    set(SEAL_BUILD_TESTS OFF CACHE BOOL "" FORCE)
    set(SEAL_BUILD_BENCH OFF CACHE BOOL "" FORCE)
    set(SEAL_BUILD_SEAL_C OFF CACHE BOOL "" FORCE)
    set(SEAL_USE_INTEL_HEXL OFF CACHE BOOL "" FORCE)
    set(SEAL_USE_MSGSL OFF CACHE BOOL "" FORCE)
    set(SEAL_USE_ZLIB OFF CACHE BOOL "" FORCE)
    set(SEAL_USE_ZSTD OFF CACHE BOOL "" FORCE)
    add_subdirectory(third_party/SEAL EXCLUDE_FROM_ALL)
else()
    find_package(SEAL 4.3 QUIET)
    if(NOT SEAL_FOUND)
        message(FATAL_ERROR
            "Microsoft SEAL 4.3 was not found.\n"
            "Clone it with:\n"
            "  git clone --depth 1 --branch v4.3.2 "
            "https://github.com/microsoft/SEAL.git third_party/SEAL")
    endif()
endif()

add_executable(fhe_conv src/main.cpp)
target_link_libraries(fhe_conv PRIVATE SEAL::seal)

if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(fhe_conv PRIVATE -Wall -Wextra -Wpedantic)
endif()

enable_testing()
add_test(NAME packed_fhe_convolution COMMAND fhe_conv)
