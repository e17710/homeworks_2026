cmake_minimum_required(VERSION 3.16)
project(symcrypto C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

option(SYMCRYPTO_BUILD_TESTS "Build correctness tests" ON)
option(SYMCRYPTO_BUILD_BENCH "Build benchmark" ON)
option(SYMCRYPTO_SANITIZE "Enable address/undefined sanitizers" OFF)

add_library(symcrypto STATIC
    src/common.c
    src/aes.c
    src/sm4.c
    src/gift128.c
    src/twine.c
    src/modes.c
)
target_include_directories(symcrypto PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_compile_options(symcrypto PRIVATE -Wall -Wextra -Wpedantic -Wshadow -Wconversion)

if(SYMCRYPTO_SANITIZE)
    target_compile_options(symcrypto PUBLIC -fsanitize=address,undefined -fno-omit-frame-pointer)
    target_link_options(symcrypto PUBLIC -fsanitize=address,undefined)
endif()

add_executable(crypto_cli apps/crypto_cli.c)
target_link_libraries(crypto_cli PRIVATE symcrypto)

if(SYMCRYPTO_BUILD_BENCH)
    add_executable(crypto_bench apps/crypto_bench.c)
    target_link_libraries(crypto_bench PRIVATE symcrypto)
endif()

if(SYMCRYPTO_BUILD_TESTS)
    enable_testing()
    add_executable(test_symcrypto tests/test_symcrypto.c)
    target_link_libraries(test_symcrypto PRIVATE symcrypto)
    add_test(NAME symcrypto_all COMMAND test_symcrypto)
    if(SYMCRYPTO_SANITIZE)
        set_tests_properties(symcrypto_all PROPERTIES ENVIRONMENT "ASAN_OPTIONS=detect_leaks=0")
    endif()
endif()
