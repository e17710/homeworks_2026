# CMake generated Testfile for 
# Source directory: /home/e/桌面/main/Tasks/Task3
# Build directory: /home/e/桌面/main/Tasks/Task3/build-asan
# 
# This file includes the relevant testing commands required for 
# testing this directory and lists subdirectories to be tested as well.
add_test(symcrypto_all "/home/e/桌面/main/Tasks/Task3/build-asan/test_symcrypto")
set_tests_properties(symcrypto_all PROPERTIES  ENVIRONMENT "ASAN_OPTIONS=detect_leaks=0" _BACKTRACE_TRIPLES "/home/e/桌面/main/Tasks/Task3/CMakeLists.txt;40;add_test;/home/e/桌面/main/Tasks/Task3/CMakeLists.txt;0;")
