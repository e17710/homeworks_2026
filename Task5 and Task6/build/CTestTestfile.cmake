# CMake generated Testfile for 
# Source directory: /home/e/桌面/main/Tasks/Task5 and Task6
# Build directory: /home/e/桌面/main/Tasks/Task5 and Task6/build
# 
# This file includes the relevant testing commands required for 
# testing this directory and lists subdirectories to be tested as well.
add_test([=[packed_fhe_convolution]=] "/home/e/桌面/main/Tasks/Task5 and Task6/build/fhe_conv")
set_tests_properties([=[packed_fhe_convolution]=] PROPERTIES  _BACKTRACE_TRIPLES "/home/e/桌面/main/Tasks/Task5 and Task6/CMakeLists.txt;40;add_test;/home/e/桌面/main/Tasks/Task5 and Task6/CMakeLists.txt;0;")
subdirs("third_party/SEAL")
