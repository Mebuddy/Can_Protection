cmake_minimum_required(VERSION 3.10)
project(isotp_ecu_lab C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

add_compile_options(-Wall -Wextra -O2)

add_executable(ecu_node ecu_node.c)
add_executable(diag_scanner diag_scanner.c)
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/attacker.c")
    add_executable(attacker attacker.c)
endif()
