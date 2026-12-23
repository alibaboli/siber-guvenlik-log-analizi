cmake_minimum_required(VERSION 3.16)
project(siber_guvenlik_log_analizi C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

add_executable(log_analyzer
    src/main.c
    src/log_types.c
    src/metrics.c
    src/algorithms.c
    src/triage.c
    src/log_io.c
    src/benchmark.c
    src/tests.c
)

target_include_directories(log_analyzer PRIVATE include)

if (MSVC)
    target_compile_options(log_analyzer PRIVATE /W4 /O2)
else()
    target_compile_options(log_analyzer PRIVATE -Wall -Wextra -Wpedantic -O2)
endif()

if (WIN32)
    target_link_libraries(log_analyzer PRIVATE psapi)
else()
    target_link_libraries(log_analyzer PRIVATE m)
endif()
