cmake_minimum_required(VERSION 3.16)
project(xcpdissect VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Build type default
if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

# --- Library ---
add_subdirectory(lib)

# --- Examples (SocketCAN — Linux only) ---
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    add_subdirectory(examples/xcpdump)
endif()
