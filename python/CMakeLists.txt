cmake_minimum_required(VERSION 3.16)
project(xcp_dissect LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# pybind11 can be found as a CMake package (installed) or via pip
find_package(pybind11 CONFIG REQUIRED)

# Path to libxcpdissect sources (relative to this CMakeLists.txt)
set(LIB_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../lib")

pybind11_add_module(_xcp_dissect MODULE
    src/xcp_dissect_bind.cpp
    "${LIB_DIR}/xcpdissect.cpp"
)

target_include_directories(_xcp_dissect PRIVATE "${LIB_DIR}")

if(MSVC)
    target_compile_options(_xcp_dissect PRIVATE /W3 /wd4100)
else()
    target_compile_options(_xcp_dissect PRIVATE -Wall -Wextra -Wno-unused-parameter)
endif()

# scikit-build-core uses CMAKE_INSTALL_PREFIX automatically.
# Install the extension into the xcp_dissect Python package directory.
install(TARGETS _xcp_dissect DESTINATION xcp_dissect)
