add_executable(xcpdump xcpdump.cpp)

target_link_libraries(xcpdump PRIVATE xcpdissect)

target_compile_options(xcpdump PRIVATE -Wall -Wextra -Wno-unused-parameter)

install(TARGETS xcpdump RUNTIME DESTINATION bin)
