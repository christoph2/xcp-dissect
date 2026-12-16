add_library(xcpdissect STATIC xcpdissect.cpp)
add_library(xcpdissect_shared SHARED xcpdissect.cpp)

set_target_properties(xcpdissect_shared PROPERTIES OUTPUT_NAME xcpdissect)

foreach(tgt xcpdissect xcpdissect_shared)
    target_include_directories(${tgt} PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})    

	if (MSVC)
		target_compile_options(${tgt} PRIVATE /Wall)
	else()
		target_compile_options(${tgt} PRIVATE -Wall -Wextra -Wno-unused-parameter)
	endif()

endforeach()

install(TARGETS xcpdissect xcpdissect_shared
    ARCHIVE DESTINATION lib
    LIBRARY DESTINATION lib)
install(FILES xcpdissect.hpp DESTINATION include/xcpdissect)
