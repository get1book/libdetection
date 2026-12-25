set (UNIT_SOURCES
  detect_unit.c
)

set (UNIT_TARGET "unit")

add_executable(${UNIT_TARGET} ${UNIT_SOURCES})
target_include_directories(${UNIT_TARGET} PRIVATE ${CUNIT_INCLUDE_DIR})
target_link_libraries(${UNIT_TARGET} ${TARGET} ${CUNIT_LIBRARY} ${CMAKE_THREAD_LIBS_INIT})
add_test(NAME ${UNIT_TARGET} COMMAND ${UNIT_TARGET})
