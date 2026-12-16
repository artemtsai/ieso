# @file sensor/host/CMakeLists.txt
# @brief ieso-sensor host process: owns the runtime and wires every actor (run mode) plus --selftest.
add_executable(ieso-sensor main.cpp)
if(APPLE)
  target_link_libraries(ieso-sensor PRIVATE ieso_actors_macos)  # brings ieso_actors, ieso_macos, ieso_core
  target_compile_definitions(ieso-sensor PRIVATE IESO_HAVE_MACOS=1)
else()
  target_link_libraries(ieso-sensor PRIVATE ieso_actors)
endif()
# FR-25: the AI tap's mitmproxy addon, next to the binary (<build>/sensor/tools/ai_tap.py; --ai-tap-script overrides).
configure_file(${CMAKE_SOURCE_DIR}/sensor/tools/ai_tap.py ${CMAKE_BINARY_DIR}/sensor/tools/ai_tap.py COPYONLY)
