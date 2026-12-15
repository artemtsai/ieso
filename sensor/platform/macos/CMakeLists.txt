# @file sensor/platform/macos/CMakeLists.txt
# @brief macOS OS helpers (libproc, subprocess, CoreFoundation RAII, diagnostics platform).
add_library(ieso_macos STATIC
  src/ecdsa_probe_verifier.cpp
  src/macos_diagnostics_platform.cpp
  src/macos_identity_source.cpp
  src/proc_fds.cpp
  src/proc_info.cpp
  src/reverse_dns.cpp
  src/gpu_power.cpp
  src/proc_inspect.cpp
  src/ai_sources.cpp
  src/subprocess.cpp)
target_include_directories(ieso_macos PUBLIC include)
find_package(CURL REQUIRED)
target_link_libraries(ieso_macos PUBLIC ieso_core CURL::libcurl
  "-framework CoreFoundation" "-framework CoreServices" "-framework ApplicationServices"
  "-framework CFNetwork" "-framework Security" "-framework IOKit")
