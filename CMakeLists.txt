cmake_minimum_required(VERSION 3.16)
project(atsc3_player VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED YES)
set(CMAKE_CXX_EXTENSIONS NO)
set(LIBATSC3_SOURCE "${CMAKE_SOURCE_DIR}/third_party/libatsc3-pinned/src" CACHE PATH
    "Directory containing the pinned libatsc3 headers and compiled libatsc3.o")

if(NOT EXISTS "${LIBATSC3_SOURCE}/libatsc3.o")
    message(FATAL_ERROR "Build libatsc3.o first with make -C <libatsc3>/src libatsc3.o, then set LIBATSC3_SOURCE")
endif()
find_package(PkgConfig REQUIRED)
pkg_check_modules(PCAP REQUIRED IMPORTED_TARGET libpcap)
pkg_check_modules(PCRE REQUIRED IMPORTED_TARGET libpcre2-8)
find_package(LibXml2 REQUIRED)
find_package(OpenSSL REQUIRED)
find_package(ZLIB REQUIRED)
find_package(Threads REQUIRED)

add_executable(atsc3-cli
    src/main.cpp src/capture.cpp src/alp.cpp src/stltp.cpp src/bmff.cpp src/route.cpp src/mmt.cpp
    src/mmt_transport.cpp)
target_include_directories(atsc3-cli PRIVATE "${LIBATSC3_SOURCE}")
target_compile_options(atsc3-cli PRIVATE -Wall -Wextra)
target_link_libraries(atsc3-cli PRIVATE "${LIBATSC3_SOURCE}/libatsc3.o"
    PkgConfig::PCAP PkgConfig::PCRE LibXml2::LibXml2 OpenSSL::SSL OpenSSL::Crypto
    ZLIB::ZLIB Threads::Threads m)
install(TARGETS atsc3-cli RUNTIME DESTINATION bin)
