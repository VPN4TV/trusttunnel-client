# VPN4TV: the TrustTunnel client as a bridge inside the app's packet-tunnel
# extension (iOS, tvOS, macOS). A dynamic framework with one exported class,
# VTTrustTunnelClient: the app's process already holds another BoringSSL (cronet
# inside libbox), and only a separate image with a closed export list keeps the
# two apart. Built per slice by build_xcframework.sh.
cmake_minimum_required(VERSION 3.24)

set(ROOT_DIR ../../..)
if(NOT CMAKE_INSTALL_PREFIX MATCHES "conan2")
    set(CMAKE_PROJECT_TOP_LEVEL_INCLUDES "${ROOT_DIR}/cmake/conan_bootstrap.cmake")
endif()

set(TARGET_OS "ios" CACHE STRING "Target OS: ios, iphonesimulator, tvos, appletvsimulator, macos")
string(TOLOWER "${TARGET_OS}" TARGET_OS)

# The deployment targets of the VPN4TV app.
if (TARGET_OS MATCHES "^(ios|iphonesimulator)$")
    set(CMAKE_OSX_DEPLOYMENT_TARGET "15.0" CACHE STRING "Minimum iOS version")
elseif (TARGET_OS MATCHES "^(tvos|appletvsimulator)$")
    set(CMAKE_OSX_DEPLOYMENT_TARGET "17.0" CACHE STRING "Minimum tvOS version")
elseif (TARGET_OS STREQUAL "macos")
    set(CMAKE_OSX_DEPLOYMENT_TARGET "13.0" CACHE STRING "Minimum macOS version")
else ()
    message(FATAL_ERROR "unknown os: ${TARGET_OS}")
endif ()

project(VPN4TVTrustTunnel CXX OBJCXX)

add_compile_options(-Werror=unguarded-availability)
link_libraries(-Wl,-application_extension)

set(CMAKE_C_STANDARD 11)
set(CMAKE_CXX_STANDARD 20)

add_compile_options(-fno-strict-aliasing -fno-exceptions -fobjc-abi-version=2 -fno-omit-frame-pointer)
# What Android's in-process bridge has (see VTTrustTunnelClient.mm), for every
# target of the library built below.
add_compile_definitions(VPN4TV_IN_PROCESS_BRIDGE)

add_subdirectory(${ROOT_DIR} ${CMAKE_BINARY_DIR}/trusttunnel)

add_library(${PROJECT_NAME} SHARED
    VTTrustTunnelClient.h
    VTTrustTunnelClient.mm
    module.modulemap
)

set_target_properties(${PROJECT_NAME} PROPERTIES
    FRAMEWORK TRUE
    FRAMEWORK_VERSION A
    VERSION ${TT_CLIENT_VERSION_CORE}
    PUBLIC_HEADER "VTTrustTunnelClient.h"
    MACOSX_FRAMEWORK_IDENTIFIER com.vpn4tv.TrustTunnel
    MACOSX_FRAMEWORK_BUNDLE_VERSION ${TT_CLIENT_VERSION_CORE}
    MACOSX_FRAMEWORK_SHORT_VERSION_STRING ${TT_CLIENT_VERSION_CORE}
    INSTALL_NAME_DIR "@rpath"
    BUILD_WITH_INSTALL_RPATH 1
    COMPILE_FLAGS "-fobjc-arc"
)

# Only the wrapper class leaves the image: BoringSSL, libevent and the rest stay
# private, so they never bind to the copies in libbox.
target_link_options(${PROJECT_NAME} PRIVATE
    "-Wl,-exported_symbols_list,${CMAKE_CURRENT_SOURCE_DIR}/exported_symbols.txt"
    "-Wl,-dead_strip")

target_link_libraries(${PROJECT_NAME} vpnlibs_trusttunnel trusttunnel_deeplink_ffi)
target_link_libraries(${PROJECT_NAME} "-framework Foundation" "-framework Security" "-framework Network")

set_property(SOURCE module.modulemap PROPERTY MACOSX_PACKAGE_LOCATION "Modules")
if (TARGET_OS STREQUAL "macos")
    add_custom_command(TARGET ${PROJECT_NAME} POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E create_symlink "Versions/Current/Modules" "$<TARGET_BUNDLE_DIR:${PROJECT_NAME}>/Modules")
endif ()
