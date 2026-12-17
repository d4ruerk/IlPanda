cmake_minimum_required(VERSION 3.20)
project(IlPanda LANGUAGES C CXX VERSION 1.1.0)

# Multi-platform build & packaging for IlPanda (Linux, Windows 11, macOS)
message(STATUS "Configuring IlPanda Browser v${PROJECT_VERSION} on ${CMAKE_SYSTEM_NAME}")
message(STATUS "App ID: io.github.d4ruerk.IlPanda")

find_program(CARGO_BIN cargo REQUIRED)

set(CARGO_CMD ${CARGO_BIN} build)
if(CMAKE_BUILD_TYPE STREQUAL "Release" OR NOT DEFINED CMAKE_BUILD_TYPE)
    list(APPEND CARGO_CMD --release)
    set(BIN_SUBDIR "release")
else()
    set(BIN_SUBDIR "debug")
endif()

add_custom_target(ilpanda_rust_workspace ALL
    COMMAND ${CARGO_CMD}
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
    COMMENT "Compiling IlPanda Rust Workspace (${BIN_SUBDIR})"
)

# Platform-specific installation rules
if(WIN32)
    # Windows 11 / 10 installation
    install(PROGRAMS 
        "${CMAKE_CURRENT_SOURCE_DIR}/target/${BIN_SUBDIR}/ilpanda.exe"
        "${CMAKE_CURRENT_SOURCE_DIR}/target/${BIN_SUBDIR}/ilpanda-vaultd.exe"
        DESTINATION bin
    )
    install(FILES "${CMAKE_CURRENT_SOURCE_DIR}/assets/icons/ilpanda.ico" DESTINATION bin)
    install(FILES "${CMAKE_CURRENT_SOURCE_DIR}/README.md" "${CMAKE_CURRENT_SOURCE_DIR}/LICENSE" DESTINATION doc)

elseif(APPLE)
    # macOS Bundle layout
    set(MACOS_APP "IlPanda.app")
    install(PROGRAMS 
        "${CMAKE_CURRENT_SOURCE_DIR}/target/${BIN_SUBDIR}/ilpanda"
        "${CMAKE_CURRENT_SOURCE_DIR}/target/${BIN_SUBDIR}/ilpanda-vaultd"
        DESTINATION "${MACOS_APP}/Contents/MacOS"
    )
    install(FILES "${CMAKE_CURRENT_SOURCE_DIR}/assets/macos/Info.plist" DESTINATION "${MACOS_APP}/Contents")
    install(FILES "${CMAKE_CURRENT_SOURCE_DIR}/assets/icons/ilpanda.icns" DESTINATION "${MACOS_APP}/Contents/Resources")

else()
    # Linux (FreeDesktop standard)
    install(PROGRAMS 
        "${CMAKE_CURRENT_SOURCE_DIR}/target/${BIN_SUBDIR}/ilpanda"
        "${CMAKE_CURRENT_SOURCE_DIR}/target/${BIN_SUBDIR}/ilpanda-vaultd"
        DESTINATION bin
    )
    install(FILES "${CMAKE_CURRENT_SOURCE_DIR}/io.github.d4ruerk.IlPanda.desktop" DESTINATION share/applications)
    install(FILES "${CMAKE_CURRENT_SOURCE_DIR}/io.github.d4ruerk.IlPanda.metainfo.xml" DESTINATION share/metainfo)
    install(DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/assets/icons/" DESTINATION share/icons/hicolor/
        FILES_MATCHING PATTERN "*.png")
endif()
