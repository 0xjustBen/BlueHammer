cmake_minimum_required(VERSION 3.20)
project(BlueHammer LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_C_STANDARD 11)

# Windows SDK version
set(CMAKE_SYSTEM_VERSION 10.0.26100.0)

# Include directories
include_directories(
    ${CMAKE_SOURCE_DIR}/include
    ${CMAKE_SOURCE_DIR}/lib
    ${CMAKE_SOURCE_DIR}/rpc
)

# Source files
set(SOURCES
    src/main.cpp
    src/common.cpp
    src/update.cpp
    src/vss.cpp
    src/cloudfiles.cpp
    src/race.cpp
    src/sam.cpp
    src/escalate.cpp
    rpc/windefend_c.c
)

set(HEADERS
    include/common.h
    include/update.h
    include/vss.h
    include/cloudfiles.h
    include/race.h
    include/sam.h
    include/escalate.h
    rpc/windefend_h.h
    lib/offreg.h
)

# Executable
add_executable(BlueHammer ${SOURCES} ${HEADERS})

# Link libraries
target_link_libraries(BlueHammer PRIVATE
    ntdll
    rpcrt4
    advapi32
    wininet
    cabinet
    cldapi
    crypt32
    ole32
    wtsapi32
    bcrypt
    netapi32
    userenv
    shlwapi
)

# offreg.lib — user must supply from Windows SDK/WDK
# Default location: C:\Program Files (x86)\Windows Kits\10\Lib\10.0.26100.0\um\x64
find_library(OFFREG_LIB offreg
    PATHS
    "C:/Program Files (x86)/Windows Kits/10/Lib/10.0.26100.0/um/x64"
    "C:/Program Files (x86)/Windows Kits/10/Lib/10.0.22621.0/um/x64"
    "C:/Program Files (x86)/Windows Kits/10/Lib/10.0.22000.0/um/x64"
)

if(OFFREG_LIB)
    target_link_libraries(BlueHammer PRIVATE ${OFFREG_LIB})
    message(STATUS "Found offreg.lib: ${OFFREG_LIB}")
else()
    message(WARNING "offreg.lib not found — you must supply it manually.\n"
        "  Copy from WDK or SDK: Lib/<version>/um/x64/offreg.lib\n"
        "  Place in: ${CMAKE_SOURCE_DIR}/lib/")
    # Try local lib directory as fallback
    target_link_directories(BlueHammer PRIVATE ${CMAKE_SOURCE_DIR}/lib)
    target_link_libraries(BlueHammer PRIVATE offreg)
endif()

# Compiler flags
if(MSVC)
    target_compile_options(BlueHammer PRIVATE
        /W3                 # Warning level 3
        /sdl                # Security Development Lifecycle checks
        /GS                 # Buffer security check
        /Zi                 # Debug information
    )
    target_link_options(BlueHammer PRIVATE
        /DEBUG              # Generate PDB
        /SUBSYSTEM:CONSOLE  # Console application
    )
    # Disable specific warnings for RPC stubs
    set_source_files_properties(rpc/windefend_c.c PROPERTIES
        COMPILE_FLAGS "/W0"
    )
endif()

# MIDL compilation target (optional — only needed if regenerating stubs)
# Requires midl.exe in PATH
add_custom_target(midl_stubs
    COMMAND midl.exe /win64 /robust /error allocation /error bounds_check
        /h windefend_h.h /client windefend_c.c
        ${CMAKE_SOURCE_DIR}/rpc/windefend.idl
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}/rpc
    COMMENT "Regenerating MIDL stubs from windefend.idl"
)
