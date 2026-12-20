cmake_minimum_required(VERSION 3.14)

project(blst_jni LANGUAGES C CXX ASM)

if(NOT DEFINED BLST_DIR OR "${BLST_DIR}" STREQUAL "")
    include(FetchContent)
    FetchContent_Declare(blst
        GIT_REPOSITORY https://github.com/supranational/blst.git
        GIT_TAG f48500c1fdbefa7c0bf9800bccd65d28236799c1
    )
    FetchContent_MakeAvailable(blst)
    set(BLST_DIR ${blst_SOURCE_DIR})
endif()

message(STATUS "Using BLST_DIR=${BLST_DIR}")

set(CMAKE_C_STANDARD 99)
set(CMAKE_CXX_STANDARD 11)

set(BLST_ASM ${BLST_DIR}/build/assembly.S)
set_source_files_properties(${BLST_ASM} PROPERTIES LANGUAGE ASM)

add_library(blst_obj OBJECT
    ${BLST_DIR}/src/server.c
    ${BLST_ASM}
)

target_include_directories(blst_obj PUBLIC
    ${BLST_DIR}/bindings
    ${BLST_DIR}/build
)

target_compile_options(blst_obj PRIVATE -fno-builtin -fPIC)

add_library(blst_jni SHARED
    blst_jni.cpp
    $<TARGET_OBJECTS:blst_obj>
)

target_include_directories(blst_jni PRIVATE
    ${BLST_DIR}/bindings
)

target_link_libraries(blst_jni
    log
)
