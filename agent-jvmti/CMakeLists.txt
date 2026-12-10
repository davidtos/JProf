cmake_minimum_required(VERSION 3.20)
project(jprof_agent LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT DEFINED JAVA_HOME OR JAVA_HOME STREQUAL "")
    if(DEFINED ENV{JAVA_HOME})
        set(JAVA_HOME "$ENV{JAVA_HOME}")
    else()
        message(FATAL_ERROR
            "JAVA_HOME is not set. Point it at a JDK 21+ installation that "
            "contains include/jvmti.h and include/jvmticmlr.h.")
    endif()
endif()

foreach(header jvmti.h jvmticmlr.h jni.h)
    if(NOT EXISTS "${JAVA_HOME}/include/${header}")
        message(FATAL_ERROR
            "${JAVA_HOME}/include/${header} not found. jprof needs a full JDK "
            "(not a JRE) with the JVMTI headers.")
    endif()
endforeach()

add_library(jprof_agent SHARED src/agent.cpp)
target_include_directories(jprof_agent PRIVATE
    "${JAVA_HOME}/include"
    "${JAVA_HOME}/include/linux"
)
target_compile_options(jprof_agent PRIVATE -Wall -Wextra -Wpedantic)

# The phase gate expects libjprof_agent.so next to the build directory.
set_target_properties(jprof_agent PROPERTIES
    OUTPUT_NAME "jprof_agent"
    PREFIX "lib"
    LIBRARY_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}"
)

install(TARGETS jprof_agent LIBRARY DESTINATION lib)
