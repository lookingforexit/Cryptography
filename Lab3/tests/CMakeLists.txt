file(GLOB LAB3_TEST_SOURCES CONFIGURE_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/*.cpp")

if(LAB3_TEST_SOURCES)
    if(NOT TARGET gtest)
        if(EXISTS /usr/src/googletest/CMakeLists.txt)
            add_subdirectory(/usr/src/googletest googletest-build)
        else()
            message(FATAL_ERROR "GoogleTest sources were not found.")
        endif()
    endif()

    add_executable(tests3 ${LAB3_TEST_SOURCES})
    target_compile_features(tests3 PRIVATE cxx_std_23)
    target_link_libraries(tests3 PRIVATE lib3 GTest::gtest_main)

    include(GoogleTest)
    gtest_discover_tests(tests3)
endif()
