file(GLOB LAB4_TEST_SOURCES CONFIGURE_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/*.cpp")

if(LAB4_TEST_SOURCES)
    if(NOT TARGET gtest)
        if(EXISTS /usr/src/googletest/CMakeLists.txt)
            add_subdirectory(/usr/src/googletest googletest-build)
        else()
            message(FATAL_ERROR "GoogleTest sources were not found.")
        endif()
    endif()

    add_executable(tests4 ${LAB4_TEST_SOURCES})
    target_compile_features(tests4 PRIVATE cxx_std_23)
    target_link_libraries(tests4 PRIVATE lib4 GTest::gtest_main)

    include(GoogleTest)
    gtest_discover_tests(tests4)

    add_dependencies(tests4 sender receiver)
    foreach(cipher IN ITEMS des rijndael)
        add_test(NAME Lab4Exchange.${cipher}
            COMMAND bash "${CMAKE_CURRENT_SOURCE_DIR}/exchange_test.sh"
                $<TARGET_FILE:receiver> $<TARGET_FILE:sender> ${cipher} "Проверка DH 0123456789")
        add_test(NAME Lab4Exchange.${cipher}.empty
            COMMAND bash "${CMAKE_CURRENT_SOURCE_DIR}/exchange_test.sh"
                $<TARGET_FILE:receiver> $<TARGET_FILE:sender> ${cipher} "")
        set_tests_properties(Lab4Exchange.${cipher} Lab4Exchange.${cipher}.empty
            PROPERTIES RESOURCE_LOCK lab4_tcp_port TIMEOUT 45)
    endforeach()
    add_test(NAME Lab4Exchange.mismatched_ciphers
        COMMAND bash "${CMAKE_CURRENT_SOURCE_DIR}/exchange_test.sh"
            $<TARGET_FILE:receiver> $<TARGET_FILE:sender> des "test" rijndael)
    set_tests_properties(Lab4Exchange.mismatched_ciphers
        PROPERTIES RESOURCE_LOCK lab4_tcp_port TIMEOUT 45)
endif()
