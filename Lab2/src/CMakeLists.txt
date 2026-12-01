add_library(lib2)

if(TARGET crypto_std_modules)
    target_link_libraries(lib2 PUBLIC crypto_std_modules)
endif()

target_compile_features(lib2
        PUBLIC
            cxx_std_23
)

set_target_properties(lib2
        PROPERTIES
            CXX_MODULE_STD ON
)

target_sources(lib2
        PUBLIC
            FILE_SET CXX_MODULES FILES
                crypto.number_theory.cppm
                crypto.primality_tests.cppm
                crypto.rsa.cppm
                crypto.wiener.cppm
        PRIVATE
            crypto.number_theory.cpp
            crypto.primality_tests.cpp
            crypto.rsa.cpp
            crypto.wiener.cpp
)

target_link_libraries(lib2
        PUBLIC
            boost_headers
)
