add_library(lib1)

if(TARGET crypto_std_modules)
    target_link_libraries(lib1 PUBLIC crypto_std_modules)
endif()

target_compile_features(lib1
        PUBLIC
            cxx_std_23
)

set_target_properties(lib1
        PROPERTIES
            CXX_MODULE_STD ON
)

target_sources(lib1
        PUBLIC
            FILE_SET CXX_MODULES FILES
        crypto.bits.cppm
        crypto.cipher.cppm
        crypto.modes.cppm
        crypto.padding.cppm
        crypto.context.cppm
        crypto.feistel.cppm
        crypto.des.cppm
        crypto.deal.cppm
        PRIVATE
        crypto.bits.cpp
        crypto.modes.cpp
        crypto.padding.cpp
        crypto.context.cpp
        crypto.feistel.cpp
        crypto.des.cpp
        crypto.deal.cpp
)
