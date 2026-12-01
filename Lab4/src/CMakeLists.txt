file(GLOB_RECURSE LAB4_SOURCES CONFIGURE_DEPENDS
        "${CMAKE_CURRENT_SOURCE_DIR}/*.cpp"
)

if(LAB4_SOURCES)
    add_library(lib4 STATIC ${LAB4_SOURCES})
    set(LAB4_USAGE_SCOPE PUBLIC)
else()
    add_library(lib4 INTERFACE)
    set(LAB4_USAGE_SCOPE INTERFACE)
endif()

target_compile_features(lib4 ${LAB4_USAGE_SCOPE} cxx_std_23)
target_include_directories(lib4 ${LAB4_USAGE_SCOPE}
    "${CMAKE_CURRENT_SOURCE_DIR}/../include"
)

target_link_libraries(lib4
    PUBLIC lib2 lib3
    PRIVATE lib1
)
