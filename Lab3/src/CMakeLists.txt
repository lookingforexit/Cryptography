file(GLOB_RECURSE LAB3_SOURCES CONFIGURE_DEPENDS
    "${CMAKE_CURRENT_SOURCE_DIR}/*.cpp"
)

if(LAB3_SOURCES)
    add_library(lib3 STATIC ${LAB3_SOURCES})
    set(LAB3_USAGE_SCOPE PUBLIC)
else()
    add_library(lib3 INTERFACE)
    set(LAB3_USAGE_SCOPE INTERFACE)
endif()

target_compile_features(lib3 ${LAB3_USAGE_SCOPE} cxx_std_23)
target_include_directories(lib3 ${LAB3_USAGE_SCOPE}
    "${CMAKE_CURRENT_SOURCE_DIR}/../include"
)

find_package(Threads REQUIRED)
target_link_libraries(lib3 ${LAB3_USAGE_SCOPE} Threads::Threads)
