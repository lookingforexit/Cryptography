include_guard(GLOBAL)

# CMake 4.5 supplies only BMIs for the standard library. Older libc++
# installations do not supply the module initializer symbols in libc++.so.
# Compile std.cppm to an object as well, without registering a second BMI
# provider. The project imports std only, not std.compat.
if(CMAKE_VERSION VERSION_LESS "4.5" OR
   NOT CMAKE_CXX_COMPILER_ID STREQUAL "Clang" OR
   NOT CMAKE_CXX_STDLIB_MODULES_JSON MATCHES "libc\\+\\+\\.modules\\.json$")
    return()
endif()

file(READ "${CMAKE_CXX_STDLIB_MODULES_JSON}" libcxx_manifest)
get_filename_component(libcxx_manifest_dir "${CMAKE_CXX_STDLIB_MODULES_JSON}" DIRECTORY)
string(JSON libcxx_module_count LENGTH "${libcxx_manifest}" modules)
math(EXPR libcxx_module_last "${libcxx_module_count} - 1")

add_library(crypto_std_modules STATIC)
target_compile_features(crypto_std_modules PUBLIC cxx_std_23)
set_target_properties(crypto_std_modules PROPERTIES
    CXX_MODULE_STD OFF
    CXX_SCAN_FOR_MODULES OFF
)
target_compile_options(crypto_std_modules PRIVATE -Wno-reserved-module-identifier)

foreach(index RANGE 0 ${libcxx_module_last})
    string(JSON module_name GET "${libcxx_manifest}" modules ${index} logical-name)
    if(NOT module_name STREQUAL "std")
        continue()
    endif()
    string(JSON module_source GET "${libcxx_manifest}" modules ${index} source-path)
    get_filename_component(module_source "${module_source}" ABSOLUTE
        BASE_DIR "${libcxx_manifest_dir}")
    get_filename_component(module_dir "${module_source}" DIRECTORY)
    target_sources(crypto_std_modules PRIVATE "${module_source}")
    target_include_directories(crypto_std_modules SYSTEM PRIVATE "${module_dir}")
endforeach()
