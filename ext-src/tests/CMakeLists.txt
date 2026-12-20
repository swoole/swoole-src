# White-box tests for ext-src: gtest driven by the PHP embed SAPI (libphp.so).
# These tests link the real ext-swoole target and call its C++ helpers directly;
# functional/protocol behaviour stays in the .phpt suite.

execute_process(COMMAND ${PHP_CONFIG} --prefix
                OUTPUT_VARIABLE PHP_PREFIX
                OUTPUT_STRIP_TRAILING_WHITESPACE
                RESULT_VARIABLE PHP_PREFIX_RESULT)
if (NOT PHP_PREFIX_RESULT EQUAL 0)
    message(FATAL_ERROR "Failed to get the PHP prefix from ${PHP_CONFIG}")
endif()

# PHP must be built with --enable-embed for libphp.so to exist.
find_library(PHP_EMBED_LIB NAMES php HINTS "${PHP_PREFIX}/lib" NO_DEFAULT_PATH)
if (NOT PHP_EMBED_LIB)
    message(FATAL_ERROR "libphp.so not found under ${PHP_PREFIX}/lib; build PHP with --enable-embed")
endif()
add_library(php-embed SHARED IMPORTED)
set_target_properties(php-embed PROPERTIES IMPORTED_LOCATION "${PHP_EMBED_LIB}")

# CONFIGURE_DEPENDS re-runs the glob when a new .cpp is added, so adding a test
# case does not require a manual reconfigure.
file(GLOB ext_test_files CONFIGURE_DEPENDS src/*.cpp)
add_executable(ext-tests ${ext_test_files})
add_dependencies(ext-tests ext-swoole lib-swoole)

target_include_directories(ext-tests BEFORE PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${CMAKE_SOURCE_DIR}/ext-src
    ${CMAKE_SOURCE_DIR}/include
    ${CMAKE_SOURCE_DIR}/thirdparty
    ${GTEST_INCLUDE_DIRS}
    ${NGHTTP2_INCLUDE_DIR}
    "${PHP_PREFIX}/include/php")

# zlib / brotli / zstd / uring / cares are already on lib-swoole; pq, curl and odbc
# are needed by ext-swoole's vendored drivers. php-embed supplies all Zend symbols.
target_link_libraries(ext-tests
    ext-swoole
    swoole
    php-embed
    pthread dl
    ${GTEST_BOTH_LIBRARIES}
    pq curl ssl crypto odbc)

# ext-swoole is a PHP extension .so: symbols supplied by the host PHP process
# (ftp/ssh2/pgsql/firebird hooks, brotli, ...) are intentionally left undefined
# in the shared object. ld checks those when linking an executable, so relax it.
set_target_properties(ext-tests PROPERTIES
    LINK_FLAGS "-Wl,--allow-shlib-undefined"
    BUILD_RPATH "${CMAKE_SOURCE_DIR}/lib;${PHP_PREFIX}/lib")
