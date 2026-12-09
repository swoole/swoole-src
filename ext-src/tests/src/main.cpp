#include "test_zend.h"

#include "swoole.h"

#include <cstdio>

// ZTS: one TSRM cache definition for the whole binary. php_embed.h already
// declares it extern in every other translation unit.
ZEND_TSRMLS_CACHE_DEFINE()

namespace {

// Keep the embed runtime independent of the host php.ini. That file may declare
// extension=swoole, which would dlopen a second copy of the library we already
// link. sapi_startup() clears ini_entries, so defaults go through ini_defaults.
void ext_tests_ini_defaults(HashTable *configuration_hash) {
    (void) configuration_hash;
}

}  // namespace

TEST(Embed, RuntimeIsUsable) {
    zend_string *str = zend_string_init("hello", 5, false);
    ASSERT_NE(str, nullptr);
    EXPECT_EQ(ZSTR_LEN(str), 5u);
    EXPECT_STREQ(ZSTR_VAL(str), "hello");
    zend_string_release(str);
}

int main(int argc, char **argv) {
    char *embed_argv[] = {argv[0], nullptr};

    swoole_init();
    // SwooleTG.buffer_stack is otherwise only created by worker startup; the
    // token-list / buffer helpers need it in this standalone process.
    swoole_thread_init(true);

    php_embed_module.php_ini_ignore = 1;
    php_embed_module.ini_defaults = ext_tests_ini_defaults;

    if (php_embed_init(1, embed_argv) == FAILURE) {
        std::fprintf(stderr, "php_embed_init() failed\n");
        return 1;
    }
    ZEND_TSRMLS_CACHE_UPDATE();
    // The extension creates these during MINIT. Embed has already activated a
    // request, whose string interning handler may be a no-op without OPcache.
    zend_interned_strings_switch_storage(false);
    zend::known_strings_init();
    zend_interned_strings_switch_storage(true);

    // These are white-box tests of pure C++ helpers. They deliberately avoid
    // running swoole's MINIT: registering the module in an embed process makes
    // php_embed_shutdown() run MSHUTDOWN over class entries/known strings we
    // never use, and SWOOLE_G's TSRM cache is only consistent inside the
    // extension's own startup path. Error-reporting code paths (which read
    // SWOOLE_G) therefore stay in the .phpt suite.
    ::testing::InitGoogleTest(&argc, argv);
    const int retval = RUN_ALL_TESTS();

    zend::known_strings_dtor();
    php_embed_shutdown();
    swoole_thread_clean(true);
    swoole_clean();
    return retval;
}
