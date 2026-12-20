#include "test_zend.h"

using namespace swoole::test;

namespace {

struct StringSetGuard {
    HashTable *table = zend::string_set_create();

    ~StringSetGuard() {
        zend_hash_destroy(table);
        FREE_HASHTABLE(table);
    }
};

}  // namespace

TEST(ZendStringSet, KeysOwnTheOnlyRegistryReferenceAndDuplicatesRetainNothing) {
    static_assert(sizeof(zend::StringSetView) == sizeof(HashTable *),
                  "StringSetView must only hold a borrowed pointer");
    static_assert(std::is_trivially_copyable<zend::StringSetView>::value, "Views must not acquire references");
    ZstrGuard value("upload-path");
    ZstrGuard duplicate("upload-path");
    {
        StringSetGuard owner;
        EXPECT_EQ(owner.table->pDestructor, nullptr);
        zend::StringSetView set(owner.table);
        EXPECT_ZSTR_REFCOUNT(value.get(), 1);
        EXPECT_FALSE(set.contains(value.get()));
        EXPECT_TRUE(set.insert(value.get()));
        EXPECT_ZSTR_REFCOUNT(value.get(), 2);

        // PHP's cleanup reads a pointer value; it has no independent reference.
        zval *entry = zend_hash_find(owner.table, value.get());
        ASSERT_NE(entry, nullptr);
        EXPECT_EQ(Z_TYPE_P(entry), IS_PTR);
        EXPECT_EQ(Z_PTR_P(entry), value.get());
        EXPECT_FALSE(set.insert(value.get()));
        EXPECT_FALSE(set.insert(duplicate.get()));
        EXPECT_ZSTR_REFCOUNT(value.get(), 2);
        EXPECT_ZSTR_REFCOUNT(duplicate.get(), 1);
        {
            auto copy = set;
            EXPECT_TRUE(copy.contains(duplicate.get()));
        }
        EXPECT_ZSTR_REFCOUNT(value.get(), 2);
    }
    EXPECT_ZSTR_REFCOUNT(value.get(), 1);
}

TEST(ZendStringSet, RegistryKeepsValueAliveAfterLocalOwnerIsDestroyed) {
    StringSetGuard owner;
    zend::StringSetView set(owner.table);
    zend_string *stored;
    {
        zend::String value("upload-path", 11);
        stored = value.get();
        ASSERT_TRUE(set.insert(stored));
        EXPECT_ZSTR_REFCOUNT(stored, 2);
    }
    EXPECT_TRUE(set.contains(stored));
    EXPECT_ZSTR_REFCOUNT(stored, 1);
    EXPECT_STREQ(ZSTR_VAL(stored), "upload-path");
}

TEST(ZendStringSet, RegistryAndArrayCanReleaseTheirReferencesInEitherOrder) {
    StringSetGuard owner;
    zend::StringSetView set(owner.table);
    ZstrGuard path("upload-path");
    ArrGuard files;
    ASSERT_TRUE(zend::array_add(files.ptr(), path.get()));
    ASSERT_TRUE(set.insert(path.get()));
    EXPECT_ZSTR_REFCOUNT(path.get(), 3);
    files.release();
    EXPECT_ZSTR_REFCOUNT(path.get(), 2);
    EXPECT_TRUE(set.erase(path.get()));
    EXPECT_ZSTR_REFCOUNT(path.get(), 1);
    EXPECT_FALSE(set.erase(path.get()));
    EXPECT_ZSTR_REFCOUNT(path.get(), 1);

    ArrGuard more_files;
    ASSERT_TRUE(set.insert(path.get()));
    ASSERT_TRUE(zend::array_add(more_files.ptr(), path.get()));
    EXPECT_ZSTR_REFCOUNT(path.get(), 3);
    EXPECT_TRUE(set.erase(path.get()));
    EXPECT_ZSTR_REFCOUNT(path.get(), 2);
    more_files.release();
    EXPECT_ZSTR_REFCOUNT(path.get(), 1);
}
