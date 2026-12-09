#include "test_zend.h"

using namespace swoole::test;

namespace {

zend_class_entry *define_class(const char *code, const char *name) {
    EXPECT_EQ(zend_eval_string(code, nullptr, "zend_property_test"), SUCCESS);
    zend_string *zname = zend_string_init(name, strlen(name), false);
    zend_class_entry *ce = zend_lookup_class(zname);
    zend_string_release(zname);
    EXPECT_NE(ce, nullptr);
    return ce;
}

void new_object(zval *zv, zend_class_entry *ce) {
    ASSERT_EQ(object_init_ex(zv, ce), SUCCESS);
}

zend_class_entry *base_class() {
    static zend_class_entry *ce =
        define_class("class ZpBase { public $setting = null; public ?string $name = null; public array $list = [];"
                     " public int $count = 0; public $plain; }",
                     "ZpBase");
    return ce;
}

}  // namespace

TEST(ZendProperty, GetDeclaredAndMissing) {
    ZvalGuard obj;
    new_object(obj.ptr(), base_class());

    zval *count = zend::object_get(obj.ptr(), ZEND_STRL("count"));
    ASSERT_EQ(Z_TYPE_P(count), IS_LONG);
    EXPECT_EQ(Z_LVAL_P(count), 0);

    zval *missing = zend::object_get(obj.ptr(), ZEND_STRL("nope"));
    ASSERT_NE(missing, nullptr);
    EXPECT_EQ(missing, &EG(uninitialized_zval));

    zend_string *name = zend_string_init("count", 5, false);
    EXPECT_EQ(zend::object_get(obj.ptr(), name), count);
    EXPECT_EQ(zend::object_get(obj.ptr(), name), count);
    EXPECT_EQ(zend::object_get(obj.ptr(), ZEND_STRL("count")), count);
    EXPECT_EQ(zend::object_get(Z_OBJ_P(obj.ptr()), ZEND_STRL("count")), count);
    zend_string_release(name);
}

TEST(ZendProperty, GetNotNull) {
    ZvalGuard obj;
    new_object(obj.ptr(), base_class());

    EXPECT_EQ(zend::object_get_not_null(obj.ptr(), ZEND_STRL("name")), nullptr);
    EXPECT_EQ(zend::object_get_not_null(obj.ptr(), ZEND_STRL("nope")), nullptr);
    EXPECT_NE(zend::object_get_not_null(obj.ptr(), ZEND_STRL("count")), nullptr);

    zend_string *name = zend_string_init("name", 4, false);
    EXPECT_EQ(zend::object_get_not_null(obj.ptr(), name), nullptr);
    EXPECT_TRUE(zend::object_set(obj.ptr(), ZEND_STRL("name"), "x"));
    ASSERT_NE(zend::object_get_not_null(obj.ptr(), name), nullptr);
    zend_string_release(name);
}

TEST(ZendProperty, UnsetPropertyReadsAsUninitialized) {
    ZvalGuard obj;
    new_object(obj.ptr(), base_class());
    zval *slot = zend::object_slot(Z_OBJ_P(obj.ptr()), ZEND_STRL("plain"));
    ASSERT_NE(slot, nullptr);
    zval_ptr_dtor(slot);
    ZVAL_UNDEF(slot);

    EXPECT_EQ(zend::object_get(obj.ptr(), ZEND_STRL("plain")), &EG(uninitialized_zval));
    EXPECT_EQ(zend::object_get_not_null(obj.ptr(), ZEND_STRL("plain")), nullptr);
}

TEST(ZendProperty, DynamicProperty) {
    ZvalGuard obj;
    make_object(obj.ptr());
    EXPECT_TRUE(zend::object_set(obj.ptr(), ZEND_STRL("dyn"), static_cast<zend_long>(5)));
    EXPECT_EQ(Z_LVAL_P(zend::object_get(obj.ptr(), ZEND_STRL("dyn"))), 5);
    EXPECT_EQ(zend::object_get_long(obj.ptr(), ZEND_STRL("dyn")), 5);
}

TEST(ZendProperty, GetLong) {
    ZvalGuard obj;
    new_object(obj.ptr(), base_class());
    zend_string *name = zend_string_init("count", 5, false);

    EXPECT_TRUE(zend::object_set(obj.ptr(), ZEND_STRL("count"), static_cast<zend_long>(9)));
    EXPECT_EQ(zend::object_get_long(obj.ptr(), name), 9);
    EXPECT_EQ(zend::object_get_long(obj.ptr(), name), 9);
    EXPECT_EQ(zend::object_get_long(Z_OBJ_P(obj.ptr()), ZEND_STRL("count")), 9);
    EXPECT_EQ(zend::object_get_long(obj.ptr(), ZEND_STRL("nope")), 0);
    zend_string_release(name);
}

TEST(ZendProperty, SetOverloadsAndTypeEnforcement) {
    ZvalGuard obj;
    new_object(obj.ptr(), base_class());

    EXPECT_TRUE(zend::object_set(obj.ptr(), ZEND_STRL("name"), "abc"));
    EXPECT_STREQ(Z_STRVAL_P(zend::object_get(obj.ptr(), ZEND_STRL("name"))), "abc");

    ZstrGuard str("zstr");
    ZstrGuard name_str("name");
    EXPECT_TRUE(zend::object_set(Z_OBJ_P(obj.ptr()), name_str.get(), str.get()));
    EXPECT_STREQ(Z_STRVAL_P(zend::object_get(obj.ptr(), ZEND_STRL("name"))), "zstr");

    zend_string *count = zend_string_init("count", 5, false);
    EXPECT_TRUE(zend::object_set(Z_OBJ_P(obj.ptr()), count, static_cast<zend_long>(3)));
    EXPECT_EQ(zend::object_get_long(obj.ptr(), count), 3);

    // zval* overload with a zend_string name (used by known_strings field paths)
    EXPECT_TRUE(zend::object_set(obj.ptr(), count, static_cast<zend_long>(4)));
    EXPECT_EQ(zend::object_get_long(obj.ptr(), count), 4);

    zend_string_release(count);
}

TEST(ZendProperty, WriteRefcountOwnership) {
    ZvalGuard obj;
    new_object(obj.ptr(), base_class());

    zval value;
    ZVAL_STR(&value, zend_string_init("owned-by-test-string", 20, false));
    EXPECT_TRUE(zend::object_set(obj.ptr(), ZEND_STRL("setting"), &value));
    EXPECT_ZVAL_REFCOUNT(&value, 2);  // COPY semantics: the caller keeps its own reference
    EXPECT_TRUE(zend::object_set(obj.ptr(), ZEND_STRL("setting"), static_cast<zend_long>(1)));
    EXPECT_ZVAL_REFCOUNT(&value, 1);  // the old value was released exactly once
    zval_ptr_dtor(&value);
}

TEST(ZendProperty, ObjectSetFloatingPointKeepsIntegerAndBooleanTypes) {
    ZvalGuard obj;
    new_object(obj.ptr(), base_class());
    ZstrGuard key("plain");
    ASSERT_TRUE(zend::object_set(obj.ptr(), key.get(), 1.25));
    EXPECT_EQ(Z_TYPE_P(zend::object_get(obj.ptr(), key.get())), IS_DOUBLE);
    EXPECT_DOUBLE_EQ(Z_DVAL_P(zend::object_get(obj.ptr(), key.get())), 1.25);
    ASSERT_TRUE(zend::object_set(Z_OBJ_P(obj.ptr()), key.get(), 2.5f));
    EXPECT_DOUBLE_EQ(Z_DVAL_P(zend::object_get(obj.ptr(), key.get())), 2.5);
    ASSERT_TRUE(zend::object_set(obj.ptr(), key.get(), 7));
    EXPECT_EQ(Z_TYPE_P(zend::object_get(obj.ptr(), key.get())), IS_LONG);
    ASSERT_TRUE(zend::object_set(obj.ptr(), key.get(), true));
    EXPECT_EQ(Z_TYPE_P(zend::object_get(obj.ptr(), key.get())), IS_TRUE);
}

TEST(ZendProperty, ObjectUpdateCopiesValuesAndKeepsScalarTypes) {
    ZvalGuard obj;
    new_object(obj.ptr(), base_class());
    ZstrGuard key("plain");
    ZvalGuard value;
    ZVAL_STRING(value.ptr(), "owned by test");
    ASSERT_TRUE(zend::object_update(obj.ptr(), key.get(), value.ptr()));
    EXPECT_ZVAL_REFCOUNT(value.ptr(), 2);
    ASSERT_TRUE(zend::object_update(obj.ptr(), key.get(), 1.25));
    EXPECT_ZVAL_REFCOUNT(value.ptr(), 1);
    EXPECT_EQ(Z_TYPE_P(zend::object_get(obj.ptr(), key.get())), IS_DOUBLE);
    EXPECT_DOUBLE_EQ(Z_DVAL_P(zend::object_get(obj.ptr(), key.get())), 1.25);
    ASSERT_TRUE(zend::object_update(obj.ptr(), key.get(), true));
    EXPECT_EQ(Z_TYPE_P(zend::object_get(obj.ptr(), key.get())), IS_TRUE);
    ASSERT_TRUE(zend::object_update(obj.ptr(), key.get(), 7));
    EXPECT_EQ(Z_TYPE_P(zend::object_get(obj.ptr(), key.get())), IS_LONG);
    ASSERT_TRUE(zend::object_update(obj.ptr(), key.get(), nullptr));
    EXPECT_EQ(Z_TYPE_P(zend::object_get(obj.ptr(), key.get())), IS_NULL);
    ZstrGuard text("borrowed");
    ASSERT_TRUE(zend::object_update(obj.ptr(), key.get(), text.get()));
    EXPECT_ZSTR_REFCOUNT(text.get(), 2);
    ASSERT_TRUE(zend::object_update(obj.ptr(), key.get(), "a\0b", 3));
    EXPECT_ZSTR_REFCOUNT(text.get(), 1);
    EXPECT_EQ(Z_STRLEN_P(zend::object_get(obj.ptr(), key.get())), 3u);
    EXPECT_EQ(memcmp(Z_STRVAL_P(zend::object_get(obj.ptr(), key.get())), "a\0b", 3), 0);
    ASSERT_TRUE(zend::object_update(obj.ptr(), ZEND_STRL("plain"), "literal"));
    EXPECT_STREQ(Z_STRVAL_P(zend::object_get(obj.ptr(), key.get())), "literal");
}

TEST(ZendProperty, ObjectUpdateUsesActualClassScopeAndMagicSetter) {
    define_class("class ZpUpdateParent { private $parentValue = 1; }", "ZpUpdateParent");
    auto *ce = define_class("class ZpUpdateChild extends ZpUpdateParent {"
                            " private $childValue = 0; public $seen = [];"
                            " public function __set($name, $value) { $this->seen[$name] = $value; } }",
                            "ZpUpdateChild");
    ZvalGuard obj;
    new_object(obj.ptr(), ce);
    ASSERT_TRUE(zend::object_update(obj.ptr(), ZEND_STRL("childValue"), 9));
    EXPECT_EQ(zend::object_get_long(obj.ptr(), ZEND_STRL("childValue")), 9);
    ASSERT_TRUE(zend::object_update(obj.ptr(), ZEND_STRL("parentValue"), 11));
    zval *seen = zend::object_get(obj.ptr(), ZEND_STRL("seen"));
    ASSERT_EQ(Z_TYPE_P(seen), IS_ARRAY);
    zval *parent_value = zend::array_get(seen, ZEND_STRL("parentValue"));
    ASSERT_NE(parent_value, nullptr);
    EXPECT_EQ(Z_LVAL_P(parent_value), 11);
}

#if PHP_VERSION_ID >= 80400
TEST(ZendProperty, ObjectUpdateRunsVirtualPropertySetter) {
    define_class("class ZpUpdateHookBase { public $value = null; }", "ZpUpdateHookBase");
    auto *ce = define_class("class ZpUpdateHookChild extends ZpUpdateHookBase {"
                            " public $seen = null;"
                            " public $value { get => $this->seen; set { $this->seen = $value; } } }",
                            "ZpUpdateHookChild");
    ZvalGuard obj;
    new_object(obj.ptr(), ce);
    ZstrGuard key("value");
    ASSERT_TRUE(zend::object_update(obj.ptr(), key.get(), "hook ran"));
    zval *seen = zend::object_get(obj.ptr(), ZEND_STRL("seen"));
    ASSERT_EQ(Z_TYPE_P(seen), IS_STRING);
    EXPECT_STREQ(Z_STRVAL_P(seen), "hook ran");
}
#endif

TEST(ZendProperty, ObjectArrayCreatesReplacesAndSeparates) {
    ZvalGuard obj;
    new_object(obj.ptr(), base_class());

    // Declared `array $list = []` holds the shared immutable empty array: must be separated.
    zval *list = zend::object_array(obj.ptr(), ZEND_STRL("list"));
    ASSERT_TRUE(ZVAL_IS_ARRAY(list));
    EXPECT_FALSE(GC_FLAGS(Z_ARR_P(list)) & IS_ARRAY_IMMUTABLE);
    add_assoc_long(list, "k", 1);
    EXPECT_EQ(Z_LVAL_P(zend::array_get(zend::object_get(obj.ptr(), ZEND_STRL("list")), ZEND_STRL("k"))), 1);

    // Untyped scalar is replaced by an empty array.
    EXPECT_TRUE(zend::object_set(obj.ptr(), ZEND_STRL("setting"), "scalar"));
    zval *setting = zend::object_array(obj.ptr(), ZEND_STRL("setting"));
    ASSERT_TRUE(ZVAL_IS_ARRAY(setting));
    EXPECT_EQ(zend_hash_num_elements(Z_ARRVAL_P(setting)), 0u);

    // A shared array is separated rather than mutated in place.
    zval shared;
    array_init(&shared);
    add_assoc_long(&shared, "a", 1);
    zend::object_set(obj.ptr(), ZEND_STRL("setting"), &shared);
    zval *again = zend::object_array(obj.ptr(), ZEND_STRL("setting"));
    add_assoc_long(again, "b", 2);
    EXPECT_EQ(zend_hash_num_elements(Z_ARRVAL(shared)), 1u);
    zval_ptr_dtor(&shared);

    // Missing (dynamic) property is created.
    zval *dyn = zend::object_array(obj.ptr(), ZEND_STRL("dyn_list"));
    ASSERT_TRUE(ZVAL_IS_ARRAY(dyn));
    zend_string *dyn_name = zend_string_init("dyn_list", 8, false);
    EXPECT_TRUE(ZVAL_IS_ARRAY(zend::object_array(obj.ptr(), dyn_name)));
    zend_string_release(dyn_name);
}

TEST(ZendProperty, ObjectArrayAfterUnset) {
    ZvalGuard obj;
    new_object(obj.ptr(), base_class());
    zval *slot = zend::object_slot(Z_OBJ_P(obj.ptr()), ZEND_STRL("setting"));
    ASSERT_NE(slot, nullptr);
    zval_ptr_dtor(slot);
    ZVAL_UNDEF(slot);

    zval *setting = zend::object_array(obj.ptr(), ZEND_STRL("setting"));
    ASSERT_TRUE(ZVAL_IS_ARRAY(setting));
}

TEST(ZendProperty, ObjectArrayCachedResolvesOnce) {
    ZvalGuard obj;
    new_object(obj.ptr(), base_class());
    zend_string *name = zend_string_init(ZEND_STRL("list"), false);

    zval cache;
    ZVAL_UNDEF(&cache);
    zval *first = zend::object_array_cached(obj.ptr(), &cache, name, HT_MIN_SIZE << 2);
    EXPECT_EQ(first, &cache);
    ASSERT_TRUE(ZVAL_IS_ARRAY(&cache));
    EXPECT_EQ(Z_ARR(cache), Z_ARR_P(zend::object_get(obj.ptr(), name)));

    // A resolved cache is returned as is, without touching the property again.
    add_next_index_long(&cache, 1);
    zval *again = zend::object_array_cached(obj.ptr(), &cache, ZEND_STRL("list"));
    EXPECT_EQ(again, &cache);
    EXPECT_EQ(zend_hash_num_elements(Z_ARRVAL_P(zend::object_get(obj.ptr(), name))), 1u);

    zend_string_release(name);
}

TEST(ZendProperty, SubclassDeclaredPropertyResolvedViaObjectClass) {
    zend_class_entry *child = define_class("class ZpChild extends ZpBase { public int $code = 7; }", "ZpChild");
    ZvalGuard obj;
    new_object(obj.ptr(), child);

    // `code` is declared only in the subclass; the base scope must still find it.
    EXPECT_EQ(Z_LVAL_P(zend::object_get(obj.ptr(), ZEND_STRL("code"))), 7);
    EXPECT_TRUE(zend::object_set(obj.ptr(), ZEND_STRL("code"), static_cast<zend_long>(8)));
    EXPECT_EQ(zend::object_get_long(obj.ptr(), ZEND_STRL("code")), 8);
}

#if PHP_VERSION_ID >= 80400
TEST(ZendProperty, HookedSubclassIsBypassed) {
    define_class("class ZpHooked extends ZpBase {"
                 "  public $setting { get => 'hooked'; set => throw new Exception('set hook'); }"
                 "  public $plain { get => 'virtual-get'; set { $this->plain = $value; } }"
                 "}",
                 "ZpHooked");
    zend_string *cname = zend_string_init("ZpHooked", 8, false);
    zend_class_entry *child = zend_lookup_class(cname);
    zend_string_release(cname);
    ASSERT_NE(child, nullptr);

    ZvalGuard obj;
    new_object(obj.ptr(), child);

    zval *setting = zend::object_get(obj.ptr(), ZEND_STRL("setting"));
    ASSERT_NE(setting, nullptr);
    EXPECT_EQ(Z_TYPE_P(setting), IS_NULL);  // the raw slot, not 'hooked'

    zval value;
    ZVAL_LONG(&value, 5);
    EXPECT_TRUE(zend::object_set(obj.ptr(), ZEND_STRL("setting"), &value));
    EXPECT_FALSE(EG(exception));
    EXPECT_EQ(Z_LVAL_P(zend::object_get(obj.ptr(), ZEND_STRL("setting"))), 5);

    zval *list = zend::object_array(obj.ptr(), ZEND_STRL("setting"));
    EXPECT_TRUE(ZVAL_IS_ARRAY(list));
    EXPECT_FALSE(EG(exception));
}

TEST(ZendProperty, VirtualHookedPropertyDoesNotCrash) {
    define_class("class ZpVirtual extends ZpBase { public $extra { get => 42; } }", "ZpVirtual");
    zend_string *cname = zend_string_init("ZpVirtual", 9, false);
    zend_class_entry *child = zend_lookup_class(cname);
    zend_string_release(cname);
    ASSERT_NE(child, nullptr);

    ZvalGuard obj;
    new_object(obj.ptr(), child);
    // Virtual properties have no storage: a read must be a safe "missing", never NULL.
    zval *extra = zend::object_get(obj.ptr(), ZEND_STRL("extra"));
    ASSERT_NE(extra, nullptr);
    EXPECT_EQ(extra, &EG(uninitialized_zval));
}
#endif
