#include "test_zend.h"

using namespace swoole::test;

// Slot-level primitives: object_slot / object_value / object_write / object_array.

namespace {

zend_class_entry *slot_class() {
    static zend_class_entry *ce = [] {
        EXPECT_EQ(zend_eval_string("class ZpSlot { public static $shared = 1; public int $typed = 5;"
                                   " public $plain = 'p'; public ?array $maybe = null; public int $uninit; }",
                                   nullptr,
                                   "zend_slot_test"),
                  SUCCESS);
        zend_string *name = zend_string_init("ZpSlot", 6, false);
        zend_class_entry *found = zend_lookup_class(name);
        zend_string_release(name);
        EXPECT_NE(found, nullptr);
        return found;
    }();
    return ce;
}

void new_slot_object(zval *zv) {
    ASSERT_EQ(object_init_ex(zv, slot_class()), SUCCESS);
}

// Mirror Zend's reference binding so object destruction can detach the typed property.
void make_typed_property_ref(zend_object *obj, zval *slot) {
    ZVAL_MAKE_REF(slot);
    ZEND_REF_ADD_TYPE_SOURCE(Z_REF_P(slot), zend_get_property_info_for_slot(obj, slot));
}

}  // namespace

TEST(ZendSlot, ReportsDeclarationAndRejectsStatic) {
    ZvalGuard obj;
    new_slot_object(obj.ptr());

    const zend_property_info *info = reinterpret_cast<const zend_property_info *>(1);
    zval *typed = zend::object_slot(Z_OBJ_P(obj.ptr()), "typed", 5, &info);
    ASSERT_NE(typed, nullptr);
    ASSERT_NE(info, nullptr);
    EXPECT_TRUE(ZEND_TYPE_IS_SET(info->type));
    EXPECT_EQ(Z_LVAL_P(typed), 5);

    // Static properties live outside the object and have no instance slot.
    EXPECT_EQ(zend::object_slot(Z_OBJ_P(obj.ptr()), "shared", 6, &info), nullptr);
    EXPECT_EQ(zend::object_slot(Z_OBJ_P(obj.ptr()), "nope", 4, &info), nullptr);
    EXPECT_EQ(info, nullptr);
}

TEST(ZendSlot, DynamicPropertyHasNoDeclaration) {
    ZvalGuard obj;
    new_slot_object(obj.ptr());
    zval v;
    ZVAL_LONG(&v, 9);
    zend_hash_str_update(zend_std_get_properties(Z_OBJ_P(obj.ptr())), "dyn", 3, &v);

    const zend_property_info *info = reinterpret_cast<const zend_property_info *>(1);
    zval *slot = zend::object_slot(Z_OBJ_P(obj.ptr()), "dyn", 3, &info);
    ASSERT_NE(slot, nullptr);
    EXPECT_EQ(info, nullptr);
    EXPECT_EQ(Z_LVAL_P(slot), 9);
}

TEST(ZendSlot, ValueResolvesReferencesAndUndef) {
    EXPECT_EQ(zend::object_value(nullptr), &EG(uninitialized_zval));

    zval target;
    ZVAL_LONG(&target, 3);
    ZVAL_MAKE_REF(&target);
    zval *value = zend::object_value(&target);
    EXPECT_EQ(Z_TYPE_P(value), IS_LONG);
    EXPECT_EQ(Z_LVAL_P(value), 3);
    zval_ptr_dtor(&target);

    zval undef;
    ZVAL_UNDEF(&undef);
    EXPECT_EQ(zend::object_value(&undef), &EG(uninitialized_zval));
}

TEST(ZendSlot, WriteThroughReferenceUpdatesTheReference) {
    ZvalGuard obj;
    new_slot_object(obj.ptr());

    zval *slot = zend::object_slot(Z_OBJ_P(obj.ptr()), "plain", 5);
    ASSERT_NE(slot, nullptr);
    ZVAL_MAKE_REF(slot);
    zval alias;
    ZVAL_COPY(&alias, slot);  // a PHP `$alias = &$obj->plain`

    zval value;
    ZVAL_LONG(&value, 77);
    EXPECT_TRUE(zend::object_write(Z_OBJ_P(obj.ptr()), ZEND_STRL("plain"), &value));
    EXPECT_TRUE(Z_ISREF_P(zend::object_slot(Z_OBJ_P(obj.ptr()), "plain", 5)));
    EXPECT_EQ(Z_LVAL_P(Z_REFVAL(alias)), 77);
    zval_ptr_dtor(&alias);
}

TEST(ZendSlot, WriteInitializesUninitializedTypedProperty) {
    ZvalGuard obj;
    new_slot_object(obj.ptr());
    EXPECT_EQ(zend::object_get(obj.ptr(), ZEND_STRL("uninit")), &EG(uninitialized_zval));

    zval v;
    ZVAL_LONG(&v, 4);
    EXPECT_TRUE(zend::object_write(Z_OBJ_P(obj.ptr()), ZEND_STRL("uninit"), &v));
    zval *slot = zend::object_slot(Z_OBJ_P(obj.ptr()), "uninit", 6);
    ASSERT_NE(slot, nullptr);
    EXPECT_EQ(Z_TYPE_P(slot), IS_LONG);
    EXPECT_EQ(Z_LVAL_P(slot), 4);
    EXPECT_EQ(Z_PROP_FLAG_P(slot) & IS_PROP_UNINIT, 0);
}

// A rejected type raises a TypeError, which cannot be created outside an execution frame in this
// embed harness; that path is covered by tests/swoole_client/hooked_property.phpt.
TEST(ZendSlot, WriteCoercesCompatibleTypeAndKeepsDeclaredType) {
    ZvalGuard obj;
    new_slot_object(obj.ptr());

    zval v;
    ZVAL_LONG(&v, 6);
    EXPECT_TRUE(zend::object_write(Z_OBJ_P(obj.ptr()), ZEND_STRL("typed"), &v));
    EXPECT_EQ(zend::object_get_long(obj.ptr(), ZEND_STRL("typed")), 6);
}

TEST(ZendSlot, WriteCreatesDynamicPropertyWhenUndeclared) {
    ZvalGuard obj;
    new_slot_object(obj.ptr());
    zval v;
    ZVAL_LONG(&v, 8);
    EXPECT_TRUE(zend::object_write(Z_OBJ_P(obj.ptr()), ZEND_STRL("created"), &v));
    EXPECT_EQ(zend::object_get_long(obj.ptr(), ZEND_STRL("created")), 8);
}

TEST(ZendSlot, ArraySlotReplacesNullOfNullableArrayProperty) {
    ZvalGuard obj;
    new_slot_object(obj.ptr());
    zval *arr = zend::object_array(obj.ptr(), ZEND_STRL("maybe"));
    ASSERT_NE(arr, nullptr);
    EXPECT_EQ(Z_TYPE_P(arr), IS_ARRAY);
    EXPECT_EQ(zend_hash_num_elements(Z_ARRVAL_P(arr)), 0u);
}

TEST(ZendSlot, PropertyOffsetKeepsNameAndDeclarationMetadata) {
    ZvalGuard obj;
    new_slot_object(obj.ptr());
    static constexpr char name[] = "plain";
    zend::PropertyOffset property{name, sizeof(name) - 1};
    EXPECT_EQ(property.name(), name);
    EXPECT_EQ(property.name_length(), sizeof(name) - 1);
    EXPECT_EQ(property.info(), nullptr);
    EXPECT_FALSE(property.matches(Z_OBJ_P(obj.ptr())));

    const zend_property_info *expected_info = nullptr;
    zval *expected_slot = zend::object_slot(Z_OBJ_P(obj.ptr()), name, sizeof(name) - 1, &expected_info);
    ASSERT_NE(expected_info, nullptr);
    const zend_property_info *info = nullptr;
    // Before binding, resolving by name must still report the correct slot and declaration.
    EXPECT_EQ(property.slot(Z_OBJ_P(obj.ptr()), &info), expected_slot);
    EXPECT_EQ(info, expected_info);

    property.init(slot_class());
    EXPECT_TRUE(property.matches(Z_OBJ_P(obj.ptr())));
    EXPECT_EQ(property.info(), expected_info);
    EXPECT_EQ(property.offset(), expected_info->offset);
    EXPECT_EQ(OBJ_PROP(Z_OBJ_P(obj.ptr()), property.offset()), expected_slot);
    info = nullptr;
    EXPECT_EQ(property.slot(Z_OBJ_P(obj.ptr()), &info), expected_slot);
    EXPECT_EQ(info, expected_info);
}

TEST(ZendSlot, PropertyOffsetReadsAndInitializesDeclaredSlot) {
    ZvalGuard obj;
    new_slot_object(obj.ptr());
    zend::PropertyOffset property{ZEND_STRL("uninit")};
    property.init(slot_class());
    EXPECT_TRUE(property.matches(Z_OBJ_P(obj.ptr())));
    EXPECT_EQ(property.slot(Z_OBJ_P(obj.ptr())), OBJ_PROP(Z_OBJ_P(obj.ptr()), property.info()->offset));
    EXPECT_EQ(zend::object_get(obj.ptr(), property), &EG(uninitialized_zval));
    ASSERT_TRUE(zend::object_set(obj.ptr(), property, (zend_long) 42));
    EXPECT_EQ(Z_LVAL_P(zend::object_get(obj.ptr(), property)), 42);
    EXPECT_EQ(Z_PROP_FLAG_P(property.slot(Z_OBJ_P(obj.ptr()))) & IS_PROP_UNINIT, 0);
}

TEST(ZendSlot, PropertyOffsetPreservesReferencesAndArrayCow) {
    ZvalGuard obj;
    new_slot_object(obj.ptr());
    zend::PropertyOffset property{ZEND_STRL("maybe")};
    property.init(slot_class());
    zval *slot = property.slot(Z_OBJ_P(obj.ptr()));
    make_typed_property_ref(Z_OBJ_P(obj.ptr()), slot);
    ZvalGuard alias;
    ZVAL_COPY(alias.ptr(), slot);
    zval *array = zend::object_array(obj.ptr(), property);
    zend::array_set(array, ZEND_STRL("first"), (zend_long) 1);
    ZvalGuard copy;
    ZVAL_COPY(copy.ptr(), array);
    array = zend::object_array(obj.ptr(), property);
    zend::array_set(array, ZEND_STRL("second"), (zend_long) 2);
    EXPECT_TRUE(Z_ISREF_P(slot));
    EXPECT_EQ(zend_hash_num_elements(Z_ARRVAL_P(Z_REFVAL_P(alias.ptr()))), 2u);
    EXPECT_EQ(zend_hash_num_elements(Z_ARRVAL_P(copy.ptr())), 1u);

    zval value;
    ZVAL_NULL(&value);
    ASSERT_TRUE(zend::object_set(obj.ptr(), property, &value));
    EXPECT_TRUE(Z_ISREF_P(slot));
    EXPECT_EQ(Z_TYPE_P(Z_REFVAL_P(alias.ptr())), IS_NULL);
}

TEST(ZendSlot, PropertyOffsetArraySeparatesImmutableAndReusesUniqueValues) {
    ZvalGuard obj;
    new_slot_object(obj.ptr());
    zend::PropertyOffset property{ZEND_STRL("maybe")};
    property.init(slot_class());
    zval *slot = property.slot(Z_OBJ_P(obj.ptr()));
    ZVAL_EMPTY_ARRAY(slot);
    ASSERT_TRUE(GC_FLAGS(Z_ARRVAL_P(slot)) & IS_ARRAY_IMMUTABLE);

    zval *array = zend::object_array(obj.ptr(), property);
    ASSERT_EQ(Z_TYPE_P(array), IS_ARRAY);
    EXPECT_FALSE(GC_FLAGS(Z_ARRVAL_P(array)) & IS_ARRAY_IMMUTABLE);
    EXPECT_EQ(GC_REFCOUNT(Z_ARRVAL_P(array)), 1u);
    EXPECT_EQ(zend::object_array(obj.ptr(), property), array);

    make_typed_property_ref(Z_OBJ_P(obj.ptr()), slot);
    EXPECT_EQ(zend::object_array(obj.ptr(), property), Z_REFVAL_P(slot));
    ZvalGuard copy;
    ZVAL_COPY(copy.ptr(), Z_REFVAL_P(slot));
    array = zend::object_array(obj.ptr(), property);
    zend::array_set(array, ZEND_STRL("key"), 1);
    EXPECT_NE(Z_ARRVAL_P(array), Z_ARRVAL_P(copy.ptr()));
    EXPECT_EQ(zend_hash_num_elements(Z_ARRVAL_P(copy.ptr())), 0u);
    EXPECT_EQ(zend_hash_num_elements(Z_ARRVAL_P(Z_REFVAL_P(slot))), 1u);
}

TEST(ZendSlot, PropertyOffsetFallsBackForOtherClassesAndDynamicProperties) {
    zend::PropertyOffset property{ZEND_STRL("plain")};
    property.init(slot_class());
    ZvalGuard obj;
    ASSERT_EQ(zend_eval_string("new class { public $plain = 'other'; }", obj.ptr(), "offset_fallback"), SUCCESS);
    EXPECT_FALSE(property.matches(Z_OBJ_P(obj.ptr())));
    EXPECT_STREQ(Z_STRVAL_P(zend::object_get(obj.ptr(), property)), "other");
    ASSERT_TRUE(zend::object_set(obj.ptr(), property, (zend_long) 9));
    EXPECT_EQ(Z_LVAL_P(zend::object_get(obj.ptr(), property)), 9);

    ZvalGuard dynamic;
    object_init(dynamic.ptr());
    EXPECT_EQ(zend::object_get(dynamic.ptr(), property), &EG(uninitialized_zval));
    zend::array_set(zend::object_array(dynamic.ptr(), property), ZEND_STRL("key"), (zend_long) 3);
    EXPECT_EQ(zend_hash_num_elements(Z_ARRVAL_P(zend::object_get(dynamic.ptr(), property))), 1u);
}

TEST(ZendSlot, PropertyOffsetFallsBackForSubclassRedeclaration) {
    slot_class();
    ZvalGuard obj;
    ASSERT_EQ(zend_eval_string("new class extends ZpSlot { public $plain = 'child'; }", obj.ptr(), "offset_subclass"),
              SUCCESS);
    zend::PropertyOffset property{ZEND_STRL("plain")};
    property.init(slot_class());
    EXPECT_FALSE(property.matches(Z_OBJ_P(obj.ptr())));
    EXPECT_EQ(property.slot(Z_OBJ_P(obj.ptr())), zend::object_slot(Z_OBJ_P(obj.ptr()), ZEND_STRL("plain")));
    EXPECT_STREQ(Z_STRVAL_P(zend::object_get(obj.ptr(), property)), "child");
    ASSERT_TRUE(zend::object_set(obj.ptr(), property, (zend_long) 7));
    EXPECT_EQ(Z_LVAL_P(zend::object_get(obj.ptr(), property)), 7);
}
