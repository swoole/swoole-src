#include "test_zend.h"

#include <cstdint>
#include <limits>

using namespace swoole::test;

namespace {

void expect_integer(const zval *value, zend_long expected) {
    ASSERT_NE(value, nullptr);
    ASSERT_EQ(Z_TYPE_P(value), IS_LONG);
    EXPECT_EQ(Z_LVAL_P(value), expected);
}

zend_class_entry *integer_class() {
    static zend_class_entry *ce = [] {
        EXPECT_EQ(zend_eval_string("class ZiValues { public int $value = 0; }", nullptr, "zend_integer_test"), SUCCESS);
        ZstrGuard name("ZiValues");
        return zend_lookup_class(name.get());
    }();
    return ce;
}

template <typename T>
class ZendInteger : public ::testing::Test {};

// Include both fundamental types and fixed-width typedefs: their underlying
// types differ across the platforms supported by PHP.
using IntegerTypes = ::testing::Types<char,
                                      signed char,
                                      unsigned char,
                                      wchar_t,
                                      char16_t,
                                      char32_t,
                                      short,
                                      unsigned short,
                                      int,
                                      unsigned int,
                                      long,
                                      unsigned long,
                                      long long,
                                      unsigned long long,
                                      int8_t,
                                      uint8_t,
                                      int16_t,
                                      uint16_t,
                                      int32_t,
                                      uint32_t,
                                      int64_t,
                                      uint64_t>;
TYPED_TEST_SUITE(ZendInteger, IntegerTypes);

TYPED_TEST(ZendInteger, ArrayAndPropertyWritesKeepIntegerTypeAndValue) {
    using T = TypeParam;
    T minimum = std::numeric_limits<T>::lowest();
    T maximum = std::numeric_limits<T>::max();
    // PHP integers are signed zend_long values. Test the complete intersection
    // of the source and destination ranges without assuming a 64-bit PHP build.
    if (std::numeric_limits<T>::digits > std::numeric_limits<zend_long>::digits) {
        maximum = static_cast<T>(std::numeric_limits<zend_long>::max());
        if (std::numeric_limits<T>::is_signed) {
            minimum = static_cast<T>(std::numeric_limits<zend_long>::lowest());
        }
    }

    ArrGuard arr;
    ZvalGuard obj;
    ASSERT_NE(integer_class(), nullptr);
    ASSERT_EQ(object_init_ex(obj.ptr(), integer_class()), SUCCESS);
    ZstrGuard name("value");
    zend::PropertyOffset property{ZEND_STRL("value")};
    property.init(integer_class());
    ASSERT_TRUE(property.matches(Z_OBJ_P(obj.ptr())));
    zend_ulong index = 0;

    for (T value : {T{0}, T{1}, minimum, maximum}) {
        const zend_long expected = static_cast<zend_long>(value);
        SCOPED_TRACE(expected);
        zend::array_set(arr.ptr(), ZEND_STRL("value"), value);
        expect_integer(zend::array_get(arr.ptr(), ZEND_STRL("value")), expected);
        zend::array_set(arr.ptr(), name.get(), value);
        expect_integer(zend::array_get(arr.ptr(), name.get()), expected);
        zend::array_set(arr.ptr(), index, value);
        expect_integer(zend::array_get(arr.ptr(), index), expected);

        ASSERT_TRUE(zend::object_set(obj.ptr(), property, value));
        expect_integer(zend::object_get(obj.ptr(), property), expected);
        ASSERT_TRUE(zend::object_set(obj.ptr(), name.get(), value));
        expect_integer(zend::object_get(obj.ptr(), name.get()), expected);
        ASSERT_TRUE(zend::object_set(Z_OBJ_P(obj.ptr()), name.get(), value));
        expect_integer(zend::object_get(obj.ptr(), name.get()), expected);
        ASSERT_TRUE(zend::object_set(obj.ptr(), ZEND_STRL("value"), value));
        expect_integer(zend::object_get(obj.ptr(), ZEND_STRL("value")), expected);
        ASSERT_TRUE(zend::object_update(obj.ptr(), name.get(), value));
        expect_integer(zend::object_get(obj.ptr(), name.get()), expected);
        ASSERT_TRUE(zend::object_update(obj.ptr(), ZEND_STRL("value"), value));
        expect_integer(zend::object_get(obj.ptr(), ZEND_STRL("value")), expected);
    }
}

TEST(ZendIntegerLiterals, ZeroIsAnIntegerAndNullptrRemainsNull) {
    ArrGuard arr;
    ZstrGuard name("value");
    zend_ulong index = 0;
    // A literal 0 is also a null pointer constant; a typed variable alone would
    // not catch an ambiguous overload or selection of a pointer overload.
    zend::array_set(arr.ptr(), ZEND_STRL("value"), 0);
    expect_integer(zend::array_get(arr.ptr(), name.get()), 0);
    zend::array_set(arr.ptr(), name.get(), 0);
    expect_integer(zend::array_get(arr.ptr(), name.get()), 0);
    zend::array_set(arr.ptr(), index, 0);
    expect_integer(zend::array_get(arr.ptr(), index), 0);
    zend::array_set(arr.ptr(), name.get(), nullptr);
    EXPECT_EQ(Z_TYPE_P(zend::array_get(arr.ptr(), name.get())), IS_NULL);

    ZvalGuard obj;
    ASSERT_NE(integer_class(), nullptr);
    ASSERT_EQ(object_init_ex(obj.ptr(), integer_class()), SUCCESS);
    zend::PropertyOffset property{ZEND_STRL("value")};
    property.init(integer_class());
    ASSERT_TRUE(zend::object_set(obj.ptr(), property, 0));
    expect_integer(zend::object_get(obj.ptr(), name.get()), 0);
    ASSERT_TRUE(zend::object_set(obj.ptr(), name.get(), 0));
    expect_integer(zend::object_get(obj.ptr(), name.get()), 0);
    ASSERT_TRUE(zend::object_set(Z_OBJ_P(obj.ptr()), name.get(), 0));
    expect_integer(zend::object_get(obj.ptr(), name.get()), 0);
    ASSERT_TRUE(zend::object_set(obj.ptr(), ZEND_STRL("value"), 0));
    expect_integer(zend::object_get(obj.ptr(), name.get()), 0);
    ASSERT_TRUE(zend::object_update(obj.ptr(), name.get(), 0));
    expect_integer(zend::object_get(obj.ptr(), name.get()), 0);
}

}  // namespace
