#include "test_zend.h"

#include <cstdint>
#include <limits>

using namespace swoole::test;

namespace {

// Test registrations are removed before request teardown; production calls run in MINIT.
class ConstantGuard {
    const char *name_;

  public:
    explicit ConstantGuard(const char *name) : name_(name) {}

    ~ConstantGuard() {
        zend_hash_str_del(EG(zend_constants), name_, strlen(name_));
    }

    zend_constant *get() const {
        return static_cast<zend_constant *>(zend_hash_str_find_ptr(EG(zend_constants), name_, strlen(name_)));
    }

    ConstantGuard(const ConstantGuard &) = delete;
    ConstantGuard &operator=(const ConstantGuard &) = delete;
};

// Use the same interned-string storage mode as MINIT, including in debug builds.
class ZendConstant : public ::testing::Test {
  protected:
    void SetUp() override {
        zend_interned_strings_switch_storage(false);
    }

    void TearDown() override {
        zend_interned_strings_switch_storage(true);
    }
};

template <typename T>
class ZendConstantInteger : public ZendConstant {};

using ConstantIntegerTypes = ::testing::Types<char,
                                              signed char,
                                              unsigned char,
                                              short,
                                              unsigned short,
                                              int,
                                              unsigned int,
                                              long,
                                              unsigned long,
                                              long long,
                                              unsigned long long,
                                              int32_t,
                                              uint32_t,
                                              int64_t,
                                              uint64_t>;
TYPED_TEST_SUITE(ZendConstantInteger, ConstantIntegerTypes);

enum LegacyConstant { LEGACY_NEGATIVE = -7 };
enum class ScopedConstant : uint64_t { LARGE = UINT64_MAX };

}  // namespace

TYPED_TEST(ZendConstantInteger, ConvertsLikeRegisterLongConstant) {
    using T = TypeParam;
    for (T value : {T{0}, T{1}, std::numeric_limits<T>::lowest(), std::numeric_limits<T>::max()}) {
        ConstantGuard constant("SW_EXT_CONSTANT_INTEGER");
        zend::add_constant("SW_EXT_CONSTANT_INTEGER", value);
        zend_constant *entry = constant.get();
        ASSERT_NE(entry, nullptr);
        ASSERT_EQ(Z_TYPE(entry->value), IS_LONG);
        EXPECT_EQ(Z_LVAL(entry->value), static_cast<zend_long>(value));
    }
}

TEST_F(ZendConstant, EnumsRemainIntegers) {
    ConstantGuard legacy("SW_EXT_CONSTANT_ENUM");
    ConstantGuard scoped("SW_EXT_CONSTANT_SCOPED_ENUM");
    zend::add_constant("SW_EXT_CONSTANT_ENUM", LEGACY_NEGATIVE);
    zend::add_constant("SW_EXT_CONSTANT_SCOPED_ENUM", ScopedConstant::LARGE);
    ASSERT_NE(legacy.get(), nullptr);
    ASSERT_NE(scoped.get(), nullptr);
    ASSERT_EQ(Z_TYPE(legacy.get()->value), IS_LONG);
    ASSERT_EQ(Z_TYPE(scoped.get()->value), IS_LONG);
    EXPECT_EQ(Z_LVAL(legacy.get()->value), -7);
    EXPECT_EQ(Z_LVAL(scoped.get()->value), static_cast<zend_long>(ScopedConstant::LARGE));
}

TEST_F(ZendConstant, NullAndBooleansKeepTheirTypes) {
    ConstantGuard null_value("SW_EXT_CONSTANT_NULL");
    ConstantGuard false_value("SW_EXT_CONSTANT_FALSE");
    ConstantGuard true_value("SW_EXT_CONSTANT_TRUE");
    zend::add_constant("SW_EXT_CONSTANT_NULL", nullptr);
    zend::add_constant("SW_EXT_CONSTANT_FALSE", false);
    zend::add_constant("SW_EXT_CONSTANT_TRUE", true);
    ASSERT_NE(null_value.get(), nullptr);
    ASSERT_NE(false_value.get(), nullptr);
    ASSERT_NE(true_value.get(), nullptr);
    EXPECT_EQ(Z_TYPE(null_value.get()->value), IS_NULL);
    EXPECT_EQ(Z_TYPE(false_value.get()->value), IS_FALSE);
    EXPECT_EQ(Z_TYPE(true_value.get()->value), IS_TRUE);
}

TEST_F(ZendConstant, FloatingPointValuesBecomeDoubles) {
    ConstantGuard single("SW_EXT_CONSTANT_FLOAT");
    ConstantGuard standard("SW_EXT_CONSTANT_DOUBLE");
    ConstantGuard extended("SW_EXT_CONSTANT_LONG_DOUBLE");
    zend::add_constant("SW_EXT_CONSTANT_FLOAT", 0.25f);
    zend::add_constant("SW_EXT_CONSTANT_DOUBLE", 0.001);
    zend::add_constant("SW_EXT_CONSTANT_LONG_DOUBLE", 0.5L);
    ASSERT_NE(single.get(), nullptr);
    ASSERT_NE(standard.get(), nullptr);
    ASSERT_NE(extended.get(), nullptr);
    ASSERT_EQ(Z_TYPE(single.get()->value), IS_DOUBLE);
    ASSERT_EQ(Z_TYPE(standard.get()->value), IS_DOUBLE);
    ASSERT_EQ(Z_TYPE(extended.get()->value), IS_DOUBLE);
    EXPECT_DOUBLE_EQ(Z_DVAL(single.get()->value), 0.25);
    EXPECT_DOUBLE_EQ(Z_DVAL(standard.get()->value), 0.001);
    EXPECT_DOUBLE_EQ(Z_DVAL(extended.get()->value), 0.5);
}

TEST_F(ZendConstant, StringStorageIsCopiedAndPersistent) {
    ConstantGuard constant("SW_EXT_CONSTANT_STRING");
    char buffer[] = "caller-owned";
    const char *name = "SW_EXT_CONSTANT_STRING";
    zend::add_constant(name, buffer);
    buffer[0] = 'X';

    ASSERT_NE(constant.get(), nullptr);
    ASSERT_EQ(Z_TYPE(constant.get()->value), IS_STRING);
    EXPECT_STREQ(Z_STRVAL(constant.get()->value), "caller-owned");
    EXPECT_TRUE(GC_FLAGS(Z_STR(constant.get()->value)) & IS_STR_PERSISTENT);
}

TEST_F(ZendConstant, ExplicitStringLengthPreservesBinaryData) {
    ConstantGuard binary("SW_EXT_CONSTANT_BINARY");
    ConstantGuard c_string("SW_EXT_CONSTANT_C_STRING");
    ConstantGuard empty("SW_EXT_CONSTANT_EMPTY");
    const char value[] = {'a', '\0', 'b', '\0'};
    zend::add_constant("SW_EXT_CONSTANT_BINARY", value, 3);
    zend::add_constant("SW_EXT_CONSTANT_C_STRING", value);
    zend::add_constant("SW_EXT_CONSTANT_EMPTY", value, 0);
    ASSERT_NE(binary.get(), nullptr);
    ASSERT_NE(c_string.get(), nullptr);
    ASSERT_NE(empty.get(), nullptr);
    ASSERT_EQ(Z_TYPE(binary.get()->value), IS_STRING);
    EXPECT_EQ(Z_STRLEN(binary.get()->value), 3u);
    EXPECT_EQ(memcmp(Z_STRVAL(binary.get()->value), value, 3), 0);
    EXPECT_EQ(Z_STRLEN(c_string.get()->value), 1u);
    EXPECT_EQ(Z_STRLEN(empty.get()->value), 0u);
}

TEST_F(ZendConstant, FlagsModuleAndCaseSensitivityMatchTheMacros) {
    ConstantGuard constant("SW_EXT_CONSTANT_METADATA");
    zend::add_constant("SW_EXT_CONSTANT_METADATA", 7);
    ASSERT_NE(constant.get(), nullptr);
    EXPECT_EQ(ZEND_CONSTANT_FLAGS(constant.get()), CONST_CS | CONST_PERSISTENT);
    EXPECT_EQ(ZEND_CONSTANT_MODULE_NUMBER(constant.get()), sw_module_number());
    EXPECT_TRUE(GC_FLAGS(constant.get()->name) & IS_STR_PERSISTENT);
    EXPECT_EQ(zend_get_constant_str(ZEND_STRL("sw_ext_constant_metadata")), nullptr);
}

TEST_F(ZendConstant, DuplicateRegistrationKeepsTheOriginalValue) {
    ConstantGuard constant("SW_EXT_CONSTANT_DUPLICATE");
    zend::add_constant("SW_EXT_CONSTANT_DUPLICATE", "original");
    // The warning is covered by PHPT; keep the embed test output quiet.
    int reporting = EG(error_reporting);
    EG(error_reporting) = 0;
    zend::add_constant("SW_EXT_CONSTANT_DUPLICATE", "replacement");
    EG(error_reporting) = reporting;
    ASSERT_NE(constant.get(), nullptr);
    ASSERT_EQ(Z_TYPE(constant.get()->value), IS_STRING);
    EXPECT_STREQ(Z_STRVAL(constant.get()->value), "original");
}
