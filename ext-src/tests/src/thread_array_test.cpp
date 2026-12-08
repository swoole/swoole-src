#include "test_zend.h"

#include <atomic>
#include <thread>
#include <vector>

#include "php_swoole_thread.h"

// The thread containers only exist in ZTS builds (SW_THREAD).
#ifdef SW_THREAD

using namespace swoole::test;

// ZendArray backs Swoole\Thread\Map and ArrayList. These tests drive the native container directly with
// scalar values. Nested arrays, resources and objects need swoole's MINIT (class entries), so they remain
// in the tests/swoole_thread phpt suite.

namespace {

struct Arr {
    ZendArray *arr = new ZendArray();

    ~Arr() {
        arr->del_ref();
    }
};

class Val {
  public:
    zval zv;

    explicit Val(zend_long v) {
        ZVAL_LONG(&zv, v);
    }

    explicit Val(double v) {
        ZVAL_DOUBLE(&zv, v);
    }

    explicit Val(const char *s) {
        ZVAL_STRING(&zv, s);
    }

    ~Val() {
        zval_ptr_dtor(&zv);
    }

    zval *ptr() {
        return &zv;
    }
};

zval get_int(ZendArray *arr, zend_long index) {
    zval ret;
    ZVAL_UNDEF(&ret);
    arr->intkey_offsetGet(index, &ret);
    return ret;
}

zval get_str(ZendArray *arr, const char *key) {
    Val k(key);
    zval ret;
    ZVAL_UNDEF(&ret);
    arr->strkey_offsetGet(k.ptr(), &ret);
    return ret;
}

zend_long count_of(ZendArray *arr) {
    zval ret;
    arr->count(&ret);
    return Z_LVAL(ret);
}

}  // namespace

// ---------------------------------------------------------------------------
// ArrayItem
// ---------------------------------------------------------------------------
TEST(ThreadArray, ItemStoresScalarsAndRoundTrips) {
    Val l(static_cast<zend_long>(-7)), d(2.5), s("text");
    zval t, f, n;
    ZVAL_TRUE(&t);
    ZVAL_FALSE(&f);
    ZVAL_NULL(&n);

    ArrayItem items[] = {ArrayItem(l.ptr()), ArrayItem(d.ptr()), ArrayItem(s.ptr()), ArrayItem(&t), ArrayItem(&f), ArrayItem(&n)};
    zval out;

    items[0].fetch(&out);
    EXPECT_EQ(Z_LVAL(out), -7);
    items[1].fetch(&out);
    EXPECT_DOUBLE_EQ(Z_DVAL(out), 2.5);
    items[2].fetch(&out);
    ASSERT_EQ(Z_TYPE(out), IS_STRING);
    EXPECT_STREQ(Z_STRVAL(out), "text");
    // fetch() returns a request-local copy, not the persistent buffer.
    EXPECT_NE(Z_STR(out), items[2].value.str);
    zval_ptr_dtor(&out);
    items[3].fetch(&out);
    EXPECT_EQ(Z_TYPE(out), IS_TRUE);
    items[4].fetch(&out);
    EXPECT_EQ(Z_TYPE(out), IS_FALSE);
}

TEST(ThreadArray, ItemStringIsPersistentAndReleased) {
    Val s("persistent");
    auto *item = new ArrayItem(s.ptr());
    ASSERT_EQ(item->type, static_cast<uint32_t>(IS_STRING));
    EXPECT_TRUE((GC_FLAGS(item->value.str) & IS_STR_PERSISTENT) != 0);
    // The source string is copied, never shared across threads.
    EXPECT_NE(item->value.str, Z_STR_P(s.ptr()));
    EXPECT_ZVAL_REFCOUNT(s.ptr(), 1);
    delete item;
}

TEST(ThreadArray, ItemEqualsComparesOnlyNumbers) {
    Val l(static_cast<zend_long>(3)), d(1.5);
    ArrayItem li(l.ptr()), di(d.ptr());
    EXPECT_TRUE(li.equals(l.ptr()));
    Val other(static_cast<zend_long>(4));
    EXPECT_FALSE(li.equals(other.ptr()));
    EXPECT_TRUE(di.equals(d.ptr()));
    // A different type never matches, whatever the values are.
    EXPECT_FALSE(li.equals(d.ptr()));
}

TEST(ThreadArray, ItemCreateKeepsKeyPersistent) {
    Val l(static_cast<zend_long>(1));
    ZstrGuard key("key");
    auto item = ArrayItem::create(l.ptr());
    ASSERT_NE(item, nullptr);
    item->setKey(key.get());
    ASSERT_NE(item->key, nullptr);
    EXPECT_STREQ(ZSTR_VAL(item->key), "key");
    EXPECT_NE(item->key, key.get());
    EXPECT_TRUE((GC_FLAGS(item->key) & IS_STR_PERSISTENT) != 0);
}

// ---------------------------------------------------------------------------
// string / integer keyed access
// ---------------------------------------------------------------------------
TEST(ThreadArray, StrkeySetGetExistsUnset) {
    Arr a;
    Val key("k"), v1(static_cast<zend_long>(1)), v2("two");

    a.arr->strkey_offsetSet(key.ptr(), v1.ptr());
    zval out;
    a.arr->strkey_offsetExists(key.ptr(), &out);
    EXPECT_EQ(Z_TYPE(out), IS_TRUE);
    out = get_str(a.arr, "k");
    EXPECT_EQ(Z_LVAL(out), 1);

    a.arr->strkey_offsetSet(key.ptr(), v2.ptr());  // update replaces and frees the old item
    out = get_str(a.arr, "k");
    ASSERT_EQ(Z_TYPE(out), IS_STRING);
    EXPECT_STREQ(Z_STRVAL(out), "two");
    zval_ptr_dtor(&out);
    EXPECT_EQ(count_of(a.arr), 1);

    a.arr->strkey_offsetUnset(key.ptr());
    a.arr->strkey_offsetExists(key.ptr(), &out);
    EXPECT_EQ(Z_TYPE(out), IS_FALSE);
    EXPECT_EQ(count_of(a.arr), 0);
    // Removing an absent key is a no-op.
    a.arr->strkey_offsetUnset(key.ptr());
}

TEST(ThreadArray, MissingKeyLeavesReturnValueUntouched) {
    Arr a;
    zval out;
    ZVAL_LONG(&out, 99);
    Val key("none");
    a.arr->strkey_offsetGet(key.ptr(), &out);
    EXPECT_EQ(Z_LVAL(out), 99);
    a.arr->intkey_offsetGet(5, &out);
    EXPECT_EQ(Z_LVAL(out), 99);
}

TEST(ThreadArray, IntkeySetGetExistsUnset) {
    Arr a;
    Val v(static_cast<zend_long>(10));
    a.arr->intkey_offsetSet(42, v.ptr());
    zval out;
    a.arr->intkey_offsetExists(42, &out);
    EXPECT_EQ(Z_TYPE(out), IS_TRUE);
    out = get_int(a.arr, 42);
    EXPECT_EQ(Z_LVAL(out), 10);
    a.arr->intkey_offsetUnset(42);
    a.arr->intkey_offsetExists(42, &out);
    EXPECT_EQ(Z_TYPE(out), IS_FALSE);
}

TEST(ThreadArray, AddRejectsDuplicates) {
    Arr a;
    Val key("k"), v1(static_cast<zend_long>(1)), v2(static_cast<zend_long>(2));
    zval out;
    a.arr->strkey_add(key.ptr(), v1.ptr(), &out);
    EXPECT_EQ(Z_TYPE(out), IS_TRUE);
    a.arr->strkey_add(key.ptr(), v2.ptr(), &out);
    EXPECT_EQ(Z_TYPE(out), IS_FALSE);
    out = get_str(a.arr, "k");
    EXPECT_EQ(Z_LVAL(out), 1);

    a.arr->intkey_add(7, v1.ptr(), &out);
    EXPECT_EQ(Z_TYPE(out), IS_TRUE);
    a.arr->intkey_add(7, v2.ptr(), &out);
    EXPECT_EQ(Z_TYPE(out), IS_FALSE);
    EXPECT_EQ(count_of(a.arr), 2);
}

TEST(ThreadArray, UpdateRequiresExistingKey) {
    Arr a;
    Val key("k"), v1(static_cast<zend_long>(1)), v2(static_cast<zend_long>(2));
    zval out;
    a.arr->strkey_update(key.ptr(), v1.ptr(), &out);
    EXPECT_EQ(Z_TYPE(out), IS_FALSE);
    a.arr->intkey_update(3, v1.ptr(), &out);
    EXPECT_EQ(Z_TYPE(out), IS_FALSE);
    EXPECT_EQ(count_of(a.arr), 0);

    a.arr->strkey_offsetSet(key.ptr(), v1.ptr());
    a.arr->strkey_update(key.ptr(), v2.ptr(), &out);
    EXPECT_EQ(Z_TYPE(out), IS_TRUE);
    out = get_str(a.arr, "k");
    EXPECT_EQ(Z_LVAL(out), 2);

    a.arr->intkey_offsetSet(3, v1.ptr());
    a.arr->intkey_update(3, v2.ptr(), &out);
    EXPECT_EQ(Z_TYPE(out), IS_TRUE);
    out = get_int(a.arr, 3);
    EXPECT_EQ(Z_LVAL(out), 2);
}

// ---------------------------------------------------------------------------
// incr / decr
// ---------------------------------------------------------------------------
TEST(ThreadArray, IncrCreatesThenAccumulatesLongs) {
    Arr a;
    Val key("n"), five(static_cast<zend_long>(5)), two(static_cast<zend_long>(2));
    zval out;
    a.arr->strkey_incr(key.ptr(), five.ptr(), &out);
    EXPECT_EQ(Z_LVAL(out), 5);
    a.arr->strkey_incr(key.ptr(), two.ptr(), &out);
    EXPECT_EQ(Z_LVAL(out), 7);
    a.arr->strkey_decr(key.ptr(), five.ptr(), &out);
    EXPECT_EQ(Z_LVAL(out), 2);

    a.arr->intkey_incr(1, five.ptr(), &out);
    EXPECT_EQ(Z_LVAL(out), 5);
    a.arr->intkey_decr(1, two.ptr(), &out);
    EXPECT_EQ(Z_LVAL(out), 3);
}

TEST(ThreadArray, IncrOnDoubleKeepsDoubleType) {
    Arr a;
    Val d(1.5), step(0.25);
    zval out;
    a.arr->intkey_incr(0, d.ptr(), &out);
    EXPECT_DOUBLE_EQ(Z_DVAL(out), 1.5);
    a.arr->intkey_incr(0, step.ptr(), &out);
    EXPECT_DOUBLE_EQ(Z_DVAL(out), 1.75);
    a.arr->intkey_decr(0, step.ptr(), &out);
    EXPECT_DOUBLE_EQ(Z_DVAL(out), 1.5);
}

TEST(ThreadArray, IncrOnNonNumberReturnsFalse) {
    Arr a;
    Val key("s"), s("text"), one(static_cast<zend_long>(1));
    a.arr->strkey_offsetSet(key.ptr(), s.ptr());
    zval out;
    a.arr->strkey_incr(key.ptr(), one.ptr(), &out);
    EXPECT_EQ(Z_TYPE(out), IS_FALSE);
    out = get_str(a.arr, "s");
    EXPECT_STREQ(Z_STRVAL(out), "text");
    zval_ptr_dtor(&out);
}

// ---------------------------------------------------------------------------
// list semantics (index_*)
// ---------------------------------------------------------------------------
TEST(ThreadArray, IndexOffsetSetAppendsAtEndAndRejectsGaps) {
    Arr a;
    Val v0(static_cast<zend_long>(10)), v1(static_cast<zend_long>(11)), v2(static_cast<zend_long>(12));
    EXPECT_TRUE(a.arr->index_offsetSet(-1, v0.ptr()));  // -1 appends
    EXPECT_TRUE(a.arr->index_offsetSet(1, v1.ptr()));   // == count appends
    EXPECT_FALSE(a.arr->index_offsetSet(5, v2.ptr()));  // leaves a gap
    EXPECT_FALSE(a.arr->index_offsetSet(-2, v2.ptr()));
    EXPECT_EQ(count_of(a.arr), 2);

    EXPECT_TRUE(a.arr->index_offsetSet(0, v2.ptr()));  // in-range index replaces
    zval out;
    ASSERT_TRUE(a.arr->index_offsetGet(0, &out));
    EXPECT_EQ(Z_LVAL(out), 12);
    EXPECT_EQ(count_of(a.arr), 2);
}

TEST(ThreadArray, IndexOffsetGetReportsRange) {
    Arr a;
    Val v(static_cast<zend_long>(1));
    a.arr->append(v.ptr());
    zval out;
    ZVAL_NULL(&out);
    EXPECT_TRUE(a.arr->index_offsetGet(0, &out));
    EXPECT_FALSE(a.arr->index_offsetGet(1, &out));
    EXPECT_FALSE(a.arr->index_offsetGet(-1, &out));
}

TEST(ThreadArray, IndexOffsetUnsetShiftsFollowingItems) {
    Arr a;
    for (zend_long i = 0; i < 4; i++) {
        Val v(i * 10);
        a.arr->append(v.ptr());
    }
    a.arr->index_offsetUnset(1);
    EXPECT_EQ(count_of(a.arr), 3);
    zval out = get_int(a.arr, 0);
    EXPECT_EQ(Z_LVAL(out), 0);
    out = get_int(a.arr, 1);
    EXPECT_EQ(Z_LVAL(out), 20);
    out = get_int(a.arr, 2);
    EXPECT_EQ(Z_LVAL(out), 30);

    // Out-of-range unset changes nothing, and the list can keep growing from the new end.
    a.arr->index_offsetUnset(9);
    a.arr->index_offsetUnset(-1);
    EXPECT_EQ(count_of(a.arr), 3);
    Val tail(static_cast<zend_long>(99));
    EXPECT_TRUE(a.arr->index_offsetSet(-1, tail.ptr()));
    out = get_int(a.arr, 3);
    EXPECT_EQ(Z_LVAL(out), 99);

    zval exists;
    a.arr->index_offsetExists(3, &exists);
    EXPECT_EQ(Z_TYPE(exists), IS_TRUE);
    a.arr->index_offsetExists(4, &exists);
    EXPECT_EQ(Z_TYPE(exists), IS_FALSE);
}

TEST(ThreadArray, IndexIncrUpdatesAppendsAndValidates) {
    Arr a;
    Val one(static_cast<zend_long>(1)), null_key(static_cast<zend_long>(0));
    zval null_zv;
    ZVAL_NULL(&null_zv);
    zval out;

    EXPECT_TRUE(a.arr->index_incr(&null_zv, one.ptr(), &out));  // null key appends
    EXPECT_EQ(Z_LVAL(out), 1);
    EXPECT_TRUE(a.arr->index_incr(null_key.ptr(), one.ptr(), &out));
    EXPECT_EQ(Z_LVAL(out), 2);
    EXPECT_TRUE(a.arr->index_decr(null_key.ptr(), one.ptr(), &out));
    EXPECT_EQ(Z_LVAL(out), 1);

    Val far(static_cast<zend_long>(9));
    EXPECT_FALSE(a.arr->index_incr(far.ptr(), one.ptr(), &out));
    EXPECT_EQ(count_of(a.arr), 1);
}

// ---------------------------------------------------------------------------
// bulk views
// ---------------------------------------------------------------------------
TEST(ThreadArray, KeysValuesToArrayPreserveOrderAndTypes) {
    Arr a;
    Val one(static_cast<zend_long>(1)), two("two");
    Val sk("name");
    a.arr->strkey_offsetSet(sk.ptr(), one.ptr());
    a.arr->intkey_offsetSet(5, two.ptr());

    zval keys, values, all;
    a.arr->keys(&keys);
    ASSERT_EQ(zend_hash_num_elements(Z_ARRVAL(keys)), 2u);
    EXPECT_STREQ(Z_STRVAL_P(zend_hash_index_find(Z_ARRVAL(keys), 0)), "name");
    EXPECT_EQ(Z_LVAL_P(zend_hash_index_find(Z_ARRVAL(keys), 1)), 5);

    a.arr->values(&values);
    ASSERT_EQ(zend_hash_num_elements(Z_ARRVAL(values)), 2u);
    EXPECT_EQ(Z_LVAL_P(zend_hash_index_find(Z_ARRVAL(values), 0)), 1);
    EXPECT_STREQ(Z_STRVAL_P(zend_hash_index_find(Z_ARRVAL(values), 1)), "two");

    a.arr->to_array(&all);
    EXPECT_EQ(Z_LVAL_P(zend_hash_str_find(Z_ARRVAL(all), ZEND_STRL("name"))), 1);
    EXPECT_STREQ(Z_STRVAL_P(zend_hash_index_find(Z_ARRVAL(all), 5)), "two");

    zval_ptr_dtor(&keys);
    zval_ptr_dtor(&values);
    zval_ptr_dtor(&all);
}

TEST(ThreadArray, KeysOfEmptyAndListArray) {
    Arr a;
    zval keys;
    a.arr->keys(&keys);
    EXPECT_EQ(zend_hash_num_elements(Z_ARRVAL(keys)), 0u);
    zval_ptr_dtor(&keys);

    for (zend_long i = 0; i < 3; i++) {
        Val v(i);
        a.arr->append(v.ptr());
    }
    a.arr->keys(&keys);
    ASSERT_EQ(zend_hash_num_elements(Z_ARRVAL(keys)), 3u);
    EXPECT_EQ(Z_LVAL_P(zend_hash_index_find(Z_ARRVAL(keys), 2)), 2);
    zval_ptr_dtor(&keys);
}

TEST(ThreadArray, FindReturnsKeyOfNumericMatch) {
    Arr a;
    Val v1(static_cast<zend_long>(1)), v2(2.5);
    Val sk("pi");
    a.arr->intkey_offsetSet(3, v1.ptr());
    a.arr->strkey_offsetSet(sk.ptr(), v2.ptr());

    zval out;
    ZVAL_FALSE(&out);
    Val needle(static_cast<zend_long>(1));
    a.arr->find(needle.ptr(), &out);
    EXPECT_EQ(Z_LVAL(out), 3);

    Val dneedle(2.5);
    a.arr->find(dneedle.ptr(), &out);
    ASSERT_EQ(Z_TYPE(out), IS_STRING);
    EXPECT_STREQ(Z_STRVAL(out), "pi");
    zval_ptr_dtor(&out);

    ZVAL_FALSE(&out);
    Val missing(static_cast<zend_long>(42));
    a.arr->find(missing.ptr(), &out);
    EXPECT_EQ(Z_TYPE(out), IS_FALSE);
}

TEST(ThreadArray, SortOrdersMixedNumbersAndRenumbers) {
    Arr a;
    Val v3(static_cast<zend_long>(3)), v1(1.5), v2(static_cast<zend_long>(2));
    a.arr->append(v3.ptr());
    a.arr->append(v1.ptr());
    a.arr->append(v2.ptr());
    a.arr->sort(true);

    zval values;
    a.arr->values(&values);
    EXPECT_DOUBLE_EQ(Z_DVAL_P(zend_hash_index_find(Z_ARRVAL(values), 0)), 1.5);
    EXPECT_EQ(Z_LVAL_P(zend_hash_index_find(Z_ARRVAL(values), 1)), 2);
    EXPECT_EQ(Z_LVAL_P(zend_hash_index_find(Z_ARRVAL(values), 2)), 3);
    zval_ptr_dtor(&values);
}

TEST(ThreadArray, SortComparesStringsWithPhpSemantics) {
    Arr a;
    Val s10("10"), s9("9"), sa("a");
    a.arr->append(s10.ptr());
    a.arr->append(sa.ptr());
    a.arr->append(s9.ptr());
    a.arr->sort(true);

    zval values;
    a.arr->values(&values);
    // "9" < "10" numerically, and both sort before the non-numeric "a".
    EXPECT_STREQ(Z_STRVAL_P(zend_hash_index_find(Z_ARRVAL(values), 0)), "9");
    EXPECT_STREQ(Z_STRVAL_P(zend_hash_index_find(Z_ARRVAL(values), 1)), "10");
    EXPECT_STREQ(Z_STRVAL_P(zend_hash_index_find(Z_ARRVAL(values), 2)), "a");
    zval_ptr_dtor(&values);
}

// Regression: fetch() had no IS_NULL case, so values()/to_array() inserted an uninitialized zval for nulls.
TEST(ThreadArray, NullItemsAreFetchedAsNull) {
    Arr a;
    zval null_zv;
    ZVAL_NULL(&null_zv);
    a.arr->append(&null_zv);

    zval values, all;
    a.arr->values(&values);
    ASSERT_EQ(zend_hash_num_elements(Z_ARRVAL(values)), 1u);
    EXPECT_EQ(Z_TYPE_P(zend_hash_index_find(Z_ARRVAL(values), 0)), IS_NULL);
    a.arr->to_array(&all);
    EXPECT_EQ(Z_TYPE_P(zend_hash_index_find(Z_ARRVAL(all), 0)), IS_NULL);
    zval_ptr_dtor(&values);
    zval_ptr_dtor(&all);

    zval out = get_int(a.arr, 0);
    EXPECT_EQ(Z_TYPE(out), IS_NULL);
}

// Regression: compare() used to read Z_STRLEN_P() from the ArrayItem pointer instead of the stored string.
TEST(ThreadArray, SortNullAgainstString) {
    Arr a;
    zval null_zv;
    ZVAL_NULL(&null_zv);
    Val s("x");
    a.arr->append(s.ptr());
    a.arr->append(&null_zv);
    a.arr->sort(true);
    zval first = get_int(a.arr, 0);
    EXPECT_EQ(Z_TYPE(first), IS_NULL);

    // An empty string is equal to null, so the order of the pair is stable either way.
    Arr b;
    Val empty("");
    b.arr->append(empty.ptr());
    b.arr->append(&null_zv);
    b.arr->sort(true);
    EXPECT_EQ(count_of(b.arr), 2);
}

// ---------------------------------------------------------------------------
// conversion from PHP arrays, clean, add()
// ---------------------------------------------------------------------------
TEST(ThreadArray, FromConvertsMapAndList) {
    ArrGuard src;
    zend::array_set(src.ptr(), ZEND_STRL("a"), static_cast<zend_long>(1));
    zend::array_set(src.ptr(), ZEND_STRL("b"), static_cast<zend_long>(2));

    ZendArray *map = ZendArray::from(Z_ARRVAL_P(src.ptr()));
    ASSERT_NE(map, nullptr);
    EXPECT_EQ(count_of(map), 2);
    zval out = get_str(map, "b");
    EXPECT_EQ(Z_LVAL(out), 2);
    map->del_ref();

    ArrGuard list;
    add_next_index_long(list.ptr(), 5);
    add_next_index_double(list.ptr(), 6.5);
    ZendArray *copy = ZendArray::from(Z_ARRVAL_P(list.ptr()));
    ASSERT_NE(copy, nullptr);
    out = get_int(copy, 1);
    EXPECT_DOUBLE_EQ(Z_DVAL(out), 6.5);
    copy->del_ref();
}

TEST(ThreadArray, FromDereferencesAndLeavesSourceUntouched) {
    ArrGuard src;
    zval inner;
    ZVAL_LONG(&inner, 8);
    ZVAL_MAKE_REF(&inner);
    add_assoc_zval(src.ptr(), "r", &inner);  // reference slot, as produced by `$a['r'] = &$x`

    ZendArray *copy = ZendArray::from(Z_ARRVAL_P(src.ptr()));
    ASSERT_NE(copy, nullptr);
    zval out = get_str(copy, "r");
    EXPECT_EQ(Z_LVAL(out), 8);
    copy->del_ref();

    EXPECT_FALSE(GC_IS_RECURSIVE(Z_ARRVAL_P(src.ptr())));
}

TEST(ThreadArray, FromEmptyArray) {
    ArrGuard src;
    ZendArray *copy = ZendArray::from(Z_ARRVAL_P(src.ptr()));
    ASSERT_NE(copy, nullptr);
    EXPECT_EQ(count_of(copy), 0);
    copy->del_ref();
}

TEST(ThreadArray, CleanRemovesEverythingAndStaysUsable) {
    Arr a;
    Val v(static_cast<zend_long>(1));
    a.arr->append(v.ptr());
    a.arr->intkey_offsetSet(10, v.ptr());
    a.arr->clean();
    EXPECT_EQ(count_of(a.arr), 0);
    EXPECT_TRUE(a.arr->index_offsetSet(-1, v.ptr()));
    EXPECT_EQ(count_of(a.arr), 1);
}

TEST(ThreadArray, AddWithZendStringKeyAndIndex) {
    Arr a;
    Val v(static_cast<zend_long>(1));
    ZstrGuard key("k");
    EXPECT_TRUE(a.arr->add(key.get(), v.ptr()));
    EXPECT_FALSE(a.arr->add(key.get(), v.ptr()));
    EXPECT_TRUE(a.arr->add(static_cast<zend_long>(4), v.ptr()));
    EXPECT_FALSE(a.arr->add(static_cast<zend_long>(4), v.ptr()));
    EXPECT_TRUE(a.arr->strkey_exists(*std::make_unique<zend::String>("k", 1)));
    EXPECT_TRUE(a.arr->intkey_exists(4));
    EXPECT_FALSE(a.arr->intkey_exists(5));
}

// ---------------------------------------------------------------------------
// resource lifetime and concurrency
// ---------------------------------------------------------------------------
TEST(ThreadArray, ResourceRefCountKeepsArrayAlive) {
    ZendArray *arr = new ZendArray();
    arr->add_ref();
    arr->del_ref();
    Val v(static_cast<zend_long>(1));
    arr->append(v.ptr());  // still alive after one reference was dropped
    EXPECT_EQ(count_of(arr), 1);
    arr->del_ref();
}

// Worker threads never enter the PHP runtime, so only operations that stay native are used here.
TEST(ThreadArray, ConcurrentIncrIsAtomicPerKey) {
    Arr a;
    constexpr int kThreads = 4;
    constexpr int kIterations = 2000;
    std::vector<std::thread> threads;
    for (int t = 0; t < kThreads; t++) {
        threads.emplace_back([&a] {
            zval one, ret;
            ZVAL_LONG(&one, 1);
            for (int i = 0; i < kIterations; i++) {
                a.arr->intkey_incr(i % 3, &one, &ret);
            }
        });
    }
    for (auto &th : threads) {
        th.join();
    }

    zend_long total = 0;
    for (zend_long k = 0; k < 3; k++) {
        zval out = get_int(a.arr, k);
        total += Z_LVAL(out);
    }
    EXPECT_EQ(total, kThreads * kIterations);
}

TEST(ThreadArray, ConcurrentReadersSeeConsistentCount) {
    Arr a;
    std::atomic<bool> stop{false};
    std::atomic<int> bad{0};

    std::vector<std::thread> readers;
    for (int i = 0; i < 3; i++) {
        readers.emplace_back([&] {
            zval ret;
            while (!stop) {
                a.arr->count(&ret);
                if (Z_LVAL(ret) < 0 || Z_LVAL(ret) > 200) {
                    bad++;
                }
            }
        });
    }

    zval one, ret;
    ZVAL_LONG(&one, 1);
    for (int i = 0; i < 200; i++) {
        a.arr->intkey_incr(i, &one, &ret);
    }
    stop = true;
    for (auto &th : readers) {
        th.join();
    }
    EXPECT_EQ(bad.load(), 0);
    EXPECT_EQ(count_of(a.arr), 200);
}

#endif  // SW_THREAD
