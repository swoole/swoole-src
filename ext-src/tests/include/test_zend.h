#pragma once

// PHP embed SAPI entry points. The header has its own BEGIN/END_EXTERN_C guards;
// wrapping it keeps the C++ declarations consistent with the standalone PoC.
extern "C" {
#include "sapi/embed/php_embed.h"
}

#include "php_swoole_cxx.h"
#include "php_swoole_http.h"

#include <gtest/gtest.h>

#include <cstring>
#include <string>

namespace swoole {
namespace test {

// ---------------------------------------------------------------------------
// Refcount probes
// ---------------------------------------------------------------------------
// Non-refcounted zvals (long/bool/null) have no refcount; report 1 so tests can
// assert "unchanged" uniformly.
static inline uint32_t zval_refcount(const zval *zv) {
    return Z_REFCOUNTED_P(zv) ? Z_REFCOUNT_P(zv) : 1;
}

static inline uint32_t zstr_refcount(const zend_string *str) {
    return GC_REFCOUNT(str);
}

// ---------------------------------------------------------------------------
// RAII fixtures
// ---------------------------------------------------------------------------
// A zval owned by the test. Construct empty and fill it, or copy an existing zval.
class ZvalGuard {
  public:
    zval value;

    ZvalGuard() {
        ZVAL_UNDEF(&value);
    }

    explicit ZvalGuard(zval *v) {
        ZVAL_COPY(&value, v);
    }

    ~ZvalGuard() {
        zval_ptr_dtor(&value);
    }

    zval *ptr() {
        return &value;
    }

    // Destroy early (e.g. to observe a refcount dropping) without a double free
    // when the guard itself goes out of scope.
    void release() {
        zval_ptr_dtor(&value);
        ZVAL_UNDEF(&value);
    }

    ZvalGuard(const ZvalGuard &) = delete;
    ZvalGuard &operator=(const ZvalGuard &) = delete;
};

// An array zval owned by the test.
class ArrGuard {
  public:
    zval value;

    ArrGuard() {
        array_init(&value);
    }

    ~ArrGuard() {
        zval_ptr_dtor(&value);
    }

    zval *ptr() {
        return &value;
    }

    void release() {
        zval_ptr_dtor(&value);
        ZVAL_UNDEF(&value);
    }

    ArrGuard(const ArrGuard &) = delete;
    ArrGuard &operator=(const ArrGuard &) = delete;
};

// A non-interned, non-persistent zend_string owned by the test. Refcounts on
// interned strings are immutable, so fixtures must never use those.
class ZstrGuard {
  public:
    zend_string *str = nullptr;

    explicit ZstrGuard(const char *s) {
        str = zend_string_init(s, strlen(s), false);
    }

    explicit ZstrGuard(const char *s, size_t len) {
        str = zend_string_init(s, len, false);
    }

    ~ZstrGuard() {
        if (str) {
            zend_string_release(str);
        }
    }

    zend_string *get() const {
        return str;
    }

    ZstrGuard(const ZstrGuard &) = delete;
    ZstrGuard &operator=(const ZstrGuard &) = delete;
};

// A string zval with a single reference, owned by the caller's ZvalGuard.
static inline void make_string(zval *zv, const char *s) {
    ZVAL_STRING(zv, s);
}

// Build a stdClass instance without relying on any MINIT-registered class entry.
static inline void make_object(zval *zv) {
    object_init(zv);
}

}  // namespace test
}  // namespace swoole

#define EXPECT_ZVAL_REFCOUNT(zv, n) EXPECT_EQ(::swoole::test::zval_refcount(zv), static_cast<uint32_t>(n))
#define EXPECT_ZSTR_REFCOUNT(str, n) EXPECT_EQ(::swoole::test::zstr_refcount(str), static_cast<uint32_t>(n))
