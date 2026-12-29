/*
 +----------------------------------------------------------------------+
 | Swoole                                                               |
 +----------------------------------------------------------------------+
 | Copyright (c) 2012-2018 The Swoole Group                             |
 +----------------------------------------------------------------------+
 | This source file is subject to version 2.0 of the Apache license,    |
 | that is bundled with this package in the file LICENSE, and is        |
 | available through the world-wide-web at the following url:           |
 | http://www.apache.org/licenses/LICENSE-2.0.html                      |
 | If you did not receive a copy of the Apache2.0 license and are unable|
 | to obtain it through the world-wide-web, please send a note to       |
 | license@swoole.com so we can mail you a copy immediately.            |
 +----------------------------------------------------------------------+
 | Author: NathanFreeman  <mariasocute@163.com>                         |
 +----------------------------------------------------------------------+
*/
#include "php_swoole_private.h"
#include "php_swoole_cxx.h"
#include "swoole_coroutine.h"
#include "php_swoole_sqlite.h"

#ifdef SW_USE_SQLITE
using swoole::Coroutine;

static bool swoole_sqlite_blocking = true;

void swoole_sqlite_set_blocking(bool blocking) {
    if (blocking) {
        swoole_sqlite_blocking = blocking;
        return;
    }

    int thread_safe_mode = sqlite3_threadsafe();
    if (!thread_safe_mode) {
        swoole_warning("hook sqlite coroutine failed because thread safe mode is single-thread.");
        return;
    }
    swoole_sqlite_blocking = blocking;
}

int swoole_sqlite3_open_v2(const char *filename, sqlite3 **ppDb, int flags, const char *zVfs) {
    swoole_trace_log(SW_TRACE_CO_SQLITE, "sqlite3_open_v2");

    if (!swoole_sqlite_blocking && Coroutine::get_current()) {
        flags |= SQLITE_OPEN_FULLMUTEX;
    }

    int result = 0;
    php_swoole_async(swoole_sqlite_blocking, [&]() { result = sqlite3_open_v2(filename, ppDb, flags, zVfs); });

    return result;
}

int swoole_sqlite3_prepare_v2(sqlite3 *db, const char *zSql, int nByte, sqlite3_stmt **ppStmt, const char **pzTail) {
    swoole_trace_log(SW_TRACE_CO_SQLITE, "sqlite3_prepare_v2");
    int result = 0;
    php_swoole_async(swoole_sqlite_blocking, [&]() { result = sqlite3_prepare_v2(db, zSql, nByte, ppStmt, pzTail); });

    return result;
}

int swoole_sqlite3_exec(
    sqlite3 *db, const char *sql, int (*callback)(void *, int, char **, char **), void *argument, char **errmsg) {
    swoole_trace_log(SW_TRACE_CO_SQLITE, "sqlite3_exec");
    int result = 0;
    php_swoole_async(swoole_sqlite_blocking, [&]() { result = sqlite3_exec(db, sql, callback, argument, errmsg); });

    return result;
}

int swoole_sqlite3_close(sqlite3 *db) {
    swoole_trace_log(SW_TRACE_CO_SQLITE, "sqlite3_close");
    int result = 0;
    php_swoole_async(swoole_sqlite_blocking, [&]() { result = sqlite3_close(db); });

    return result;
}

#ifdef HAVE_SQLITE3_CLOSE_V2
int swoole_sqlite3_close_v2(sqlite3 *db) {
    swoole_trace_log(SW_TRACE_CO_SQLITE, "sqlite3_close_v2");
    int result = 0;
    php_swoole_async(swoole_sqlite_blocking, [&]() { result = sqlite3_close_v2(db); });

    return result;
}
#endif

int swoole_sqlite3_step(sqlite3_stmt *stmt) {
    swoole_trace_log(SW_TRACE_CO_SQLITE, "sqlite3_step");
    int result = 0;
    php_swoole_async(swoole_sqlite_blocking, [&]() { result = sqlite3_step(stmt); });

    return result;
}

int swoole_sqlite3_blob_open(sqlite3 *db,
                             const char *zDb,
                             const char *zTable,
                             const char *zColumn,
                             sqlite3_int64 iRow,
                             int flags,
                             sqlite3_blob **ppBlob) {
    swoole_trace_log(SW_TRACE_CO_SQLITE, "sqlite3_blob_open");
    int result = SQLITE_ERROR;
    php_swoole_async(swoole_sqlite_blocking,
                     [&]() { result = sqlite3_blob_open(db, zDb, zTable, zColumn, iRow, flags, ppBlob); });

    return result;
}

int swoole_sqlite3_blob_read(sqlite3_blob *blob, void *Z, int N, int iOffset) {
    swoole_trace_log(SW_TRACE_CO_SQLITE, "sqlite3_blob_read");
    int result = SQLITE_ERROR;
    php_swoole_async(swoole_sqlite_blocking, [&]() { result = sqlite3_blob_read(blob, Z, N, iOffset); });

    return result;
}

int swoole_sqlite3_blob_write(sqlite3_blob *blob, const void *z, int n, int iOffset) {
    swoole_trace_log(SW_TRACE_CO_SQLITE, "sqlite3_blob_write");
    int result = SQLITE_ERROR;
    php_swoole_async(swoole_sqlite_blocking, [&]() { result = sqlite3_blob_write(blob, z, n, iOffset); });

    return result;
}

int swoole_sqlite3_blob_close(sqlite3_blob *blob) {
    swoole_trace_log(SW_TRACE_CO_SQLITE, "sqlite3_blob_close");
    int result = SQLITE_ERROR;
    if (!php_swoole_async(swoole_sqlite_blocking, [&]() { result = sqlite3_blob_close(blob); })) {
        result = sqlite3_blob_close(blob);
    }

    return result;
}

#if PHP_VERSION_ID >= 80400
BEGIN_EXTERN_C()
static ZEND_NAMED_FUNCTION(swoole_sqlite_unsupported_method) {
    zend_throw_error(nullptr,
                     "%s::%s() is not supported by the Swoole SQLite driver",
                     ZSTR_VAL(execute_data->func->common.scope->name),
                     ZSTR_VAL(execute_data->func->common.function_name));
}

#define zim_Pdo_Sqlite_createAggregate swoole_sqlite_unsupported_method
#define zim_Pdo_Sqlite_createCollation swoole_sqlite_unsupported_method
#define zim_Pdo_Sqlite_createFunction swoole_sqlite_unsupported_method
#if PHP_VERSION_ID >= 80500
#define zim_Pdo_Sqlite_setAuthorizer swoole_sqlite_unsupported_method
#endif

#if PHP_VERSION_ID < 80500
#include "thirdparty/php84/pdo_sqlite/pdo_sqlite_arginfo.h"
#else
#include "thirdparty/php85/pdo_sqlite/pdo_sqlite_arginfo.h"
#endif

#undef zim_Pdo_Sqlite_createAggregate
#undef zim_Pdo_Sqlite_createCollation
#undef zim_Pdo_Sqlite_createFunction
#if PHP_VERSION_ID >= 80500
#undef zim_Pdo_Sqlite_setAuthorizer
#endif
END_EXTERN_C()
#endif

void php_swoole_sqlite_minit(int module_id) {
    if (zend_hash_str_find(&php_pdo_get_dbh_ce()->constants_table, ZEND_STRL("SQLITE_ATTR_OPEN_FLAGS")) == nullptr) {
#ifdef SQLITE_DETERMINISTIC
#if PHP_VERSION_ID >= 80500
        REGISTER_PDO_CLASS_CONST_LONG_DEPRECATED_ALIAS_85(
            "DETERMINISTIC", "SQLITE_", "Pdo\\Sqlite::", (zend_long) SQLITE_DETERMINISTIC);
#else
        REGISTER_PDO_CLASS_CONST_LONG("SQLITE_DETERMINISTIC", (zend_long) SQLITE_DETERMINISTIC);
#endif
#endif

#if PHP_VERSION_ID >= 80500
        REGISTER_PDO_CLASS_CONST_LONG_DEPRECATED_ALIAS_85(
            "ATTR_OPEN_FLAGS", "SQLITE_", "Pdo\\Sqlite::", (zend_long) PDO_SQLITE_ATTR_OPEN_FLAGS);
        REGISTER_PDO_CLASS_CONST_LONG_DEPRECATED_ALIAS_85(
            "OPEN_READONLY", "SQLITE_", "Pdo\\Sqlite::", (zend_long) SQLITE_OPEN_READONLY);
        REGISTER_PDO_CLASS_CONST_LONG_DEPRECATED_ALIAS_85(
            "OPEN_READWRITE", "SQLITE_", "Pdo\\Sqlite::", (zend_long) SQLITE_OPEN_READWRITE);
        REGISTER_PDO_CLASS_CONST_LONG_DEPRECATED_ALIAS_85(
            "OPEN_CREATE", "SQLITE_", "Pdo\\Sqlite::", (zend_long) SQLITE_OPEN_CREATE);
        REGISTER_PDO_CLASS_CONST_LONG_DEPRECATED_ALIAS_85(
            "ATTR_READONLY_STATEMENT", "SQLITE_", "Pdo\\Sqlite::", (zend_long) PDO_SQLITE_ATTR_READONLY_STATEMENT);
        REGISTER_PDO_CLASS_CONST_LONG_DEPRECATED_ALIAS_85("ATTR_EXTENDED_RESULT_CODES",
                                                          "SQLITE_",
                                                          "Pdo\\Sqlite::",
                                                          (zend_long) PDO_SQLITE_ATTR_EXTENDED_RESULT_CODES);
#else
        REGISTER_PDO_CLASS_CONST_LONG("SQLITE_ATTR_OPEN_FLAGS", (zend_long) PDO_SQLITE_ATTR_OPEN_FLAGS);
        REGISTER_PDO_CLASS_CONST_LONG("SQLITE_OPEN_READONLY", (zend_long) SQLITE_OPEN_READONLY);
        REGISTER_PDO_CLASS_CONST_LONG("SQLITE_OPEN_READWRITE", (zend_long) SQLITE_OPEN_READWRITE);
        REGISTER_PDO_CLASS_CONST_LONG("SQLITE_OPEN_CREATE", (zend_long) SQLITE_OPEN_CREATE);
        REGISTER_PDO_CLASS_CONST_LONG("SQLITE_ATTR_READONLY_STATEMENT", (zend_long) PDO_SQLITE_ATTR_READONLY_STATEMENT);
        REGISTER_PDO_CLASS_CONST_LONG("SQLITE_ATTR_EXTENDED_RESULT_CODES",
                                      (zend_long) PDO_SQLITE_ATTR_EXTENDED_RESULT_CODES);
#endif
    }

    php_pdo_unregister_driver(&swoole_pdo_sqlite_driver);
    php_pdo_register_driver(&swoole_pdo_sqlite_driver);

#if PHP_VERSION_ID >= 80400
    auto *ce =
        static_cast<zend_class_entry *>(zend_hash_str_find_ptr(CG(class_table), ZEND_STRL("pdo\\sqlite")));
    if (ce) {
        // These methods of ext/pdo_sqlite use fields that the driver data of this driver does not have, and their
        // callbacks would run in the AIO thread.
        for (const char *name : {"createaggregate", "createcollation", "createfunction", "setauthorizer"}) {
            auto *fn = static_cast<zend_function *>(zend_hash_str_find_ptr(&ce->function_table, name, strlen(name)));
            if (fn && fn->type == ZEND_INTERNAL_FUNCTION) {
                fn->internal_function.handler = swoole_sqlite_unsupported_method;
            }
        }
        auto *open_blob =
            static_cast<zend_function *>(zend_hash_str_find_ptr(&ce->function_table, ZEND_STRL("openblob")));
        if (open_blob && open_blob->type == ZEND_INTERNAL_FUNCTION) {
            open_blob->internal_function.handler = ZEND_MN(Pdo_Sqlite_openBlob);
        }
    } else {
        // Zend inherits PDO's create_object handler; avoid referencing pdo_dbh_new directly.
        ce = register_class_Pdo_Sqlite(php_pdo_get_dbh_ce());
    }
    php_pdo_register_driver_specific_ce(&swoole_pdo_sqlite_driver, ce);
#endif
}

void php_swoole_sqlite_mshutdown() {
    php_pdo_unregister_driver(&swoole_pdo_sqlite_driver);
}
#endif
