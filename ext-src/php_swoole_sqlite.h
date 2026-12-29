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
#ifndef SWOOLE_SRC_PHP_SWOOLE_SQLITE_H
#define SWOOLE_SRC_PHP_SWOOLE_SQLITE_H
#include "php_swoole.h"

#ifdef SW_USE_SQLITE

BEGIN_EXTERN_C()

#include "ext/pdo/php_pdo_driver.h"

#include "thirdparty/pdo_sqlite/php_pdo_sqlite_int.h"

#if !defined(PDO_SQLITE_OMIT_LOAD_EXTENSION) && !defined(SQLITE_DBCONFIG_ENABLE_LOAD_EXTENSION)
#define PDO_SQLITE_OMIT_LOAD_EXTENSION 1
#endif

#if PHP_VERSION_ID >= 80400
/* Avoid colliding with native pdo_sqlite's exported Pdo\Sqlite method symbols. */
#define zim_Pdo_Sqlite_loadExtension swoole_pdo_sqlite_load_extension
#define zim_Pdo_Sqlite_openBlob swoole_pdo_sqlite_open_blob
#endif

extern const pdo_driver_t swoole_pdo_sqlite_driver;
void swoole_sqlite_set_blocking(bool blocking);

int swoole_sqlite3_open_v2(const char *filename, sqlite3 **ppDb, int flags, const char *zVfs);
int swoole_sqlite3_prepare_v2(sqlite3 *db, const char *zSql, int nByte, sqlite3_stmt **ppStmt, const char **pzTail);
int swoole_sqlite3_exec(
    sqlite3 *, const char *sql, int (*callback)(void *, int, char **, char **), void *, char **errmsg);
int swoole_sqlite3_close(sqlite3 *db);
int swoole_sqlite3_close_v2(sqlite3 *db);
int swoole_sqlite3_step(sqlite3_stmt *stmt);
int swoole_sqlite3_blob_open(sqlite3 *db,
                             const char *zDb,
                             const char *zTable,
                             const char *zColumn,
                             sqlite3_int64 iRow,
                             int flags,
                             sqlite3_blob **ppBlob);
int swoole_sqlite3_blob_read(sqlite3_blob *blob, void *Z, int N, int iOffset);
int swoole_sqlite3_blob_write(sqlite3_blob *blob, const void *z, int n, int iOffset);
int swoole_sqlite3_blob_close(sqlite3_blob *blob);

#ifdef SW_USE_SQLITE_HOOK
#define sqlite3_open_v2 swoole_sqlite3_open_v2
#define sqlite3_prepare_v2 swoole_sqlite3_prepare_v2
#define sqlite3_exec swoole_sqlite3_exec
#define sqlite3_close swoole_sqlite3_close
#define sqlite3_close_v2 swoole_sqlite3_close_v2
#define sqlite3_step swoole_sqlite3_step
#define sqlite3_blob_open swoole_sqlite3_blob_open
#define sqlite3_blob_read swoole_sqlite3_blob_read
#define sqlite3_blob_write swoole_sqlite3_blob_write
#define sqlite3_blob_close swoole_sqlite3_blob_close
#endif

END_EXTERN_C()
#endif
#endif
