/*
  +----------------------------------------------------------------------+
  | Swoole                                                               |
  +----------------------------------------------------------------------+
  | This source file is subject to version 2.0 of the Apache license,    |
  | that is bundled with this package in the file LICENSE, and is        |
  | available through the world-wide-web at the following url:           |
  | http://www.apache.org/licenses/LICENSE-2.0.html                      |
  | If you did not receive a copy of the Apache2.0 license and are unable|
  | to obtain it through the world-wide-web, please send a note to       |
  | license@swoole.com so we can mail you a copy immediately.            |
  +----------------------------------------------------------------------+
  | Author: Tianfeng Han  <rango@swoole.com>                             |
  +----------------------------------------------------------------------+
*/

#ifndef PHP_SWOOLE_PGSQL_H
#define PHP_SWOOLE_PGSQL_H

#include "php_swoole.h"

#ifdef SW_USE_PGSQL

BEGIN_EXTERN_C()

#include "ext/pdo/php_pdo_driver.h"

/* Rename the bundled driver's declaration and definition to avoid binding to native pdo_pgsql. */
#define _pdo_pgsql_error swoole_pdo_pgsql_error_original

/* Keep shared driver helpers from binding to native pdo_pgsql implementations. */
#define pgsqlCopyFromArray_internal swoole_pgsql_copy_from_array
#define pgsqlCopyFromFile_internal swoole_pgsql_copy_from_file
#define pgsqlCopyToArray_internal swoole_pgsql_copy_to_array
#define pgsqlCopyToFile_internal swoole_pgsql_copy_to_file
#define pgsqlGetNotify_internal swoole_pgsql_get_notify

#if PHP_VERSION_ID < 80300
#include "thirdparty/php82/pdo_pgsql/php_pdo_pgsql_int.h"
#elif PHP_VERSION_ID >= 80300 && PHP_VERSION_ID < 80400
#include "thirdparty/php83/pdo_pgsql/php_pdo_pgsql_int.h"
#elif PHP_VERSION_ID >= 80400 && PHP_VERSION_ID < 80500
#include "thirdparty/php84/pdo_pgsql/php_pdo_pgsql_int.h"
#else
#include "thirdparty/php85/pdo_pgsql/php_pdo_pgsql_int.h"
#endif

/* Route driver and statement errors through the hook, preserving the original call site. */
int swoole_pdo_pgsql_error(
    pdo_dbh_t *dbh, pdo_stmt_t *stmt, int errcode, const char *sqlstate, const char *msg, const char *file, int line);

#undef pdo_pgsql_error
#undef pdo_pgsql_error_msg
#undef pdo_pgsql_error_stmt
#undef pdo_pgsql_error_stmt_msg
#define pdo_pgsql_error(dbh, code, state) swoole_pdo_pgsql_error((dbh), NULL, (code), (state), NULL, __FILE__, __LINE__)
#define pdo_pgsql_error_msg(dbh, code, msg) swoole_pdo_pgsql_error((dbh), NULL, (code), NULL, (msg), __FILE__, __LINE__)
#define pdo_pgsql_error_stmt(stmt, code, state)                                                                        \
    swoole_pdo_pgsql_error((stmt)->dbh, (stmt), (code), (state), NULL, __FILE__, __LINE__)
#define pdo_pgsql_error_stmt_msg(stmt, code, state, msg)                                                               \
    swoole_pdo_pgsql_error((stmt)->dbh, (stmt), (code), (state), (msg), __FILE__, __LINE__)

extern const pdo_driver_t swoole_pdo_pgsql_driver;

#include <libpq-fe.h>
#include <libpq/libpq-fs.h>

void swoole_pgsql_set_blocking(bool blocking);
void swoole_pgsql_finish(PGconn *conn);
int swoole_pgsql_consume_input(PGconn *conn);
void swoole_pgsql_reset(PGconn *conn);
ConnStatusType swoole_pgsql_status(const PGconn *conn);

bool php_swoole_pgsql_copy_start(pdo_dbh_t *dbh,
                                 ExecStatusType direction,
                                 const char *table,
                                 const char *fields,
                                 const char *delimiter,
                                 const char *null_as);
bool php_swoole_pgsql_copy_complete(pdo_dbh_t *dbh, ExecStatusType direction);
#if PHP_VERSION_ID >= 80500
bool swoole_pgsql_drain_running_stmt(pdo_pgsql_db_handle *H, pdo_dbh_t *dbh, bool report_sql_error);

/* PQsend*() does not discard an unread lazy query like PQexec() does. Returns false on an I/O error, or on a SQL error
 * if report_sql_error is set. The first error is reported on dbh unless it is NULL. */
static inline bool php_swoole_pgsql_drain_unbuffered(pdo_pgsql_db_handle *H, pdo_dbh_t *dbh, bool report_sql_error) {
    return !H->running_stmt || !H->running_stmt->is_running_unbuffered ||
           swoole_pgsql_drain_running_stmt(H, dbh, report_sql_error);
}
#endif
int swoole_pgsql_get_copy_data(PGconn *conn, char **buffer, int async);
int swoole_pgsql_put_copy_data(PGconn *conn, const char *buffer, int length);

PGconn *swoole_pgsql_connectdb(const char *conninfo);
PGresult *swoole_pgsql_prepare(
    PGconn *conn, const char *stmt_name, const char *query, int n_params, const Oid *param_types);
PGresult *swoole_pgsql_exec_prepared(PGconn *conn,
                                     const char *stmt_name,
                                     int n_params,
                                     const char *const *param_values,
                                     const int *param_lengths,
                                     const int *param_formats,
                                     int result_format);
PGresult *swoole_pgsql_exec(PGconn *conn, const char *query);
PGresult *swoole_pgsql_exec_params(PGconn *conn,
                                   const char *command,
                                   int n_params,
                                   const Oid *param_types,
                                   const char *const *param_values,
                                   const int *param_lengths,
                                   const int *param_formats,
                                   int result_format);
#ifdef HAVE_PQCLOSEPREPARED
PGresult *swoole_pgsql_close_prepared(PGconn *conn, const char *stmtName);
#endif

#ifdef SW_USE_PGSQL_HOOK
#define PQconnectdb swoole_pgsql_connectdb
#define PQconsumeInput swoole_pgsql_consume_input
#define PQreset swoole_pgsql_reset
#define PQstatus swoole_pgsql_status
#define PQfinish swoole_pgsql_finish
#define PQprepare swoole_pgsql_prepare
#define PQexecPrepared swoole_pgsql_exec_prepared
#define PQexec swoole_pgsql_exec
#define PQexecParams swoole_pgsql_exec_params
#define PQgetCopyData swoole_pgsql_get_copy_data
#define PQputCopyData swoole_pgsql_put_copy_data
#ifdef HAVE_PQCLOSEPREPARED
#define PQclosePrepared swoole_pgsql_close_prepared
#endif
#endif

#if PHP_VERSION_ID >= 80500
#define SW_REGISTER_PGSQL_CONST REGISTER_PDO_CLASS_CONST_LONG_DEPRECATED_85
#else
#define SW_REGISTER_PGSQL_CONST REGISTER_PDO_CLASS_CONST_LONG
#endif

END_EXTERN_C()

#endif
#endif
