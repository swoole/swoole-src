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

/* Keep native pdo_pgsql from overriding Swoole's coroutine I/O error handler. */
#define _pdo_pgsql_error swoole_pdo_pgsql_error

/* Keep shared COPY and notify helpers from binding to native pdo_pgsql implementations. */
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

extern const pdo_driver_t swoole_pdo_pgsql_driver;

#include <libpq-fe.h>
#include <libpq/libpq-fs.h>

void swoole_pgsql_set_blocking(bool blocking);
void swoole_pgsql_finish(PGconn *conn);
bool swoole_pgsql_is_busy(PGconn *conn);
bool swoole_pgsql_flush_deferred_cleanups(PGconn *conn);
void swoole_pgsql_cleanup_query(PGconn *conn, const char *query);
#ifdef HAVE_PQCLOSEPREPARED
void swoole_pgsql_cleanup_prepared(PGconn *conn, const char *stmt_name);
#endif
bool php_swoole_pgsql_handle_io_error(pdo_dbh_t *dbh, const char *sqlstate, const char **message);
zend_result php_swoole_pgsql_check_liveness(pdo_dbh_t *dbh);
bool php_swoole_pgsql_copy_complete(pdo_dbh_t *dbh);
bool php_swoole_pgsql_wait_notify(pdo_dbh_t *dbh, int ms_timeout, PGnotify **notify);

int swoole_pgsql_get_copy_data(PGconn *conn, char **buffer, int async);
int swoole_pgsql_put_copy_data(PGconn *conn, const char *buffer, int length);
int swoole_pgsql_put_copy_end(PGconn *conn, const char *error);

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
#define PQfinish swoole_pgsql_finish
#define PQprepare swoole_pgsql_prepare
#define PQexecPrepared swoole_pgsql_exec_prepared
#define PQexec swoole_pgsql_exec
#define PQexecParams swoole_pgsql_exec_params
#define PQgetCopyData swoole_pgsql_get_copy_data
#define PQputCopyData swoole_pgsql_put_copy_data
#define PQputCopyEnd swoole_pgsql_put_copy_end
#ifdef HAVE_PQCLOSEPREPARED
#define PQclosePrepared swoole_pgsql_close_prepared
#endif
#endif

END_EXTERN_C()

#endif
#endif
