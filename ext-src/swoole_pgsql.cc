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
 | Author: Tianfeng Han  <rango@swoole.com>                             |
 +----------------------------------------------------------------------+
 */

#include "php_swoole_pgsql.h"
#include "php_swoole_cxx.h"

#include <algorithm>

#ifdef SW_USE_PGSQL

using swoole::Coroutine;
using swoole::EventType;
using swoole::Timer;
using swoole::translate_events_from_poll;
using swoole::translate_events_to_poll;
using swoole::coroutine::System;

static bool swoole_pgsql_blocking = true;

struct PgsqlIoError {
    int code;
    bool handled;
};
// Only interrupted I/O invalidates a connection. SQL errors belong to the PDO handle.
static SW_THREAD_LOCAL std::unordered_map<const PGconn *, PgsqlIoError> pgsql_io_errors;

static bool swoole_pgsql_in_coroutine() {
    return !swoole_pgsql_blocking && Coroutine::get_current();
}

static bool swoole_pgsql_has_io_error(const PGconn *conn) {
    return pgsql_io_errors.count(conn) != 0;
}

void swoole_libpq_version(char *buf, size_t len) {
    int version = PQlibVersion();
    int major = version / 10000;
    if (major >= 10) {
        int minor = version % 10000;
        snprintf(buf, len, "%d.%d", major, minor);
    } else {
        int minor = version / 100 % 100;
        int revision = version % 100;
        snprintf(buf, len, "%d.%d.%d", major, minor, revision);
    }
}

// Return a readiness mask, zero for retry, or -1 on failure.
static int swoole_pgsql_socket_poll(PGconn *conn, EventType event, int timeout_msec = -1) {
    if (!swoole_pgsql_in_coroutine()) {
        const int socket_fd = PQsocket(conn);
        // poll ignores negative descriptors, which would leave an unbounded wait stuck.
        if (socket_fd < 0) {
            errno = EBADF;
            return -1;
        }
        pollfd fd = {static_cast<swSocketFd>(socket_fd), translate_events_to_poll(event), 0};
        int result = poll(&fd, 1, timeout_msec);
        if (result <= 0) {
            return result < 0 && errno == EINTR ? 0 : result;
        }
        // Let libpq inspect the socket on hangup or error, as it did for a positive poll result.
        int ready = translate_events_from_poll(fd.revents) & event;
        return ready ? ready : event;
    }

    // libpq owns the descriptor. Wait directly on its readiness, including combined read/write waits.
    const double timeout = timeout_msec < 0 ? -1.0 : timeout_msec / 1000.0;
    int events = System::wait_event(PQsocket(conn), event, timeout);
    if (events >= 0) {
        return events;
    }
    int error = errno;
    if (error == ETIMEDOUT || error == SW_ERROR_CO_TIMEDOUT) {
        return 0;
    }
    if (error == SW_ERROR_CO_CANCELED) {
        error = ECANCELED;
    }
    pgsql_io_errors.emplace(conn, PgsqlIoError{error ? error : EIO, false});
    return -1;
}

static int swoole_pgsql_flush(PGconn *conn) {
    int result;
    while ((result = PQflush(conn)) == 1) {
        int ready = swoole_pgsql_socket_poll(conn, SW_EVENT_RDWR);
        if (sw_unlikely(ready < 0)) {
            return -1;
        }
        // PostgreSQL may stop reading client input while its NOTICE output is blocked.
        if ((ready & SW_EVENT_READ) && !PQconsumeInput(conn)) {
            return -1;
        }
        swoole_trace_log(SW_TRACE_CO_PGSQL, "PQflush(conn=%p)", conn);
    }
    return result;
}

// PQgetResult() blocks the process while PQisBusy() so wait for each part of the reply in the coroutine
static bool swoole_pgsql_wait_result(PGconn *conn) {
    if (!swoole_pgsql_in_coroutine()) {
        return true;
    }
    while (PQisBusy(conn)) {
        if (swoole_pgsql_socket_poll(conn, SW_EVENT_READ) < 0) {
            return false;
        }
        if (PQconsumeInput(conn) == 0) {
            return false;
        }
    }
    return true;
}

static bool swoole_pgsql_get_next_result(PGconn *conn, PGresult **result) {
    *result = nullptr;
    if (swoole_pgsql_has_io_error(conn) || !swoole_pgsql_wait_result(conn)) {
        return false;
    }
    swoole_trace_log(SW_TRACE_CO_PGSQL, "PQgetResult(conn=%p)", conn);
    *result = PQgetResult(conn);
    return true;
}

static PGresult *swoole_pgsql_get_result(PGconn *conn) {
    PGresult *result, *last_result = nullptr;
    while (swoole_pgsql_wait_result(conn)) {
        swoole_trace_log(SW_TRACE_CO_PGSQL, "PQgetResult(conn=%p)", conn);
        result = PQgetResult(conn);
        if (!result) {
            return last_result;
        }
        PQclear(last_result);
        last_result = result;
        // Like PQexec(), stop at COPY: PQgetResult() keeps returning this result until the transfer is done
        ExecStatusType status = PQresultStatus(result);
        if (status == PGRES_COPY_IN || status == PGRES_COPY_OUT || status == PGRES_COPY_BOTH) {
            return result;
        }
    }

    PQclear(last_result);
    return nullptr;
}

static PGresult *swoole_pgsql_get_result_after_send(PGconn *conn, int send_ret) {
    if (send_ret == 0) {
        return nullptr;
    }

    if (swoole_pgsql_flush(conn) == -1) {
        return nullptr;
    }

    return swoole_pgsql_get_result(conn);
}

static uint64_t swoole_pgsql_get_connect_timeout(PGconn *conn) {
    const auto count_targets = [](const char *value) {
        size_t count = 1;
        for (; *value; ++value) {
            if (*value == ',') {
                ++count;
            }
        }
        return count;
    };

    // PQconnectPoll() ignores connect_timeout, so the caller has to enforce it.
    long timeout = 0;
    size_t host_count = 1;
    size_t address_count = 0;
    PQconninfoOption *options = PQconninfo(conn);
    for (auto *option = options; option && option->keyword; option++) {
        const char *value = option->val;
        if (!value || !*value) {
            continue;
        }
        if (strcmp(option->keyword, "connect_timeout") == 0) {
            timeout = strtol(value, nullptr, 10);
        } else if (strcmp(option->keyword, "host") == 0) {
            host_count = count_targets(value);
        } else if (strcmp(option->keyword, "hostaddr") == 0) {
            address_count = count_targets(value);
        }
    }
    PQconninfoFree(options);
    if (timeout <= 0) {
        return 0;
    }
    // libpq before 17 treats a connect_timeout of 1 as 2.
    if (timeout == 1 && PQlibVersion() < 170000) {
        timeout = 2;
    }
    // The public polling API cannot skip an expired target. Give the complete configured list its combined budget
    // instead, allowing libpq to perform failover without depending on private target indexes or address APIs.
    const size_t targets = address_count ? address_count : host_count;
    const uint64_t seconds = static_cast<uint64_t>(timeout);
    if (seconds > UINT64_MAX / 1000 / targets) {
        return UINT64_MAX;
    }
    return seconds * 1000 * targets;
}

static void swoole_pgsql_wait_connect(PGconn *conn, PostgresPollingStatusType (*poll_connection)(PGconn *)) {
    if (!conn || PQsocket(conn) < 0) {
        return;
    }
    PQsetnonblocking(conn, 1);
    const uint64_t timeout_msec = swoole_pgsql_get_connect_timeout(conn);
    const uint64_t start_msec = Timer::get_absolute_msec();
    EventType event = SW_EVENT_WRITE;

    SW_LOOP {
        int wait_msec = -1;
        if (timeout_msec > 0) {
            const uint64_t elapsed = Timer::get_absolute_msec() - start_msec;
            if (elapsed >= timeout_msec) {
                return;
            }
            // poll takes an int. Recalculate the remaining budget after each bounded wait.
            wait_msec = static_cast<int>(std::min<uint64_t>(timeout_msec - elapsed, INT_MAX));
        }
        const int ready = swoole_pgsql_socket_poll(conn, event, wait_msec);
        if (ready < 0) {
            return;
        }
        if (timeout_msec > 0 && Timer::get_absolute_msec() - start_msec >= timeout_msec) {
            return;
        }
        if (ready == 0) {
            continue;
        }

        const auto status = poll_connection(conn);
        switch (status) {
        case PGRES_POLLING_READING:
            event = SW_EVENT_READ;
            break;
        case PGRES_POLLING_WRITING:
            event = SW_EVENT_WRITE;
            break;
        case PGRES_POLLING_OK:
        case PGRES_POLLING_FAILED:
            return;
        default:
            swoole_warning("unexpected libpq polling status[%d]", status);
            return;
        }
    }
}

PGconn *swoole_pgsql_connectdb(const char *conninfo) {
    if (!swoole_pgsql_in_coroutine()) {
        // libpq's blocking connector can advance to the next host when a connection times out.
        return PQconnectdb(conninfo);
    }

    PGconn *conn = PQconnectStart(conninfo);
    swoole_pgsql_wait_connect(conn, PQconnectPoll);
    return conn;
}

ConnStatusType swoole_pgsql_status(const PGconn *conn) {
    // An interrupted reply can leave libpq reporting CONNECTION_OK until it reads EOF.
    return swoole_pgsql_has_io_error(conn) ? CONNECTION_BAD : PQstatus(conn);
}

// Check the reactor even outside a coroutine. A persistent handle can be checked out
// from the main context while another coroutine is waiting for its query reply.
static bool swoole_pgsql_has_waiter(const PGconn *conn) {
    auto *reactor = sw_reactor();
    int fd = PQsocket(conn);
    auto *socket = reactor && fd >= 0 ? reactor->get_socket(fd) : nullptr;
    return socket && socket->fd_type == SW_FD_CO_EVENT;
}

int swoole_pgsql_consume_input(PGconn *conn) {
    // Only the waiter may drain the socket. Its own reads call libpq directly.
    return !swoole_pgsql_has_waiter(conn) && PQconsumeInput(conn);
}

void swoole_pgsql_reset(PGconn *conn) {
    // PDO retries a failed liveness probe with PQreset. Leave an active connection
    // alone and never reconnect a canceled handle still referenced by statements.
    if (swoole_pgsql_has_io_error(conn) || swoole_pgsql_has_waiter(conn)) {
        return;
    }
    if (!swoole_pgsql_in_coroutine()) {
        PQreset(conn);
        return;
    }
    if (PQresetStart(conn)) {
        swoole_pgsql_wait_connect(conn, PQresetPoll);
    }
}

PGresult *swoole_pgsql_prepare(
    PGconn *conn, const char *stmt_name, const char *query, int n_params, const Oid *param_types) {
    swoole_trace_log(SW_TRACE_CO_PGSQL, "PQsendPrepare(conn=%p, stmt_name='%s')", conn, stmt_name);
    return swoole_pgsql_get_result_after_send(conn, PQsendPrepare(conn, stmt_name, query, n_params, param_types));
}

PGresult *swoole_pgsql_exec_prepared(PGconn *conn,
                                     const char *stmt_name,
                                     int n_params,
                                     const char *const *param_values,
                                     const int *param_lengths,
                                     const int *param_formats,
                                     int result_format) {
    swoole_trace_log(SW_TRACE_CO_PGSQL, "PQsendQueryPrepared(conn=%p, stmt_name='%s')", conn, stmt_name);
    return swoole_pgsql_get_result_after_send(
        conn,
        PQsendQueryPrepared(conn, stmt_name, n_params, param_values, param_lengths, param_formats, result_format));
}

PGresult *swoole_pgsql_exec(PGconn *conn, const char *query) {
    swoole_trace_log(SW_TRACE_CO_PGSQL, "PQsendQuery(conn=%p, query='%s')", conn, query);
    return swoole_pgsql_get_result_after_send(conn, PQsendQuery(conn, query));
}

PGresult *swoole_pgsql_exec_params(PGconn *conn,
                                   const char *command,
                                   int n_params,
                                   const Oid *param_types,
                                   const char *const *param_values,
                                   const int *param_lengths,
                                   const int *param_formats,
                                   int result_format) {
    swoole_trace_log(SW_TRACE_CO_PGSQL, "PQsendQueryParams(conn=%p, command='%s')", conn, command);
    return swoole_pgsql_get_result_after_send(
        conn,
        PQsendQueryParams(
            conn, command, n_params, param_types, param_values, param_lengths, param_formats, result_format));
}

bool php_swoole_pgsql_copy_start(pdo_dbh_t *dbh,
                                 ExecStatusType direction,
                                 const char *table,
                                 const char *fields,
                                 const char *delimiter,
                                 const char *null_as) {
    auto *conn = static_cast<pdo_pgsql_db_handle *>(dbh->driver_data)->server;
    if (swoole_pgsql_has_io_error(conn) || swoole_pgsql_has_waiter(conn)) {
        pdo_pgsql_error(dbh, PGRES_FATAL_ERROR, nullptr);
        return false;
    }

    // Discard previous results only when no other coroutine owns the socket.
#if PHP_VERSION_ID >= 80500
    auto *handle = static_cast<pdo_pgsql_db_handle *>(dbh->driver_data);
    if (handle->running_stmt && handle->running_stmt->is_running_unbuffered) {
        if (php_swoole_pgsql_drain_unbuffered(dbh, handle->running_stmt, false) == SWOOLE_PDO_PGSQL_DRAIN_IO_ERROR) {
            pdo_pgsql_error(dbh, PGRES_FATAL_ERROR, nullptr);
            return false;
        }
    } else
#endif
    {
        PQclear(swoole_pgsql_get_result(conn));
        if (swoole_pgsql_has_io_error(conn)) {
            pdo_pgsql_error(dbh, PGRES_FATAL_ERROR, nullptr);
            return false;
        }
    }

    const char *operation = direction == PGRES_COPY_IN ? "FROM STDIN" : "TO STDIN";
    const char separator = delimiter ? *delimiter : '\t';
    const char *null_value = null_as ? null_as : "\\\\N";
    char *query;
    if (fields) {
        spprintf(&query,
                 0,
                 "COPY %s (%s) %s WITH DELIMITER E'%c' NULL AS E'%s'",
                 table,
                 fields,
                 operation,
                 separator,
                 null_value);
    } else {
        spprintf(&query, 0, "COPY %s %s WITH DELIMITER E'%c' NULL AS E'%s'", table, operation, separator, null_value);
    }
    PGresult *result = swoole_pgsql_exec(conn, query);
    efree(query);
    bool started = result && PQresultStatus(result) == direction;
    if (!started) {
        pdo_pgsql_error(dbh, PGRES_FATAL_ERROR, result ? pdo_pgsql_sqlstate(result) : nullptr);
    }
    PQclear(result);
    return started;
}

int swoole_pgsql_get_copy_data(PGconn *conn, char **buffer, int async) {
    if (async || !swoole_pgsql_in_coroutine()) {
        return PQgetCopyData(conn, buffer, async);
    }
    *buffer = nullptr;
    while (!swoole_pgsql_has_io_error(conn)) {
        int result = PQgetCopyData(conn, buffer, 1);
        if (result != 0) {
            return result;
        }
        int ready = swoole_pgsql_socket_poll(conn, SW_EVENT_READ);
        if (ready < 0 || (ready > 0 && !PQconsumeInput(conn))) {
            return -2;
        }
    }
    return -2;
}

template <typename Operation>
static int swoole_pgsql_copy_write(PGconn *conn, const Operation &operation) {
    if (!swoole_pgsql_in_coroutine()) {
        return operation();
    }
    // A connection created before enabling the hook can still be in blocking mode.
    if (swoole_pgsql_has_io_error(conn) || PQsetnonblocking(conn, 1) != 0) {
        return -1;
    }
    int result;
    do {
        result = operation();
        if (result < 0 || swoole_pgsql_flush(conn) < 0) {
            return -1;
        }
    } while (result == 0);
    return result;
}

int swoole_pgsql_put_copy_data(PGconn *conn, const char *buffer, int length) {
    return swoole_pgsql_copy_write(conn, [=]() { return PQputCopyData(conn, buffer, length); });
}

bool php_swoole_pgsql_copy_complete(pdo_dbh_t *dbh, ExecStatusType direction) {
    auto *conn = static_cast<pdo_pgsql_db_handle *>(dbh->driver_data)->server;
    auto end_copy = [conn]() { return PQputCopyEnd(conn, nullptr); };
    if (direction == PGRES_COPY_IN && swoole_pgsql_copy_write(conn, end_copy) != 1) {
        pdo_pgsql_error(dbh, PGRES_FATAL_ERROR, nullptr);
        return false;
    }

    // Keep draining through ReadyForQuery even after an SQL error so the connection can be reused.
    bool success = true;
    PGresult *result;
    while (swoole_pgsql_get_next_result(conn, &result)) {
        if (!result) {
            return success;
        }
        if (PQresultStatus(result) != PGRES_COMMAND_OK) {
            pdo_pgsql_error(dbh, PGRES_FATAL_ERROR, pdo_pgsql_sqlstate(result));
            success = false;
        }
        PQclear(result);
    }
    pdo_pgsql_error(dbh, PGRES_FATAL_ERROR, nullptr);
    return false;
}

#ifdef HAVE_PQCLOSEPREPARED
PGresult *swoole_pgsql_close_prepared(PGconn *conn, const char *stmtName) {
    return swoole_pgsql_get_result_after_send(conn, PQsendClosePrepared(conn, stmtName));
}
#endif

void swoole_pgsql_set_blocking(bool blocking) {
    swoole_pgsql_blocking = blocking;
}

void swoole_pgsql_finish(PGconn *conn) {
    pgsql_io_errors.erase(conn);
    PQfinish(conn);
}

static void php_swoole_pgsql_evict_persistent_connection(pdo_dbh_t *dbh) {
    if (!dbh->is_persistent || !dbh->persistent_id) {
        return;
    }
    auto *resource = static_cast<zend_resource *>(
        zend_hash_str_find_ptr(&EG(persistent_list), dbh->persistent_id, dbh->persistent_id_len));
    if (!resource || resource->ptr != dbh) {
        return;
    }
    // Drop only the pool's ownership. Live PDO/statement objects must retain their handle.
    resource->ptr = nullptr;
    ZEND_ASSERT(dbh->refcount > 1);
    dbh->refcount--;
    zend_hash_str_del(&EG(persistent_list), dbh->persistent_id, dbh->persistent_id_len);
}

static void swoole_pgsql_retire_connection(pdo_dbh_t *dbh, PGconn *conn, PgsqlIoError &error) {
    // Discard the interrupted connection once. Statements and LOBs may still reference PGconn.
    if (!error.handled) {
        error.handled = true;
        int fd = PQsocket(conn);
        if (fd >= 0) {
            shutdown(fd, SHUT_RDWR);
            PQconsumeInput(conn);
        }
    }
    if (dbh) {
        php_swoole_pgsql_evict_persistent_connection(dbh);
    }
}

int swoole_pdo_pgsql_error(
    pdo_dbh_t *dbh, pdo_stmt_t *stmt, int errcode, const char *sqlstate, const char *msg, const char *file, int line) {
    auto *conn = static_cast<pdo_pgsql_db_handle *>(dbh->driver_data)->server;
    auto it = pgsql_io_errors.find(conn);
    if (it != pgsql_io_errors.end()) {
        const int code = it->second.code;
        swoole_pgsql_retire_connection(dbh, conn, it->second);
        msg = swoole_strerror(code);
        sqlstate = PHP_PDO_PGSQL_CONNECTION_FAILURE_SQLSTATE;
    } else if (!sqlstate && !msg && swoole_pgsql_has_waiter(conn)) {
        msg = swoole_strerror(EBUSY);
    }
    return swoole_pdo_pgsql_error_original(dbh, stmt, errcode, sqlstate, msg, file, line);
}

#if PHP_VERSION_ID >= 80500
static void swoole_pgsql_retire_io_error(pdo_dbh_t *dbh, PGconn *conn) {
    auto it = pgsql_io_errors.find(conn);
    if (it == pgsql_io_errors.end()) {
        if (PQstatus(conn) == CONNECTION_BAD) {
            return;
        }
        it = pgsql_io_errors.emplace(conn, PgsqlIoError{EIO, false}).first;
    }
    swoole_pgsql_retire_connection(dbh, conn, it->second);
}

swoole_pdo_pgsql_drain_status php_swoole_pgsql_drain_unbuffered(pdo_dbh_t *dbh,
                                                                pdo_pgsql_stmt *stmt,
                                                                bool record_sql_error) {
    if (!stmt || !stmt->is_running_unbuffered || stmt->H->running_stmt != stmt) {
        return SWOOLE_PDO_PGSQL_DRAIN_OK;
    }
    stmt->is_running_unbuffered = false;

    PGconn *server = stmt->H->server;
    PGresult *result;
    bool has_sql_error = false;
    while (swoole_pgsql_get_next_result(server, &result)) {
        if (!result) {
            if (PQstatus(server) == CONNECTION_BAD) {
                goto io_error;
            }
            return has_sql_error ? SWOOLE_PDO_PGSQL_DRAIN_SQL_ERROR : SWOOLE_PDO_PGSQL_DRAIN_OK;
        }

        ExecStatusType status = PQresultStatus(result);
        if (status == PGRES_COPY_IN || status == PGRES_COPY_OUT || status == PGRES_COPY_BOTH) {
            PQclear(result);
            if (status == PGRES_COPY_IN || status == PGRES_COPY_BOTH) {
                const char *error = status == PGRES_COPY_IN ? "COPY terminated by PDO" : nullptr;
                if (swoole_pgsql_copy_write(server, [=]() { return PQputCopyEnd(server, error); }) != 1) {
                    goto io_error;
                }
            }
            if (status == PGRES_COPY_OUT || status == PGRES_COPY_BOTH) {
                char *buf;
                int nbytes;
                while ((nbytes = swoole_pgsql_get_copy_data(server, &buf, 0)) > 0) {
                    PQfreemem(buf);
                }
                if (nbytes != -1) {
                    goto io_error;
                }
            }
            continue;
        }

        if (record_sql_error && !has_sql_error && status != PGRES_COMMAND_OK && status != PGRES_TUPLES_OK &&
            status != PGRES_SINGLE_TUPLE && status != PGRES_EMPTY_QUERY) {
            pdo_pgsql_error(dbh, status, pdo_pgsql_sqlstate(result));
            has_sql_error = true;
        }
        PQclear(result);
    }

io_error:
    swoole_pgsql_retire_io_error(dbh, server);
    return SWOOLE_PDO_PGSQL_DRAIN_IO_ERROR;
}
#endif

#if PHP_VERSION_ID >= 80400
// Adapt the bundled driver's C helpers to Zend's calling convention.
template <void (*Handler)(INTERNAL_FUNCTION_PARAMETERS)>
static void ZEND_FASTCALL pgsql_method(INTERNAL_FUNCTION_PARAMETERS) {
    Handler(INTERNAL_FUNCTION_PARAM_PASSTHRU);
}
#endif

void php_swoole_pgsql_minit(int module_id) {
    if (zend_hash_str_find(&php_pdo_get_dbh_ce()->constants_table, ZEND_STRL("PGSQL_ATTR_DISABLE_PREPARES")) ==
        nullptr) {
        SW_REGISTER_PGSQL_CONST("PGSQL_ATTR_DISABLE_PREPARES", PDO_PGSQL_ATTR_DISABLE_PREPARES);
        SW_REGISTER_PGSQL_CONST("PGSQL_TRANSACTION_IDLE", (zend_long) PGSQL_TRANSACTION_IDLE);
        SW_REGISTER_PGSQL_CONST("PGSQL_TRANSACTION_ACTIVE", (zend_long) PGSQL_TRANSACTION_ACTIVE);
        SW_REGISTER_PGSQL_CONST("PGSQL_TRANSACTION_INTRANS", (zend_long) PGSQL_TRANSACTION_INTRANS);
        SW_REGISTER_PGSQL_CONST("PGSQL_TRANSACTION_INERROR", (zend_long) PGSQL_TRANSACTION_INERROR);
        SW_REGISTER_PGSQL_CONST("PGSQL_TRANSACTION_UNKNOWN", (zend_long) PGSQL_TRANSACTION_UNKNOWN);
    }

    php_pdo_unregister_driver(&swoole_pdo_pgsql_driver);
    php_pdo_register_driver(&swoole_pdo_pgsql_driver);

#if PHP_VERSION_ID >= 80400
    auto *ce = static_cast<zend_class_entry *>(zend_hash_str_find_ptr(CG(class_table), ZEND_STRL("pdo\\pgsql")));
    if (ce) {
        php_pdo_register_driver_specific_ce(&swoole_pdo_pgsql_driver, ce);
        // Reuse the bundled implementations even when native pdo_pgsql registered the class first.
        zend::hook_internal_method(ce, ZEND_STRL("copyfromarray"), pgsql_method<pgsqlCopyFromArray_internal>);
        zend::hook_internal_method(ce, ZEND_STRL("copyfromfile"), pgsql_method<pgsqlCopyFromFile_internal>);
        zend::hook_internal_method(ce, ZEND_STRL("copytoarray"), pgsql_method<pgsqlCopyToArray_internal>);
        zend::hook_internal_method(ce, ZEND_STRL("copytofile"), pgsql_method<pgsqlCopyToFile_internal>);
        zend::hook_internal_method(ce, ZEND_STRL("getnotify"), pgsql_method<pgsqlGetNotify_internal>);
    }
#endif
}

void php_swoole_pgsql_mshutdown(void) {
    php_pdo_unregister_driver(&swoole_pdo_pgsql_driver);
}

#endif
