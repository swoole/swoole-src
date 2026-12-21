# Runtime hooks for asynchronous clients

Swoole 6.4 uses `RemoteObject` for the ODBC, Oracle (OCI) and Firebird PDO runtime hooks.
SQLite keeps its current implementation while we evaluate the alternatives.

## Choosing an implementation

- **Native asynchronous I/O.** When a client library exposes nonblocking operations that Swoole can drive
  from its event loop, implement support in the Swoole core. Suspend the calling coroutine while the operation
  waits for I/O and resume it when the operation can make progress.
- **Blocking clients.** When the client library only exposes blocking operations, implement the runtime hook
  through Swoole Library’s `RemoteObject`. A separate worker process calls the original PHP driver. The calling
  coroutine yields while it waits for the reply. The MongoDB client follows this model.

For ODBC, OCI and Firebird, this lets PHP maintain the native drivers and avoids carrying separate
copies of their source and thread-pool adapters in Swoole. The remote worker must have the PHP driver installed.

## Clients maintained in `swoole-src`

FTP, SSH, cURL and PostgreSQL will stay in `swoole-src`. Their coroutine implementations use native
asynchronous network I/O. Swoole's event loop handles socket readiness and timeouts without sending
blocking network operations to the AIO thread pool. These clients do not need a `RemoteObject` worker.

| Client | How network I/O progresses |
| --- | --- |
| FTP | Swoole's socket hooks wait for readiness on the control and data connections. |
| SSH (SSH2) | When libssh2 returns `EAGAIN`, Swoole waits in the direction libssh2 requests and retries. |
| cURL | The native hook drives libcurl's multi interface through socket and timer callbacks. |
| PostgreSQL (PDO_PGSQL) | Swoole waits on the libpq socket to flush queries and read results in nonblocking mode. |

## MongoDB cursor reads

Enable `SWOOLE_HOOK_MONGODB` explicitly before loading `MongoDB\Client`. The hook proxies the high-level
client to a RemoteObject worker. Direct calls to `MongoDB\Driver\Manager` remain synchronous.

For ordinary `Collection::find()` and finite `Collection::aggregate()` queries with the default type map,
the worker sends the first document by itself. If iteration continues, each request retrieves up to 128
documents or 256 KiB of BSON. A larger document travels alone, subject to the transport's message limit.
These limits apply between the worker and the application. MongoDB's `batchSize` independently controls
how the driver fetches documents from the database. One worker request may issue several `getMore` calls.

The application decodes each document locally on demand. This preserves BSON types such as `ObjectId`
and `UTCDateTime`. Field reads are local, and changing a returned document only changes the local copy.
Use `foreach` for bounded memory. Calling `toArray()` still materializes the entire result. Keep the cursor
in one coroutine and release it when finished, especially after breaking out of a loop early.

Install the MongoDB PHP extension with `MongoDB\BSON\Document` support and the `mongodb/mongodb` Composer
package in both processes. Restart existing RemoteObject workers after upgrading. Clients without local
BSON decoding support, older workers, custom type maps or codecs supplied at query time, tailable
cursors and change streams keep the existing remote iteration behavior.

## RemotePDO in 6.4

Remove the old ODBC, Oracle and Firebird build options when upgrading. Install the corresponding
PHP extension and database client libraries in the PHP CLI environment used by the RemoteObject worker.
Restart any existing RemoteObject workers after updating Swoole and its embedded Library.

| DSN prefix | PHP extension | Runtime flag |
| --- | --- | --- |
| `odbc:` | `pdo_odbc` | `SWOOLE_HOOK_PDO_ODBC` |
| `oci:` | `pdo_oci` | `SWOOLE_HOOK_PDO_ORACLE` |
| `firebird:` | `pdo_firebird` | `SWOOLE_HOOK_PDO_FIREBIRD` |

On Unix, these flags are included in `SWOOLE_HOOK_ALL`. Windows keeps the native PHP drivers.
Inside a coroutine, the hook selects the transport when
`new PDO()` or `PDO::connect()` (PHP 8.4+) receives an explicit DSN prefix. Connections opened outside
a coroutine, with the corresponding flag disabled or through a user-defined PDO subclass use the native driver.
Changing flags affects new connections only. The client process still uses native PDO for driver discovery
and driver-specific classes.

```php
Swoole\Coroutine\run(function () {
    $db = new PDO('odbc:reporting');
    $query = $db->prepare('SELECT name FROM products WHERE id = ?');
    $query->execute([42]);
    echo $query->fetchColumn();
    $query->closeCursor();
});
```

Each connection has its own RemoteObject client. The worker owns the native PDO connection, transactions
and statements. RemotePDO requests immediate release of cursors and connections via `defer_release=false`.
A busy client drains pending releases before unlocking. Explicitly close cursors and finish transactions
before returning connections to a pool. A failed request is never replayed automatically.

Use scalar values and arrays for parameters. Persistent connections, custom statement classes and live
LOB streams cannot be shared across the process boundary. Disable the corresponding hook before opening
a native connection if you need those features. Remote fetches support scalars, arrays and `stdClass` rows.
Each remote method normally incurs one round trip. Prefer `fetchAll()` for bounded results, and page large
queries to limit memory and message size.

## SQLite evaluation

The 6.4 decision is pending. The `--enable-swoole-sqlite` build option and `SWOOLE_HOOK_PDO_SQLITE`
retain their existing behavior. SQLite DSNs do not enter RemotePDO. A future migration would route
all hooked SQLite calls through RemoteObject, including `:memory:` databases.

Only disable the SQLite hook for direct synchronous access when each operation is known to run entirely
in memory and consistently finish in microseconds. Even an in-memory database can block the event loop
during a large scan or sort.

### SQLite comparison

The table shows median latency in microseconds on Linux with PHP 8.4.14 ZTS Debug and SQLite 3.37.2.
All three runs used the same Swoole 6.4.0-dev build and one coroutine. Each run opened an in-memory
database, populated 256 integer primary keys and warmed each operation three times before timing it.
Connection setup and worker startup are excluded.

The synchronous run disabled hooks. The AIO run enabled only `SWOOLE_HOOK_PDO_SQLITE`. For the
RemotePDO experiment, a test-only copy of the Library accepted `sqlite::memory:` and used one local
worker with immediate release. The distributed Library does not accept SQLite DSNs in RemotePDO.

| Operation | Samples | Synchronous | AIO | RemotePDO experiment |
| --- | ---: | ---: | ---: | ---: |
| Update a single row | 300 | 5.6 | 31.0 | 125.6 |
| Reuse a prepared statement and fetch one column | 300 | 1.7 | 21.0 | 242.4 |
| Create a query and fetch one column | 300 | 6.1 | 43.5 | 421.3 |
| Fetch all 256 rows at once | 50 | 98.8 | 4450.0 | 2053.8 |
| Fetch 256 rows one at a time | 25 | 151.5 | 4940.8 | 38471.6 |

Synchronous calls had the lowest latency and occupied the event loop throughout. For 256 rows,
RemotePDO took about half the time of AIO with `fetchAll()` and nearly eight times as long with
individual `fetch()` calls. The experiment did not measure disk I/O, concurrent callers or a competing
writer. These timings cannot predict throughput or event loop latency under load.

## Performance considerations

The AIO thread pool incurs scheduling and synchronization costs, including lock contention between threads.
On an established local connection, a single `RemoteObject` method call normally takes one request and response
over a Unix domain socket, plus serialization and worker scheduling. A query followed by many individual
`fetch()` calls can therefore involve many round trips.

Either approach can be faster depending on concurrency, contention, result size and the number of remote calls.
Compare end-to-end latency and throughput on the same workload before drawing a performance conclusion.
