# Native Coroutine MongoDB Support

Swoole can make the official PHP MongoDB driver (`MongoDB\Driver\*` and the
`mongodb/mongodb` library) suspend only the calling coroutine while MongoDB waits for I/O.
This is implemented through a small runtime ABI between `swoole.so` and a
Swoole-maintained build of the `mongodb` extension.

## Requirements

1. Build Swoole with `--enable-swoole-mongodb`.
2. Replace the stock `mongodb` extension with the Swoole-maintained build from
   `swoole-mongodb-extension`, which is based on the official MongoDB PHP Driver source and
   contains the cooperative runtime hooks and a bundled modified libmongoc.
3. Load both extensions with `SWOOLE_HOOK_MONGODB` enabled:

```php
Swoole\Runtime::enableCoroutine(SWOOLE_HOOK_ALL | SWOOLE_HOOK_MONGODB);
```

`SWOOLE_HOOK_MONGODB` is not part of `SWOOLE_HOOK_ALL`. The stock PECL `mongodb.so` does not
expose `php_mongodb_register_runtime`, so it cannot use the native path. When the native
adapter is unavailable, Swoole keeps the legacy RemoteObject proxy behavior and emits a
warning for `SWOOLE_HOOK_MONGODB`.

## Concurrency Model

- Operations that target independent native MongoDB clients can run concurrently; a waiting
  query suspends its coroutine and other coroutines keep running.
- Commands on the same native client are serialized. Managers created with the same URI and
  options share a persistent client by default, so they serialize as well.
- Use `disableClientPersistence => true` (or a framework connection pool with independent
  clients) to run multiple MongoDB operations concurrently.
- A shared `MongoDB\Driver\Session` or `MongoDB\Driver\Cursor` is stateful and is not a
  concurrent unit of work.

Only front-end PHP Manager I/O and single-threaded topology waits are hooked. DNS resolution
is offloaded to a worker thread (it is not an event-loop resolver), and libmongoc background
monitoring threads continue using native waits. TLS, credentials, protocol handling and
persistent-client ownership stay in the MongoDB driver.

## Cancellation

`Swoole\Coroutine::cancel()` wakes a coroutine waiting in MongoDB I/O promptly. The driver
unwinds the in-flight native operation and reports the cancellation through the normal
MongoDB/PHP exception path; the process remains usable for subsequent clients. Cancelling an
operation does not terminate an in-progress DNS worker; its cleanup runs once the worker
finishes.

## Tests

- `tests/swoole_mongodb/native_*.phpt` use a small wire-protocol fixture and run without a
  MongoDB server.
- `cancel.phpt`, `concurrent.phpt`, `cursor.phpt` and `persistent_client.phpt` need a real
  MongoDB server (`MONGODB_URI`, default `mongodb://127.0.0.1/`). CI/local fixtures can use
  the `mongodb` service in `scripts/docker-compose.yml`.

Example command:

```sh
PHPT=1 php -n run-tests.php -n -d extension=posix \
  -d extension=modules/swoole.so \
  -d extension=/path/to/swoole-mongodb-extension/modules/mongodb.so \
  tests/swoole_mongodb/
```
