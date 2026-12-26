## Swoole Tests

## Core Tests
Used to test the core code in the `src/` directory, only as a C++ library, not related to php.
The core tests depends on the googletest framework, and googletest needs to be installed.
The core test cases must be written with `C++`.

`GCC/G++` version `8.0` or higher is required, with full support for `C++17`.

### **Build googletest**
Since swoole core unit testing rely on googletest, we need compile googletest at first.

```shell
wget https://github.com/google/googletest/releases/download/v1.15.2/googletest-1.15.2.tar.gz
tar zxf googletest-1.15.2.tar.gz
cd googletest-1.15.2
mkdir ./build && cd ./build
cmake ..
make -j
sudo make install
```

### Build libswoole.so

```shell
cd swoole-src
cmake .
make -j$(nproc) lib-swoole
```
### Build core-tests
```shell
make -j$(nproc) core-tests
```

### Run core-tests
```shell
# run all dependency services
cd core-tests
docker compose up -d
# run all tests
./bin/core-tests
# run some test cases
./bin/core-tests --gtest_filter=server.*
# list all tests
./bin/core_tests --gtest_list_tests
```

### Testing the hash map backends

Use `swoole::HashMapImpl` from [swoole_hash_map_impl.h](../include/swoole_hash_map_impl.h)
for indexes that support both backends. The defaults live in
[swoole_config.h](../include/swoole_config.h).

| C++ build setting | What it exercises |
|---|---|
| Default | Swoole's C++14 Swiss table with 1024 entries reserved for selected long-lived indexes |
| `-DSW_USE_FLAT_HASH_MAP=0` | The same callers using `std::unordered_map` |
| `-DSW_CORE_MAP_INIT_SIZE=4` | Growth during small Event, Task and HTTP/2 workloads, as in the macOS PHPT job |

The initial size is a reservation. Tables can grow past it. Changing the backend
changes the layout of C++ classes. Use a clean build for each configuration and
compile the core, extension and any C++ consumers with the same settings.

From the build directory, run the focused core tests.

```shell
./bin/core-tests --gtest_filter='flat_hash_map.*:reactor.core_maps_*:message_bus.*:lru_cache.*:table.column_index_*'
```

The `flat_hash_map.*` tests exercise the standalone implementation even in a
standard-library build. Run these PHPTs against each extension to cover callers.

| Behavior | PHPT paths relative to `tests/` |
|---|---|
| Column name length and contents | `swoole_table/column_name_bytes.phpt` |
| Client stream cleanup on GOAWAY | `swoole_http2_client_coro/goaway_many_streams.phpt` |
| Descriptor deletion and reuse | `swoole_event/registry_growth.phpt` |
| Reentrant task callbacks | `swoole_server/task/task_callback_growth.phpt` |
| Session and stream lifetime across suspension | `swoole_http2_server/session_stream_growth.phpt`, `swoole_http2_server_coro/concurrent_writes.phpt` |
| Iterator snapshots and deadlock traces | `swoole_coroutine/iterator.phpt`, `swoole_coroutine/all_asleep.phpt`, `swoole_coroutine/list_constructor_ownership.phpt`, `swoole_timer/list_constructor_ownership.phpt` |

Insertion can relocate every entry. When a callback, destructor or coroutine
switch can modify the map, retain an independently owned object or look up the
key again before using the entry. Compare unordered results by ID and keep each
ID paired with its data. Continue to check ordering where the API promises it,
such as the input order of [task batch results](task-batch-results.md).

## ext-src White-box Tests (ext-tests)

White-box tests for the basic C++ helpers in `ext-src/` (the `zend::` wrappers,
`http::Cookie`, `http2::HeaderSet`, ...). They call the C++ functions directly
inside a PHP **embed SAPI** process and lock down the ownership / refcount
contracts that ZEND_API implements inconsistently: `add_assoc_str_ex()` adopts
a `zend_string*` (no addref), while `zend_update_property*()` adds a reference
to it. Functional and protocol behaviour stays in the `.phpt` suite; these tests
run no PHP userland code and start no servers.

Requires PHP built with `--enable-embed` (`libphp.so`), googletest, and the cmake
build of `ext-swoole`. The binary links `ext-swoole`, `lib-swoole` and
`libphp.so`, and ignores the host `php.ini` so a second `swoole.so` is never
loaded.

The harness starts the embed runtime and initialises `SwooleTG` but **does not
run swoole's MINIT**: registering the module in an embed process makes
`php_embed_shutdown()` tear down class entries and known strings the tests never
use, and `SWOOLE_G`'s TSRM cache is only consistent inside the extension's own
startup path. Code paths that report errors through `SWOOLE_G`
(`php_swoole_error` / `php_swoole_fatal_error`) therefore stay in `.phpt`;
the gtests cover the pure, warning-free helpers.

### Build ext-tests

```shell
cd swoole-src
cmake -S . -B cmake-build-debug -Dphp_dir=$(php-config --prefix)
cmake --build cmake-build-debug --target ext-swoole --parallel 1
cmake --build cmake-build-debug --target ext-tests --parallel 1
```

Add new cases as `.cpp` files under `ext-src/tests/src/`; the test target uses
`file(GLOB ... CONFIGURE_DEPENDS)`, so the build picks them up automatically.

### CI

`.github/workflows/ext-gtest.yml` runs these tests on every push / PR from
`ci.yml` (after `core`). It installs PHP 8.4 with the **embed** SAPI via
`shivammathur/setup-php` (`extensions: embed`), resolves `libphp.so` explicitly
and passes it to cmake as `PHP_EMBED_LIB`, generates `config.h` with `phpize`,
then builds `ext-swoole` + `ext-tests` and runs `./bin/ext-tests`. Build
concurrency follows the runner's `nproc`; no jobs are hard-coded.

### Run ext-tests

```shell
./bin/ext-tests
./bin/ext-tests --gtest_filter='ArraySet*:Cookie*'
./bin/ext-tests --gtest_list_tests
```

Use `USE_ZEND_ALLOC=0` under ASan/Valgrind so a missing `zend_string_copy()`
surfaces as a real use-after-free. `ASAN_OPTIONS=detect_leaks=0` suppresses
PHP's own persistent-global leak report from the shutdown path.

## PHP Tests
Used to test the php extension code in the `ext-src/` directory. The swoole php test depends on php environment.
The `php-dev` related components must be installed.

The php test cases must be written with `PHP`.

### Build ext-swoole
```shell
cd swoole-src
phpize
./configure ${options}
make -j$(nproc)
sudo make install
```
Need to configure `php.ini`, add `extension=swoole.so` to enable `ext-swoole`.

### Run tests
```shell
./scripts/route.sh
```

The automated test scripts in this directory can not only run on Github Action CI. Powered by docker container technology, it can run on any systems. You only need to run the `route.sh` script to create containers of multiple PHP environments then it will run Swoole's build tests and unit tests on multiple systems automatically.

### With special branch

```shell
SWOOLE_BRANCH=alpine ./scripts/route.sh
```

### Android (Termux)

The `android.yml` workflow runs on native ARM64 and x86-64 Linux runners.
Each job builds a ZTS PHP CLI with Termux's Clang, compiles Swoole with
`--enable-swoole-thread` and runs basic and thread PHPTs. The worker affinity
tests require at least two available CPUs. A skipped test fails the job.

Run the following command from the repository root on an ARM64 or x86-64
Linux Docker host. It tests the committed source at `HEAD` and discards the
container when the tests finish.

```sh
git -c core.autocrlf=false archive HEAD | docker run --rm --init -i \
    "termux/termux-docker:$(uname -m)" \
    bash -ec 'mkdir swoole && cd swoole && tar -xf - && bash scripts/ci-android.sh'
```

CI pins the image digest in `.github/workflows/android.yml`. The container
provides Android's Bionic libc and Termux filesystem layout. It shares the
host kernel, so device-specific Android restrictions need separate testing.

### Enter the container

> You can cancel the unit test by `CTRL+C`

```shell
docker exec -it -e LINES=$(tput lines) -e COLUMNS=$(tput cols) swoole /bin/bash
```
