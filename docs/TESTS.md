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

### Enter the container

> You can cancel the unit test by `CTRL+C`

```shell
docker exec -it -e LINES=$(tput lines) -e COLUMNS=$(tput cols) swoole /bin/bash
```
