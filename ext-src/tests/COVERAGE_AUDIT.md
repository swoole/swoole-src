# ext-src 公共函数：测试覆盖与注释审计

基线：`master` @ `33c23e35a`，`ext-tests` 共 100 个 gtest（10 个套件）。
方法：用 ctags 提取 `ext-src/php_swoole_*.h` 中的函数声明，检查上方是否有注释、`ext-src/tests/src/*.cpp` 是否引用。
名称匹配对 `get`、`ptr`、`set`、`copy` 这类通用名会虚高，下表数据已人工复核。

## 1. 总览

| 头文件 | 函数/方法数 | 无注释 | 无测试引用 | 说明 |
|---|---|---|---|---|
| `php_swoole_cxx.h` | 201 | 158 | 83 | 纯 C++ 工具层，**最适合 gtest，优先补齐** |
| `php_swoole_private.h` | 148 | 129 | 134 | 约 90 个是 `*_minit/rinit/rshutdown/PHP_FUNCTION`，由 phpt 覆盖；其余约 50 个是可测辅助函数 |
| `php_swoole_http.h` | 93 | 91 | 70 | Cookie/HeaderSet 已测；Context/Stream/Session 依赖 Server，见 §5 |
| `php_swoole_thread.h` | 79 | 75 | 65 | `ZendArray` 的 intkey/strkey 系列未测 |
| `php_swoole_coroutine.h` | 59 | 56 | 59 | 依赖协程调度，建议 phpt，只抽出纯逻辑部分 |
| `php_swoole_server.h` | 39 | 39 | 39 | 依赖 Server 对象，建议 phpt |
| `php_swoole_http_server.h` | 31 | 30 | 31 | 同上 |
| `php_swoole_{client,process,sendfile,websocket,coroutine_system,library}.h` | 约 40 | 几乎全部 | 全部 | 同上，个别纯函数可测 |

结论：除 `ZendArray` 外，目前**所有被测的 API 都集中在 `zend::*` 工具层和 Cookie/HeaderSet**；`php_swoole_private.h` 中的辅助函数几乎没有单测，注释也普遍缺失。

## 2. 注释规范（建议统一）

`php_swoole_cxx.h` 的属性 API 与 `string_recycle` 已经采用以下格式，建议全部公共 API 照此补齐：

```
// @ownership  BORROW | COPY | CONSUMES | RETURNS ...   谁持有引用、返回值能活多久
// @refcount   +1 / 0 / new                              调用前后的引用计数变化
// 前置条件、失败时的行为（返回 NULL / 抛异常 / abort）、线程与协程约束
```

缺口：
- 重载组只在第一个重载上写注释，其余重载没有说明差异（`object_get`、`object_get_long`、`object_set`、`object_slot`、`array_unset`、`array_get`、`array_add_or_merge*`）。
- 类的成员函数几乎都没有注释（`String`、`CharPtr`、`Variable`、`Array`、`ArrayIterator`、`KeyValue`、`Callable`、`ConcurrencyHashMap`），尤其是 `release()`、`dup()`、`edup()`、`add_ref()/del_ref()`、`assign()` 的所有权语义。
- `php_swoole_private.h` 中 `sw_zend_*`、`sw_zval_*` 里只有 `sw_zval_dup/free/copy_snapshot`、`sw_zend_call_function_ex*` 有注释。

## 3. `php_swoole_cxx.h`：优先级 P0（必须补）

| API | 现状 | 建议用例 |
|---|---|---|
| `zend::Callable`（ctor/`ready`/`call`/`add_to_gc_buffer`/`copy_function`/`~Callable`） | 0 个测试、无注释 | 无效 callable、有效 callable 的调用与返回值、拷贝后引用计数、GC buffer 收集 |
| `sw_callable_create` / `_ex` / `_for_setting` / `sw_callable_free` | 0 | 不可调用时返回 NULL、`for_setting` 的错误信息、free 后的引用计数 |
| `zend::setting::checked/get_long/get_double/get_size/get_string` | 0 | 缺失键、类型错误（`ParseError`）、边界值、`get_size` 的单位后缀 |
| `zend::object_write` / `object_slot_impl` / `object_value` / `object_array_slot` | 间接覆盖（经由 `object_set/array`），无直接用例 | 类型校验失败、`readonly`、动态属性、virtual hook 属性、`IS_UNDEF`、引用槽位 |
| `zend_string_append_parts` | 0 | 空列表、多段拼接、容量边界 |
| `zend::String::edup` | 0 | 与 `dup` 的差异（emalloc 与 persistent） |
| `zend::known_strings_init/dtor`、`fetch_zend_string_by_val`、`assign_zend_string_by_val` | 0 | 重复 init、dtor 后释放、by_val 的引用计数 |
| `zend::add_constant`（2 个重载） | 0 | 重复定义、persistent 与非 persistent |
| `zend::print_error` | 0 | 有/无异常时不终止、输出内容 |
| `ConcurrencyHashMap` | 仅 5 次间接引用 | 多线程 `set/get/del/exists/clear/each` 并发读写 |
| `ArrayIterator::operator++/!=`、`skipUndefBucket` | 间接 | 跳过 UNDEF bucket、空数组、遍历中删除 |
| `Variable::refcount/refcount_ptr/reset/assign` | 部分 | 引用计数在 `assign`/`reset` 前后的变化 |

## 4. `php_swoole_private.h`：可单测的辅助函数（P1）

| 分组 | API |
|---|---|
| 类型判断 | `ZVAL_IS_*`（已测）、`sw_zval_is_client/co_socket/php_socket/process/serializable`、`sw_malloc_zval`（仅 1 处） |
| 调用封装 | `sw_zend_call_function_ex/_ex2/_anyway`、`sw_zend_is_callable_ex/_at_frame`、`sw_zend_function_max_num_args` |
| fci 持久化 | `sw_zend_fci_params_persist/discard`、`sw_zend_fci_cache_persist/discard` |
| 对象/类 | `sw_zend_create_object(_deny)`、`sw_zend_class_unset_property_deny`、`sw_zend_register_class_alias/function_alias` |
| 字符串/编码 | `php_swoole_url_encode`、`php_swoole_http_build_query`、`php_swoole_sha1/sha256` |
| 系统 | `php_swoole_array_to_cpu_set`、`php_swoole_cpu_set_to_array`、`php_swoole_convert_to_fd/_ex/_socket`、`php_swoole_get_last_error_file/message`、`php_swoole_signal_isset_handler` |
| 其他 | `php_swoole_parse_to_size`、`php_swoole_is_fatal_error`、`php_swoole_serialize/unserialize`、`sw_socket_parse_tcp_info`、`php_swoole_msgqueue_key_is_valid` |

`*_minit/rinit/rshutdown/mshutdown`、`PHP_FUNCTION`、`PHP_METHOD` 属于生命周期与 PHP 绑定，已经由 phpt 覆盖，不建议写 gtest；
但在 `ext-src/tests` 里应保留一个“所有 minit 都已执行”的冒烟用例（`ext-tests` 在 embed 下已加载扩展，可检查 class_exists）。

## 5. 不适合 gtest 的部分（保持 phpt）

- Server/Client/Process/Thread 的 `php_swoole_*_onXxx`、`*_create/*_cast`、`swoole_http2_server_*`、`swoole_websocket_*`：依赖运行中的 Server 或线程环境。
- 协程 `PHPContext`（`save/restore/activate/...`）：依赖协程调度。
- 只需保证这些路径在 phpt 中有用例；若要补 gtest，需先在 `ext-src/tests` 中提供 Server 夹具。

## 6. 其他发现

1. 属性 API（`object_get/object_set/object_array*`）在注释里应写明：返回的槽位指针只在下一次属性写入或对象销毁前有效，调用方不得长期持有。
2. 仍有 227 处裸 `zend_read_property/zend_update_property*`，这些调用会经过 hook 与 `__get/__set`，与 #6536 同类风险。它们还没有对应的 `zend::object_*` 封装，也没有测试。
3. `ZendArray`（thread）的 `intkey_*/strkey_*` 约 40 个方法仅通过 `from/keys/values` 间接覆盖，线程安全语义没有单测。
4. gtest 不能验证“抛 PHP 异常”的路径（`Bailed out`，无执行帧），需要用 phpt 覆盖类型不匹配、`ParseError` 等路径。

## 7. 建议的落地顺序

| 阶段 | 内容 | 预计新增 gtest |
|---|---|---|
| P0 | §3 全部 | 约 40 |
| P1 | §4 中纯函数（编码、cpu_set、parse_to_size、fci 持久化、call_function） | 约 30 |
| P2 | `php_swoole_thread.h` 的 `ZendArray` 全量 + `ConcurrencyHashMap` 并发 | 约 25 |
| P3 | 补齐所有公共 API 的 `@ownership/@refcount/前置条件` 注释（`php_swoole_cxx.h` 优先） | 无 |
| P4 | CI 增加检查：公共头文件中的函数若无注释或无测试引用则失败（可基于 ctags 脚本） | 无 |
