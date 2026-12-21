--TEST--
swoole_curl/multi: add and remove reject native easy handles before reading their private data
--SKIPIF--
<?php
require __DIR__ . '/../../include/skipif.inc';
skip_if_function_not_exist('swoole_native_curl_multi_init');
?>
--INI--
error_reporting=24575
--FILE--
<?php
require __DIR__ . '/../../include/Assert.php';

use Swoole\Runtime;
use SwooleTest\Assert;

$native = [curl_init(), curl_init()];
curl_setopt($native[1], CURLOPT_PRIVATE, 'application-context');

function rejectNativeEasy(CurlMultiHandle $multi, array $native): void
{
    foreach ($native as $easy) {
        Assert::same(@swoole_native_curl_multi_add_handle($multi, $easy), CURLM_BAD_EASY_HANDLE);
        Assert::same(swoole_native_curl_multi_errno($multi), CURLM_BAD_EASY_HANDLE);
        Assert::same(@swoole_native_curl_multi_remove_handle($multi, $easy), CURLM_BAD_EASY_HANDLE);
        Assert::same(swoole_native_curl_multi_errno($multi), CURLM_BAD_EASY_HANDLE);
    }
    swoole_native_curl_multi_close($multi);
}

// Ownership checks must also work for direct native-hook entry points outside a coroutine.
rejectNativeEasy(swoole_native_curl_multi_init(), $native);
Runtime::enableCoroutine(SWOOLE_HOOK_NATIVE_CURL);
Swoole\Coroutine\run(static function () use ($native) {
    rejectNativeEasy(curl_multi_init(), $native);
});
Runtime::enableCoroutine(0);
Assert::same(curl_getinfo($native[1], CURLINFO_PRIVATE), 'application-context');
echo "DONE\n";
?>
--EXPECT--
DONE
