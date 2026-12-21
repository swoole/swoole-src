--TEST--
swoole_curl/multi: removing unattached and differently attached handles preserves libcurl results and ownership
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

function checkRemoval(): void
{
    $multi = curl_multi_init();
    $other = curl_multi_init();
    $easy = curl_init();
    Assert::same(curl_multi_remove_handle($multi, $easy), CURLM_OK);
    Assert::same(curl_multi_errno($multi), CURLM_OK);
    Assert::same(curl_multi_add_handle($multi, $easy), CURLM_OK);
    Assert::same(curl_multi_remove_handle($other, $easy), CURLM_BAD_EASY_HANDLE);
    Assert::same(curl_multi_errno($other), CURLM_BAD_EASY_HANDLE);
    // A failed removal from another multi must preserve the original owner and list reference.
    Assert::same(curl_multi_remove_handle($multi, $easy), CURLM_OK);
    Assert::same(curl_multi_remove_handle($multi, $easy), CURLM_OK);
    Assert::same(curl_multi_add_handle($other, $easy), CURLM_OK);
    curl_multi_close($other);
    curl_multi_close($other);
    Assert::same(curl_multi_add_handle($multi, $easy), CURLM_OK);
    curl_multi_close($multi);
    Assert::same(curl_multi_remove_handle($multi, $easy), CURLM_OK);
}

checkRemoval();
Runtime::enableCoroutine(SWOOLE_HOOK_NATIVE_CURL);
Swoole\Coroutine\run(static function () {
    checkRemoval();
});
echo "DONE\n";
?>
--EXPECT--
DONE
