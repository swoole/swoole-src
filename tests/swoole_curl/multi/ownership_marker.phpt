--TEST--
swoole_curl/multi: object handlers determine ownership independently of the public marker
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

Runtime::enableCoroutine(SWOOLE_HOOK_NATIVE_CURL);
Swoole\Coroutine\run(function () {
    $multi = curl_multi_init();
    foreach ([false, null, 0, ''] as $marker) {
        $multi->in_coroutine = $marker;
        $running = -1;
        Assert::same(curl_multi_exec($multi, $running), CURLM_OK);
        Assert::same($running, 0);
        Assert::same(curl_multi_select($multi, 0), 0);
        Assert::same(curl_multi_errno($multi), CURLM_OK);
        Assert::true(curl_multi_setopt($multi, CURLMOPT_MAXCONNECTS, 4));
        Assert::false(curl_multi_info_read($multi));
        $easy = curl_init();
        Assert::same(curl_multi_add_handle($multi, $easy), CURLM_OK);
        Assert::same(curl_multi_remove_handle($multi, $easy), CURLM_OK);
        Assert::null(curl_multi_close($multi));
    }
    unset($multi->in_coroutine);
    $easy = curl_init();
    Assert::same(curl_multi_add_handle($multi, $easy), CURLM_OK);
    Assert::same(curl_multi_remove_handle($multi, $easy), CURLM_OK);
    curl_multi_close($multi);

});
Runtime::enableCoroutine(0);
echo "DONE\n";
?>
--EXPECT--
DONE
