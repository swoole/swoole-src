--TEST--
swoole_curl/undefined_behavior: 5
--SKIPIF--
<?php
require __DIR__ . '/../../include/skipif.inc';
skip_if_function_not_exist('curl_multi_init');
?>
--FILE--
<?php
require __DIR__ . '/../../include/bootstrap.php';

use Swoole\Runtime;

use function Swoole\Coroutine\run;

$pm = ProcessManager::exec(function ($pm) {
    $mh = curl_multi_init();
    Runtime::enableCoroutine(SWOOLE_HOOK_NATIVE_CURL);
    run(function () use ($mh) {
        curl_multi_close($mh);
    });
});
$output = $pm->getChildOutput();
// A native handle created before hooking must be rejected before reading Swoole's multi state.
$pm->expectExitCode(255);
Assert::contains($output, 'The given object is not a valid coroutine CurlMultiHandle object');
?>
--EXPECT--
