--TEST--
swoole_coroutine_system: exec() rejects commands containing NUL bytes
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Coroutine\System;

Swoole\Coroutine\run(function () {
    // Like PHP's exec(), the command must not be silently cut at the first NUL byte.
    try {
        System::exec("echo visible\0; echo hidden");
        echo "NOT THROWN\n";
    } catch (ValueError $e) {
        Assert::contains($e->getMessage(), 'null bytes');
    }
    $result = System::exec('echo ok');
    Assert::same(trim($result['output']), 'ok');
    Assert::same($result['code'], 0);
    echo "DONE\n";
});
?>
--EXPECT--
DONE
