--TEST--
swoole_coroutine_system: exec() returns the command output and exit status
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
// The Windows backend does not yet provide a child PID that exec() can wait for.
skip_if_win();
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Coroutine\System;

Swoole\Coroutine\run(function () {
    $result = System::exec('echo ok');
    Assert::same(trim($result['output']), 'ok');
    Assert::same($result['code'], 0);
    echo "DONE\n";
});
?>
--EXPECT--
DONE
