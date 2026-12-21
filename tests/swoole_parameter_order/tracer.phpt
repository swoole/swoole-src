--TEST--
swoole: failed parameter parsing must not start profiling
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
?>
--INI--
swoole.profile=1
--FILE--
<?php
require __DIR__ . '/assertions.inc';

use SwooleTest\Assert;

expectParameterError('swoole_tracer_leak_detect', [[]]);
expectParameterError('swoole_tracer_prof_end', [[]]);
expectParameterError('swoole_tracer_prof_begin', [false]);
$file = tempnam(sys_get_temp_dir(), 'swoole-profile-');
try {
    Assert::true(swoole_tracer_prof_begin([]));
    Assert::true(swoole_tracer_prof_end($file));
    Assert::true(swoole_tracer_prof_begin(null));
    Assert::false(swoole_tracer_prof_begin(null));
    Assert::true(swoole_tracer_prof_end($file));
} finally {
    unlink($file);
}

echo "DONE\n";
?>
--EXPECT--
DONE
