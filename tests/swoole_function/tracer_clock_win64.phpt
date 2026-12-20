--TEST--
swoole_function: Win64 tracer preserves the full monotonic microsecond timestamp
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_not_win();
skip('64-bit integers are required', PHP_INT_SIZE < 8);
?>
--INI--
swoole.profile=On
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

function tracer_clock_sample() {}

$path = tempnam(sys_get_temp_dir(), 'swoole-trace-');
try {
    Assert::true(swoole_tracer_prof_begin());
    // On Windows, hrtime() and steady_clock use QueryPerformanceCounter.
    $before = intdiv(hrtime(true), 1000);
    tracer_clock_sample();
    $after = intdiv(hrtime(true), 1000);
    Assert::true(swoole_tracer_prof_end($path));
    $events = json_decode(file_get_contents($path), true)['traceEvents'];
    $found = false;
    foreach ($events as $event) {
        if (str_contains($event['name'], 'tracer_clock_sample')) {
            Assert::true($event['ts'] >= $before - 1 && $event['ts'] <= $after + 1);
            $found = true;
        }
    }
    Assert::true($found);
} finally {
    unlink($path);
}
echo "DONE\n";
?>
--EXPECT--
DONE
