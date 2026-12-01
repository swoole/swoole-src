--TEST--
swoole_curl/multi: every multi operation rejects native ownership independently of a forged marker
--SKIPIF--
<?php
require __DIR__ . '/../../include/skipif.inc';
skip_if_function_not_exist('swoole_native_curl_multi_init');
skip_if_function_not_exist('proc_open');
?>
--INI--
error_reporting=24575
--FILE--
<?php
// Wrong-owner multi operations retain their existing fatal-error policy. Run each in a child
// to verify both the rejection message and normal PHP fatal exit, including shutdown cleanup.
foreach (['default', 'forged'] as $marker) {
    foreach (['add', 'remove', 'exec', 'select', 'info', 'setopt', 'errno', 'close'] as $operation) {
        $outputFile = tempnam(sys_get_temp_dir(), 'swoole-curl-owner-');
        $command = (PHP_OS_FAMILY === 'Windows' ? '' : 'exec ') . escapeshellarg(PHP_BINARY)
            . ' ' . getenv('TEST_PHP_EXTRA_ARGS') . ' '
            . escapeshellarg(__DIR__ . '/reject_native_multi.inc') . ' ' . $operation . ' ' . $marker;
        $process = proc_open($command, [
            0 => ['pipe', 'r'],
            1 => ['file', $outputFile, 'w'],
            2 => ['redirect', 1],
        ], $pipes);
        if (!is_resource($process)) {
            unlink($outputFile);
            throw new RuntimeException('Cannot start ownership child');
        }
        fclose($pipes[0]);
        try {
            $deadline = microtime(true) + 5;
            do {
                $status = proc_get_status($process);
                if (!$status['running']) {
                    break;
                }
                usleep(1000);
            } while (microtime(true) < $deadline);
            if ($status['running']) {
                proc_terminate($process);
                throw new RuntimeException($operation . ': timed out');
            }
            $exit = proc_close($process);
            $process = null;
            $exit = $status['exitcode'] !== -1 ? $status['exitcode'] : $exit;
            $output = file_get_contents($outputFile);
            if ($exit !== 255
                || !str_contains($output, 'The given object is not a valid coroutine CurlMultiHandle object')
                || str_contains($output, 'UNREACHABLE')) {
                throw new RuntimeException($operation . '/' . $marker . ': ' . var_export([$exit, $output], true));
            }
        } finally {
            if (is_resource($process)) {
                proc_close($process);
            }
            unlink($outputFile);
        }
    }
}
echo "DONE\n";
?>
--EXPECT--
DONE
