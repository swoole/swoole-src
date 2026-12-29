--TEST--
swoole_event: Windows IOCP wakes for a handle outside the first wait set
--SKIPIF--
<?php
if (PHP_OS_FAMILY !== 'Windows') {
    die('skip Windows only');
}
if (!extension_loaded('ffi')) {
    die('skip FFI extension required');
}
?>
--INI--
ffi.enable=1
--FILE--
<?php
require __DIR__ . '/../include/Assert.php';

use Swoole\Event;
use SwooleTest\Assert;

$win = FFI::cdef('
    typedef struct {
        uintptr_t internal, internalHigh;
        uint32_t offset, offsetHigh;
        void *event;
    } OVERLAPPED;
    intptr_t CreateNamedPipeA(const char *name, uint32_t mode, uint32_t flags, uint32_t count,
                              uint32_t outSize, uint32_t inSize, uint32_t timeout, void *attr);
    int ConnectNamedPipe(intptr_t handle, OVERLAPPED *overlapped);
    int CancelIo(intptr_t handle);
    uint32_t WaitForSingleObject(intptr_t handle, uint32_t timeout);
', 'kernel32.dll');
$crt = FFI::cdef('int _open_osfhandle(intptr_t handle, int flags); int _close(int fd);', 'ucrtbase.dll');

$handles = $names = $ready = [];
for ($i = 0; $i < 65; $i++) {
    $name = '\\\\.\\pipe\\swoole-' . getmypid() . '-' . $i;
    // PIPE_ACCESS_INBOUND | FILE_FLAG_OVERLAPPED
    $handle = $win->CreateNamedPipeA($name, 0x40000001, 0, 1, 128, 128, 0, null);
    Assert::notSame($handle, -1);
    $fd = $crt->_open_osfhandle($handle, 0);
    Assert::greaterThanEq($fd, 0);
    $handles[$fd] = $handle;
    $names[$fd] = $name;
    Assert::same(Event::add($fd, static function ($fd) use (&$ready) {
        $ready[] = $fd;
    }), $fd);
}

$startConnect = static function ($handle) use ($win) {
    $overlapped = $win->new('OVERLAPPED');
    $win->ConnectNamedPipe($handle, FFI::addr($overlapped));
    Assert::same($win->WaitForSingleObject($handle, 0), 258); // WAIT_TIMEOUT
    return $overlapped;
};

// A fresh pipe may be nonsignaled. Complete one overlapped operation on each
// handle so a single dispatch reveals the reactor's actual scan order.
foreach ($handles as $handle) {
    $probe = $startConnect($handle);
    Assert::notSame($win->CancelIo($handle), 0);
    Assert::same($win->WaitForSingleObject($handle, 1000), 0); // WAIT_OBJECT_0
}
Event::dispatch();
Assert::same(count($ready), 65);
$last = $ready[64];
$first = $ready[0];
$ready = [];
// Keep each OVERLAPPED alive until the connections complete or are cancelled.
$overlapped = array_map($startConnect, $handles);

// Wake the last pipe first. The second connection releases an unpatched reactor without a Swoole timer.
$client = <<<'PHP'
usleep(50000);
$last = fopen($argv[1], 'wb');
usleep(1000000);
$first = fopen($argv[2], 'wb');
PHP;
$process = proc_open([PHP_BINARY, '-n', '-r', $client, $names[$last], $names[$first]], [], $pipes);
Assert::resource($process);
while (!$ready) {
    Event::dispatch();
}
Assert::same(proc_close($process), 0);
foreach ($handles as $fd => $handle) {
    Event::del($fd);
    $win->CancelIo($handle);
    Assert::same($win->WaitForSingleObject($handle, 1000), 0);
    $crt->_close($fd);
}
Event::wait();
Assert::same($ready, [$last]);
echo "DONE\n";
?>
--EXPECT--
DONE
