--TEST--
swoole_server_coro: a declared packet length does not reserve the buffer before the packet arrives
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

const BODY_LENGTH = 2000000;
const WAITING_PACKETS = 20;

// One reply is a 4-byte length and "<memory usage>:<received packet length>".
function read_reply($client): array
{
    $data = '';
    while (strlen($data) < 4 || strlen($data) < 4 + unpack('N', $data)[1]) {
        $chunk = fread($client, 8192);
        if ($chunk === false || $chunk === '') {
            break;
        }
        $data .= $chunk;
    }
    return array_map('intval', explode(':', substr($data, 4)));
}

$pm = new ProcessManager;
$pm->parentFunc = function ($pid) use ($pm) {
    $connect = function () use ($pm) {
        $client = stream_socket_client('tcp://127.0.0.1:' . $pm->getFreePort(), $errno, $errstr, 5);
        Assert::notEmpty($client);
        stream_set_timeout($client, 10);
        return $client;
    };
    $probe = $connect();
    fwrite($probe, pack('N', 1) . 'p');
    [$before] = read_reply($probe);

    // packets whose length field has arrived and whose body has not
    $waiting = [];
    for ($i = 0; $i < WAITING_PACKETS; $i++) {
        $waiting[] = $client = $connect();
        fwrite($client, pack('N', BODY_LENGTH));
    }
    usleep(300000);
    fwrite($probe, pack('N', 1) . 'p');
    [$after] = read_reply($probe);
    // each of them holds its initial buffer, not the 2 MB it announced
    Assert::lessThan($after - $before, WAITING_PACKETS * BODY_LENGTH / 8);

    // the packet is still delivered in full once it arrives
    fwrite($waiting[0], str_repeat('b', BODY_LENGTH));
    [, $length] = read_reply($waiting[0]);
    Assert::same($length, BODY_LENGTH + 4);

    echo "DONE\n";
    $pm->kill();
};
$pm->childFunc = function () use ($pm) {
    Swoole\Coroutine\run(function () use ($pm) {
        $server = new Swoole\Coroutine\Server('127.0.0.1', $pm->getFreePort());
        $server->set([
            'open_length_check' => true,
            'package_length_type' => 'N',
            'package_length_offset' => 0,
            'package_body_offset' => 4,
        ]);
        $server->handle(function (Swoole\Coroutine\Server\Connection $conn) {
            while (($data = $conn->recv()) !== '' && $data !== false) {
                $reply = memory_get_usage() . ':' . strlen($data);
                $conn->send(pack('N', strlen($reply)) . $reply);
            }
        });
        $pm->wakeup();
        $server->start();
    });
};
$pm->childFirst();
$pm->run();
?>
--EXPECT--
DONE
