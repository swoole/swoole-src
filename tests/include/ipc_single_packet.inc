<?php

use Swoole\Coroutine\Client;
use Swoole\Server;
use SwooleTest\ProcessManager;
use function Swoole\Coroutine\run;

const IPC_FRAME_SETTINGS = [
    'open_length_check' => true,
    'package_length_type' => 'N',
    'package_length_offset' => 0,
    'package_body_offset' => 4,
    'package_max_length' => 1024 * 1024,
];

function ipcFrame(string $body): string
{
    return pack('N', strlen($body)) . $body;
}

function ipcClient(int $port): Client
{
    $client = new Client(SWOOLE_SOCK_TCP);
    $client->set(IPC_FRAME_SETTINGS + ['timeout' => 5]);
    Assert::true($client->connect('127.0.0.1', $port, 5));
    return $client;
}

function ipcExchange(Client $client, string $body): string
{
    $frame = ipcFrame($body);
    Assert::same($client->send($frame), strlen($frame));
    $response = $client->recv(5);
    Assert::true(is_string($response) && strlen($response) >= 4);
    Assert::same(unpack('N', $response)[1], strlen($response) - 4);
    return substr($response, 4);
}

// Keep both directions length-framed for TCP. Use the protocol's own framing for other transports.
function ipcServer(
    callable $handler,
    callable $exercise,
    array $settings = [],
    string $event = 'receive',
    ?Swoole\Atomic $generation = null
): void {
    $pm = new ProcessManager();
    $pm->childFunc = function () use ($pm, $handler, $settings, $event, $generation) {
        $port = $pm->getFreePort();
        switch ($event) {
            case 'request':
                $server = new Swoole\Http\Server('127.0.0.1', $port, SWOOLE_PROCESS);
                break;
            case 'message':
                $server = new Swoole\WebSocket\Server('127.0.0.1', $port, SWOOLE_PROCESS);
                break;
            case 'packet':
                $server = new Server('127.0.0.1', $port, SWOOLE_PROCESS, SWOOLE_SOCK_UDP);
                break;
            default:
                $server = new Server('127.0.0.1', $port, SWOOLE_PROCESS);
                $settings += IPC_FRAME_SETTINGS;
        }
        $server->set($settings + [
            'worker_num' => 1,
            'reactor_num' => 1,
            'enable_coroutine' => true,
            'log_file' => '/dev/null',
        ]);
        $server->on('workerStart', function (Server $server, int $workerId) use ($pm, $generation) {
            if ($workerId === 0 && (!$generation || $generation->add() === 1)) {
                $pm->wakeup();
            }
        });
        $server->on($event, $handler);
        $server->start();
    };
    $pm->parentFunc = function () use ($pm, $exercise) {
        try {
            run(function () use ($pm, $exercise) {
                $exercise($pm->getFreePort());
            });
        } finally {
            $pm->kill();
        }
    };
    $pm->childFirst();
    $pm->run();
}
