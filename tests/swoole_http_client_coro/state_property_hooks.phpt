--TEST--
swoole_http_client_coro: state updates preserve subclass property hooks and setter exceptions
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_php_version_lower_than('8.4');
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

class HookedStateClient extends Swoole\Coroutine\Http\Client
{
    public array $updates = [];
    public $connected {
        set {
            $this->updates['connected'][] = $value;
            $this->connected = $value;
        }
    }
    public $statusCode {
        set {
            $this->updates['statusCode'][] = $value;
            $this->statusCode = $value;
        }
    }
    public $errCode {
        set {
            $this->updates['errCode'][] = $value;
            $this->errCode = $value;
        }
    }
    public $errMsg {
        set {
            $this->updates['errMsg'][] = $value;
            $this->errMsg = $value;
        }
    }
}

class ThrowingHeadersClient extends Swoole\Coroutine\Http\Client
{
    public $requestHeaders {
        get => [];
        set => throw new RuntimeException('header setter');
    }
}

$pm = new ProcessManager;
$pm->parentFunc = function () use ($pm) {
    try {
        Swoole\Coroutine\run(function () use ($pm) {
            $client = new HookedStateClient('127.0.0.1', $pm->getFreePort());
            $client->set(['timeout' => 3]);
            for ($i = 0; $i < 2; $i++) {
                Assert::true($client->get('/'));
                Assert::same($client->statusCode, 200);
                Assert::same($client->body, 'OK');
                Assert::same($client->errCode, 0);
                Assert::same($client->errMsg, '');
            }
            Assert::true(in_array(true, $client->updates['connected'], true));
            Assert::true(in_array(200, $client->updates['statusCode'], true));
            Assert::true(in_array(0, $client->updates['errCode'], true));
            Assert::true(in_array('', $client->updates['errMsg'], true));
            $client->close();
            Assert::true(in_array(false, $client->updates['connected'], true));

            $throwing = new ThrowingHeadersClient('127.0.0.1', $pm->getFreePort());
            try {
                $throwing->setHeaders(['X-Test' => 'value']);
                throw new LogicException('Expected the property setter to throw');
            } catch (RuntimeException $e) {
                Assert::same($e->getMessage(), 'header setter');
            }
        });
    } finally {
        $pm->kill();
    }
    echo "DONE\n";
};
$pm->childFunc = function () use ($pm) {
    $server = new Swoole\Http\Server('127.0.0.1', $pm->getFreePort(), SWOOLE_BASE);
    $server->set(['log_file' => '/dev/null', 'http_compression' => false]);
    $server->on('WorkerStart', function () use ($pm) {
        $pm->wakeup();
    });
    $server->on('Request', function ($request, $response) {
        $response->end('OK');
    });
    $server->start();
};
$pm->childFirst();
$pm->run();
?>
--EXPECT--
DONE
