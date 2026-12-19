<?php
declare(strict_types=1);

use Swoole\Coroutine;
use Swoole\Coroutine\Socket;

/**
 * Minimal MongoDB wire-protocol fixture for exercising the C driver without a server.
 * It answers the legacy/OP_MSG handshake, then replies {ok: 1} to commands after an
 * optional per-command delay so tests can observe concurrent waits.
 */
final class FakeMongoServer
{
    public Socket $listener;
    public int $port;
    public int $connections = 0;
    /** @var array<string, float> */
    public array $delays = [];
    /** @var array<string, bool> */
    public array $closeOnCommands = [];
    /** @var array<string, int> */
    public array $commandCounts = [];

    private bool $running = false;
    private int $next_request_id = 1;
    /** @var array<int, Socket> */
    private array $sockets = [];
    /** @var array<int, int> */
    private array $coroutines = [];

    public function __construct()
    {
        $this->listener = new Socket(AF_INET, SOCK_STREAM, 0);
        if (!$this->listener->bind('127.0.0.1', 0) || !$this->listener->listen()) {
            throw new RuntimeException('Unable to start MongoDB fixture listener: ' . $this->listener->errCode);
        }
        $this->port = $this->listener->getsockname()['port'];
    }

    public function start(): void
    {
        $this->running = true;
        $this->coroutines[] = Coroutine::create(function () {
            while ($this->running) {
                $conn = $this->listener->accept(0.05);
                if (!$conn) {
                    continue;
                }
                $this->connections++;
                $id = count($this->sockets);
                $this->sockets[$id] = $conn;
                $this->coroutines[] = Coroutine::create(function () use ($conn, $id) {
                    $this->serve($conn, $id);
                });
            }
        });
    }

    public function stop(): void
    {
        $this->running = false;
        $this->listener->close();
        foreach ($this->sockets as $socket) {
            $socket->close();
        }
        // Wake delayed reply handlers (Coroutine::sleep) so the test loop can exit promptly.
        foreach ($this->coroutines as $cid) {
            if (Coroutine::exists($cid)) {
                Coroutine::cancel($cid);
            }
        }
        $this->coroutines = [];
        $this->sockets = [];
    }

    private function serve(Socket $conn, int $connection_id): void
    {
        $buffer = '';
        try {
            while ($this->running) {
                $request = $this->readMessage($conn, $buffer);
                if ($request === null) {
                    break;
                }
                [$opcode, $request_id, $command] = $request;
                $this->commandCounts[$command] = ($this->commandCounts[$command] ?? 0) + 1;

                if ($command === 'isMaster' || $command === 'ismaster' || $command === 'hello') {
                    $this->reply($conn, $opcode, $request_id, $this->helloResponse($connection_id));
                    continue;
                }

                if (!empty($this->closeOnCommands[$command])) {
                    break;
                }

                $delay = $this->delays[$command] ?? 0.0;
                if ($delay > 0) {
                    Coroutine::sleep($delay);
                }
                if (!$this->running) {
                    break;
                }
                $this->reply($conn, $opcode, $request_id, ['ok' => 1.0]);
            }
        } finally {
            unset($this->sockets[$connection_id]);
            $conn->close();
        }
    }

    /**
     * @return array{0:int,1:int,2:string}|null
     */
    private function readMessage(Socket $conn, string &$buffer): ?array
    {
        $header = $this->readBytes($conn, 16, $buffer);
        if ($header === null) {
            return null;
        }
        $parsed = unpack('Vlength/VrequestId/VresponseTo/VopCode', $header);
        $body = $this->readBytes($conn, $parsed['length'] - 16, $buffer);
        if ($body === null) {
            return null;
        }
        if ($parsed['opCode'] === 2004) {
            $namespace_end = strpos($body, "\0", 4);
            $doc_offset = $namespace_end + 1 + 8;
        } elseif ($parsed['opCode'] === 2013) {
            // OP_MSG: flags(4) + section kind 0(1) + BSON document.
            $doc_offset = 5;
        } else {
            throw new RuntimeException('Unexpected MongoDB opcode ' . $parsed['opCode']);
        }
        $document = MongoDB\BSON\Document::fromBSON(substr($body, $doc_offset))->toPHP();
        $fields = get_object_vars($document);
        $command = (string) array_key_first($fields);
        return [$parsed['opCode'], $parsed['requestId'], $command];
    }

    private function readBytes(Socket $conn, int $count, string &$buffer): ?string
    {
        while (strlen($buffer) < $count) {
            if (!$this->running) {
                return null;
            }
            $chunk = $conn->recv($count - strlen($buffer), 0.05);
            if ($chunk === false) {
                if ($conn->errCode === SOCKET_ETIMEDOUT || $conn->errCode === SWOOLE_ERROR_SOCKET_POLL_TIMEOUT) {
                    continue;
                }
                return null;
            }
            if ($chunk === '') {
                return null;
            }
            $buffer .= $chunk;
        }
        $data = substr($buffer, 0, $count);
        $buffer = substr($buffer, $count);
        return $data;
    }

    private function helloResponse(int $connection_id): array
    {
        return [
            'ismaster' => true,
            'isWritablePrimary' => true,
            'maxWireVersion' => 21,
            'minWireVersion' => 0,
            'connectionId' => $connection_id + 1,
            'logicalSessionTimeoutMinutes' => 30,
            'helloOk' => true,
            'ok' => 1.0,
        ];
    }

    private function reply(Socket $conn, int $request_opcode, int $request_id, array $document): void
    {
        $bson = (string) MongoDB\BSON\Document::fromPHP($document);
        if ($request_opcode === 2004) {
            $body = pack('V', 0) . pack('P', 0) . pack('V', 0) . pack('V', 1) . $bson;
            $message = pack('V', 16 + strlen($body))
                . pack('V', $this->next_request_id++)
                . pack('V', $request_id)
                . pack('V', 1)
                . $body;
        } else {
            $body = pack('V', 0) . "\x00" . $bson;
            $message = pack('V', 16 + strlen($body))
                . pack('V', $this->next_request_id++)
                . pack('V', $request_id)
                . pack('V', 2013)
                . $body;
        }
        $conn->sendAll($message);
    }
}
