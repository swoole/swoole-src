<?php

namespace SwooleTest;

require_once __DIR__ . '/../Assert.php';
require_once __DIR__ . '/http2_request_trailer.php';

use Swoole\Coroutine\Http2\Client;
use Swoole\Coroutine\Socket;
use Swoole\Http2\Request;

final class Http2ResponsePeer
{
    public Client $client;
    private Socket $peer;
    private Socket $listener;

    public function __construct()
    {
        $this->listener = new Socket(AF_INET, SOCK_STREAM, 0);
        Assert::true($this->listener->bind('127.0.0.1', 0));
        Assert::true($this->listener->listen());
        $this->client = new Client('127.0.0.1', $this->listener->getsockname()['port']);
        Assert::true($this->client->connect());
        $this->peer = $this->listener->accept(2);
        Assert::same($this->peer->recvAll(24, 2), "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
        Assert::same($this->readFrame()['type'], SWOOLE_HTTP2_TYPE_SETTINGS);
        $this->send(SWOOLE_HTTP2_TYPE_SETTINGS, 0, 0);
    }

    public function request(string $method = 'GET', bool $pipeline = false): int
    {
        $request = new Request();
        $request->method = $method;
        $request->usePipelineRead = $pipeline;
        $id = $this->client->send($request);
        Assert::greaterThan($id, 0);
        do {
            $frame = $this->readFrame();
        } while (in_array($frame['type'], [SWOOLE_HTTP2_TYPE_SETTINGS, SWOOLE_HTTP2_TYPE_WINDOW_UPDATE], true));
        Assert::same([$frame['type'], $frame['id']], [SWOOLE_HTTP2_TYPE_HEADERS, $id]);
        return $id;
    }

    public static function field(string $name, string $value, bool $indexed = false): string
    {
        return \http2_trailer_field($name, $value, $indexed);
    }

    public function headers(int $id, int $status, array $fields = [], bool $end = true, int $split = 0): void
    {
        $block = self::field(':status', (string) $status);
        foreach ($fields as [$name, $value]) {
            $block .= self::field($name, $value);
        }
        $this->block($id, $block, $end, $split);
    }

    public function block(int $id, string $block, bool $end, int $split = 0): void
    {
        if ($split > 0) {
            $this->send(SWOOLE_HTTP2_TYPE_HEADERS, $end ? 1 : 0, $id, substr($block, 0, $split));
            $this->send(SWOOLE_HTTP2_TYPE_CONTINUATION, 4, $id, substr($block, $split));
        } else {
            $this->send(SWOOLE_HTTP2_TYPE_HEADERS, ($end ? 1 : 0) | 4, $id, $block);
        }
    }

    public function send(int $type, int $flags, int $id, string $payload = ''): void
    {
        $this->sendFrames(\http2_test_frame($type, $flags, $id, $payload));
    }

    public function sendFrames(string $frames): void
    {
        Assert::same($this->peer->sendAll($frames), strlen($frames));
    }

    public function assertReset(int $id): void
    {
        do {
            $frame = $this->readFrame();
        } while (in_array($frame['type'], [SWOOLE_HTTP2_TYPE_SETTINGS, SWOOLE_HTTP2_TYPE_WINDOW_UPDATE], true));
        Assert::same([$frame['type'], $frame['id'], $frame['payload']],
            [SWOOLE_HTTP2_TYPE_RST_STREAM, $id, pack('N', SWOOLE_HTTP2_ERROR_PROTOCOL_ERROR)]);
        Assert::true($this->client->connected);
    }

    public function close(): void
    {
        $this->client->close();
        $this->peer->close();
        $this->listener->close();
    }

    private function readFrame(): array
    {
        $header = $this->peer->recvAll(9, 2);
        Assert::same(strlen($header), 9);
        $length = unpack('N', "\0" . substr($header, 0, 3))[1];
        $payload = $length ? $this->peer->recvAll($length, 2) : '';
        Assert::same(strlen($payload), $length);
        return ['type' => ord($header[3]), 'id' => unpack('N', substr($header, 5, 4))[1], 'payload' => $payload];
    }
}
