<?php

use Swoole\Coroutine\Client;
use Swoole\WebSocket\Frame;

// RFC 7692 §7.2.3.1, "Hello". Valid compressed bytes isolate RSV1 checks from inflate errors.
const WS_DEFLATED_HELLO = "\xf2\x48\xcd\xc9\xc9\x07\x00";

function ws_test_frame(int $first, string $payload, bool $masked): string
{
    $length = strlen($payload);
    if (!$masked) {
        return pack('CC', $first, $length) . $payload;
    }
    $mask = random_bytes(4);
    return pack('CC', $first, 0x80 | $length) . $mask . ($payload ^ str_repeat($mask, intdiv($length + 3, 4)));
}

function ws_fragmented_hello(bool $masked): string
{
    return ws_test_frame(0x41, substr(WS_DEFLATED_HELLO, 0, 3), $masked)
        . ws_test_frame(0x80, substr(WS_DEFLATED_HELLO, 3), $masked);
}

function ws_invalid_frames(bool $masked): array
{
    $frame = static fn(int $first) => ws_test_frame($first, 'ab', $masked);
    return [
        'reserved data opcode' => $frame(0x83),
        'reserved control opcode' => $frame(0x8b),
        'rsv2' => $frame(0xa1),
        'rsv3' => $frame(0x91),
        'rsv1 without offer' => ws_test_frame(0xc1, WS_DEFLATED_HELLO, $masked),
        'lone continuation' => $frame(0x80),
        'text inside a fragmented message' => $frame(0x01) . $frame(0x81),
    ];
}

function ws_handshake(int $port, bool $offer = false, bool $negotiated = false): Client
{
    $cli = new Client(SWOOLE_SOCK_TCP);
    Assert::true($cli->connect('127.0.0.1', $port, 2));
    $cli->send("GET / HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
        . "Sec-WebSocket-Key: x3JJHMbDL1EzLkh9GBhXDw==\r\nSec-WebSocket-Version: 13\r\n"
        . ($offer ? "Sec-WebSocket-Extensions: permessage-deflate\r\n" : '')
        . "\r\n");
    $response = $cli->recv(2);
    Assert::contains($response, 'HTTP/1.1 101 Switching Protocols');
    Assert::same(stripos($response, 'permessage-deflate') !== false, $negotiated);
    return $cli;
}

function ws_assert_rejected(Client $cli, string $frames, string $name): void
{
    // The frame after the error must never be echoed. Unread input can cause a TCP reset.
    $cli->send($frames . ws_test_frame(0x81, 'ok', true));
    $received = $cli->recv(2);
    Assert::true($received === '' || ($received === false && $cli->errCode === SOCKET_ECONNRESET), $name);
    $cli->close();
}

function ws_check_server_frames(int $port): void
{
    foreach (ws_invalid_frames(true) as $name => $frames) {
        ws_assert_rejected(ws_handshake($port), $frames, $name);
    }

    if (defined('SWOOLE_HAVE_ZLIB')) {
        $invalid = ws_test_frame(0x01, 'ab', true) . ws_test_frame(0xc0, 'cd', true);
        ws_assert_rejected(ws_handshake($port, true, true), $invalid, 'rsv1 on continuation');

        $cli = ws_handshake($port, true, true);
        $cli->send(ws_fragmented_hello(true));
        Assert::same(Frame::unpack($cli->recv(2))->data, 'Hello');
        $cli->close();
    }

    $cli = ws_handshake($port);
    $cli->send(ws_test_frame(0x81, 'ab', true));
    Assert::same($cli->recv(2), "\x81\x02ab");
    $cli->close();
}
