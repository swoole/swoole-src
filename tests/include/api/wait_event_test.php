<?php

function wait_event_test_error(string ...$names): void
{
    $error = swoole_errno();
    Assert::same(swoole_last_error(), $error);
    // waitEvent exposes errno. With native ext/sockets, Windows SOCKET_E* constants use Winsock codes instead.
    // These are the corresponding MSVC/UCRT errno.h values.
    $crtErrors = ['EBADF' => 9, 'EINVAL' => 22, 'ENOTSOCK' => 128, 'ETIMEDOUT' => 138];
    $expected = array_map(function (string $name) use ($crtErrors): int {
        return PHP_OS_FAMILY === 'Windows' && isset($crtErrors[$name])
            ? $crtErrors[$name]
            : constant('SOCKET_' . $name);
    }, $names);
    Assert::oneOf($error, $expected);
}

function wait_event_test_pair(): array
{
    $listener = stream_socket_server('tcp://127.0.0.1:0');
    Assert::notEmpty($listener);
    $address = stream_socket_get_name($listener, false);
    $client = stream_socket_client('tcp://' . $address, $errno, $error, 2);
    Assert::notEmpty($client);
    $peer = stream_socket_accept($listener, 2);
    Assert::notEmpty($peer);
    fclose($listener);
    stream_set_blocking($client, false);
    stream_set_blocking($peer, false);
    return [$client, $peer];
}
