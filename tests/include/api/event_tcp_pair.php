<?php

namespace SwooleTest;

require_once __DIR__ . '/../Assert.php';

// A connected pair that also works on native Windows, without Unix sockets or child processes.
function event_tcp_pair(): array
{
    $listener = stream_socket_server('tcp://127.0.0.1:0', $errno, $error);
    Assert::resource($listener);
    try {
        $address = stream_socket_get_name($listener, false);
        $writer = stream_socket_client('tcp://' . $address, $errno, $error, 2);
        Assert::resource($writer);
        $reader = stream_socket_accept($listener, 2);
        Assert::resource($reader);
    } finally {
        fclose($listener);
    }
    stream_set_blocking($reader, false);
    stream_set_blocking($writer, false);
    return [$reader, $writer];
}
