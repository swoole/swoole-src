<?php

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
