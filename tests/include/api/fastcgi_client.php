<?php
/**
 * Minimal FastCGI responder client for tests that reuse one PHP interpreter.
 *
 * @link     https://www.swoole.com
 * @contact  team@swoole.com
 * @license  https://github.com/swoole/swoole-src/blob/master/LICENSE
 */

declare(strict_types=1);

function fastcgi_test_record(int $type, string $body): string
{
    return pack('CCnnCC', 1, $type, 1, strlen($body), 0, 0) . $body;
}

function fastcgi_test_params(array $params): string
{
    $length = static fn (int $size): string => $size < 128 ? chr($size) : pack('N', $size | 0x80000000);
    $body = '';
    foreach ($params as $key => $value) {
        $body .= $length(strlen($key)) . $length(strlen($value)) . $key . $value;
    }
    return $body;
}

function fastcgi_test_read_exact($socket, int $length): string
{
    $data = '';
    while (strlen($data) < $length) {
        $chunk = fread($socket, $length - strlen($data));
        if ($chunk === false || $chunk === '') {
            throw new RuntimeException('php-cgi closed the connection or timed out while sending a record');
        }
        $data .= $chunk;
    }
    return $data;
}

// Return [stdout, stderr, appStatus]. Retry the first real request's connection rather
// than consuming a request slot with a separate startup probe.
function fastcgi_test_request(string $address, array $params): array
{
    $deadline = microtime(true) + 5;
    do {
        $socket = @stream_socket_client('tcp://' . $address, $errno, $errstr, 0.2);
        if ($socket !== false) {
            break;
        }
        usleep(10000);
    } while (microtime(true) < $deadline);
    if ($socket === false) {
        throw new RuntimeException("cannot connect to php-cgi: $errstr [$errno]");
    }
    stream_set_timeout($socket, 5);

    try {
        // BEGIN_REQUEST is exactly eight bytes: role, flags and five reserved bytes.
        $request = fastcgi_test_record(1, pack('nC', 1, 0) . str_repeat("\0", 5))
            . fastcgi_test_record(4, fastcgi_test_params($params))
            . fastcgi_test_record(4, '')
            . fastcgi_test_record(5, '');
        while ($request !== '') {
            $written = fwrite($socket, $request);
            if ($written === false || $written === 0) {
                throw new RuntimeException('cannot write a FastCGI request');
            }
            $request = substr($request, $written);
        }

        $stdout = $stderr = '';
        while (true) {
            $header = unpack('Cversion/Ctype/nid/nlength/Cpadding/Creserved', fastcgi_test_read_exact($socket, 8));
            if ($header['version'] !== 1 || $header['id'] !== 1) {
                throw new RuntimeException('unexpected FastCGI record');
            }
            $body = fastcgi_test_read_exact($socket, $header['length']);
            fastcgi_test_read_exact($socket, $header['padding']);
            if ($header['type'] === 6) {
                $stdout .= $body;
            } elseif ($header['type'] === 7) {
                $stderr .= $body;
            } elseif ($header['type'] === 3) {
                if (strlen($body) !== 8 || ord($body[4]) !== 0) {
                    throw new RuntimeException('invalid FastCGI END_REQUEST');
                }
                return [$stdout, $stderr, unpack('Nstatus', $body)['status']];
            }
        }
    } finally {
        fclose($socket);
    }
}
