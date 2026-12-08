<?php
/**
 * This file is part of Swoole.
 *
 * @link     https://www.swoole.com
 * @contact  team@swoole.com
 * @license  https://github.com/swoole/library/blob/master/LICENSE
 */

declare(strict_types=1);

use SwooleTest\Assert;

function http_compression_priority_headers(int $port, ?string $accept_encoding, bool $http2): array
{
    $headers = [];
    $client  = curl_init("http://127.0.0.1:{$port}/");
    curl_setopt_array($client, [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_TIMEOUT        => 5,
        CURLOPT_HTTP_VERSION   => $http2 ? CURL_HTTP_VERSION_2_PRIOR_KNOWLEDGE : CURL_HTTP_VERSION_1_1,
        CURLOPT_HTTPHEADER     => $accept_encoding === null ? [] : ["Accept-Encoding: {$accept_encoding}"],
        CURLOPT_HEADERFUNCTION => static function ($client, string $line) use (&$headers): int {
            if (($colon = strpos($line, ':')) !== false) {
                $headers[strtolower(substr($line, 0, $colon))][] = trim(substr($line, $colon + 1));
            }
            return strlen($line);
        },
    ]);
    Assert::assert(curl_exec($client) !== false, curl_error($client));
    Assert::same(curl_getinfo($client, CURLINFO_RESPONSE_CODE), 200);
    Assert::same(curl_getinfo($client, CURLINFO_HTTP_VERSION), $http2 ? CURL_HTTP_VERSION_2_0 : CURL_HTTP_VERSION_1_1);
    return $headers;
}

function http_compression_priority_assert(int $port, bool $http2): void
{
    // Equal client weights: the configured priority puts gzip ahead of br and zstd.
    $headers = http_compression_priority_headers($port, 'gzip, deflate, br, zstd', $http2);
    Assert::same($headers['content-encoding'] ?? [], ['gzip']);

    // An explicit q value still outranks the server preference.
    if (defined('SWOOLE_HAVE_BROTLI')) {
        $headers = http_compression_priority_headers($port, 'br;q=1.0, gzip;q=0.5', $http2);
        Assert::same($headers['content-encoding'] ?? [], ['br']);
    }

    // No acceptable coding: identity, both with an explicit header and without one.
    $headers = http_compression_priority_headers($port, 'identity', $http2);
    Assert::false(isset($headers['content-encoding']));
    $headers = http_compression_priority_headers($port, null, $http2);
    Assert::false(isset($headers['content-encoding']));
}

function http_compression_priority_response(Swoole\Http\Request $request, Swoole\Http\Response $response): void
{
    $response->end(str_repeat('swoole compression priority ', 64));
}
