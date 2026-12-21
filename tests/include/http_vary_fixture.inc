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

function http_vary_headers(int $port, string $method, string $path, ?string $encoding, bool $http2): array
{
    $headers = [];
    $client  = curl_init("http://127.0.0.1:{$port}{$path}");
    curl_setopt_array($client, [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_TIMEOUT        => 5,
        CURLOPT_HTTP_VERSION   => $http2 ? CURL_HTTP_VERSION_2_PRIOR_KNOWLEDGE : CURL_HTTP_VERSION_1_1,
        CURLOPT_CUSTOMREQUEST  => $method,
        CURLOPT_NOBODY         => $method === 'HEAD',
        CURLOPT_HTTPHEADER     => $encoding === null ? [] : ["Accept-Encoding: {$encoding}"],
        CURLOPT_HEADERFUNCTION => static function ($client, string $line) use (&$headers): int {
            if (($colon = strpos($line, ':')) !== false) {
                $headers[strtolower(substr($line, 0, $colon))][] = trim(substr($line, $colon + 1));
            }
            return strlen($line);
        },
    ]);
    // libcurl decodes HPACK and reports every field line, preserving duplicate Vary fields.
    Assert::assert(curl_exec($client) !== false, curl_error($client));
    Assert::same(curl_getinfo($client, CURLINFO_RESPONSE_CODE), $path === '/not-modified' ? 304 : 200);
    Assert::same(curl_getinfo($client, CURLINFO_HTTP_VERSION), $http2 ? CURL_HTTP_VERSION_2_0 : CURL_HTTP_VERSION_1_1);
    return $headers;
}

function http_vary_assert_fields(int $port, Swoole\Atomic $conversions, bool $http2): void
{
    $cases = [
        '/vary'               => ['Origin', 'Accept-Encoding'],
        '/multi'              => ['Origin', 'X-Test', 'Accept-Encoding'],
        '/covered'            => ['Origin, aCcEpT-EnCoDiNg'],
        '/multi-covered'      => ['Origin', 'aCcEpT-EnCoDiNg'],
        '/wildcard'           => ['*'],
        '/wildmix'            => ['*', 'Origin'],
        '/stringable'         => ['Origin', 'Accept-Encoding'],
        '/stringable-covered' => ['Origin, aCcEpT-EnCoDiNg'],
        '/invalid-vary'       => ['Accept-Encoding'],
    ];
    foreach ([null, 'gzip'] as $encoding) {
        foreach ($cases as $path => $fields) {
            $conversions->set(0);
            $headers = http_vary_headers($port, 'GET', $path, $encoding, $http2);
            // Check exact field lines, so dropping application tokens or appending a duplicate cannot pass.
            Assert::same($headers['vary'] ?? [], $fields, $path);
            Assert::same($headers['content-encoding'] ?? [], $encoding === null ? [] : ['gzip'], $path);
            Assert::same($conversions->get(), str_starts_with($path, '/stringable') ? 1 : 0, $path);
        }
    }
}

function http_vary_response(Swoole\Http\Request $request, Swoole\Http\Response $response, Swoole\Atomic $conversions): void
{
    $uri  = $request->server['request_uri'];
    $body = str_repeat('swoole vary ', 64);
    if ($uri === '/invalid-vary') {
        $response->header('Vary', "Accept-Encoding\r\nX-Injected: owned");
        @$response->end($body);
        return;
    }
    if ($uri === '/custom') {
        $response->header('Content-Encoding', 'gzip');
        $response->end(gzencode($body));
        return;
    }
    if ($uri === '/small') {
        $response->end('small');
        return;
    }
    if ($uri === '/head-empty') {
        $response->end();
        return;
    }
    if ($uri === '/not-modified') {
        $response->status(304);
        $response->end();
        return;
    }
    if ($uri === '/stream') {
        $response->write('swoole ');
        $response->write('stream');
        $response->end();
        return;
    }
    $fields = [
        '/vary'          => 'Origin',
        '/multi'         => ['Origin', 'X-Test'],
        '/covered'       => 'Origin, aCcEpT-EnCoDiNg',
        '/multi-covered' => ['Origin', 'aCcEpT-EnCoDiNg'],
        '/wildcard'      => '*',
        '/wildmix'       => ['*', 'Origin'],
        '/raw'           => 'Origin',
    ];
    if (isset($fields[$uri])) {
        $response->header('Vary', $fields[$uri]);
    }
    if ($uri === '/raw') {
        $response->header('Content-Type', 'text/raw');
    }
    if (str_starts_with($uri, '/stringable')) {
        $response->header('Vary', new class($conversions, $uri === '/stringable-covered') {
            public function __construct(private Swoole\Atomic $conversions, private bool $covered)
            {
            }

            public function __toString(): string
            {
                // A second conversion deliberately reports different tokens to expose inconsistent scanning.
                if ($this->conversions->add() === 1) {
                    return $this->covered ? 'Origin, aCcEpT-EnCoDiNg' : 'Origin';
                }
                return $this->covered ? 'Origin' : 'Accept-Encoding';
            }
        });
    }
    $response->end($body);
}
