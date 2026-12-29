--TEST--
swoole_http2_server: request pseudo-header, field name and connection-specific field validation
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';
require __DIR__ . '/../include/api/http2_request_trailer.php';

$f = function (string $name, string $value) {
    return http2_trailer_field($name, $value);
};
$authority = "\x01\x09localhost";
$http = "\x86";
$https = "\x87";
$base = $f(':method', 'GET') . $http . $f(':path', '/') . $authority;

// [header block, expect RST_STREAM(PROTOCOL_ERROR)]
$cases = [
    // presence
    'valid GET' => [http2_trailer_headers('/', 'GET'), false],
    'valid POST' => [http2_trailer_headers('/', 'POST'), false],
    'valid HEAD' => [http2_trailer_headers('/', 'HEAD'), false],
    'missing method' => [$http . $f(':path', '/') . $authority, true],
    'missing path' => [$f(':method', 'GET') . $http . $authority, true],
    'missing scheme' => [$f(':method', 'GET') . $f(':path', '/') . $authority, true],
    'missing authority and host' => [$f(':method', 'GET') . $http . $f(':path', '/'), true],
    'host instead of authority' => [$f(':method', 'GET') . $http . $f(':path', '/') . $f('host', 'localhost'), false],
    'authority and host both' => [$base . $f('host', 'localhost'), false],
    'empty authority' => [$f(':method', 'GET') . $http . $f(':path', '/') . $f(':authority', ''), true],
    'empty host' => [$f(':method', 'GET') . $http . $f(':path', '/') . $f('host', ''), true],

    // duplication
    'duplicate method' => [$f(':method', 'GET') . $f(':method', 'POST') . $http . $f(':path', '/') . $authority, true],
    'duplicate path' => [$f(':method', 'GET') . $http . $f(':path', '/') . $f(':path', '/2') . $authority, true],
    'duplicate scheme' => [$f(':method', 'GET') . $http . $f(':scheme', 'https') . $f(':path', '/') . $authority, true],
    'duplicate authority' => [$base . $f(':authority', 'other'), true],
    'duplicate host' => [$f(':method', 'GET') . $http . $f(':path', '/') . $f('host', 'a') . $f('host', 'b'), true],

    // empty pseudo values
    'empty method' => [$f(':method', '') . $http . $f(':path', '/') . $authority, true],
    'empty path' => [$f(':method', 'GET') . $http . $f(':path', '') . $authority, true],
    'empty scheme' => [$f(':method', 'GET') . $f(':scheme', '') . $f(':path', '/') . $authority, true],

    // ordering: pseudo must precede regular fields
    'pseudo after regular' => [$base . $f('x-a', 'b') . $f(':path', '/2'), true],
    'method after regular' => [$http . $f(':path', '/') . $authority . $f('x-a', 'b') . $f(':method', 'GET'), true],
    'regular after pseudo ok' => [$base . $f('x-a', 'b') . $f('x-c', 'd'), false],

    // unknown / malformed pseudo names
    'unknown :status first' => [$f(':status', '200') . $f(':method', 'GET') . $http . $f(':path', '/') . $authority, true],
    'unknown :protocol' => [$f(':protocol', 'websocket') . $f(':method', 'GET') . $http . $f(':path', '/') . $authority, true],
    'unknown :foo' => [$f(':foo', 'bar') . $f(':method', 'GET') . $http . $f(':path', '/') . $authority, true],
    'prefix :methodx' => [$f(':methodx', 'GET') . $http . $f(':path', '/') . $authority, true],
    'uppercase :METHOD' => [$f(':METHOD', 'GET') . $http . $f(':path', '/') . $authority, true],

    // Initial field names must be lowercase tokens.
    'empty field name' => [$base . $f('', 'value'), true],
    'bare colon' => [$base . $f(':', 'value'), true],
    'uppercase host' => [$base . $f('Host', 'localhost'), true],
    'uppercase te' => [$base . $f('TE', 'trailers'), true],
    'uppercase content-type' => [$base . $f('Content-Type', 'text/plain'), true],
    'uppercase cookie' => [$base . $f('Cookie', 'a=b'), true],
    'uppercase content-length' => [$base . $f('Content-Length', '0'), true],
    'uppercase accept-encoding' => [$base . $f('Accept-Encoding', 'gzip'), true],
    'uppercase unknown field' => [$base . $f('X-Test', 'value'), true],
    'space in field name' => [$base . $f('x test', 'value'), true],
    'colon in field name' => [$base . $f('x:test', 'value'), true],
    'NUL in field name' => [$base . $f("x\0test", 'value'), true],
    'non-ASCII field name' => [$base . $f("x-\x80", 'value'), true],
    'valid token punctuation' => [$base . $f("x-!#$%&'*+.^_`|~0129", 'value'), false],
    'valid lowercase known fields' => [
        $base . $f('content-type', 'text/plain') . $f('cookie', 'a=b')
            . $f('content-length', '0') . $f('accept-encoding', 'gzip'),
        false,
    ],

    // Initial values must satisfy the same field syntax as trailers.
    'CR in value' => [$base . $f('x-test', "a\rb"), true],
    'LF in value' => [$base . $f('x-test', "a\nb"), true],
    'NUL in value' => [$base . $f('x-test', "a\0b"), true],
    'control in value' => [$base . $f('x-test', "a\x01b"), true],
    'DEL in value' => [$base . $f('x-test', "a\x7fb"), true],
    'leading whitespace' => [$base . $f('x-test', ' value'), true],
    'trailing whitespace' => [$base . $f('x-test', "value\t"), true],
    'interior whitespace' => [$base . $f('x-test', "a \tb"), false],
    'empty regular value' => [$base . $f('x-test', ''), false],
    'non-ASCII value' => [$base . $f('x-test', "a\x80b"), false],
    'space in method' => [$f(':method', 'G ET') . $http . $f(':path', '/') . $authority, true],
    'separator in method' => [$f(':method', 'GET:') . $http . $f(':path', '/') . $authority, true],
    'space in path' => [$f(':method', 'GET') . $http . $f(':path', '/a b') . $authority, true],
    'tab in path' => [$f(':method', 'GET') . $http . $f(':path', "/a\tb") . $authority, true],
    'fragment in path' => [$f(':method', 'GET') . $http . $f(':path', '/a#b') . $authority, true],
    'encoded delimiters in path' => [$f(':method', 'GET') . $http . $f(':path', '/a%20b%23c') . $authority, false],
    'invalid scheme initial digit' => [$f(':method', 'GET') . $f(':scheme', '1http') . $f(':path', '/') . $authority, true],
    'invalid scheme colon' => [$f(':method', 'GET') . $f(':scheme', 'http:') . $f(':path', '/') . $authority, true],
    'custom scheme empty path' => [$f(':method', 'GET') . $f(':scheme', 'custom') . $f(':path', ''), false],
    'custom scheme without authority' => [$f(':method', 'GET') . $f(':scheme', 'custom+v1.0') . $f(':path', 'item'), false],
    'authority with userinfo' => [$f(':method', 'GET') . $http . $f(':path', '/') . $f(':authority', 'user@localhost'), true],
    'authority before scheme with userinfo' => [$f(':authority', 'user@localhost') . $f(':method', 'GET') . $http . $f(':path', '/'), true],
    'authority with slash' => [$f(':method', 'GET') . $http . $f(':path', '/') . $f(':authority', 'localhost/path'), true],
    'host with userinfo' => [$f(':method', 'GET') . $http . $f(':path', '/') . $f('host', 'user@localhost'), true],

    // method / path / scheme classification
    'OPTIONS asterisk http' => [$f(':method', 'OPTIONS') . $http . $f(':path', '*') . $authority, false],
    'OPTIONS asterisk https' => [$f(':method', 'OPTIONS') . $https . $f(':path', '*') . $authority, false],
    'OPTIONS slash' => [$f(':method', 'OPTIONS') . $http . $f(':path', '/') . $authority, false],
    'OPTIONS foo' => [$f(':method', 'OPTIONS') . $http . $f(':path', 'foo') . $authority, true],
    'GET asterisk' => [$f(':method', 'GET') . $http . $f(':path', '*') . $authority, true],
    'GET foo' => [$f(':method', 'GET') . $http . $f(':path', 'foo') . $authority, true],
    'GET double asterisk' => [$f(':method', 'GET') . $http . $f(':path', '**') . $authority, true],
    'GET double slash' => [$f(':method', 'GET') . $http . $f(':path', '//') . $authority, false],
    'GET index.html' => [http2_trailer_headers('/index.html', 'GET'), false],
    'GET absolute-form path' => [$f(':method', 'GET') . $http . $f(':path', 'http://x/') . $authority, true],
    'custom scheme ftp path foo' => [$f(':method', 'GET') . $f(':scheme', 'ftp') . $f(':path', 'foo') . $authority, false],
    'uppercase scheme HTTP path foo' => [$f(':method', 'GET') . $f(':scheme', 'HTTP') . $f(':path', 'foo') . $authority, true],
    'uppercase scheme HTTPS path slash' => [$f(':method', 'GET') . $f(':scheme', 'HTTPS') . $f(':path', '/') . $authority, false],
    'custom method PATCH' => [$f(':method', 'PATCH') . $http . $f(':path', '/') . $authority, false],
    'lowercase method get' => [$f(':method', 'get') . $http . $f(':path', '/') . $authority, false],
    'lowercase options slash' => [$f(':method', 'options') . $http . $f(':path', '/') . $authority, false],
    'lowercase options asterisk' => [$f(':method', 'options') . $http . $f(':path', '*') . $authority, true],
    'mixed-case Options asterisk' => [$f(':method', 'Options') . $http . $f(':path', '*') . $authority, true],
    'lowercase connect regular request' => [$f(':method', 'connect') . $http . $f(':path', '/') . $authority, false],
    'lowercase connect authority only' => [$f(':method', 'connect') . $authority, true],
    'mixed-case Connect authority only' => [$f(':method', 'Connect') . $authority, true],

    // CONNECT (RFC 9113 §8.5)
    'CONNECT authority only' => [$f(':method', 'CONNECT') . $authority, false],
    'CONNECT with scheme' => [$f(':method', 'CONNECT') . $http . $authority, true],
    'CONNECT with path' => [$f(':method', 'CONNECT') . $f(':path', '/') . $authority, true],
    'CONNECT scheme and path' => [$f(':method', 'CONNECT') . $http . $f(':path', '/') . $authority, true],
    'CONNECT missing authority' => [$f(':method', 'CONNECT'), true],
    'CONNECT host not authority' => [$f(':method', 'CONNECT') . $f('host', 'localhost'), true],
    'CONNECT empty authority' => [$f(':method', 'CONNECT') . $f(':authority', ''), true],

    // connection-specific fields (RFC 9113 §8.2.2)
    'connection' => [$base . $f('connection', 'keep-alive'), true],
    'Connection uppercase' => [$base . $f('Connection', 'close'), true],
    'keep-alive' => [$base . $f('keep-alive', 'timeout=5'), true],
    'KEEP-ALIVE uppercase' => [$base . $f('KEEP-ALIVE', 'x'), true],
    'proxy-connection' => [$base . $f('proxy-connection', 'keep-alive'), true],
    'transfer-encoding' => [$base . $f('transfer-encoding', 'chunked'), true],
    'upgrade' => [$base . $f('upgrade', 'websocket'), true],

    // TE (RFC 9113 §8.2.2)
    'te trailers' => [$base . $f('te', 'trailers'), false],
    'te Trailers' => [$base . $f('te', 'Trailers'), false],
    'te gzip' => [$base . $f('te', 'gzip'), true],
    'te trailers gzip' => [$base . $f('te', 'trailers, gzip'), true],
    'te empty' => [$base . $f('te', ''), true],
];

foreach ([SWOOLE_BASE, SWOOLE_PROCESS, 'coroutine'] as $mode) {
    $pm = new ProcessManager;
    $pm->parentFunc = function () use ($pm, $cases) {
        try {
            foreach ($cases as $label => [$headers, $reset]) {
                foreach ([false, true] as $fragmented) {
                    $socket = http2_trailer_connect($pm->getFreePort());
                    try {
                        if ($fragmented) {
                            // Split inside the last literal field name where possible.
                            $split = strrpos($headers, "\x00");
                            $split = $split === false ? 3 : min($split + 3, strlen($headers) - 1);
                            http2_trailer_send($socket, 1, 1, 1, substr($headers, 0, $split));
                            http2_trailer_send($socket, 9, 4, 1, substr($headers, $split));
                        } else {
                            http2_trailer_send($socket, 1, 5, 1, $headers);
                        }
                        $response = http2_trailer_response($socket, 1);
                        if ($reset) {
                            Assert::same($response, ['reset' => SWOOLE_HTTP2_ERROR_PROTOCOL_ERROR], $label);
                        } else {
                            // Validation accepted the block; body semantics vary by method/route.
                            Assert::true(isset($response['headers']), $label);
                        }
                    } finally {
                        fclose($socket);
                    }
                }
            }
        } finally {
            $pm->kill();
        }
    };
    $pm->childFunc = function () use ($pm, $mode) {
        http2_trailer_server($pm, $mode, function ($request, $response) {
            $response->end('ok');
        });
    };
    $pm->childFirst();
    $pm->run();
}
echo "DONE\n";
?>
--EXPECT--
DONE
