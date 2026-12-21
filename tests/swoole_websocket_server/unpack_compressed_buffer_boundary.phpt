--TEST--
swoole_websocket_server: inflating a compressed frame must not drop bytes at the output buffer boundary
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_not_defined('SWOOLE_HAVE_ZLIB');
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\WebSocket\Frame;

// The inflate buffer starts at (compressed length + 1024) and doubles. A message whose inflated size lands just
// past a boundary while zlib still holds a pending match used to be reported complete with its tail missing.
$lengths = array_merge(range(4180, 4220), range(8370, 8410), range(16750, 16790));
foreach ([SWOOLE_WEBSOCKET_FLAG_FIN | SWOOLE_WEBSOCKET_FLAG_COMPRESS,
    SWOOLE_WEBSOCKET_FLAG_FIN | SWOOLE_WEBSOCKET_FLAG_MASK | SWOOLE_WEBSOCKET_FLAG_COMPRESS] as $flags) {
    foreach ($lengths as $length) {
        foreach (['a', 'ab', 'swoole'] as $unit) {
            $payload = substr(str_repeat($unit, $length), 0, $length);
            $frame = Frame::unpack(Frame::pack($payload, WEBSOCKET_OPCODE_TEXT, $flags));
            Assert::isInstanceOf($frame, Frame::class);
            Assert::same(strlen($frame->data), $length, "length {$length} unit {$unit} flags {$flags}");
            Assert::same($frame->data, $payload);
        }
    }
}

// A frame known to lose its last byte before the fix: 4193 x 'a'.
$frame = Frame::unpack(hex2bin('c116ecc13101000000c2a0aceb5fc210be40010000009c06'));
Assert::isInstanceOf($frame, Frame::class);
Assert::same($frame->data, str_repeat('a', 4193));
echo "DONE\n";
?>
--EXPECT--
DONE
