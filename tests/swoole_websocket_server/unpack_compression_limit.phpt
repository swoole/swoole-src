--TEST--
swoole_websocket_server: Frame::unpack bounds the inflated payload by the default package_max_length
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_not_defined('SWOOLE_HAVE_ZLIB');
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\WebSocket\Frame;

$flags = SWOOLE_WEBSOCKET_FLAG_FIN | SWOOLE_WEBSOCKET_FLAG_COMPRESS;

$frame = Frame::unpack(Frame::pack(str_repeat("\0", 1024 * 1024), SWOOLE_WEBSOCKET_OPCODE_BINARY, $flags));
Assert::isInstanceOf($frame, Frame::class);
Assert::same(strlen($frame->data), 1024 * 1024);

// A few KB on the wire, 3 MiB inflated: over the 2 MiB default package_max_length.
$bomb = Frame::pack(str_repeat("\0", 3 * 1024 * 1024), SWOOLE_WEBSOCKET_OPCODE_BINARY, $flags);
Assert::lessThan(strlen($bomb), 16 * 1024);
Assert::false(Frame::unpack($bomb));
Assert::same(swoole_last_error(), SWOOLE_ERROR_PROTOCOL_ERROR);
echo "DONE\n";
?>
--EXPECTF--
%s: uncompressed websocket message exceeds the limit(2097152)
DONE
