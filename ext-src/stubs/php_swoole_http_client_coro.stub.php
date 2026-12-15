<?php
/**
 * This file is part of Swoole.
 *
 * @link     https://www.swoole.com
 * @contact  team@swoole.com
 * @license  https://github.com/swoole/library/blob/master/LICENSE
 */

namespace Swoole\Coroutine\Http;

class Client
{
    public function __construct(string $host, int $port = 0, bool $ssl = false) {}

    public function __destruct() {}

    public function set(array $settings): bool {}

    public function getDefer(): bool {}

    public function setDefer(bool $defer = true): bool {}

    public function setMethod(string $method): bool {}

    public function setHeaders(array $headers): bool {}

    public function setBasicAuth(string $username, #[\SensitiveParameter] string $password): void {}

    public function setCookies(array $cookies): bool {}

    /** @param array|string|resource $data */
    public function setData($data, ?int $length = null): bool {}

    public function addFile(string $path, string $name, ?string $type = null, ?string $filename = null, int $offset = 0, int $length = 0): bool {}

    /** $path contains the bytes to upload, not a filename. */
    public function addData(string $path, string $name, ?string $type = null, ?string $filename = null): bool {}

    public function execute(string $path): bool {}

    public function getsockname(): array|false {}

    public function getpeername(): array|false {}

    public function get(string $path): bool {}

    public function post(string $path, mixed $data): bool {}

    public function download(string $path, string $file, int $offset = 0): bool {}

    public function getBody(): false|string {}

    public function getHeaders(): null|array|false {}

    public function getCookies(): null|array|false {}

    public function getStatusCode(): false|int {}

    public function getHeaderOut(): false|string {}

    public function getPeerCert(): false|string {}

    public function upgrade(string $path): bool {}

    public function push(mixed $data, int $opcode = SWOOLE_WEBSOCKET_OPCODE_TEXT, int $flags = SWOOLE_WEBSOCKET_FLAG_FIN): bool {}

    public function recv(float $timeout = 0): bool|\Swoole\WebSocket\Frame|string {}

    public function close(): bool {}

    public function ping(string $data = ""): bool {}

    public function disconnect(int $code = SWOOLE_WEBSOCKET_CLOSE_NORMAL, string $reason = ""): bool {}
}
