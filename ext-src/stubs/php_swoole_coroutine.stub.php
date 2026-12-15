<?php
namespace Swoole {
    class Coroutine {
        public static function create(callable $func, mixed ...$param): int|false {}
        public static function defer(callable $callback): null|false {}
        public static function set(array $options): void {}
        public static function getOptions(): ?array {}
        public static function exists(int $cid): bool {}
        public static function yield(): bool {}
        public static function cancel(int $cid, bool $throw_exception = false, mixed $reason = null): bool {}
        public static function join(array $cid_array, float $timeout = -1): bool {}
        public static function isCanceled(): bool {}
        public static function suspend(): bool {}
        public static function resume(int $cid): bool {}
        public static function stats(): array {}
        public static function getCid(): int {}
        public static function getuid(): int {}
        public static function getPcid(int $cid = 0): false|int {}
        public static function getContext(int $cid = 0): \Swoole\Coroutine\Context|null {}
        public static function getBackTrace(int $cid = 0, int $options = DEBUG_BACKTRACE_PROVIDE_OBJECT, int $limit = 0): array|false {}
        public static function printBackTrace(int $cid = 0, int $options = 0, int $limit = 0): void {}
        public static function getElapsed(int $cid = 0): int {}
        public static function getStackUsage(int $cid = 0): false|int {}
        public static function list(): \Swoole\Coroutine\Iterator {}
        public static function listCoroutines(): \Swoole\Coroutine\Iterator {}
        public static function enableScheduler(): bool {}
        public static function disableScheduler(): bool {}
        #ifdef SW_CORO_TIME
        public static function getExecuteTime(): int {}
        #endif
        public static function setTimeLimit(float $timeout): bool {}
        public static function gethostbyname(string $domain_name, int $type = AF_INET, float $timeout = -1): false|string {}
        public static function dnsLookup(string $domain_name, float $timeout = 60, int $type = AF_INET): string|false {}
        public static function exec(string $command, bool $get_error_stream = false): array|false {}
        public static function sleep(float $seconds): bool {}
        public static function getaddrinfo(string $domain, int $family = AF_INET, int $socktype = SOCK_STREAM, int $protocol = STREAM_IPPROTO_TCP, ?string $service = null, float $timeout = -1): array|bool {}
        public static function statvfs(string $path): array|false {}
        public static function readFile(string $filename, int $flag = 0): false|string {}
        public static function writeFile(string $filename, string $fileContent, int $flags = 0): false|int {}
        #ifndef _WIN32
        public static function wait(float $timeout = -1): array|false {}
        public static function waitPid(int $pid, float $timeout = -1): array|false {}
        public static function waitSignal(int|array $signals, float $timeout = -1): int|false {}
        #endif
        public static function waitEvent(mixed $socket, int $events = SWOOLE_EVENT_READ, float $timeout = -1): int|false {}
    }

    class ExitException extends \Swoole\Exception {
        public function getFlags(): int {}
        public function getStatus(): mixed {}
    }
}

namespace Swoole\Coroutine {
    final class CanceledException extends \Exception {
        public function getReason(): mixed {}
    }
}
