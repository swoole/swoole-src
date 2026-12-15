<?php
namespace {
    function swoole_timer_tick(int $ms, callable $callback, mixed ...$params): false|int {}
    function swoole_timer_after(int $ms, callable $callback, mixed ...$params): false|int {}
    function swoole_timer_exists(int $timer_id): bool {}
    function swoole_timer_info(int $timer_id): array|false|null {}
    function swoole_timer_stats(): array {}
    function swoole_timer_list(): Swoole\Timer\Iterator {}
    function swoole_timer_clear(int $timer_id): bool {}
    function swoole_timer_clear_all() : bool {}
}

namespace Swoole {
    class Timer {
        public static function tick(int $ms, callable $callback, mixed ...$params): false|int {}
        public static function after(int $ms, callable $callback, mixed ...$params): false|int {}
        public static function exists(int $timer_id): bool {}
        public static function info(int $timer_id): array|false|null {}
        public static function stats(): array {}
        public static function list(): \Swoole\Timer\Iterator {}
        public static function clear(int $timer_id): bool {}
        public static function clearAll() : bool {}
    }
}
