<?php
namespace Swoole {
    class Table implements \Iterator, \Countable {
        public function __construct(int $table_size, float $conflict_proportion = 0.2) {}
        public function column(string $name, int $type, int $size = 0): bool {}
        public function create(): bool {}
        public function set(string $key, array $value): bool {}
        public function add(string $key, array $values): bool {}
        public function update(string $key, array $values): bool {}
        public function cmpset(string $key, array $expected, array $values): bool {}
        public function get(string $key, ?string $field = null): array|false|string|float|int {}
        public function getdel(string $key, ?string $field = null): array|false|string|float|int {}
        public function del(string $key): bool {}
        public function delete(string $key): bool {}
        public function cmpdel(string $key, array $expected): bool {}
        public function exists(string $key): bool {}
        public function exist(string $key): bool {}
        public function incr(string $key, string $column, mixed $incrby = 1): false|float|int {}
        public function decr(string $key, string $column, mixed $incrby = 1): false|float|int {}
        public function count(int $mode = 0): int {}
        public function destroy(): bool {}
        public function getSize(): int {}
        public function getMemorySize(): int {}
        public function stats(): false|array {}
        public function rewind(): void {}
        public function next(): void {}
        public function current(): mixed {}
        public function key(): mixed {}
        public function valid(): bool {}
    }
}
