<?php
namespace Swoole\Server {
    class Port {
        private function __construct() {}
        public function __destruct() {}
        public function set(array $settings): bool {}
        public function on(string $event_name, callable $callback): bool {}
        /** @return callable|null */
        public function getCallback(string $event_name): object|array|string|null {}
        #ifdef SW_SOCKETS
        public function getSocket(): \Socket|false {}
        #endif
    }
}
