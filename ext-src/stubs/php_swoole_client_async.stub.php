<?php
namespace Swoole\Async {
	class Client extends \Swoole\Client {
		public function __construct(int $type) {}
		public function __destruct() {}
        public function connect(string $host, int $port = 0, float $timeout = 0.5, int $sock_flag = 0): bool {}
        public function on(string $event, callable $callback): bool {}
        /** The callback is required at runtime. The parent enableSSL() has no required arguments. */
        public function enableSSL(callable $onSslReady = UNKNOWN): bool {}
		public function isConnected(): bool {}
        public function sleep(): bool {}
        public function wakeup(): bool {}
		public function close(bool $force = false): bool {}
	}
}
