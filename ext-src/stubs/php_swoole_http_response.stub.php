<?php
namespace Swoole\Http {
	class Response {
		public function write(string $content): bool {}
		public function end(?string $content = null): bool {}
		public function sendfile(\Swoole\SendFile|string $filename, int $offset = 0, int $length = 0, bool $delete_file = false): bool {}
		public function redirect(string $location, int $http_code = 302): bool {}
		public function cookie(\Swoole\Http\Cookie|string $name_or_object , string $value = '', int $expires = 0 , string $path = '/', string $domain  = '', bool $secure = false , bool $httponly = false, string $samesite = '', string $priority = '', bool $partitioned = false): bool {}
		public function setCookie(\Swoole\Http\Cookie|string $name_or_object , string $value = '', int $expires = 0 , string $path = '/', string $domain  = '', bool $secure = false , bool $httponly = false, string $samesite = '', string $priority = '', bool $partitioned = false): bool {}
		public function rawcookie(\Swoole\Http\Cookie|string $name_or_object , string $value = '', int $expires = 0 , string $path = '/', string $domain  = '', bool $secure = false , bool $httponly = false, string $samesite = '', string $priority = '', bool $partitioned = false): bool {}
		public function setRawCookie(\Swoole\Http\Cookie|string $name_or_object , string $value = '', int $expires = 0 , string $path = '/', string $domain  = '', bool $secure = false , bool $httponly = false, string $samesite = '', string $priority = '', bool $partitioned = false): bool {}
		public function header(string $key, string|array|\Stringable $value, bool $format = true): bool {}
		public function setHeader(string $key, string|array|\Stringable $value, bool $format = true): bool {}
		public function initHeader(): bool {}
		public function isWritable(): bool {}
		public function detach(): bool {}
		public static function create(object|array|int $server, int $fd = -1): Response|false {}
		public function upgrade(): bool {}
		public function push(\Swoole\WebSocket\Frame|string $data, int $opcode = SWOOLE_WEBSOCKET_OPCODE_TEXT, int $flags = SWOOLE_WEBSOCKET_FLAG_FIN): bool {}
		public function recv(float $timeout = 0): \Swoole\WebSocket\Frame|false|string {}
		public function close(): bool {}
		public function trailer(string $key, string $value): bool {}
		public function ping(string $data = ''): bool {}
		public function goaway(int $error_code = SWOOLE_HTTP2_ERROR_NO_ERROR, string $debug_data = ''): bool {}
		public function status(int $http_code, string $reason = ''): bool {}
		public function setStatusCode(int $http_code, string $reason = ''): bool {}
		public function disconnect(int $code = SWOOLE_WEBSOCKET_CLOSE_NORMAL, string $reason = ""): bool {}
		private function sendStaticFile(\Swoole\Http\Request $request): void {}
		private function sendHttp2Response(string $content): void {}
		private function sendHttp2File(string $file, int $offset, int $length): void {}
	}
}
