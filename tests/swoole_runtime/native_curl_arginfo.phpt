--TEST--
swoole_runtime: native cURL hooks preserve named arguments, types and defaults across hook changes
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
if (!function_exists('swoole_native_curl_getinfo')) {
    exit('skip requires native cURL hooks');
}
?>
--FILE--
<?php
use Swoole\Runtime;

foreach ([SWOOLE_HOOK_NATIVE_CURL, 0, SWOOLE_HOOK_NATIVE_CURL, 0] as $flags) {
    Runtime::setHookFlags($flags);
    $function = new ReflectionFunction('curl_getinfo');
    [$handle, $option] = $function->getParameters();
    $ch = curl_init(url: 'https://example.test/');
    var_dump(Runtime::getHookFlags() === $flags
        && $handle->getName() === 'handle'
        && (string) $handle->getType() === 'CurlHandle'
        && $option->getName() === 'option'
        && $option->getDefaultValue() === null
        && curl_getinfo(handle: $ch, option: CURLINFO_EFFECTIVE_URL) === 'https://example.test/');
    unset($ch);
}
?>
--EXPECT--
bool(true)
bool(true)
bool(true)
bool(true)
