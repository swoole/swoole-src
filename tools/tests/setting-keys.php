<?php
require __DIR__ . '/../bootstrap.php';

$source = <<<'CPP'
if (swoole::get_setting(settings, "worker_num", value)) {}
if (swoole::get_setting(Z_ARRVAL_P(zset), "timeout", value)) {}
if (swoole::get_setting(
    Z_ARRVAL_P(get_options(object, scope)),
    "wrapped_option",
    value
)) {}
if (swoole::get_setting(settings, "timeout", value)) {}
if (swoole::get_setting(settings, dynamic_key, value)) {}
other_function(settings, "not_a_setting", value);
if (swoole::get_setting(a_very_long_settings_variable_with_a_dynamic_key, dynamic_key, value)) {}
zend::array_get(args, ZEND_STRL("sleep"));
CPP;
$actual = swoole_get_setting_keys($source);
$expected = ['worker_num', 'timeout', 'wrapped_option'];
if ($actual !== $expected) {
    throw new RuntimeException('Incorrect setting keys: ' . var_export($actual, true));
}
echo "OK\n";
