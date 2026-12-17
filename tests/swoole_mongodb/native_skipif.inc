<?php
require_once __DIR__ . '/../include/skipif.inc';

skip_if_extension_not_exist('mongodb');
skip('Swoole was not built with --enable-swoole-mongodb', !defined('SWOOLE_HAVE_MONGODB'));
Swoole\Coroutine::set(['log_level' => SWOOLE_LOG_NONE]);
Swoole\Runtime::enableCoroutine(SWOOLE_HOOK_MONGODB);
skip('Swoole-maintained mongodb runtime ABI is not available', class_exists('MongoDB\Client', false));
