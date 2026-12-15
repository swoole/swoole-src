<?php
require_once __DIR__ . '/../include/skipif.inc';

skip_if_extension_not_exist('mongodb');
skip('Swoole was not built with --enable-swoole-mongodb', !defined('SWOOLE_HAVE_MONGODB'));
