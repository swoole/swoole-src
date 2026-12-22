<?php
/**
 * This file is part of Swoole.
 *
 * @link     https://www.swoole.com
 * @contact  team@swoole.com
 * @license  https://github.com/swoole/library/blob/master/LICENSE
 */

ssh2t_defenv('TEST_SSH2_HOSTNAME');
ssh2t_defenv('TEST_SSH2_PORT', 22);
ssh2t_defenv('TEST_SSH2_USER');
ssh2t_defenv('TEST_SSH2_PASS');
ssh2t_defenv('TEST_SSH2_TEMPDIR', '/tmp');
ssh2t_defenv('TEST_SSH2_FSYNC_ERROR_PATH');
ssh2t_defenv('TEST_SSH2_AUTH', TEST_SSH2_PASS ? 'password' : 'none');
ssh2t_defenv('TEST_SSH2_PUB_KEY', __DIR__ . '/testkey_ed25519.pub');
ssh2t_defenv('TEST_SSH2_PRIV_KEY', __DIR__ . '/testkey_ed25519');
ssh2t_defenv('TEST_SSH2_TRUNCATED_SCP_USER');
ssh2t_defenv('TEST_SSH2_TRUNCATED_SCP_PASS');
ssh2t_defenv('TEST_SSH2_REFUSED_CLOSE_USER');
ssh2t_defenv('TEST_SSH2_REFUSED_CLOSE_PASS');

function ssh2t_getenv($env, $def = false)
{
    $v = getenv($env);
    return ($v === false) ? $def : $v;
}

function ssh2t_defenv($env, $def = false, $name = null)
{
    define(($name === null) ? $env : $name, ssh2t_getenv($env, $def));
}

function ssh2t_auth($ssh)
{
    if (!TEST_SSH2_USER) {
        return false;
    }

    switch (TEST_SSH2_AUTH) {
        case 'none':     return (ssh2_auth_none($ssh, TEST_SSH2_USER) === true) ? true : false;
        case 'agent':    return ssh2_auth_agent($ssh, TEST_SSH2_USER);
        case 'password': return ssh2_auth_password($ssh, TEST_SSH2_USER, TEST_SSH2_PASS);
    }

    return false;
}

function ssh2t_tempnam($escape = false)
{
    $fn = TEST_SSH2_TEMPDIR . '/php-ssh2-test-' . uniqid();
    return $escape ? escapeshellarg($fn) : $fn;
}

function ssh2t_disconnect_during_wait($session, $stalled, $release, callable $operation)
{
    $pending = true;
    $disconnected = new Swoole\Coroutine\Channel(1);
    go(static function () use ($session, $stalled, $release, $disconnected, &$pending): void {
        $ok = false;
        if ($stalled->pop(5) === true) {
            Co::sleep(0.02);
            $ok = $pending && ssh2_disconnect($session);
        }
        $release->push(true);
        $disconnected->push($ok);
    });

    $result = $operation();
    $pending = false;
    if ($disconnected->pop(10) !== true) {
        throw new RuntimeException('Expected ssh2_disconnect() to succeed while the operation was pending.');
    }
    return $result;
}
