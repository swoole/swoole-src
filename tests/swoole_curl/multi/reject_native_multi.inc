<?php

$multi = curl_multi_init();
$nativeEasy = curl_init();
curl_setopt($nativeEasy, CURLOPT_PRIVATE, 'application-context');
if (curl_multi_add_handle($multi, $nativeEasy) !== CURLM_OK) {
    throw new RuntimeException('Cannot attach native easy');
}

Swoole\Runtime::enableCoroutine(SWOOLE_HOOK_NATIVE_CURL);
Swoole\Coroutine\run(static function () use ($multi) {
    $multi->in_coroutine = $GLOBALS['argv'][2] === 'forged';
    switch ($GLOBALS['argv'][1]) {
        case 'add':
            curl_multi_add_handle($multi, curl_init());
            break;
        case 'remove':
            curl_multi_remove_handle($multi, curl_init());
            break;
        case 'exec':
            $running = 0;
            curl_multi_exec($multi, $running);
            break;
        case 'select':
            curl_multi_select($multi, 0);
            break;
        case 'info':
            curl_multi_info_read($multi);
            break;
        case 'setopt':
            curl_multi_setopt($multi, CURLMOPT_MAXCONNECTS, 4);
            break;
        case 'errno':
            curl_multi_errno($multi);
            break;
        case 'close':
            curl_multi_close($multi);
            break;
        default:
            throw new RuntimeException('Unknown operation');
    }
    echo "UNREACHABLE\n";
});
