--TEST--
swoole_ftp: an active mode transfer fails cleanly when the data connection never arrives
--SKIPIF--
<?php
if (!extension_loaded('swoole') || !function_exists('ftp_connect')) {
    die('skip ftp support is not available');
}
?>
--ENV--
USE_ZEND_ALLOC=0
--FILE--
<?php
// The server accepts PORT and announces the transfer, but never opens the data connection.
$server = stream_socket_server('tcp://127.0.0.1:0');
$port = (int) substr(strrchr(stream_socket_get_name($server, false), ':'), 1);
$process = new Swoole\Process(function () use ($server) {
    $conn = stream_socket_accept($server, 10);
    fwrite($conn, "220 ready\r\n");
    while (($line = fgets($conn)) !== false) {
        fwrite($conn, match (strtoupper(substr($line, 0, 4))) {
            'USER' => "230 logged in\r\n",
            'RETR', 'NLST', 'STOR' => "150 opening data connection\r\n",
            'QUIT' => "221 bye\r\n",
            default => "200 ok\r\n",
        });
    }
});
$process->start();
fclose($server);

Co\run(function () use ($port) {
    $ftp = ftp_connect('127.0.0.1', $port, 5);
    var_dump(ftp_login($ftp, 'user', 'pass'));
    ftp_set_option($ftp, FTP_TIMEOUT_SEC, 1);

    // ftp_get() removes the local file itself when the transfer fails.
    var_dump(@ftp_get($ftp, tempnam(sys_get_temp_dir(), 'ftp'), 'a.txt', FTP_BINARY));
    var_dump(@ftp_nlist($ftp, '.'));
    var_dump(@ftp_put($ftp, 'b.txt', __FILE__, FTP_BINARY));
    ftp_close($ftp);
});
Swoole\Process::wait();
echo "DONE\n";
?>
--EXPECT--
bool(true)
bool(false)
bool(false)
bool(false)
DONE
