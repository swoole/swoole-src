--TEST--
swoole_http_server: multipart header names use ASCII case folding across parse boundaries
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

// Turkish distinguishes I from i. Still exercise split uppercase names when that locale is unavailable.
$previous = setlocale(LC_CTYPE, 0);
setlocale(LC_CTYPE, 'tr_TR.UTF-8', 'tr_TR.utf8', 'C');
try {
    $first = "--part\r\nCONTENT-DIS";
    $second = "POSITION: form-data; name=\"field\"\r\n\r\nvalue\r\n--part--\r\n";
    $head = "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: multipart/form-data; boundary=part\r\n" .
        "Content-Length: " . strlen($first . $second) . "\r\n\r\n";
    $request = Swoole\Http\Request::create();
    foreach ([$head . $first, $second] as $chunk) {
        Assert::same($request->parse($chunk), strlen($chunk));
    }
    Assert::true($request->isCompleted());
    Assert::same($request->post, ['field' => 'value']);
} finally {
    setlocale(LC_CTYPE, $previous);
}
echo "DONE\n";
?>
--EXPECT--
DONE
