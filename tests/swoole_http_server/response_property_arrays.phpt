--TEST--
swoole_http_server: native setters follow property replacements and preserve array copies
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

class ResetHeaderOnDestroy
{
    public function __construct(private Swoole\Http\Response $response)
    {
    }

    public function __destruct()
    {
        $this->response->header = ['X-From-Destructor' => 'reset'];
    }
}

Swoole\Coroutine\run(function () {
    $socket = new Swoole\Coroutine\Socket(AF_INET, SOCK_STREAM, 0);
    $response = Swoole\Http\Response::create($socket);
    $response->initHeader();
    $response->header('X-First', 'first');
    $response->cookie('first', 'one');
    $response->trailer('x-first', 'first');
    $headers = $response->header;
    $cookies = $response->cookie;
    $trailers = $response->trailer;
    $response->header('X-Next', 'next');
    $response->cookie('next', 'two');
    $response->trailer('x-next', 'next');
    Assert::same($headers, ['X-First' => 'first']);
    Assert::count($cookies, 1);
    Assert::same($trailers, ['x-first' => 'first']);
    Assert::count($response->header, 2);
    Assert::count($response->cookie, 2);
    Assert::count($response->trailer, 2);

    $oldHeaders = $response->header;
    $oldCookies = $response->cookie;
    $oldTrailers = $response->trailer;
    $response->header = ['X-Replacement' => 'new'];
    $response->cookie = [];
    $response->trailer = ['x-replacement' => 'new'];
    $response->header('X-After', 'after');
    $response->cookie('after', 'three');
    $response->trailer('x-after', 'after');
    Assert::same($response->header, ['X-Replacement' => 'new', 'X-After' => 'after']);
    Assert::count($response->cookie, 1);
    Assert::same($response->trailer, ['x-replacement' => 'new', 'x-after' => 'after']);
    Assert::count($oldHeaders, 2);
    Assert::count($oldCookies, 2);
    Assert::count($oldTrailers, 2);

    // Normalizing a non-array property can itself execute a destructor.
    $response->header = new ResetHeaderOnDestroy($response);
    $response->header('X-After', 'after');
    Assert::same($response->header, ['X-From-Destructor' => 'reset', 'X-After' => 'after']);
    // A replaced entry may release its last reference inside the hash update.
    $response->header = ['X-Old' => new ResetHeaderOnDestroy($response)];
    $response->header('X-Old', 'new');
    Assert::same($response->header, ['X-From-Destructor' => 'reset']);
    $response->detach();
    $socket->close();
});
echo "DONE\n";
?>
--EXPECT--
DONE
