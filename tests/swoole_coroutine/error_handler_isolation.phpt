--TEST--
swoole_coroutine: enable_error_handler_isolation gives each coroutine its own error handlers
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
use Swoole\Coroutine;

function outer(int $type, string $message): bool
{
    echo "outer: {$message}\n";
    return true;
}

function temporary(int $type, string $message): bool
{
    echo "temporary: {$message}\n";
    return true;
}

function current_handler(): string
{
    $handler = set_error_handler(null);
    restore_error_handler();
    return is_object($handler) ? $handler::class : ($handler ?? 'none');
}

final class ReleasedHandler
{
    public function __construct(private bool $installsAnother)
    {
    }

    public function __invoke(int $type, string $message): bool
    {
        return true;
    }

    public function __destruct()
    {
        echo "released\n";
        if ($this->installsAnother) {
            Coroutine::sleep(0.001);
            set_error_handler(new self(false));
        }
    }
}

set_error_handler('outer');

// The option is read when a coroutine environment starts.
Coroutine\run(function () {
    $cid = Coroutine::create(function () {
        Coroutine::yield();
    });
    Coroutine::set(['enable_error_handler_isolation' => true]);
    set_error_handler('temporary');
    Coroutine::resume($cid);
    Coroutine::create(function () {
        echo 'shared: ', current_handler(), "\n";
    });
    restore_error_handler();
});

Coroutine\run(function () {
    $cid = Coroutine::create(function () {
        set_error_handler('temporary', E_USER_NOTICE);
        Coroutine::yield();
        trigger_error('notice in the same coroutine', E_USER_NOTICE);
        Coroutine::create(function () {
            echo 'child: ', current_handler(), "\n";
            trigger_error('warning in the child', E_USER_WARNING);
        });
        restore_error_handler();
        trigger_error('notice after restore', E_USER_NOTICE);
    });
    trigger_error('notice in another coroutine', E_USER_NOTICE);
    trigger_error('warning in another coroutine', E_USER_WARNING);
    Coroutine::resume($cid);

    Coroutine::create(function () {
        set_error_handler(new ReleasedHandler(true));
        set_error_handler('temporary');
    });
    echo 'creator: ', current_handler(), "\n";
});
echo 'main: ', current_handler(), "\n";

restore_error_handler();
Coroutine\run(function () {
    echo 'without an outer handler: ', current_handler(), "\n";
    set_error_handler('temporary');
});
echo 'main: ', current_handler(), "\n";

// A suspended coroutine surviving across runs keeps the previous mode for the whole next run.
set_error_handler('outer');
Coroutine::set(['enable_deadlock_check' => false]);

$survivorOn = null;
Coroutine\run(function () use (&$survivorOn) {
    $survivorOn = Coroutine::create(function () {
        set_error_handler(new ReleasedHandler(false));
        Coroutine::yield();
        echo 'resumed on: ', current_handler(), "\n";
    });
});
Coroutine::set(['enable_error_handler_isolation' => false]);
Coroutine\run(function () use ($survivorOn) {
    Coroutine::resume($survivorOn);
    $cid = Coroutine::create(function () {
        set_error_handler('temporary');
        Coroutine::yield();
    });
    echo 'still isolated: ', current_handler(), "\n";
    Coroutine::resume($cid);
});

// With no survivors left, the pending off setting takes effect; OFF -> ON keeps it off until drained.
$survivorOff = null;
Coroutine\run(function () use (&$survivorOff) {
    $survivorOff = Coroutine::create(function () {
        Coroutine::yield();
        echo 'resumed off: ', current_handler(), "\n";
    });
});
Coroutine::set(['enable_error_handler_isolation' => true]);
Coroutine\run(function () use ($survivorOff) {
    set_error_handler('temporary');
    Coroutine::resume($survivorOff);
    Coroutine::create(function () {
        echo 'still shared: ', current_handler(), "\n";
    });
    restore_error_handler();
});

Coroutine\run(function () {
    $cid = Coroutine::create(function () {
        set_error_handler('temporary');
        Coroutine::yield();
    });
    echo 're-enabled: ', current_handler(), "\n";
    Coroutine::resume($cid);
});
?>
--EXPECT--
shared: temporary
outer: notice in another coroutine
outer: warning in another coroutine
temporary: notice in the same coroutine
child: outer
outer: warning in the child
outer: notice after restore
released
creator: outer
released
main: outer
without an outer handler: none
main: none
resumed on: ReleasedHandler
released
still isolated: outer
resumed off: temporary
still shared: temporary
re-enabled: outer
