<?php

use MongoDB\Driver\Command;
use MongoDB\Driver\Manager;
use MongoDB\Driver\Monitoring\CommandFailedEvent;
use MongoDB\Driver\Monitoring\CommandStartedEvent;
use MongoDB\Driver\Monitoring\CommandSubscriber;
use MongoDB\Driver\Monitoring\CommandSucceededEvent;

final class MongoDBUtil
{
    public static function uri(): string
    {
        return MONGODB_URI;
    }

    public static function manager(bool $persistent = true, array $uriOptions = []): Manager
    {
        return new Manager(
            self::uri(),
            $uriOptions,
            ['disableClientPersistence' => !$persistent]
        );
    }

    public static function database(): string
    {
        return MONGODB_DATABASE;
    }

    public static function collection(): string
    {
        return 'mongodb_hook_' . bin2hex(random_bytes(8));
    }

    public static function seed(Manager $manager, string $collection, int $count): void
    {
        $bulk = new MongoDB\Driver\BulkWrite();
        for ($id = 0; $id < $count; $id++) {
            $bulk->insert(['_id' => $id, 'value' => $id]);
        }
        $manager->executeBulkWrite(self::database() . '.' . $collection, $bulk);
    }

    public static function drop(Manager $manager, string $collection): void
    {
        $manager->executeCommand(self::database(), new Command(['drop' => $collection]))->toArray();
    }

}

function mongodb_wait_until(callable $condition, float $timeout = 3.0): bool
{
    $deadline = microtime(true) + $timeout;
    while (!$condition()) {
        if (microtime(true) >= $deadline) {
            return false;
        }
        Swoole\Coroutine::sleep(0.01);
    }
    return true;
}

final class MongoDBCommandTracker implements CommandSubscriber
{
    public int $active = 0;
    public int $maximum = 0;
    public int $started = 0;
    public int $succeeded = 0;
    public int $failed = 0;

    public function commandStarted(CommandStartedEvent $event): void
    {
        $this->started++;
        $this->active++;
        $this->maximum = max($this->maximum, $this->active);
    }

    public function commandSucceeded(CommandSucceededEvent $event): void
    {
        $this->active--;
        $this->succeeded++;
    }

    public function commandFailed(CommandFailedEvent $event): void
    {
        $this->active--;
        $this->failed++;
    }
}
