<?php
require_once __DIR__ . '/native_skipif.inc';
require_once __DIR__ . '/../include/config.php';

try {
    $manager = new MongoDB\Driver\Manager(
        MONGODB_URI,
        ['serverSelectionTimeoutMS' => 1000, 'connectTimeoutMS' => 1000]
    );
    $manager->executeCommand('admin', new MongoDB\Driver\Command(['ping' => 1]))->toArray();
} catch (MongoDB\Driver\Exception\Exception $exception) {
    skip('MongoDB test server is unavailable: ' . $exception->getMessage());
}
