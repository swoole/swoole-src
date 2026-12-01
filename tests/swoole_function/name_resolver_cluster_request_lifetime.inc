<?php
// The non-CLI RINIT never loads the bundled library, so each request defines the
// resolver classes itself. The definition order differs between requests so the
// allocator cannot hand request 2's Cluster the same address by luck.
$second = ($_SERVER['QUERY_STRING'] ?? '') === 'second';

$cluster = 'namespace Swoole\NameResolver; class Cluster {
    private array $nodes = [];
    public function add(string $host, int $port): void { $this->nodes[] = ["host" => $host, "port" => $port]; }
    public function pop() { return array_shift($this->nodes) ?? false; }
}';
$base = 'namespace Swoole; class NameResolver {}';

if (!$second) {
    for ($i = 0; $i < 8; $i++) {
        eval("class NrPaddingA$i {}");
    }
    eval($base);
    eval($cluster);
} else {
    eval($cluster);
    eval($base);
    for ($i = 0; $i < 3; $i++) {
        eval("class NrPaddingB$i {}");
    }
}

class NrClusterResolver extends Swoole\NameResolver {
    public function lookup(string $name) {
        $cluster = new Swoole\NameResolver\Cluster();
        $cluster->add('127.0.0.2', 8080);
        return $cluster;
    }
}

$resolver = new NrClusterResolver();
if (swoole_name_resolver_add($resolver) !== true) {
    echo "ADD FAILED\n";
    exit(1);
}
header('Content-Type: application/json');
echo json_encode([
    'pid' => getmypid(),
    'resolved' => swoole_name_resolver_lookup('service', new Swoole\NameResolver\Context()),
], JSON_THROW_ON_ERROR);
// Remove within the request so only the class-entry cache can leak across requests.
if (!swoole_name_resolver_remove($resolver)) {
    throw new RuntimeException('could not remove the request-local resolver');
}
