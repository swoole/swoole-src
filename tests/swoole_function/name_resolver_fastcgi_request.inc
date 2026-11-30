<?php
/**
 * FastCGI request fixture for name_resolver_fastcgi_request.phpt.
 *
 * Swoole only loads its bundled PHP library in CLI mode, so a non-CLI request
 * that wants to register a PHP resolver must provide Swoole\NameResolver
 * itself. The native registry validates the class name and calls lookup();
 * returning an IP string is enough, so the Cluster class is only stubbed.
 */
namespace Swoole {
    if (!class_exists('Swoole\\NameResolver', false)) {
        abstract class NameResolver
        {
            abstract public function lookup(string $name);
        }
    }
}

namespace Swoole\NameResolver {
    if (!class_exists('Swoole\\NameResolver\\Cluster', false)) {
        class Cluster
        {
        }
    }
}

namespace {
    final class FastCgiRegressionResolver extends \Swoole\NameResolver
    {
        public function __construct()
        {
        }

        public function lookup(string $name)
        {
            return $name === 'localhost' ? '127.0.0.77' : '';
        }

        // The real library declares these abstract methods as well, so the
        // fixture keeps working if the bundled library is loaded one day.
        public function join(string $name, string $ip, int $port, array $options = []): bool
        {
            return true;
        }

        public function leave(string $name, string $ip, int $port): bool
        {
            return true;
        }

        public function getCluster(string $name): ?\Swoole\NameResolver\Cluster
        {
            return null;
        }
    }

    header('Content-Type: text/plain');

    parse_str($_SERVER['QUERY_STRING'] ?? '', $query);
    $phase = $query['phase'] ?? '';
    $pid = getmypid();

    try {
        if ($phase === '1') {
            $resolver = new FastCgiRegressionResolver();
            if (!swoole_name_resolver_add($resolver)) {
                throw new \RuntimeException('swoole_name_resolver_add() failed');
            }
            $resolved = swoole_name_resolver_lookup('localhost', new \Swoole\NameResolver\Context());
            if ($resolved !== '127.0.0.77') {
                throw new \RuntimeException('custom resolver returned ' . var_export($resolved, true));
            }
        } elseif ($phase === '2') {
            // This request registers no resolver. It must not see the resolver
            // installed by the previous request.
            $resolved = swoole_name_resolver_lookup('localhost', new \Swoole\NameResolver\Context());
            if ($resolved !== '127.0.0.1') {
                throw new \RuntimeException('system resolver returned ' . var_export($resolved, true));
            }
        } else {
            throw new \RuntimeException('unknown phase');
        }

        echo "phase=$phase pid=$pid resolved=$resolved\n";
    } catch (\Throwable $e) {
        http_response_code(500);
        echo 'error=' . get_class($e) . ': ' . $e->getMessage() . "\n";
    }
}
