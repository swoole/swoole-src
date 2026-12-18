<?php

declare(strict_types=1);

function command(string ...$args): string
{
    $process = proc_open($args, [1 => ['pipe', 'w']], $pipes);
    $output = stream_get_contents($pipes[1]);
    fclose($pipes[1]);
    if (proc_close($process) !== 0) {
        throw new RuntimeException("Failed to execute $args[0]");
    }
    return trim($output);
}

function output(string $name, string $value): void
{
    file_put_contents(getenv('GITHUB_OUTPUT'), "$name=$value\n", FILE_APPEND);
}

function digest(string $file): string
{
    if (!is_file($file) || !filesize($file)) {
        throw new RuntimeException("Missing build input or output: $file");
    }
    return hash_file('sha256', $file);
}

function fingerprint(): array
{
    ob_start();
    phpinfo(INFO_GENERAL);
    $info = ob_get_clean();
    if (!preg_match('/^PHP Extension Build => (.+)$/m', $info, $build)
        || !preg_match('/^PHP API => (\d+)/m', $info, $api)) {
        throw new RuntimeException('Cannot identify PHP ABI');
    }
    $sha = getenv('SOURCE_SHA');
    if (!preg_match('/^[a-f0-9]{40}$/D', $sha)) {
        throw new RuntimeException('Expected a resolved Swoole commit');
    }
    $data = [
        'sha' => $sha, 'php' => PHP_VERSION, 'api' => $api[1], 'build' => trim($build[1]),
        'zts' => PHP_ZTS, 'debug' => PHP_DEBUG, 'os' => PHP_OS_FAMILY, 'arch' => php_uname('m'),
        'image' => [getenv('ImageOS'), getenv('ImageVersion')], 'options' => getenv('CONFIGURE_OPTIONS'),
        'flags' => array_map('getenv', ['CC', 'CXX', 'CFLAGS', 'CXXFLAGS', 'CPPFLAGS', 'LDFLAGS', 'TYPEPHP_PHPT_SANITIZE']),
        'scripts' => [digest(__FILE__), digest(__DIR__ . '/action.yml'), digest(__DIR__ . '/build-windows.ps1')],
    ];
    if (PHP_OS_FAMILY === 'Windows') {
        if (PHP_INT_SIZE !== 8 || PHP_DEBUG || !str_contains(strtoupper($data['build']), 'VS17')) {
            throw new RuntimeException('Windows requires x64 release PHP built with VS17');
        }
        $home = dirname(PHP_BINARY);
        $data['compiler'] = getenv('VCToolsVersion');
        $data['runtime'] = digest($home . (PHP_ZTS ? '/php8ts.dll' : '/php8.dll'));
        $data['sdk'] = getenv('WindowsSDKVersion');
        $data['libraries'] = getenv('SDK_PACKAGES');
        if (!$data['compiler'] || !$data['libraries']) {
            throw new RuntimeException('Missing MSVC or Windows PHP SDK dependency information');
        }
        foreach (['build', 'deps', 'utils'] as $script) {
            $data['scripts'][] = digest(__DIR__ . "/../../workflows/winext/$script.ps1");
        }
        $embed = "$home/php8embed.lib";
    } else {
        $home = command('php-config', '--prefix');
        // Homebrew and setup-php can expose wrapper scripts on PATH.
        // Use PHP's own SDK for both phpize and configure.
        $bin = "$home/bin";
        if (!is_dir($bin) || realpath($bin) !== realpath(PHP_BINDIR)) {
            throw new RuntimeException("php-config selected $bin, CLI was built for " . PHP_BINDIR);
        }
        $version = command("$bin/php-config", '--version');
        if ($version !== PHP_VERSION) {
            throw new RuntimeException("php-config reports $version, CLI reports " . PHP_VERSION);
        }
        $include = command("$bin/php-config", '--include-dir');
        $header = file_get_contents("$include/main/php.h");
        if (!preg_match('/^#define\s+PHP_API_VERSION\s+' . $api[1] . '\b/m', $header)) {
            throw new RuntimeException("PHP API in $include/main/php.h does not match CLI API $api[1]");
        }
        if (!is_executable("$bin/phpize")) {
            throw new RuntimeException("Missing executable: $bin/phpize");
        }
        output('php-bin', $bin);
        $data['configure'] = command("$bin/php-config", '--configure-options');
        $data['compiler'] = command(getenv('CXX') ?: 'c++', '--version');
        $data['libraries'] = command('sh', '-c',
            'for lib in libssl libcrypto zlib libbrotlienc libbrotlidec libcurl libzstd libnghttp2; do '
            . 'echo "$lib=$(pkg-config --modversion "$lib" 2>/dev/null || echo absent)"; done');
        $embed = $home . '/lib/libphp.' . (PHP_OS_FAMILY === 'Darwin' ? 'dylib' : 'so');
    }
    if (getenv('REQUIRE_EMBED') === 'true') {
        if (getenv('PHP_HOME') && realpath(getenv('PHP_HOME')) !== realpath($home)) {
            throw new RuntimeException('PHP_HOME does not match the CLI');
        }
        $data['embed'] = digest($embed);
    }
    return $data;
}

$base = getenv('RUNNER_TEMP') . '/setup-swoole';
$directory = "$base/module";
$extension = $directory . (PHP_OS_FAMILY === 'Windows' ? '/php_swoole.dll' : '/swoole.so');
$manifest = "$directory/manifest.json";
if (extension_loaded('swoole')) {
    throw new RuntimeException('Disable the existing Swoole extension before setup');
}
if ($argv[1] === 'configure') {
    $jobs = (string) getenv('BUILD_COUNT') !== '' ? getenv('BUILD_COUNT') : match (PHP_OS_FAMILY) {
        'Windows' => getenv('NUMBER_OF_PROCESSORS'),
        'Darwin' => command('sysctl', '-n', 'hw.logicalcpu'),
        default => command('nproc'),
    };
    if (!preg_match('/^[1-9][0-9]*$/D', $jobs)
        || !preg_match('/^(?: *--[a-zA-Z0-9_-]+(?:=[a-zA-Z0-9_.,:\/+-]+)?)* *$/D', (string) getenv('CONFIGURE_OPTIONS'))) {
        throw new InvalidArgumentException('Invalid jobs or configure-options');
    }
    $config = json_encode(fingerprint(), JSON_PRETTY_PRINT | JSON_THROW_ON_ERROR);
    echo "$config\n";
    if (!is_dir($directory)) {
        mkdir($directory, 0755, true);
    }
    file_put_contents("$base/config.json", $config);
    output('jobs', $jobs);
    output('key', 'swoole-' . hash('sha256', $config));
    output('directory', $directory);
    output('extension', $extension);
    output('manifest', $manifest);
    exit;
}

$config = json_decode(file_get_contents("$base/config.json"), true, flags: JSON_THROW_ON_ERROR);
$config['checksum'] = digest($extension);
if (PHP_OS_FAMILY === 'Windows') {
    foreach (glob("$directory/*.dll") as $dll) {
        $config['dlls'][basename($dll)] = digest($dll);
    }
    putenv("PATH=$directory;" . getenv('PATH'));
}
if (getenv('RESTORED') === 'true') {
    if (json_decode(file_get_contents($manifest), true, flags: JSON_THROW_ON_ERROR) !== $config) {
        throw new RuntimeException('Cached Swoole does not match the requested build');
    }
} else {
    file_put_contents($manifest, json_encode($config, JSON_PRETTY_PRINT | JSON_THROW_ON_ERROR));
}
$ini = "$base/ini";
if (!is_dir($ini)) {
    mkdir($ini);
}
file_put_contents("$ini/99-swoole.ini", 'extension="' . str_replace('\\', '/', $extension) . '"' . "\n");
// An empty component preserves PHP's compiled-in scan directory.
$scan = getenv('PHP_INI_SCAN_DIR') . PATH_SEPARATOR . $ini;
putenv("PHP_INI_SCAN_DIR=$scan");
echo command(PHP_BINARY, '--ini'), "\n", command(PHP_BINARY, '--ri', 'swoole'), "\n";
echo command(PHP_BINARY, '-r', 'if (!extension_loaded("swoole")) exit(1); echo phpversion("swoole");'), "\n";
output('ini-dir', $ini);
if (getenv('ENABLE') === 'true') {
    if (PHP_OS_FAMILY === 'Windows') {
        file_put_contents(getenv('GITHUB_PATH'), "$directory\n", FILE_APPEND);
    }
    file_put_contents(getenv('GITHUB_ENV'), "PHP_INI_SCAN_DIR=$scan\n", FILE_APPEND);
}
