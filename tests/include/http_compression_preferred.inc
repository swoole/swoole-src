<?php

function compression_preferred_body(): string
{
    return str_repeat('compression preference ', 64);
}

function compression_supported_codings(): array
{
    // Server tie-break order when the preferred coding is unavailable.
    return array_keys(array_filter([
        'br' => defined('SWOOLE_HAVE_BROTLI'),
        'gzip' => defined('SWOOLE_HAVE_ZLIB'),
        'deflate' => defined('SWOOLE_HAVE_ZLIB'),
        'zstd' => defined('SWOOLE_HAVE_ZSTD'),
    ]));
}

function compression_preferred_headers($encoding): array
{
    if (is_array($encoding)) {
        // Different keys allow the client to send two field lines with the same name.
        return ['Accept-Encoding' => $encoding[0], 'accept-encoding' => $encoding[1]];
    }
    return $encoding === null ? [] : ['Accept-Encoding' => $encoding];
}

function compression_preferred_cases(string $preferred): array
{
    $others = array_values(array_diff(compression_supported_codings(), [$preferred]));
    $cases = [
        [null, null],
        ['', null],
        ['unknown', null],
        ['gzip, br, deflate, zstd', $preferred],
        [$preferred, $preferred],
        [strtoupper($preferred), $preferred],
        ["$preferred;q=0", null],
        ["$preferred;q=invalid", null],
        ['*;q=0', null],
        ["$preferred;q=0, *;q=0", null],
        ["$preferred;q=0, *;q=1", $others[0] ?? null],
        ['*;q=0.5', $preferred],
        ["$preferred;q=0.1, *;q=0.5", $others[0] ?? $preferred],
        ["$preferred;q=0.5, identity;q=1", null],
        ["$preferred;q=0.5, identity;q=0.5", null],
        ["$preferred;q=0.5, identity;q=0.1", $preferred],
        [["$preferred;q=0", '*;q=1'], $others[0] ?? null],
        [['identity;q=1', $preferred], null],
        [['gzip;q=0, deflate;q=0, br;q=0, zstd;q=0', '*;q=1'], null],
    ];
    foreach ($others as $other) {
        $cases[] = [$other, $other];
        $cases[] = [[$other, "$preferred;q=0.1"], $other];
        $cases[] = [[$preferred, $other], $preferred];
        $cases[] = ["$preferred;q=0, $other", $other];
        $cases[] = ["$preferred;q=0.5, $other;q=0.9", $other];
        $cases[] = ["$preferred;q=0.9, $other;q=0.5", $preferred];
        $cases[] = ["$preferred;q=0.5, $other;q=0.5", $preferred];
        $cases[] = ["$other;q=0.5, $preferred;q=0.5", $preferred];
    }
    return $cases;
}
