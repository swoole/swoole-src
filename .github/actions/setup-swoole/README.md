# Setup Swoole

Build the extension for the PHP CLI on PATH. Linux and macOS require a matching
phpize and php-config, a C++ toolchain, autoconf, pkg-config, OpenSSL and zlib.
On macOS put the Homebrew OpenSSL pkg-config directory on PKG_CONFIG_PATH.
Windows supports x64 VS17 release builds and uses the matching PHP development
pack. An existing PHP_DEVEL_ARCHIVE is reused when its filename matches.

    - uses: swoole/swoole-src/.github/actions/setup-swoole@master
      with:
        version: master
        enable: 'true'

Pin both references to reviewed commits in production. The action checks out
the requested revision in .setup-swoole/source. Run it after setup-php, with
Swoole disabled. Use configure-options for additional space-separated flags.
Use --enable-sockets on Unix and --enable-php-sockets on Windows with PHP's
sockets extension loaded. Use jobs to pass the runner's logical CPU count.

Set require-embed to true to check for the Embed library. Set cache to false
to force a rebuild. With enable set to false the caller must append ini-dir to
PHP_INI_SCAN_DIR using the platform path separator. On Windows add the parent
of extension to PATH for the SDK DLLs. No global php.ini is modified.

Outputs include sha, extension, ini-dir, manifest and cache-hit. The manifest
records the source, PHP ABI, toolchain, configuration and module checksums.
Only the module and manifest are cached. The ini file is regenerated and the
extension is loaded in a fresh CLI process on every run.
