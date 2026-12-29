#!/usr/bin/env bash
# Termux packages a non-thread-safe CLI. Build a separate ZTS toolchain for Swoole.
set -euo pipefail

version=8.5.14
sha256=1aa2b57cb65747377cb76c54c21780b6fb5b1906af431f8e2812e5ab3435e17e
cd "$HOME"
curl -fsSL --retry 3 "https://www.php.net/distributions/php-$version.tar.xz" -o php.tar.xz
echo "$sha256  php.tar.xz" | sha256sum -c -
tar -xf php.tar.xz
cd "php-$version"

# Apply the CLI-relevant adaptations from termux/termux-packages (packages/php).
sed -i "1s|/bin/sh|$PREFIX/bin/sh|" build/shtool scripts/phpize.in scripts/php-config.in
sed -i "s|/bin/sh|$PREFIX/bin/sh|g" ext/standard/proc_open.c
sed -i 's/getdtablesize()/sysconf(_SC_OPEN_MAX)/g' ext/standard/php_fopen_wrapper.c
sed -i "s|\"/tmp\"|\"$TMPDIR\"|g" ext/opcache/zend_accelerator_module.c
sed -i 's/\bdn_skipname(/__dn_skipname(/g
    /#ifndef MAXHOSTNAMELEN/i int __dn_skipname(const unsigned char *, const unsigned char *);
' ext/standard/dns.c

# Android API 24 uses emulated TLS. With JIT disabled, select PHP's zero-offset
# fallback instead of architecture-specific assembly that assumes native TLS.
sed -i '/^TSRM_API size_t tsrm_get_ls_cache_tcb_offset(void)/,/^}/ {
    s/^#if defined(__APPLE__)/#if defined(__ANDROID__) || defined(__APPLE__)/
}' TSRM/TSRM.c

ac_cv_func_res_nsearch=no ac_cv_func_getrandom=no CFLAGS="-O0 -g0" LIBS="-lresolv_wrapper -landroid-glob -llog -lm" \
    bash ./configure --prefix="$HOME/php-zts" --disable-all --enable-zts \
        --enable-cli --disable-cgi --disable-phpdbg --disable-opcache-jit \
        --enable-posix --enable-pcntl --enable-sockets --enable-session \
        --enable-filter --enable-tokenizer --enable-ctype --with-external-pcre --with-zlib --with-openssl

# libresolv_wrapper exports __res_nsearch but Bionic does not expose struct __res_state.
sed -i '/^#define HAVE_RES_NSEARCH 1$/d' main/php_config.h
make -s -j"$(nproc)"
make -s install
