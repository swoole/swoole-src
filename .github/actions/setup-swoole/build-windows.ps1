param([switch]$ResolveOnly)

$ErrorActionPreference = 'Stop'
$helpers = Resolve-Path "$PSScriptRoot\..\..\workflows\winext"
$tools = Join-Path $env:RUNNER_TEMP 'setup-swoole\windows'
$version = php -r 'echo PHP_VERSION;'
$branch = php -r 'echo PHP_MAJOR_VERSION, ".", PHP_MINOR_VERSION;'
# Use the same dependency series and extension builder as Swoole's Windows CI.
$deps = 'openssl','libcurl','libssh2','zlib','nghttp2','libzstd','brotli'
& "$helpers\deps.ps1" -DllDeps $deps -ToolsPath $tools -PhpVer $branch -PhpVCVer vs17 -Staging $true -DryRun $ResolveOnly.IsPresent
if ($LASTEXITCODE) { throw 'Failed to install PHP SDK dependencies' }
if ($ResolveOnly) { return }

$flavor = php -r 'echo PHP_ZTS ? "" : "-nts";'
$name = "php-devel-pack-$version$flavor-Win32-vs17-x64.zip"
New-Item $tools -ItemType Directory -Force | Out-Null

# Reuse the caller's exact SDK archive without patching its installed headers.
$archive = $env:PHP_DEVEL_ARCHIVE
if (!$archive -or (Split-Path $archive -Leaf) -ne $name -or !(Test-Path $archive)) {
    $archive = Join-Path $tools $name
    $base = 'https://downloads.php.net/~windows/releases'
    try {
        Invoke-WebRequest "$base/$name" -OutFile $archive
    } catch {
        Invoke-WebRequest "$base/archives/$name" -OutFile $archive
    }
}
Expand-Archive $archive -DestinationPath $tools -Force
$pack = Get-ChildItem $tools -Directory | Where-Object { Test-Path "$_\phpize.bat" }
if (@($pack).Count -ne 1) { throw "Invalid development pack for PHP $version" }
$env:DEVPACK_PATH = $pack.FullName
# configure.bat also needs the SDK's bison and re2c. Keep MSVC's
# link.exe ahead of MSYS2 and limit PATH changes to this build step.
$sdk = Join-Path $env:GITHUB_WORKSPACE '.setup-swoole\tools'
$env:PATH = "$env:DEVPACK_PATH;$env:PATH;$sdk\bin;$sdk\msys2\usr\bin"
$env:FIX_PICKLE = '1'
$phpize = Join-Path $env:DEVPACK_PATH 'script\phpize.js'
$script = [IO.File]::ReadAllText($phpize).Replace('var c, i, ok, n;', 'var c, i, ok, n="";')
[IO.File]::WriteAllText($phpize, $script)

$env:MAKEFLAGS = ''
$env:MFLAGS = ''
$env:SWOOLE_BUILD_JOBS = $env:JOBS
$options = @($env:CONFIGURE_OPTIONS -split ' +' | Where-Object { $_ })
Set-Location "$env:GITHUB_WORKSPACE\.setup-swoole\source"
& "$helpers\build.ps1" -ToolsPath $tools -ExtPath . -ExtName swoole -ExtraArgs $options
if ($LASTEXITCODE) { throw 'Swoole build failed' }
$module = Get-ChildItem x64 -Filter php_swoole.dll -File -Recurse
if (@($module).Count -ne 1) { throw 'Expected one php_swoole.dll in the build output' }
Copy-Item $module.FullName $env:DESTINATION -Force

# Keep imported SDK DLLs next to the extension, including on cache hits.
$installed = Split-Path (Get-Command php.exe).Source
$available = @{}
Get-ChildItem "$tools\deps" -Filter *.dll -Recurse | ForEach-Object { $available[$_.Name] = $_.FullName }
$pending = [Collections.Generic.Queue[string]]::new()
$pending.Enqueue($env:DESTINATION)
while ($pending.Count) {
    $imports = dumpbin /nologo /dependents ($pending.Dequeue())
    if ($LASTEXITCODE) { throw 'Cannot inspect module dependencies' }
    foreach ($line in $imports) {
        $dll = $line.Trim()
        if (!$available.ContainsKey($dll) -or (Test-Path "$installed\$dll")) { continue }
        $target = Join-Path (Split-Path $env:DESTINATION) $dll
        Copy-Item $available[$dll] $target
        $available.Remove($dll)
        $pending.Enqueue($target)
    }
}
