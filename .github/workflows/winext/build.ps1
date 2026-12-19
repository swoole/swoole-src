#php extension builder

param (
    [string]$ToolsPath = "C:\tools\phpdev",
    [string]$ExtPath = ".",
    [string]$ExtName,
    [parameter(ValueFromRemainingArguments = $true)]
    [string[]]$ExtraArgs
)

$scriptPath = Split-Path -parent $MyInvocation.MyCommand.Definition
. "$scriptPath\utils.ps1" -ToolName "build" -MaxTry $MaxTry

info "Start building php extension"
$origwd = (Get-Location).Path
$extPathResolved = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ExtPath)

# Determine include path prefix based on ExtPath:
# - If ExtPath is "." or project root, use "ext\swoole" prefix
# - Otherwise (e.g., "ext\swoole"), use ".\" prefix (current directory)
if ($ExtPath -eq ".") {
    $includePrefix = "ext\swoole"
    info "Building from project root, using include prefix: $includePrefix"
} else {
    $includePrefix = "."
    info "Building from subdirectory, using include prefix: $includePrefix"
}
# Write include prefix to a config file for config.w32 to read
$includePrefix | Out-File -FilePath "$ToolsPath\deps\swoole_include_prefix.txt" -Encoding ASCII

Set-Location $ExtPath

info "Phpize it"
phpize.bat
if (0 -Ne $lastexitcode){
    err "Failed phpize it, are we at ext dir?"
    Set-Location $origwd
    exit 1
}
$buildargs = ,".\configure.bat"
if("".Equals($ExtName)){
    warn "No ext name given, will not prepend --enable-extname arg"
}else{
    $buildargs += ,"--enable-$ExtName"
}
$buildargs += ,"--with-php-build=$ToolsPath\deps"
$buildargs += $ExtraArgs
info "Configure it with arg $buildargs"
Invoke-Expression "$buildargs"
if (0 -Ne $lastexitcode){
    err "Failed configure."
    Set-Location $origwd
    exit 1
}

if ("${env:FIX_PICKLE}" -Eq "1"){
    info "Modify config.w32.h to avoid C4005"
    $picklefn = "${env:DEVPACK_PATH}\include\main\config.w32.h"
    $orig = Get-Content -Raw $picklefn
    $modified = $orig

    $definitions = @(
        "PHP_BUILD_SYSTEM",
        "PHP_BUILD_PROVIDER",
        "PHP_LINKER_MAJOR",
        "PHP_LINKER_MINOR",
        "__SSE__",
        "__SSE2__",
        "__SSE3__",
        "__SSSE3__",
        "__SSE4_1__",
        "__SSE4_2__",
        "PHP_SIMD_SCALE"
    )
    foreach ($definition in $definitions){
        $re = "(?m)^#define\s*" + $definition + "(.+)$"
        $modified = $modified -Replace ($re, "#ifndef $definition`n# define $definition `$1`n#endif")
    }
    # avoid utf8 bom
    [System.IO.File]::WriteAllLines($picklefn, $modified)
}

info "Start nmake"
if ($env:GITHUB_ACTIONS -eq 'true') {
    $jobs = if ($env:SWOOLE_BUILD_JOBS) { [int]$env:SWOOLE_BUILD_JOBS } else { [Environment]::ProcessorCount }
    if ($jobs -lt 1) { throw 'Unable to detect runner logical CPU count' }
    $env:CMAKE_BUILD_PARALLEL_LEVEL = "$jobs"
    $env:PHP_COMPILER_JOBS = "$jobs"
    $env:CARGO_BUILD_JOBS = "$jobs"
    # NMake rejects GNU Make job flags; MSVC provides the build concurrency.
    $env:MAKEFLAGS = ''
    $env:MFLAGS = ''
    foreach ($name in @('CL', '_CL_')) {
        $flags = [string][Environment]::GetEnvironmentVariable($name)
        [Environment]::SetEnvironmentVariable($name, ([regex]::Replace($flags, '(?i)(?:^|\s)/MP\d*(?=\s|$)', ' ')).Trim())
    }
    $makefile = [IO.File]::ReadAllText((Join-Path (Get-Location) 'Makefile'))
    $makefile = [regex]::Replace($makefile, '(?i)/MP\d*\b', "/MP$jobs")
    if ($makefile -notmatch "/MP$jobs\b") { throw 'MSVC runner job setting missing from Makefile' }
    [IO.File]::WriteAllText((Join-Path (Get-Location) 'Makefile'), $makefile)
    info "MSVC build jobs: $jobs (/MP$jobs)"
}
nmake
if (0 -Ne $lastexitcode){
    err "Failed nmake."
    Set-Location $origwd
    exit 1
}
Set-Location $origwd

exit 0
