<#
.SYNOPSIS
Build Sogen's libraries from a snapshot, then the Sogen backend against them.

.DESCRIPTION
The Sogen build of the release workflow and of sogen-backend.yml, which
run this script too (and key Sogen's cached libraries on it), and of a
local build (docs/building-the-sogen-backend.md explains the options):

    python scripts\sogen_snapshot.py --git <checkout> --out <snap>
    powershell -File scripts\sogen_build.ps1 -Snapshot <snap> -Build <build> [-FetchedDeps <dir>]

It sets up the MSVC x64 environment itself (vswhere), so any prompt will do.
Sogen goes in <build> (configured, then windows-ttd and windows-ttd-view:
always both, or the backend links new headers against old libraries and
reads every register as zero), and the backend in
build\Release\backends\ida-ttd-sogen.dll, always with -t:Rebuild (MSBuild
does not relink when Sogen's libraries change). Then run
scripts\sogen_dist.py and scripts\package.py to package it.

-FetchedDeps names a folder of CMake FetchContent sources (one subfolder
each, such as steamworks_snapshots-src, from an earlier build's _deps): they
are copied into <build>\_deps and the configure runs with
FETCHCONTENT_FULLY_DISCONNECTED=ON, so nothing is downloaded. Without it
CMake fetches them, as the release build does.

Use a new <build> for every Sogen commit: cache values such as UNICORN_ARCH
outlive an update. -BackendOnly skips Sogen and relinks the backend against
an existing build. Keep both folders out of %TEMP%, which gets cleaned.
#>
param(
    [Parameter(Mandatory = $true)][string]$Snapshot,
    [Parameter(Mandatory = $true)][string]$Build,
    [string]$FetchedDeps,
    [switch]$BackendOnly
)
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$Snapshot = (Resolve-Path $Snapshot).Path
if ( -not (Test-Path "$Snapshot\src\windows-ttd\reader\ttd_trace.hpp") ) {
    throw "$Snapshot is not a Sogen source tree (no src\windows-ttd\reader)"
}

# The x64 developer environment, from the newest Visual Studio with C++.
$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
$vs = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if ( -not $vs ) { throw "no Visual Studio with the C++ x64 tools was found" }
$vcvars = Join-Path $vs 'VC\Auxiliary\Build\vcvars64.bat'
# vcvars64.bat runs vswhere from PATH, and says so when it is not there.
$env:PATH = (Split-Path -Parent $vswhere) + ';' + $env:PATH
cmd /c "`"$vcvars`" >nul && set" | ForEach-Object {
    if ( $_ -match '^([^=]+)=(.*)$' ) { Set-Item -Path "env:$($Matches[1])" -Value $Matches[2] }
}
$msbuild = & $vswhere -latest -products * -find 'MSBuild\**\Bin\MSBuild.exe' | Select-Object -First 1

if ( -not $BackendOnly ) {
    if ( Test-Path "$Build\CMakeCache.txt" ) {
        $home_line = Select-String -Path "$Build\CMakeCache.txt" -Pattern '^CMAKE_HOME_DIRECTORY:INTERNAL=(.*)$'
        $was = if ( $home_line ) { $home_line.Matches[0].Groups[1].Value } else { '' }
        if ( (Resolve-Path $was -ErrorAction SilentlyContinue).Path -ne $Snapshot ) {
            throw "$Build was configured for another source tree ($was); use a new folder"
        }
    }
    $extra = @()
    if ( $FetchedDeps ) {
        New-Item -ItemType Directory -Force "$Build\_deps" | Out-Null
        Get-ChildItem $FetchedDeps -Directory | ForEach-Object {
            if ( -not (Test-Path "$Build\_deps\$($_.Name)") ) {
                Copy-Item -Recurse $_.FullName "$Build\_deps\$($_.Name)"
            }
        }
        $extra += '-DFETCHCONTENT_FULLY_DISCONNECTED=ON'
    }
    cmake -S $Snapshot -B $Build -G Ninja -DCMAKE_BUILD_TYPE=RelWithDebInfo `
        -DSOGEN_BUILD_STATIC=ON -DSOGEN_BUILD_TOOLS=OFF -DSOGEN_ENABLE_PYTHON_BINDINGS=OFF `
        -DSOGEN_ENABLE_RUST_CODE=OFF -DSOGEN_DISABLE_FEX=ON -DSOGEN_ENABLE_SDL3=OFF `
        -DSOGEN_ENABLE_LTO=OFF -DSOGEN_STATIC_CRT=OFF -DSOGEN_ENABLE_SCCACHE=OFF @extra
    if ( $LASTEXITCODE -ne 0 ) { throw "configuring Sogen failed" }
    cmake --build $Build --target windows-ttd windows-ttd-view
    if ( $LASTEXITCODE -ne 0 ) { throw "building Sogen failed" }
}

$Build = (Resolve-Path $Build).Path
& $msbuild "$repo\msbuild\backend-sogen.vcxproj" -t:Rebuild -p:Configuration=Release -p:Platform=x64 `
    "-p:SogenRoot=$Snapshot" "-p:SogenBuild=$Build" -m -v:m -nologo
if ( $LASTEXITCODE -ne 0 ) { throw "building the Sogen backend failed" }
Write-Host "built $repo\build\Release\backends\ida-ttd-sogen.dll"
