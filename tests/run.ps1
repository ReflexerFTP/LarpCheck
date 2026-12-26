# Builds the test scanner and runs it against harmless fake game processes.
#   -Jdk  folder of a JDK 17+; needed for the real Java and the watch tests (default: JAVA_HOME)
param([string]$Jdk = $env:JAVA_HOME)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot
$build = Join-Path $root 'build'
& (Join-Path $root 'build.ps1') -Test
$fw = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319'
$exe = Join-Path $build 'Tests.exe'
& (Join-Path $fw 'csc.exe') /nologo /codepage:65001 /platform:x64 /target:exe "/out:$exe" /reference:System.dll /reference:System.Core.dll /reference:System.Drawing.dll /reference:System.Windows.Forms.dll /reference:System.IO.Compression.dll /reference:System.IO.Compression.FileSystem.dll (Join-Path $PSScriptRoot 'Tests.cs')
if ($LASTEXITCODE -ne 0) { throw 'Test build failed' }
$java = ''; $classes = Join-Path $build 'relay'
if ($Jdk) {
    & (Join-Path $Jdk 'bin\javac.exe') --release 17 -encoding UTF-8 -d $classes (Join-Path $root 'relay\LarpRelay.java') (Join-Path $PSScriptRoot 'RealGame.java')
    if ($LASTEXITCODE -ne 0) { throw 'Java build failed' }
    $java = Join-Path $Jdk 'bin\java.exe'
}
Get-ChildItem $build -Directory -Filter 'run-*' | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
$work = Join-Path $build ('run-' + [Guid]::NewGuid().ToString('N').Substring(0, 8))
& $exe (Join-Path $build 'LarpCheckTest.exe') $work $java $classes
exit $LASTEXITCODE
