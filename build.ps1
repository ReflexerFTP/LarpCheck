# Builds LarpCheck.exe with the C# compiler that ships with Windows (.NET Framework 4.x).
#   .\build.ps1         release build -> dist\LarpCheck.exe
#   .\build.ps1 -Test   console test build without elevation -> build\LarpCheckTest.exe
#   .\build.ps1 -Jdk C:\path\to\jdk   also builds the code server -> dist\LarpRelay.jar
param([switch]$Test, [string]$Jdk = '')
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$fw = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319'
$refs = 'System.dll', 'System.Core.dll', 'System.Xaml.dll', 'WPF\WindowsBase.dll', 'WPF\PresentationCore.dll',
        'WPF\PresentationFramework.dll', 'System.Management.dll',
        'System.ServiceProcess.dll', 'System.Web.Extensions.dll', 'System.Drawing.dll', 'System.Windows.Forms.dll', 'System.IO.Compression.dll', 'System.IO.Compression.FileSystem.dll'

if ($Test) { $dir = Join-Path $root 'build'; $out = Join-Path $dir 'LarpCheckTest.exe' }
else       { $dir = Join-Path $root 'dist';  $out = Join-Path $dir 'LarpCheck.exe' }
New-Item -ItemType Directory -Force $dir | Out-Null

$cscArgs = @('/nologo', '/codepage:65001', '/platform:x64', '/optimize+', '/unsafe', '/warn:4', "/out:$out",
          "/resource:$(Join-Path $root 'src\words.txt'),words.txt")
$cscArgs += "/resource:$(Join-Path $root 'src\main.xaml'),main.xaml"
# The webhook is a secret: it is read from src\webhook.txt (git-ignored) and never goes into the test build.
$hook = Join-Path $root 'src\webhook.txt'
if ($Test -or -not (Test-Path $hook)) {
    $hook = Join-Path $root 'build\no-webhook.txt'
    New-Item -ItemType Directory -Force (Split-Path $hook) | Out-Null
    Set-Content $hook '' -Encoding ascii
}
$cscArgs += "/resource:$hook,webhook.txt", "/resource:$(Join-Path $root 'src\server.txt'),server.txt", "/resource:$(Join-Path $root 'src\app.ico'),app.ico", "/win32icon:$(Join-Path $root 'src\app.ico')"
$cscArgs += $refs | ForEach-Object { "/reference:$(Join-Path $fw $_)" }
if ($Test) { $cscArgs += '/target:exe', '/define:TESTMODE' }
else       { $cscArgs += '/target:winexe', "/win32manifest:$(Join-Path $root 'src\app.manifest')" }
$cscArgs += (Get-ChildItem (Join-Path $root 'src') -Filter *.cs).FullName

& (Join-Path $fw 'csc.exe') $cscArgs
if ($LASTEXITCODE -ne 0) { throw "Build failed ($LASTEXITCODE)" }
$hash = (Get-FileHash $out -Algorithm SHA256).Hash.ToLower()
"$out`nSHA-256: $hash"

if ($Jdk) {
    $classes = Join-Path $root 'build\relay-jar'
    & (Join-Path $Jdk 'bin\javac.exe') --release 17 -encoding UTF-8 -d $classes (Join-Path $root 'relay\LarpRelay.java')
    if ($LASTEXITCODE -ne 0) { throw 'Relay build failed' }
    $jar = Join-Path $dir 'LarpRelay.jar'
    & (Join-Path $Jdk 'bin\jar.exe') --create --file $jar --main-class LarpRelay -C $classes .
    if ($LASTEXITCODE -ne 0) { throw 'Relay jar failed' }
    $jar
}
