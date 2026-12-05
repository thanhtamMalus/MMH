<#
.SYNOPSIS
    Build and launch the Lab 05 Java + JNA (hash.dll) backend on 127.0.0.1:8080.
#>
param(
    [switch]$Rebuild
)

$ErrorActionPreference = "Stop"

$LabRoot = "D:\GitHub\MMH\Class_lab\Lab05_AtHome\lab05"
$JavaProjectDir = Join-Path $LabRoot "java_web"
$NativeBinDir = Join-Path $LabRoot "build\bin"
$OpenSslBinDir = "C:\Strawberry\c\bin"
$JarPath = Join-Path $JavaProjectDir "target\lab05-crypto-web.jar"

# 1. Ensure OpenSSL runtime DLL directory (libcrypto-3-x64__.dll) is on PATH
if (Test-Path $OpenSslBinDir) {
    $pathParts = $env:PATH -split ";"
    if ($pathParts -notcontains $OpenSslBinDir) {
        $env:PATH = "$OpenSslBinDir;$env:PATH"
    }
    Write-Host "[OK] Added OpenSSL bin to PATH: $OpenSslBinDir" -ForegroundColor Cyan
} else {
    Write-Warning "OpenSSL bin directory not found at $OpenSslBinDir"
}

# 2. Verify native hash.dll exists
$HashDll = Join-Path $NativeBinDir "hash.dll"
if (-not (Test-Path $HashDll)) {
    throw "hash.dll not found at $HashDll. Build CMake project first."
}
Write-Host "[OK] Found native library: $HashDll" -ForegroundColor Cyan

# 3. Locate JDK 17+ (prefer JAVA_HOME or standard Eclipse Adoptium / Microsoft / Oracle paths)
$JavaExe = $null
$CandidateRoots = @(
    $env:JAVA_HOME,
    "C:\Program Files\Eclipse Adoptium",
    "C:\Program Files\Microsoft",
    "C:\Program Files\Java"
) | Where-Object { $_ -and (Test-Path $_) }

foreach ($root in $CandidateRoots) {
    $direct = Join-Path $root "bin\java.exe"
    if ((Test-Path $direct) -and (Test-Path (Join-Path $root "bin\javac.exe"))) {
        $JavaExe = $direct
        $env:JAVA_HOME = $root
        break
    }
    $sub = Get-ChildItem $root -Directory -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -match "jdk-?(17|21|22|23|24|25)" } |
        Sort-Object Name -Descending |
        Select-Object -First 1
    if ($sub -and (Test-Path (Join-Path $sub.FullName "bin\java.exe"))) {
        $env:JAVA_HOME = $sub.FullName
        $JavaExe = Join-Path $sub.FullName "bin\java.exe"
        break
    }
}

if (-not $JavaExe) {
    $cmdJava = Get-Command java -ErrorAction SilentlyContinue
    if ($cmdJava) {
        $JavaExe = $cmdJava.Source
    }
}

if (-not $JavaExe) {
    throw "No Java runtime found. Install JDK 17+ (e.g. winget install EclipseAdoptium.Temurin.17.JDK)."
}

if ($env:JAVA_HOME) {
    $env:PATH = "$(Join-Path $env:JAVA_HOME 'bin');$env:PATH"
}
Write-Host "[OK] Using Java: $JavaExe" -ForegroundColor Cyan

# 4. Build Maven shaded JAR if missing or -Rebuild is specified
if ($Rebuild -or -not (Test-Path $JarPath)) {
    $MvnCmd = Get-Command mvn -ErrorAction SilentlyContinue
    if (-not $MvnCmd) {
        $MvnCandidate = Get-ChildItem "C:\Program Files", "C:\Tools", "$env:USERPROFILE\tools", "$env:LOCALAPPDATA" -Filter "mvn.cmd" -Recurse -Depth 3 -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($MvnCandidate) {
            $env:PATH = "$($MvnCandidate.DirectoryName);$env:PATH"
            $MvnCmd = Get-Command mvn -ErrorAction SilentlyContinue
        }
    }
    if (-not $MvnCmd) {
        throw "Apache Maven (mvn) not found on PATH and $JarPath is not built yet."
    }

    Write-Host "[BUILD] Packaging lab05-crypto-web.jar via Maven..." -ForegroundColor Yellow
    Push-Location $JavaProjectDir
    try {
        & mvn package -DskipTests
        if ($LASTEXITCODE -ne 0) {
            throw "Maven build failed with exit code $LASTEXITCODE"
        }
    } finally {
        Pop-Location
    }
}

# 5. Launch Javalin backend on 127.0.0.1:8080
Write-Host "[START] Launching Lab 05 Backend on http://127.0.0.1:8080 ..." -ForegroundColor Green
Write-Host "        HTTPS Portal: https://ttam-mmh.wuaze.com" -ForegroundColor Green

Push-Location $JavaProjectDir
try {
    & $JavaExe `
        "-Djna.library.path=$NativeBinDir" `
        "-Dlab05.root=$LabRoot" `
        "-Dserver.host=127.0.0.1" `
        "-Dserver.port=8080" `
        -jar $JarPath
} finally {
    Pop-Location
}
