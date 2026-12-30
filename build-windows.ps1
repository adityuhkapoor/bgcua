param(
    [string]$Out
)

$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

if (-not $Out) {
    $Out = if ($env:OUT) { $env:OUT } else { Join-Path $env:USERPROFILE ".local\bin\bgcua.exe" }
}
$OutDir = Split-Path -Parent $Out
if ($OutDir) {
    New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
}
New-Item -ItemType Directory -Force -Path ".build\lib" | Out-Null

$BloodBin = if ($env:BLOOD) { $env:BLOOD } else { "blood.exe" }
if (-not (Get-Command $BloodBin -ErrorAction SilentlyContinue)) {
    $Candidate1 = Join-Path $env:LOCALAPPDATA "Programs\Blood\bin\blood.exe"
    $Candidate2 = Join-Path $env:USERPROFILE ".blood\bin\blood.exe"
    if (Test-Path $Candidate1) {
        $BloodBin = $Candidate1
    } elseif (Test-Path $Candidate2) {
        $BloodBin = $Candidate2
    } else {
        throw "error: blood.exe compiler not found on PATH (checked $Candidate1 and $Candidate2)"
    }
}

$ClangxxBin = if ($env:CXX) { $env:CXX } else { "clang++.exe" }
if (-not (Get-Command $ClangxxBin -ErrorAction SilentlyContinue)) {
    $Candidate = "C:\Tools\llvm\bin\clang++.exe"
    if (Test-Path $Candidate) {
        $ClangxxBin = $Candidate
    } else {
        throw "error: clang++.exe not found on PATH"
    }
}

$ArBin = if (Get-Command "llvm-ar.exe" -ErrorAction SilentlyContinue) {
    "llvm-ar.exe"
} elseif (Test-Path "C:\Tools\llvm\bin\llvm-ar.exe") {
    "C:\Tools\llvm\bin\llvm-ar.exe"
} elseif (Get-Command "ar.exe" -ErrorAction SilentlyContinue) {
    "ar.exe"
} else {
    throw "error: llvm-ar.exe or ar.exe not found on PATH"
}

$CxxFlags = @(
    "-O2",
    "-std=c++17",
    "-DUNICODE",
    "-D_UNICODE",
    "-fno-exceptions",
    "-fno-rtti",
    "-D_HAS_EXCEPTIONS=0",
    "-Wall",
    "-Wno-unused-parameter"
)

$Sources = @("win_core", "win_uia", "win_browser")
$Objects = @()
foreach ($Name in $Sources) {
    $Src = "c\$Name.cpp"
    $Obj = ".build\lib\$Name.o"
    & $ClangxxBin @CxxFlags -c $Src -o $Obj
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    $Objects += $Obj
}

& $ArBin rcs ".build\lib\bgcua_windows.lib" @Objects
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

& $BloodBin build --release -o $Out
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "Built $Out (Windows x86_64)"
