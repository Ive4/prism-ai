[CmdletBinding()]
param(
    [switch]$SkipTests,
    [switch]$AddCliToUserPath
)

$ErrorActionPreference = 'Stop'
$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..')).Path
$desktopDir = Join-Path $repoRoot 'apps\prism-ai-desktop'
$releaseDir = Join-Path $desktopDir 'release-out'

function Find-VsEnvironmentScript {
    $candidates = @()
    if ($env:VSINSTALLDIR) {
        $candidates += (Join-Path $env:VSINSTALLDIR 'Common7\Tools\VsDevCmd.bat')
        $candidates += (Join-Path $env:VSINSTALLDIR 'VC\Auxiliary\Build\vcvars64.bat')
    }
    foreach ($base in @(${env:ProgramFiles(x86)}, $env:ProgramFiles)) {
        if (-not $base) { continue }
        $vswhere = Join-Path $base 'Microsoft Visual Studio\Installer\vswhere.exe'
        if (Test-Path $vswhere) {
            $install = & $vswhere -latest -products '*' -property installationPath
            if ($LASTEXITCODE -eq 0 -and $install) {
                $candidates += (Join-Path $install 'Common7\Tools\VsDevCmd.bat')
                $candidates += (Join-Path $install 'VC\Auxiliary\Build\vcvars64.bat')
            }
        }
    }
    foreach ($candidate in $candidates) { if (Test-Path $candidate) { return $candidate } }
    return $null
}

function Import-VsEnvironment {
    if (Get-Command cl.exe -ErrorAction SilentlyContinue) { return }
    $vsScript = Find-VsEnvironmentScript
    if (-not $vsScript) { throw '未找到 VS 2022 VsDevCmd.bat / vcvars64.bat。请安装 Visual Studio 2022 C++ Build Tools 和 Windows 10/11 SDK 后重试。' }
    $archArgs = if ($vsScript -like '*VsDevCmd.bat') { '-arch=x64 -host_arch=x64' } else { '' }
    $tmpBat = Join-Path $env:TEMP ('prism-vs-env-' + [guid]::NewGuid().ToString('N') + '.cmd')
    try {
        $batBody = "@echo off`r`ncall `"$vsScript`" $archArgs >nul || exit /b 1`r`nset"
        Set-Content -LiteralPath $tmpBat -Value $batBody -Encoding ASCII
        $lines = & $env:ComSpec /d /c $tmpBat
        if ($LASTEXITCODE -ne 0) { throw "VS 环境初始化失败：$vsScript" }
    } finally {
        if (Test-Path -LiteralPath $tmpBat) { Remove-Item -LiteralPath $tmpBat -Force -ErrorAction SilentlyContinue }
    }
    foreach ($line in $lines) {
        if ($line -match '^([^=]+)=(.*)$') { [Environment]::SetEnvironmentVariable($Matches[1], $Matches[2], 'Process') }
    }
}

function Require-Command([string]$Name, [string]$Hint) {
    if (-not (Get-Command $Name -ErrorAction SilentlyContinue)) { throw "缺少 $Name。$Hint" }
}

function Add-UserPath([string]$Directory) {
    $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    $parts = @($userPath -split ';' | Where-Object { $_.Trim() })
    if (-not ($parts | Where-Object { $_.TrimEnd('\') -ieq $Directory.TrimEnd('\') })) {
        [Environment]::SetEnvironmentVariable('Path', (($parts + $Directory) -join ';'), 'User')
        Write-Host "已将 CLI 目录加入当前用户 PATH：$Directory"
    } else { Write-Host "当前用户 PATH 已包含 CLI 目录：$Directory" }
}

Push-Location $repoRoot
try {
    foreach ($extraDir in @(
        (Join-Path $env:USERPROFILE '.cargo\bin'),
        (Join-Path $env:USERPROFILE 'scoop\shims'),
        (Join-Path $env:LOCALAPPDATA 'mise\shims')
    )) {
        if ((Test-Path $extraDir) -and -not (($env:PATH -split ';') -contains $extraDir)) {
            $env:PATH = "$extraDir;$env:PATH"
        }
    }
    Import-VsEnvironment
    Require-Command 'rustc' '请安装 Rust stable 的 x86_64-pc-windows-msvc 工具链。'
    Require-Command 'cargo' '请安装 Rust stable，并确认 cargo 在 PATH 中。'
    Require-Command 'cl.exe' '请安装 VS 2022 C++ Build Tools 与 Windows SDK。'
    Require-Command 'cmake' '请安装 CMake 并加入 PATH。'
    Require-Command 'nasm' '请安装 NASM 并加入 PATH。'
    Require-Command 'node' '请安装 Node.js LTS。'
    Require-Command 'npm' '请安装 Node.js（包含 npm）。'

    if (-not $SkipTests) {
        $env:PRISM_AI_SECRET_BACKEND = 'memory'
        & cargo test --workspace
        if ($LASTEXITCODE -ne 0) { throw "cargo test --workspace 失败，退出码 $LASTEXITCODE" }
    }
    & cargo build --release -p prism-ai-cli
    if ($LASTEXITCODE -ne 0) { throw "CLI 构建失败，退出码 $LASTEXITCODE" }

    if (-not (Test-Path $desktopDir)) { throw "桌面目录不存在：$desktopDir" }
    Push-Location $desktopDir
    try {
        if (Test-Path 'package-lock.json') { & npm ci } else { Write-Warning '未发现 package-lock.json，回退到 npm install。'; & npm install }
        if ($LASTEXITCODE -ne 0) { throw "npm 依赖安装失败，退出码 $LASTEXITCODE" }
        & npm run build
        if ($LASTEXITCODE -ne 0) { throw "前端构建失败，退出码 $LASTEXITCODE" }

        $tauriCli = Get-Command 'cargo-tauri' -ErrorAction SilentlyContinue
        if ($tauriCli) { & cargo tauri build } else { & npx --no-install tauri build }
        if ($LASTEXITCODE -ne 0) { throw "Tauri 打包失败，退出码 $LASTEXITCODE" }
    } finally { Pop-Location }

    New-Item -ItemType Directory -Force -Path $releaseDir | Out-Null
    $cli = Join-Path $repoRoot 'target\release\prism-ai.exe'
    if (-not (Test-Path $cli)) { throw "未找到 CLI 产物：$cli" }
    $archivedCli = Join-Path $releaseDir 'prism-ai.exe'
    Copy-Item -LiteralPath $cli -Destination $archivedCli -Force
    if ($AddCliToUserPath) { Add-UserPath $releaseDir }

    $artifacts = @(Get-ChildItem -LiteralPath (Join-Path $desktopDir 'src-tauri\target\release\bundle') -Recurse -File -ErrorAction SilentlyContinue | Where-Object { $_.Extension -in '.exe', '.msi' })
    $artifacts += Get-Item -LiteralPath $archivedCli
    if (-not ($artifacts | Where-Object Extension -eq '.exe')) { throw '未找到 NSIS .exe 安装包。' }
    if (-not ($artifacts | Where-Object Extension -eq '.msi')) { throw '未找到 MSI 安装包。' }
    foreach ($file in $artifacts) {
        $hash = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash
        Write-Host ("ARTIFACT {0} SHA256 {1}" -f $file.FullName, $hash)
    }
} finally { Pop-Location }
