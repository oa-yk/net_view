# net_agent を Windows に常駐させる。net_agent.exe と同じフォルダに置き、「管理者として実行」する。
#   powershell -ExecutionPolicy Bypass -File install_agent.ps1 [-Monitor 監視サーバのIP]
param([string]$Monitor = "")
$ErrorActionPreference = "Stop"
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Error "管理者として実行してください"; exit 1
}
$src = Join-Path $PSScriptRoot "net_agent.exe"
if (-not (Test-Path $src)) { Write-Error "net_agent.exe が同じフォルダにありません"; exit 1 }
$dir = Join-Path $env:ProgramData "net_agent"
New-Item -ItemType Directory -Force $dir | Out-Null
Copy-Item $src (Join-Path $dir "net_agent.exe") -Force
$exe = Join-Path $dir "net_agent.exe"
if ($Monitor) { & $exe --install --monitor $Monitor } else { & $exe --install }
schtasks /Query /TN net_agent /FO LIST | Select-String "状態|Status|タスク名|TaskName"
