<#
.SYNOPSIS
    NAU-AutoLogin 南京审计大学校园网自动登录与双网卡保活一键部署与管理脚本 (免管理员权限)
.DESCRIPTION
    部署至 %USERPROFILE%\.nau-autologin\ 并在当前用户注册表添加开机静默自启动。

    进程识别采用双重精确判定，绝不误伤同机其他 python/pythonw 服务：
      1) Get-CimInstance Win32_Process 中 Name 匹配 ^python 且 CommandLine 含部署脚本的绝对路径；
      2) daemon.pid 记录、PID 存活、且进程名匹配 ^python。
    两者都取不到即视为未运行，不做任何猜测式兜底。
.PARAMETER Status
    查看守护进程运行状态与最新日志。
.PARAMETER Start
    执行完整部署并启动后台守护进程（幂等，等价于不带参数运行）。
.PARAMETER Stop
    停止后台守护进程并清理 daemon.pid。
.PARAMETER Restart
    停止后重新部署并启动。
.PARAMETER Uninstall
    卸载开机自启并终止守护进程（保留配置文件与日志）。
.PARAMETER Diagnose
    运行多维状态与 AP 优选自检工具。
#>

[CmdletBinding()]
param(
    [switch]$Status,
    [switch]$Start,
    [switch]$Stop,
    [switch]$Restart,
    [switch]$Uninstall,
    [switch]$Diagnose
)

$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$AppName = "NAU-AutoLogin"
$DeployDir = Join-Path $env:USERPROFILE ".nau-autologin"
$TargetScript = Join-Path $DeployDir "nau_autologin.pyw"
$TargetConfig = Join-Path $DeployDir "config.ini"
$TargetEnv = Join-Path $DeployDir ".env"
$TargetDiagnose = Join-Path $DeployDir "diagnose.py"
$TargetSessionManager = Join-Path $DeployDir "session_manager.py"
$TargetSessions = Join-Path $DeployDir "sessions.py"
$LogFile = Join-Path $DeployDir "autologin.log"
$PidFile = Join-Path $DeployDir "daemon.pid"
$RunKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"

# 源目录：正常以 -File 方式运行时即脚本所在目录；
# $PSScriptRoot 为空（dot-source / 管道执行）时回退到命令行路径派生，避免部署清单取空路径。
$SourceDir = if ($PSScriptRoot) {
    $PSScriptRoot
} elseif ($MyInvocation.MyCommand.Path) {
    Split-Path -Parent $MyInvocation.MyCommand.Path
} else {
    (Get-Location).Path
}

# ---------------------------------------------------------------
# 工具函数
# ---------------------------------------------------------------

function Get-NormalizedPath {
    param([Parameter(Mandatory = $true)][string]$Path)
    # 统一为绝对路径并去掉结尾分隔符，便于做命令行子串匹配
    try {
        return ([System.IO.Path]::GetFullPath($Path)).TrimEnd('\', '/')
    } catch {
        return $Path.TrimEnd('\', '/')
    }
}

function Test-ProcessAlive {
    param([Parameter(Mandatory = $true)][int]$ProcessId)
    $proc = Get-Process -Id $ProcessId -ErrorAction SilentlyContinue
    return [bool]$proc
}

function Get-PythonwPath {
    # 1. 尝试从当前正在运行的 python 中推导
    $pyCmd = Get-Command "python" -ErrorAction SilentlyContinue
    if ($pyCmd) {
        $pyDir = Split-Path (Split-Path $pyCmd.Source -Parent) -Parent
        $candidates = @(
            (Join-Path (Split-Path $pyCmd.Source -Parent) "pythonw.exe"),
            (Join-Path $pyDir "pythonw.exe")
        )
        foreach ($c in $candidates) {
            if (Test-Path $c) { return $c }
        }
    }

    # 2. 常见安装路径扫描
    $searchPaths = @(
        (Join-Path $env:USERPROFILE ".dsh\dsh-runtimes\dsh-primary-runtime\dependencies\python\pythonw.exe"),
        "D:\Anconda\pythonw.exe",
        "C:\ProgramData\anaconda3\pythonw.exe",
        "C:\ProgramData\miniconda3\pythonw.exe",
        (Join-Path $env:LOCALAPPDATA "Programs\Python\Python312\pythonw.exe"),
        (Join-Path $env:LOCALAPPDATA "Programs\Python\Python311\pythonw.exe"),
        (Join-Path $env:LOCALAPPDATA "Programs\Python\Python310\pythonw.exe"),
        (Join-Path $env:LOCALAPPDATA "Programs\Python\Python39\pythonw.exe"),
        "C:\Python312\pythonw.exe",
        "C:\Python311\pythonw.exe"
    )
    foreach ($p in $searchPaths) {
        if (Test-Path $p) { return $p }
    }

    # 3. PATH 查找
    $pwCmd = Get-Command "pythonw" -ErrorAction SilentlyContinue
    if ($pwCmd) { return $pwCmd.Source }

    throw "未找到 pythonw.exe！请确认系统中已安装 Python 3.8+ 且包含 pythonw.exe。"
}

function Get-PythonCliPath {
    $pw = Get-PythonwPath
    $py = $pw -replace "pythonw\.exe$", "python.exe"
    if (Test-Path $py) { return $py }
    $pyCmd = Get-Command "python" -ErrorAction SilentlyContinue
    if ($pyCmd -and $pyCmd.Source -notmatch "WindowsApps") { return $pyCmd.Source }
    return "python"
}

function Get-DaemonPidFromFile {
    # 读取 daemon.pid；文件不存在或内容非法时返回 0
    if (-not (Test-Path -LiteralPath $PidFile)) { return 0 }
    $raw = Get-Content -LiteralPath $PidFile -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $raw) { return 0 }
    $text = $raw.Trim()
    if ($text -match '^\d+$') { return [int]$text }
    return 0
}

function Test-DaemonPidFileMatch {
    <#
      daemon.pid 四重校验：文件存在 + PID 存活 + 进程名匹配 ^python + 命令行确属本守护。

      为什么要校验命令行：仅凭「PID 存活 + 进程名是 python」不够。daemon.pid 在进程被
      强杀/崩溃时不会自动清理，Windows 又存在 PID 复用，文件里的旧 PID 可能已指向机器上
      另一些无关的 python 服务。本机实测同时跑着 gw_supervisor.py / gateway.py /
      agentrouter-balance-api 等 python 进程，只按进程名判定会把它们一起 Stop-Process 掉。

      取不到 CommandLine 时一律返回 $null（宁可不杀，也不能误杀）。
    #>
    $savedPid = Get-DaemonPidFromFile
    if ($savedPid -le 0) { return $null }
    $proc = Get-Process -Id $savedPid -ErrorAction SilentlyContinue
    if (-not $proc) { return $null }
    if ($proc.ProcessName -notmatch "^python") { return $null }

    $cmdLine = $null
    try {
        $cim = Get-CimInstance Win32_Process -Filter "ProcessId=$savedPid" -ErrorAction Stop
        if ($cim) { $cmdLine = $cim.CommandLine }
    } catch {
        $cmdLine = $null
    }
    if (-not $cmdLine) { return $null }

    $scriptPattern = [regex]::Escape((Get-NormalizedPath $TargetScript))
    if ($cmdLine -notmatch $scriptPattern) {
        # PID 已指向别的 python 进程（复用或残留），拒绝认领
        return $null
    }

    return @([PSCustomObject]@{
        ProcessId   = $proc.Id
        ProcessName = $proc.ProcessName
        CommandLine = $cmdLine
    })
}

function Get-RunningProcess {
    <#
      精确识别本守护进程，同时满足「不影响无关进程」的要求：
        1) 命令行精确匹配：Win32_Process 中 Name 匹配 ^python 且 CommandLine 含部署脚本绝对路径；
        2) daemon.pid：文件存在 + PID 存活 + 进程名匹配 ^python + 命令行确属本守护。
      两者都没有就返回空数组，绝不按进程名模糊兜底。
    #>
    $matched = @()

    # 1) 命令行精确匹配（正则转义后的绝对路径，避免路径里的 . \ 等被当作元字符）
    try {
        $scriptPattern = [regex]::Escape((Get-NormalizedPath $TargetScript))
        $matched = @(Get-CimInstance Win32_Process -ErrorAction Stop | Where-Object {
                $_.Name -match "^python" -and $_.CommandLine -match $scriptPattern
            })
    } catch {
        # CIM 查询失败（权限/服务异常）不应中断管理操作，退回到 daemon.pid 判定
        $matched = @()
    }

    if ($matched.Count -gt 0) { return $matched }

    # 2) daemon.pid 记录
    $fromPidFile = Test-DaemonPidFileMatch
    if ($fromPidFile) { return $fromPidFile }

    return @()
}

function Remove-DaemonPidFile {
    if (Test-Path -LiteralPath $PidFile) {
        Remove-Item -LiteralPath $PidFile -Force -ErrorAction SilentlyContinue
        Write-Host "已清理 daemon.pid: $PidFile" -ForegroundColor DarkGray
    }
}

function Stop-DaemonProcess {
    # 停止所有被精确识别出的守护进程，并清理 pid 文件；返回实际终止数量
    $procs = @(Get-RunningProcess)
    $stopped = 0
    foreach ($p in $procs) {
        try {
            Stop-Process -Id $p.ProcessId -Force -ErrorAction Stop
            Write-Host "已终止守护进程 PID: $($p.ProcessId)" -ForegroundColor Green
            $stopped++
        } catch {
            Write-Host "终止进程 $($p.ProcessId) 失败: $($_.Exception.Message)" -ForegroundColor Red
        }
    }
    if ($stopped -eq 0) {
        Write-Host "当前无正在运行的守护进程。" -ForegroundColor Gray
    }
    Remove-DaemonPidFile
    return $stopped
}

function Start-DaemonProcess {
    param([Parameter(Mandatory = $true)][string]$PythonwPath)
    # 启动后台守护进程并写入 daemon.pid，写入后立即回读校验
    if (-not (Test-Path -LiteralPath $TargetScript)) {
        throw "目标脚本不存在: $TargetScript，请先执行完整部署。"
    }
    $startArgs = '"' + $TargetScript + '"'
    $proc = Start-Process -FilePath $PythonwPath -ArgumentList $startArgs -PassThru -WindowStyle Hidden
    if (-not $proc -or -not $proc.Id) {
        Write-Host "警告: Start-Process 未返回有效 PID，守护进程可能未启动。" -ForegroundColor Red
        return 0
    }
    $proc.Id | Set-Content -LiteralPath $PidFile -Encoding ASCII
    $pidBack = Get-DaemonPidFromFile
    if ($pidBack -ne $proc.Id) {
        Write-Host "警告: daemon.pid 回读校验失败 (期望 $($proc.Id)，实际 $pidBack)。" -ForegroundColor Red
    } else {
        Write-Host "已写入 daemon.pid: $($proc.Id)" -ForegroundColor DarkGray
    }
    Start-Sleep -Seconds 2
    if (-not (Test-ProcessAlive -ProcessId $proc.Id)) {
        Write-Host "警告: PID $($proc.Id) 启动后已退出，请查看日志: $LogFile" -ForegroundColor Red
    }
    return $proc.Id
}

function Get-DeployFileList {
    # 部署文件清单（需求 5：补齐核心模块与依赖声明；运行期所有被 import 的顶层模块必须落位）
    param([Parameter(Mandatory = $true)][string]$FromDir)
    return @(
        @{ Name = "nau_autologin.pyw";   Source = (Join-Path $FromDir "nau_autologin.pyw");   Target = $TargetScript }
        @{ Name = "nau_core.py";         Source = (Join-Path $FromDir "nau_core.py");         Target = (Join-Path $DeployDir "nau_core.py") }
        @{ Name = "nau_auth.py";         Source = (Join-Path $FromDir "nau_auth.py");         Target = (Join-Path $DeployDir "nau_auth.py") }
        @{ Name = "nau_portal_login.py"; Source = (Join-Path $FromDir "nau_portal_login.py"); Target = (Join-Path $DeployDir "nau_portal_login.py") }
        @{ Name = "diagnose.py";         Source = (Join-Path $FromDir "diagnose.py");         Target = $TargetDiagnose }
        @{ Name = "session_manager.py";  Source = (Join-Path $FromDir "session_manager.py");  Target = $TargetSessionManager }
        @{ Name = "sessions.py";         Source = (Join-Path $FromDir "sessions.py");         Target = $TargetSessions }
        @{ Name = "requirements.txt";    Source = (Join-Path $FromDir "requirements.txt");    Target = (Join-Path $DeployDir "requirements.txt") }
    )
}

# ----------------- 操作分支 -----------------

if ($Diagnose) {
    $pyCli = Get-PythonCliPath
    $diagScript = if (Test-Path $TargetDiagnose) { $TargetDiagnose } else { Join-Path $SourceDir "diagnose.py" }
    & $pyCli $diagScript
    exit 0
}

if ($Status) {
    Write-Host "===== [$AppName 运行状态] =====" -ForegroundColor Cyan
    $procs = @(Get-RunningProcess)
    if ($procs.Count -gt 0) {
        foreach ($p in $procs) {
            Write-Host "守护进程正在运行 (PID: $($p.ProcessId))" -ForegroundColor Green
            Write-Host "命令行: $($p.CommandLine)" -ForegroundColor DarkGray
        }
    } else {
        Write-Host "守护进程未运行" -ForegroundColor Yellow
    }

    $pidFromFile = Get-DaemonPidFromFile
    if ($pidFromFile -gt 0) {
        if (Test-ProcessAlive -ProcessId $pidFromFile) {
            Write-Host "daemon.pid: $pidFromFile (进程存活)" -ForegroundColor DarkGray
        } else {
            Write-Host "daemon.pid: $pidFromFile (进程已不存在，属残留文件)" -ForegroundColor Yellow
        }
    } else {
        Write-Host "daemon.pid: 不存在" -ForegroundColor DarkGray
    }

    $runVal = (Get-ItemProperty -Path $RunKey -Name $AppName -ErrorAction SilentlyContinue).$AppName
    if ($runVal) {
        Write-Host "开机自启已启用: $runVal" -ForegroundColor Green
    } else {
        Write-Host "开机自启: 未配置" -ForegroundColor DarkGray
    }

    if (Test-Path $LogFile) {
        Write-Host "" 
        Write-Host "最新 20 行日志 ($LogFile):" -ForegroundColor Cyan
        Get-Content $LogFile -Tail 20 -Encoding UTF8
    } else {
        Write-Host "日志文件尚未生成 ($LogFile)" -ForegroundColor DarkGray
    }
    exit 0
}

if ($Stop) {
    Write-Host "正在停止 $AppName 守护进程..." -ForegroundColor Yellow
    [void](Stop-DaemonProcess)
    exit 0
}

if ($Uninstall) {
    Write-Host "正在卸载 $AppName 自启动配置..." -ForegroundColor Yellow
    # 1. 停止进程并清理 daemon.pid
    [void](Stop-DaemonProcess)
    # 2. 移除注册表
    Remove-ItemProperty -Path $RunKey -Name $AppName -ErrorAction SilentlyContinue
    Write-Host "已从注册表 Run 项中移除 $AppName" -ForegroundColor Green
    Write-Host "卸载完成！配置文件与日志保留于: $DeployDir" -ForegroundColor Cyan
    exit 0
}

# ----------------- 部署 / 安装 / 启动 / 重启逻辑 -----------------

$pythonw = Get-PythonwPath
Write-Host "检测到 pythonw 路径: $pythonw" -ForegroundColor Green

# 停止旧进程（仅精确匹配本守护进程）
$oldProcs = @(Get-RunningProcess)
if ($oldProcs.Count -gt 0) {
    Write-Host "发现已有守护进程运行，正在安全停止..." -ForegroundColor Yellow
    [void](Stop-DaemonProcess)
}

# 同时也停掉旧版 win-portal-keepalive 进程（按脚本名精确匹配，不涉及其他 python 服务）
$legacyProcs = try {
    Get-CimInstance Win32_Process -ErrorAction Stop | Where-Object {
        $_.Name -match "^python" -and $_.CommandLine -match "portal_keepalive_win\.pyw"
    }
} catch { @() }
if ($legacyProcs) {
    Write-Host "正在清理旧版 win-portal-keepalive 进程..." -ForegroundColor Yellow
    foreach ($p in $legacyProcs) {
        Stop-Process -Id $p.ProcessId -Force
    }
    Remove-ItemProperty -Path $RunKey -Name "CampusPortalKeepalive" -ErrorAction SilentlyContinue
}

# 创建目标目录
if (-not (Test-Path $DeployDir)) {
    New-Item -ItemType Directory -Path $DeployDir -Force | Out-Null
}

# 同步文件（缺失源文件时告警，不静默跳过）
Write-Host "正在同步文件至 $DeployDir ..." -ForegroundColor Cyan
$missingSources = @()
foreach ($item in (Get-DeployFileList -FromDir $SourceDir)) {
    if (-not (Test-Path -LiteralPath $item.Source)) {
        Write-Host "警告: 源文件不存在，已跳过: $($item.Source)" -ForegroundColor Red
        $missingSources += $item.Name
        continue
    }
    Copy-Item -LiteralPath $item.Source -Destination $item.Target -Force
    Write-Host "  已同步 $($item.Name)" -ForegroundColor DarkGray
}
if ($missingSources.Count -gt 0) {
    Write-Host "警告: 以下模块缺失，守护进程将无法正常启动: $($missingSources -join ', ')" -ForegroundColor Red
}

# 安装 CAS 认证依赖（需求 5：Windows 上缺失会导致"判活正常但永不登录"）
#   nau_core / 守护 / diagnose / sessions 全部是标准库；只有 nau_auth 需要
#   requests / pycryptodome / Pillow / ddddocr。
# 策略与 Linux 的 install.sh 对齐：缺失才装，装失败只告警不中断
#   —— 保活主流程不依赖这些库，装不上仍能靠手动浏览器认证兜底。
# 注意 $pyCli 只在 -Diagnose 分支定义过，这里必须重新解析。
if (-not $pyCli) { $pyCli = Get-PythonCliPath }

# 逐个探测并用退出码判定，避免多行脚本经 python -c 传参时的引号/换行问题
$missingDeps = @()
foreach ($mod in @("requests", "Crypto", "PIL", "ddddocr")) {
    & $pyCli -c "import $mod" 2>$null | Out-Null
    if ($LASTEXITCODE -ne 0) { $missingDeps += $mod }
}

if ($missingDeps.Count -eq 0) {
    Write-Host "CAS 认证依赖已就绪 (requests/pycryptodome/Pillow/ddddocr)" -ForegroundColor Green
} else {
    Write-Host "检测到缺少 CAS 认证依赖: $($missingDeps -join ', ')" -ForegroundColor Yellow
    $reqFile = Join-Path $DeployDir "requirements.txt"
    if (Test-Path -LiteralPath $reqFile) {
        Write-Host "正在安装依赖 (pip install -r requirements.txt)，可能需要几分钟..." -ForegroundColor Cyan
        & $pyCli -m pip install --disable-pip-version-check -r $reqFile
        if ($LASTEXITCODE -ne 0) {
            Write-Host "警告: 依赖安装失败 (exit $LASTEXITCODE)。保活功能不受影响，但 CAS 自动登录暂不可用。" -ForegroundColor Red
            Write-Host "      可稍后手动执行: $pyCli -m pip install -r $reqFile" -ForegroundColor Yellow
        } else {
            Write-Host "CAS 认证依赖安装完成" -ForegroundColor Green
        }
    } else {
        Write-Host "警告: 未找到 requirements.txt，跳过依赖安装。CAS 自动登录将不可用。" -ForegroundColor Red
    }
}
# 同步 config.ini（源文件缺失时保留已部署配置，首次部署则从模板生成）
$srcConfig = Join-Path $SourceDir "config.ini"
if (Test-Path -LiteralPath $srcConfig) {
    Copy-Item $srcConfig $TargetConfig -Force
} elseif (Test-Path -LiteralPath $TargetConfig) {
    Write-Host "提示: 源目录无 config.ini，保留已部署配置: $TargetConfig" -ForegroundColor DarkGray
} else {
    Write-Host "警告: 源目录无 config.ini 且目标不存在，将从单次运行时的默认值启动。" -ForegroundColor Yellow
}

# 同步 .env 敏感认证文件
$srcEnv = Join-Path $SourceDir ".env"
if (Test-Path -LiteralPath $srcEnv) {
    Copy-Item $srcEnv $TargetEnv -Force
    Write-Host "已将 .env 认证环境变量同步至 $DeployDir" -ForegroundColor Green
} elseif (Test-Path -LiteralPath $TargetEnv) {
    Write-Host "提示: 源目录无 .env，沿用已部署凭据: $TargetEnv" -ForegroundColor DarkGray
} else {
    Write-Host "警告: 未找到 .env 文件！请从 .env.example 复制并配置密码。" -ForegroundColor Red
}

# 配置注册表自启
$runCmd = '"' + $pythonw + '" "' + $TargetScript + '"'
Set-ItemProperty -Path $RunKey -Name $AppName -Value $runCmd
Write-Host "已配置开机静默自启动: $AppName" -ForegroundColor Green

# 启动后台守护进程 (无控制台窗口)
Write-Host "正在启动后台守护进程..." -ForegroundColor Cyan
[void](Start-DaemonProcess -PythonwPath $pythonw)

# 复核状态
$running = @(Get-RunningProcess)
if ($running.Count -gt 0) {
    Write-Host ""
    Write-Host "部署成功！$AppName 已在后台静默运行 (PID: $($running[0].ProcessId))" -ForegroundColor Green
    Write-Host "日志文件: $LogFile" -ForegroundColor Cyan
    Write-Host ""
    Write-Host "可用管理指令:"
    Write-Host "  查看状态与日志: powershell -File install.ps1 -Status"
    Write-Host "  运行全网诊断:   powershell -File install.ps1 -Diagnose"
    Write-Host "  停止守护进程:   powershell -File install.ps1 -Stop"
    Write-Host "  重启守护进程:   powershell -File install.ps1 -Restart"
    Write-Host "  卸载自启项:     powershell -File install.ps1 -Uninstall"
} else {
    Write-Host "启动后进程未检测到，请查看日志: $LogFile" -ForegroundColor Yellow
}
