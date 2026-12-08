#requires -Version 5.1
[CmdletBinding()]
param(
    [string]$SourceDir = '',
    [string]$TargetDir = 'C:\SpiderVPN',
    [switch]$Elevate,
    [switch]$NoDesktop,
    [switch]$NoStartMenu,
    # 安装程序已经问过用户「是否自动关闭并继续」，这里不再重复弹窗。
    [switch]$AutoClose,
    # 由安装程序（NSIS）调用时一律带上：它已经自己问过了，脚本**不要弹任何窗口**——
    # nsExec 起的子进程弹的窗口在真机上不显示，表现成「安装卡死」。
    [switch]$NoDialog
)
$ErrorActionPreference = 'Stop'

function Bad([string]$message) { Write-Host "  $message" -ForegroundColor Red; exit 1 }
function Quote-Literal([string]$value) { "'" + $value.Replace("'", "''") + "'" }

if (-not $SourceDir) { $SourceDir = Split-Path -Parent $PSScriptRoot }
$SourceDir = (Resolve-Path -LiteralPath $SourceDir).Path
$payload = @('spidervpn.exe', 'spidervpn-ui.exe', 'WebView2Loader.dll', 'sing-box.exe', 'sing-box.LICENSE.txt')
$uninstallName = 'Uninstall.exe'
$allRequired = $payload + @($uninstallName)
foreach ($name in $allRequired) {
    if (-not (Test-Path -LiteralPath (Join-Path $SourceDir $name) -PathType Leaf)) {
        Bad "安装包缺少 $name。请重新下载并完整解压。"
    }
}
if ($TargetDir -notmatch '^[A-Za-z]:\\.' ) { Bad "安装目录必须是绝对路径，例如 C:\SpiderVPN。" }

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$isAdmin = [Security.Principal.WindowsPrincipal]::new($identity).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    if (-not $Elevate) { Bad '安装需要管理员权限。请双击「一键安装」并批准 Windows 提示。' }
    $command = "& $(Quote-Literal $PSCommandPath) -SourceDir $(Quote-Literal $SourceDir) -TargetDir $(Quote-Literal $TargetDir)"
    if ($NoDesktop) { $command += ' -NoDesktop' }
    if ($NoStartMenu) { $command += ' -NoStartMenu' }
    if ($AutoClose) { $command += ' -AutoClose' }
    if ($NoDialog) { $command += ' -NoDialog' }
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($command))
    try {
        $powershell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $setup = Start-Process -FilePath $powershell -Verb RunAs -PassThru `
            -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', $encoded)
        $null = $setup.Handle
        $setup.WaitForExit()
        exit $setup.ExitCode
    } catch {
        Bad "未能以管理员权限安装。$($_.Exception.Message)"
    }
}

# 覆盖升级前的运行检测。**不能直接失败**：旧版客户端还在跑时，覆盖会失败在
# 文件占用上，用户只看到一句「安装未完成」。这里给三条路：
# 自动关闭并继续 / 我已手动退出再检测 / 取消安装。
$clientNames = @('spidervpn', 'spidervpn-ui')
$engineName = 'sing-box'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing

function Get-RunningClient {
    @(Get-Process -Name $clientNames -ErrorAction SilentlyContinue)
}
function Get-RunningEngine {
    @(Get-Process -Name $engineName -ErrorAction SilentlyContinue)
}

# 强制结束客户端与引擎，并等到进程真的消失（最多约 6 秒）。
# 应用没有「退出」IPC 命令、关闭按钮默认收进托盘，所以自动路径只能强杀；
# 系统代理与隧道由还原凭据兜底，下次启动会自动还原。
function Stop-Client {
    Get-Process -Name $clientNames -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    Get-Process -Name $engineName -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    for ($i = 0; $i -lt 30; $i++) {
        if ((Get-RunningClient).Count -eq 0 -and (Get-RunningEngine).Count -eq 0) { return $true }
        Start-Sleep -Milliseconds 200
    }
    return $false
}

function Ask-ClosingChoice([string]$names) {
    $form = New-Object System.Windows.Forms.Form
    $form.Text = 'Spider VPN 安装'
    $form.StartPosition = 'CenterScreen'
    $form.FormBorderStyle = 'FixedDialog'
    $form.MaximizeBox = $false
    $form.MinimizeBox = $false
    $form.ClientSize = New-Object System.Drawing.Size(470, 232)
    # 安装器窗口是前台进程，这个对话框由 nsExec 起的子进程弹出，默认会被压在后面，
    # 看起来就像「安装卡住」。置顶 + 显示后主动抢前台。
    $form.TopMost = $true
    $form.ShowInTaskbar = $true
    $form.Add_Shown({
        $form.Activate()
        $form.BringToFront()
        $form.Focus()
    })
    $label = New-Object System.Windows.Forms.Label
    $label.Text = "检测到 Spider VPN 正在运行（$names）。`r`n`r`n" +
                  "覆盖升级前需要先关闭客户端。`r`n`r`n" +
                  "「自动关闭并继续」会结束 Spider VPN 与连接引擎：当前连接会断开，" +
                  "系统代理会在下次启动 Spider VPN 时自动还原。"
    $label.Location = New-Object System.Drawing.Point(16, 14)
    $label.Size = New-Object System.Drawing.Size(438, 124)
    $form.Controls.Add($label)
    $auto = New-Object System.Windows.Forms.Button
    $auto.Text = '自动关闭并继续'
    $auto.Location = New-Object System.Drawing.Point(16, 152)
    $auto.Size = New-Object System.Drawing.Size(150, 34)
    $auto.DialogResult = [System.Windows.Forms.DialogResult]::Yes
    $form.Controls.Add($auto)
    $form.AcceptButton = $auto
    $retry = New-Object System.Windows.Forms.Button
    $retry.Text = '我已手动退出'
    $retry.Location = New-Object System.Drawing.Point(176, 152)
    $retry.Size = New-Object System.Drawing.Size(140, 34)
    $retry.DialogResult = [System.Windows.Forms.DialogResult]::Retry
    $form.Controls.Add($retry)
    $cancel = New-Object System.Windows.Forms.Button
    $cancel.Text = '取消安装'
    $cancel.Location = New-Object System.Drawing.Point(326, 152)
    $cancel.Size = New-Object System.Drawing.Size(128, 34)
    $cancel.DialogResult = [System.Windows.Forms.DialogResult]::Cancel
    $form.Controls.Add($cancel)
    $form.CancelButton = $cancel
    return $form.ShowDialog()
}

while ($true) {
    $runningClient = Get-RunningClient
    if ($runningClient.Count -eq 0) {
        # 客户端已退出，只剩引擎残留（客户端崩溃/被强杀时会出现）：它锁着
        # sing-box.exe，不结束掉覆盖写不进去。此时结束它是安全的——隧道已经没人管。
        $runningEngine = Get-RunningEngine
        if ($runningEngine.Count -eq 0) { break }
        Write-Host '  客户端已退出，结束残留的连接引擎 sing-box…' -ForegroundColor Yellow
        if (Stop-Client) { break }
        Bad '连接引擎 sing-box 仍在运行，无法覆盖安装。请在任务管理器结束它后重试。'
    }
    $names = (($runningClient | ForEach-Object { $_.ProcessName }) | Sort-Object -Unique) -join '、'
    if ($NoDialog) {
        # 安装程序（NSIS）已经自己问过用户了：同意就关，不同意就明确失败，
        # 绝不弹窗口 —— nsExec 起的子进程弹的窗口在真机上不显示。
        if (-not $AutoClose) {
            Bad 'Spider VPN 正在运行。请先退出客户端后重新运行安装程序，或在安装程序的提醒里选择「自动关闭并继续」。'
        }
        Write-Host '  正在关闭 Spider VPN…' -ForegroundColor Yellow
        if (-not (Stop-Client)) {
            Bad '无法结束 Spider VPN 进程。请在任务管理器手动结束后重新运行安装程序。'
        }
        continue
    }
    if ($AutoClose) {
        # 脚本化调用（不经安装程序）已经带了同意：直接关，不再弹第二个窗。
        Write-Host '  正在关闭 Spider VPN…' -ForegroundColor Yellow
        if (-not (Stop-Client)) {
            Bad '无法结束 Spider VPN 进程。请在任务管理器手动结束后重新运行安装程序。'
        }
        continue
    }
    Write-Host '  检测到 Spider VPN 正在运行：请在弹出的对话框里选择处理方式。' -ForegroundColor Yellow
    try {
        $choice = Ask-ClosingChoice $names
    } catch {
        Bad "无法显示确认对话框（$($_.Exception.Message)）。请先退出 Spider VPN，再重新运行安装程序。"
    }
    if ($choice -eq [System.Windows.Forms.DialogResult]::Yes) {
        Write-Host '  正在关闭 Spider VPN…' -ForegroundColor Yellow
        if (-not (Stop-Client)) {
            Bad '无法结束 Spider VPN 进程。请在任务管理器手动结束后重新运行安装程序。'
        }
        continue
    }
    if ($choice -eq [System.Windows.Forms.DialogResult]::Retry) {
        Start-Sleep -Milliseconds 500
        continue
    }
    Bad '已取消安装。请先退出 Spider VPN，再重新运行安装程序。'
}

$expectedFile = Join-Path $PSScriptRoot 'expected.sha256'
$expected = @{}
if (-not (Test-Path -LiteralPath $expectedFile -PathType Leaf)) { Bad '安装包缺少文件校验清单。' }
foreach ($line in (Get-Content -LiteralPath $expectedFile -Encoding ASCII)) {
    $hash, $name = $line -split '\s+', 2
    if ($hash -notmatch '^[0-9a-f]{64}$' -or $name -notin $allRequired -or $expected.ContainsKey($name)) {
        Bad '安装包文件校验清单无效。'
    }
    $expected[$name] = $hash
}
foreach ($name in $payload) {
    if (-not $expected.ContainsKey($name) -or (Get-FileHash -LiteralPath (Join-Path $SourceDir $name)).Hash -ne $expected[$name]) {
        Bad "安装包内的 $name 校验失败。请重新下载完整安装包。"
    }
}
if ($expected.ContainsKey($uninstallName)) {
    if ((Get-FileHash -LiteralPath (Join-Path $SourceDir $uninstallName)).Hash -ne $expected[$uninstallName]) {
        Bad "安装包内的 $uninstallName 校验失败。请重新下载完整安装包。"
    }
}

function Test-WebView2Runtime {
    $key = 'SOFTWARE\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}'
    $registry = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
        [Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry32)
    try {
        $runtime = $registry.OpenSubKey($key)
        if (-not $runtime) { return $false }
        try {
            $version = [version]'0.0.0.0'
            return [version]::TryParse([string]$runtime.GetValue('pv'), [ref]$version) -and $version -gt [version]'0.0.0.0'
        } finally {
            $runtime.Dispose()
        }
    } finally {
        $registry.Dispose()
    }
}

function Install-WebView2Runtime([string]$directory) {
    if (Test-WebView2Runtime) { return }
    Write-Host '  正在安装 Microsoft WebView2 运行时…'
    $download = Join-Path $directory ('webview2-setup-' + [Guid]::NewGuid().ToString('N') + '.exe')
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        Invoke-WebRequest -UseBasicParsing -Uri 'https://go.microsoft.com/fwlink/p/?LinkId=2124703' `
            -OutFile $download -TimeoutSec 120
        $signature = Get-AuthenticodeSignature -LiteralPath $download
        if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch '(?:^|,\s*)CN=Microsoft Corporation(?:,|$)') {
            throw '无法验证 Microsoft 安装程序签名。'
        }
        $setup = Start-Process -FilePath $download -ArgumentList @('/silent', '/install') -WindowStyle Hidden -Wait -PassThru
        if (-not (Test-WebView2Runtime)) { throw "WebView2 安装程序退出码 $($setup.ExitCode)。" }
    } finally {
        if (Test-Path -LiteralPath $download) { Remove-Item -LiteralPath $download -Force }
    }
}

Write-Host "  正在安装 Spider VPN 到 $TargetDir…"
$srcExe = Join-Path $SourceDir 'spidervpn.exe'
# Rust 创建受保护的安装目录，再校验复制后的程序文件。
& $srcExe --install-seal $TargetDir
if ($LASTEXITCODE -ne 0) { Bad '无法准备 Spider VPN 安装目录。' }
$bin = Join-Path $TargetDir 'bin'
try {
    Install-WebView2Runtime $bin
} catch {
    Bad "WebView2 安装未完成。请确认能访问 Microsoft 下载服务后重试。$($_.Exception.Message)"
}
foreach ($name in $payload) {
    $destination = Join-Path $bin $name
    Copy-Item -LiteralPath (Join-Path $SourceDir $name) -Destination $destination -Force
    if ((Get-FileHash -LiteralPath $destination).Hash -ne $expected[$name]) { Bad "安装后的 $name 校验失败。" }
}

$dstExe = Join-Path $bin 'spidervpn.exe'
$launcher = Join-Path $bin 'spidervpn-ui.exe'
$uninstallDst = Join-Path $TargetDir $uninstallName
Copy-Item -LiteralPath (Join-Path $SourceDir $uninstallName) -Destination $uninstallDst -Force
if ($expected.ContainsKey($uninstallName) -and ((Get-FileHash -LiteralPath $uninstallDst).Hash -ne $expected[$uninstallName])) {
    Bad "安装后的 $uninstallName 校验失败。"
}
$uninstaller = Join-Path $TargetDir 'uninstall.ps1'
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'uninstall.ps1') -Destination $uninstaller -Force
$guide = Join-Path $SourceDir '用户速查.md'
if (Test-Path -LiteralPath $guide -PathType Leaf) { Copy-Item -LiteralPath $guide -Destination $TargetDir -Force }
$startBody = '@echo off', 'start "" "%~dp0bin\spidervpn-ui.exe"' -join "`r`n"
$adminBody = "@echo off`r`npowershell -NoProfile -Command `"Start-Process -FilePath $(Quote-Literal $launcher) -Verb RunAs`"`r`n"
$uninstallBody = "@echo off`r`npowershell -NoProfile -ExecutionPolicy Bypass -File `"%~dp0uninstall.ps1`"`r`npause`r`n"
[IO.File]::WriteAllText((Join-Path $TargetDir '启动SpiderVPN.cmd'), $startBody)
[IO.File]::WriteAllText((Join-Path $TargetDir '以管理员身份启动SpiderVPN.cmd'), $adminBody)
$uninstallCmd = Join-Path $TargetDir '卸载SpiderVPN.cmd'
[IO.File]::WriteAllText($uninstallCmd, $uninstallBody)

$shortcutName = 'Spider VPN.lnk'
$legacyShortcutNames = @('SpiderVPN (Rust).lnk', 'SpiderVPN.lnk', '交易通道.lnk')
foreach ($oldName in $legacyShortcutNames) {
    $oldRootLnk = Join-Path $TargetDir $oldName
    if (Test-Path -LiteralPath $oldRootLnk -PathType Leaf) { Remove-Item -LiteralPath $oldRootLnk -Force -ErrorAction SilentlyContinue }
}
$shortcutTemplate = Join-Path $TargetDir $shortcutName
$shortcutShell = New-Object -ComObject WScript.Shell
if (-not ($NoDesktop -and $NoStartMenu)) {
    $shortcut = $shortcutShell.CreateShortcut($shortcutTemplate)
    $shortcut.TargetPath = $launcher
    $shortcut.Arguments = ''
    $shortcut.WorkingDirectory = $bin
    $shortcut.IconLocation = "$dstExe,0"
    $shortcut.Description = 'Spider VPN'
    $shortcut.Save()
}
& $dstExe --install-seal $TargetDir
if ($LASTEXITCODE -ne 0) { Bad '安装后的 Spider VPN 文件权限校验失败。' }

function Test-InstalledShortcut([string]$path) {
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { return $false }
    $old = $shortcutShell.CreateShortcut($path)
    $wscript = Join-Path $env:SystemRoot 'System32\wscript.exe'
    $hiddenLauncher = Join-Path $TargetDir 'start-hidden.vbs'
    $legacy = $old.TargetPath -eq $wscript -and $old.Arguments -eq ('"' + $hiddenLauncher + '"')
    $direct = $old.TargetPath -in @($dstExe, $launcher, $uninstallDst)
    return $legacy -or $direct
}

function Publish-Shortcut([string]$directory, [string]$userDirectory) {
    $null = [IO.Directory]::CreateDirectory($directory)
    $path = Join-Path $directory $shortcutName
    if ((Test-Path -LiteralPath $path) -and -not (Test-InstalledShortcut $path)) {
        throw "同名快捷方式指向其他位置，请先移开 $path"
    }
    Copy-Item -LiteralPath $shortcutTemplate -Destination $path -Force

    foreach ($legacyName in $legacyShortcutNames) {
        foreach ($dir in @($directory, $userDirectory)) {
            if (-not $dir) { continue }
            $oldPath = Join-Path $dir $legacyName
            if (Test-InstalledShortcut $oldPath) { Remove-Item -LiteralPath $oldPath -Force -ErrorAction SilentlyContinue }
        }
    }
    if (-not $userDirectory -or $userDirectory -eq $directory) { return }
    $personal = Join-Path $userDirectory $shortcutName
    if (Test-InstalledShortcut $personal) { Remove-Item -LiteralPath $personal -Force }
    $previous = Join-Path $userDirectory '启动SpiderVPN.cmd'
    if (Test-Path -LiteralPath $previous -PathType Leaf) {
        & $dstExe --uninstall-owns-shortcut $previous $TargetDir | Out-Null
        if ($LASTEXITCODE -eq 0) { Remove-Item -LiteralPath $previous }
    }
}

if (-not $NoDesktop) {
    Publish-Shortcut ([Environment]::GetFolderPath('CommonDesktopDirectory')) `
        ([Environment]::GetFolderPath('DesktopDirectory'))
}
if (-not $NoStartMenu) {
    $menu = Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'Spider VPN'
    $userMenu = Join-Path ([Environment]::GetFolderPath('Programs')) 'Spider VPN'
    Publish-Shortcut $menu $userMenu
    foreach ($legacyMenu in @(
        (Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'SpiderVPN'),
        (Join-Path ([Environment]::GetFolderPath('Programs')) 'SpiderVPN')
    )) {
        if (-not (Test-Path -LiteralPath $legacyMenu -PathType Container)) { continue }
        foreach ($oldName in ($legacyShortcutNames + @('Spider VPN.lnk', '卸载 Spider VPN.lnk'))) {
            $oldItem = Join-Path $legacyMenu $oldName
            if (Test-InstalledShortcut $oldItem) { Remove-Item -LiteralPath $oldItem -Force -ErrorAction SilentlyContinue }
        }
        $oldCmd = Join-Path $legacyMenu '卸载SpiderVPN.cmd'
        if (Test-Path -LiteralPath $oldCmd -PathType Leaf) { Remove-Item -LiteralPath $oldCmd -Force -ErrorAction SilentlyContinue }
        if (-not (Get-ChildItem -LiteralPath $legacyMenu -Force -ErrorAction SilentlyContinue)) {
            Remove-Item -LiteralPath $legacyMenu -Force -ErrorAction SilentlyContinue
        }
    }
    $uninstallShortcut = Join-Path $menu '卸载 Spider VPN.lnk'
    $uLnk = $shortcutShell.CreateShortcut($uninstallShortcut)
    $uLnk.TargetPath = $uninstallDst
    $uLnk.Arguments = ''
    $uLnk.WorkingDirectory = $TargetDir
    $uLnk.IconLocation = "$uninstallDst,0"
    $uLnk.Description = '卸载 Spider VPN'
    $uLnk.Save()
}

# 注册 Windows「应用与功能 / 程序和功能」64 位卸载项。
$displayVersion = '0.3.0'
try {
    $verOut = (& $dstExe --version | Select-Object -First 1)
    if ($verOut -match '([0-9]+\.[0-9]+\.[0-9]+)') { $displayVersion = $Matches[1] }
} catch {}
$totalBytes = 0L
foreach ($file in (Get-ChildItem -LiteralPath $bin -File -ErrorAction SilentlyContinue)) {
    $totalBytes += $file.Length
}
if (Test-Path -LiteralPath $uninstallDst -PathType Leaf) {
    $totalBytes += (Get-Item -LiteralPath $uninstallDst).Length
}
$estimatedKb = [int][Math]::Max(1, [Math]::Ceiling($totalBytes / 1KB))

foreach ($view in @([Microsoft.Win32.RegistryView]::Registry64, [Microsoft.Win32.RegistryView]::Registry32)) {
    $hklm = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, $view)
    try {
        if ($view -eq [Microsoft.Win32.RegistryView]::Registry32) {
            try { $hklm.DeleteSubKeyTree('SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\SpiderVPN', $false) } catch {}
            continue
        }
        $arp = $hklm.CreateSubKey('SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\SpiderVPN', $true)
        try {
            $arp.SetValue('DisplayName', 'Spider VPN', [Microsoft.Win32.RegistryValueKind]::String)
            $arp.SetValue('DisplayVersion', $displayVersion, [Microsoft.Win32.RegistryValueKind]::String)
            $arp.SetValue('Publisher', 'Spider VPN', [Microsoft.Win32.RegistryValueKind]::String)
            $arp.SetValue('DisplayIcon', "$dstExe,0", [Microsoft.Win32.RegistryValueKind]::String)
            $arp.SetValue('InstallLocation', $TargetDir, [Microsoft.Win32.RegistryValueKind]::String)
            $arp.SetValue('UninstallString', "`"$uninstallDst`"", [Microsoft.Win32.RegistryValueKind]::String)
            $arp.SetValue('QuietUninstallString', "`"$uninstallDst`" --quiet", [Microsoft.Win32.RegistryValueKind]::String)
            $arp.SetValue('NoModify', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
            $arp.SetValue('NoRepair', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
            $arp.SetValue('EstimatedSize', $estimatedKb, [Microsoft.Win32.RegistryValueKind]::DWord)
            $arp.SetValue('URLInfoAbout', 'https://github.com/weixiaochuchen618-debug/spidervpn', [Microsoft.Win32.RegistryValueKind]::String)
        } finally {
            $arp.Dispose()
        }
    } finally {
        $hklm.Dispose()
    }
}

Write-Host '  安装完成。可以从桌面或开始菜单打开 Spider VPN。'
exit 0
