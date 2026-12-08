# Build the Windows installer using NSIS 3.13:
# makensis /DPAYLOAD_DIR=<package-root> /DSETUP_EXE=<output-path> windows-setup.nsi
Unicode true
RequestExecutionLevel admin
CRCCheck force
SetCompressor /SOLID lzma
Name "Spider VPN"
OutFile "${SETUP_EXE}"
ShowInstDetails show

!include "MUI2.nsh"
!include "x64.nsh"
!define MUI_WELCOMEPAGE_TITLE "安装 Spider VPN"
!define MUI_WELCOMEPAGE_TEXT "安装程序会同时安装 Spider VPN 和连接引擎。完成后，可从桌面打开 Spider VPN，部署自己的服务器或用邀请码加入。"
!define MUI_FINISHPAGE_TEXT "Spider VPN 已安装。请从桌面或开始菜单打开 Spider VPN。"
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_LANGUAGE "SimpChinese"

Function .onInit
    ${IfNot} ${RunningX64}
        MessageBox MB_ICONSTOP|MB_OK "这个安装包适用于 Windows x64。" /SD IDOK
        SetErrorLevel 1
        Quit
    ${EndIf}
    InitPluginsDir
    Call EnsureClientClosed
FunctionEnd

# 覆盖升级前先确认客户端没在跑。放在解压**之前**：否则用户会先看到一屏解压日志，
# 再看到一句「安装未完成」，却不知道该做什么。这里给「提醒 → 重试」循环：
# 在托盘退出客户端后点「重试」即可继续，不必重跑安装程序。
Function EnsureClientClosed
    check:
        nsExec::ExecToLog '"$WINDIR\Sysnative\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -Command "if (@(Get-Process spidervpn,spidervpn-ui,sing-box -ErrorAction SilentlyContinue).Count -gt 0) { exit 3 }"'
        Pop $0
        ${If} $0 != 3
            Return
        ${EndIf}
        MessageBox MB_ICONEXCLAMATION|MB_RETRYCANCEL "检测到 Spider VPN 正在运行。$\n$\n覆盖升级前请先退出客户端：$\n  1. 在系统托盘右键 Spider VPN 图标 → 退出$\n  2. 回到这个窗口点「重试」$\n$\n点「取消」中止安装（已安装的旧版本不受影响）。" /SD IDCANCEL
        Pop $0
        ${If} $0 = IDCANCEL
            SetErrorLevel 1
            Quit
        ${EndIf}
        Goto check
FunctionEnd

Section "Spider VPN"
    InitPluginsDir
    SetOutPath "$PLUGINSDIR\payload"
    File "${PAYLOAD_DIR}\spidervpn.exe"
    File "${PAYLOAD_DIR}\spidervpn-ui.exe"
    File "${PAYLOAD_DIR}\Uninstall.exe"
    File "${PAYLOAD_DIR}\WebView2Loader.dll"
    File "${PAYLOAD_DIR}\sing-box.exe"
    File "${PAYLOAD_DIR}\sing-box.LICENSE.txt"
    File "${PAYLOAD_DIR}\用户速查.md"
    SetOutPath "$PLUGINSDIR\payload\install"
    File "${PAYLOAD_DIR}\install\install.ps1"
    File "${PAYLOAD_DIR}\install\uninstall.ps1"
    File "${PAYLOAD_DIR}\install\expected.sha256"
    # Keep the install script on Windows PowerShell modules even when launched from PowerShell 7.
    System::Call 'kernel32::SetEnvironmentVariableW(w "PSModulePath", w "$WINDIR\System32\WindowsPowerShell\v1.0\Modules") i .r0'
    ${If} $0 = 0
        SetErrorLevel 1
        Abort "无法准备 Windows PowerShell 安装环境。"
    ${EndIf}
    # NSIS runs as an x86 process, so use the native PowerShell alias.
    nsExec::ExecToLog '"$WINDIR\Sysnative\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$PLUGINSDIR\payload\install\install.ps1"'
    Pop $0
    ${If} $0 != "0"
        SetErrorLevel 1
        Abort "安装未完成。请查看上面的错误信息。"
    ${EndIf}
SectionEnd
