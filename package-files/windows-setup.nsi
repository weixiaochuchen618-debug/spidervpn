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
FunctionEnd

# 客户端在运行时的提醒与自动关闭全部交给安装脚本负责（三按钮对话框 + Stop-Client）。
# 这里曾经用 MessageBox 加条件判断做过预检，但本机这套 NSIS 没有定义
# IDYES / IDNO / IDCANCEL（WinMessages.nsh 不含它们），比较实际是拿弹窗返回值
# 和空串比 —— 点「是」会直接落到 Quit：安装器退出、客户端也没被关。
# 判定与结束进程都放在安装脚本里，那边的返回值是可靠的。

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
