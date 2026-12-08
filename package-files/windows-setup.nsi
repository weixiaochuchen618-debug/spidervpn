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
!define MUI_PAGE_CUSTOMFUNCTION_SHOW WelcomeShow
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_LANGUAGE "SimpChinese"

Var AutoClose
Var ClientRunning

# 客户端在运行：不弹任何确认框，只把提醒写进欢迎页正文，安装时自动关闭它。
#
# 为什么不用 MessageBox + 返回值：本机这套 NSIS 没有定义 IDYES/IDNO/IDCANCEL，
# 而且实测弹窗的返回值拿不到（静默下为空、交互下也判不出来），点「是」要么退出、
# 要么毫无反应。现在的设计把「正确性」和「界面」解耦：关闭客户端只看进程检测结果，
# 提示文字只是尽力而为 —— 换不到控件也不影响安装行为。
Function .onInit
    ${IfNot} ${RunningX64}
        MessageBox MB_ICONSTOP|MB_OK "这个安装包适用于 Windows x64。" /SD IDOK
        SetErrorLevel 1
        Quit
    ${EndIf}
    InitPluginsDir
    StrCpy $AutoClose "0"
    StrCpy $ClientRunning "0"
    nsExec::ExecToLog '"$WINDIR\Sysnative\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -Command "if (@(Get-Process spidervpn,spidervpn-ui,sing-box -ErrorAction SilentlyContinue).Count -gt 0) { exit 3 }"'
    Pop $0
    ${If} $0 = 3
        StrCpy $AutoClose "1"
        StrCpy $ClientRunning "1"
    ${EndIf}
FunctionEnd

# MUI2 欢迎页正文控件 id 是 1201；取不到就静默跳过，不影响安装。
Function WelcomeShow
    ${If} $ClientRunning = "1"
        GetDlgItem $0 $HWNDPARENT 1201
        SendMessage $0 0x000C 0 "STR:检测到 Spider VPN 正在运行。$\r$\n$\r$\n点击「下一步」会先自动关闭它，再覆盖升级。当前连接会断开；系统代理会在下次启动 Spider VPN 时自动还原。$\r$\n$\r$\n不想现在安装，直接关闭本窗口即可（已安装的旧版本不受影响）。"
    ${EndIf}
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
    # 安装脚本一律不弹窗（-NoDialog）；客户端在运行就带 -AutoClose 直接关掉。
    StrCpy $1 '"$WINDIR\Sysnative\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$PLUGINSDIR\payload\install\install.ps1" -NoDialog'
    ${If} $AutoClose = "1"
        DetailPrint "检测到 Spider VPN 正在运行：先自动关闭，再覆盖升级。"
        StrCpy $1 '$1 -AutoClose'
    ${EndIf}
    nsExec::ExecToLog '$1'
    Pop $0
    ${If} $0 != "0"
        SetErrorLevel 1
        Abort "安装未完成。请查看上面的错误信息。"
    ${EndIf}
SectionEnd
