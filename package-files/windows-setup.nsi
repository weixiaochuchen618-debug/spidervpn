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

Var AutoClose

Function .onInit
    ${IfNot} ${RunningX64}
        MessageBox MB_ICONSTOP|MB_OK "这个安装包适用于 Windows x64。" /SD IDOK
        SetErrorLevel 1
        Quit
    ${EndIf}
    InitPluginsDir
    StrCpy $AutoClose "0"
    Call EnsureClientClosed
FunctionEnd

# 客户端在运行时由**安装器自己**提醒：只有它能可靠拿到用户的点击。
# 安装脚本（nsExec 起的子进程）弹的窗口在真机上根本不显示，表现成「安装卡死」。
#
# 判定一律用**数字**：本机这套 NSIS 没有定义 IDYES / IDNO / IDCANCEL
# （WinMessages.nsh 不含它们），写 ${If} $0 = IDYES 实际是拿返回值和空串比，
# 点「是」会直接落到 Quit。  是 = 6，否 = 7，取消 = 2。
Function EnsureClientClosed
    check:
        nsExec::ExecToLog '"$WINDIR\Sysnative\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -Command "if (@(Get-Process spidervpn,spidervpn-ui,sing-box -ErrorAction SilentlyContinue).Count -gt 0) { exit 3 }"'
        Pop $0
        ${If} $0 != 3
            Return
        ${EndIf}
        ${If} ${Silent}
            # 静默安装没人可问：按自动关闭继续。
            StrCpy $AutoClose "1"
            Return
        ${EndIf}
        MessageBox MB_ICONEXCLAMATION|MB_YESNOCANCEL "检测到 Spider VPN 正在运行。$\n$\n是：自动关闭 Spider VPN 与连接引擎并继续安装（当前连接会断开，系统代理在下次启动时自动还原）$\n否：我已在托盘手动退出，重新检测$\n取消：中止安装（已安装的旧版本不受影响）" /SD IDYES
        Pop $0
        ${If} $0 = 6
            StrCpy $AutoClose "1"
            Return
        ${EndIf}
        ${If} $0 = 7
            Goto check
        ${EndIf}
        # 取消（2）或任何认不出的返回值：一律中止，绝不替用户做决定。
        SetErrorLevel 1
        Quit
FunctionEnd

# 安装脚本只负责执行：结束进程（-AutoClose）与安装本身。
# 提醒与选择都在 .onInit 里完成，脚本一律带 -NoDialog，不再弹任何窗口。
# 便携包「一键安装.cmd」不经过这里，由脚本自己弹三按钮对话框（那条路径有可见控制台）。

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
    # 安装脚本一律不弹窗（-NoDialog）：提醒已经由安装器问过了。
    StrCpy $1 '"$WINDIR\Sysnative\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$PLUGINSDIR\payload\install\install.ps1" -NoDialog'
    ${If} $AutoClose = "1"
        StrCpy $1 '$1 -AutoClose'
    ${EndIf}
    nsExec::ExecToLog '$1'
    Pop $0
    ${If} $0 != "0"
        SetErrorLevel 1
        Abort "安装未完成。请查看上面的错误信息。"
    ${EndIf}
SectionEnd
