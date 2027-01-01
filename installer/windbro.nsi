; WindBro per-machine NSIS installer.
; Build: makensis /DSTAGE_DIR=<staged bundle> /DOUT_FILE=<setup.exe> windbro.nsi

Unicode True
RequestExecutionLevel admin
SetCompressor /SOLID lzma

!ifndef STAGE_DIR
  !define STAGE_DIR "..\dist\WindBro"
!endif
!ifndef OUT_FILE
  !define OUT_FILE "WindBro-setup-x64.exe"
!endif

!define APP_NAME "Badban"
!define APP_VERSION "2.0.0-beta.15"
!define APP_PUBLISHER "WindBro contributors"
!define UNINSTALL_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\WindBro"

Name "${APP_NAME} ${APP_VERSION}"
OutFile "${OUT_FILE}"
InstallDir "$PROGRAMFILES64\WindBro"
InstallDirRegKey HKLM "${UNINSTALL_KEY}" "InstallLocation"
ShowInstDetails show
ShowUninstDetails show

!include "MUI2.nsh"
!define MUI_ICON "badban.ico"
!define MUI_UNICON "badban.ico"
!define MUI_ABORTWARNING
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!define MUI_FINISHPAGE_RUN "$INSTDIR\Badban.exe"
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"

Function .onInit
  SetRegView 64
  SetShellVarContext all
  ; WebView2 Evergreen runtime is required by the Dioxus UI. It ships with
  ; Windows 11 and current Windows 10; if it is missing we say so plainly
  ; instead of installing a broken app. We never uninstall it: it is a
  ; shared, auto-updating Microsoft runtime.
  ReadRegStr $0 HKLM "SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}" "pv"
  ${If} $0 == ""
    ReadRegStr $0 HKCU "Software\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}" "pv"
  ${EndIf}
  ${If} $0 == ""
    MessageBox MB_OK|MB_ICONEXCLAMATION "Microsoft Edge WebView2 Runtime was not found.$\r$\n$\r$\nBadban needs it for its interface. Install it from Microsoft (search: WebView2 Evergreen Bootstrapper), then run this installer again." /SD IDOK
  ${EndIf}
FunctionEnd

Section "Badban" SecMain
  SetRegView 64
  ; Stop a running older copy so upgrades never fail on locked files.
  ; Helper exit (or Job/WFP teardown) also releases tunnel and kill switch.
  nsExec::ExecToLog 'taskkill /F /IM Badban.exe'
  Pop $0
  nsExec::ExecToLog 'taskkill /F /IM sing-box.exe'
  Pop $0
  nsExec::ExecToLog 'taskkill /F /IM aether.exe'
  Pop $0
  Sleep 500
  SetShellVarContext all
  SetOutPath "$INSTDIR"
  File "${STAGE_DIR}\Badban.exe"
  File "badban.ico"
  File "${STAGE_DIR}\README.md"
  File "${STAGE_DIR}\THIRD-PARTY-NOTICES.md"
  File "${STAGE_DIR}\CHANGELOG.md"
  SetOutPath "$INSTDIR\engine"
  File "${STAGE_DIR}\engine\sing-box.exe"
  File "${STAGE_DIR}\engine\libcronet.dll"
  File "${STAGE_DIR}\engine\wintun.dll"
  File "${STAGE_DIR}\engine\aether.exe"
  File "${STAGE_DIR}\engine\LICENSE-sing-box"
  File "${STAGE_DIR}\engine\LICENSE-wintun"
  File "${STAGE_DIR}\engine\LICENSE-aether"
  File "${STAGE_DIR}\engine\THIRD-PARTY-NOTICES-aether"

  ; Protected data directory for engine log/cache/run files. Only
  ; administrators and SYSTEM may write here, so a non-admin process cannot
  ; tamper with files the elevated helper uses.
  CreateDirectory "$COMMONAPPDATA\WindBro"
  CreateDirectory "$COMMONAPPDATA\WindBro\run"
  nsExec::ExecToLog 'icacls "$COMMONAPPDATA\WindBro" /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" "Users:(OI)(CI)RX"'
  Pop $0

  Delete "$DESKTOP\Badban.lnk"
  Delete "$DESKTOP\WindBro.lnk"
  CreateShortcut "$DESKTOP\Badban.lnk" "$INSTDIR\Badban.exe" "" "$INSTDIR\badban.ico" 0
  CreateDirectory "$SMPROGRAMS\Badban"
  CreateShortcut "$SMPROGRAMS\Badban\Badban.lnk" "$INSTDIR\Badban.exe" "" "$INSTDIR\badban.ico" 0
  CreateShortcut "$SMPROGRAMS\Badban\Uninstall Badban.lnk" "$INSTDIR\uninstall.exe"

  WriteUninstaller "$INSTDIR\uninstall.exe"
  WriteRegStr HKLM "${UNINSTALL_KEY}" "DisplayName" "${APP_NAME}"
  WriteRegStr HKLM "${UNINSTALL_KEY}" "DisplayIcon" "$INSTDIR\badban.ico"
  WriteRegStr HKLM "${UNINSTALL_KEY}" "DisplayVersion" "${APP_VERSION}"
  WriteRegStr HKLM "${UNINSTALL_KEY}" "Publisher" "${APP_PUBLISHER}"
  WriteRegStr HKLM "${UNINSTALL_KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKLM "${UNINSTALL_KEY}" "UninstallString" '"$INSTDIR\uninstall.exe"'
  WriteRegStr HKLM "${UNINSTALL_KEY}" "QuietUninstallString" '"$INSTDIR\uninstall.exe" /S'
  WriteRegDWORD HKLM "${UNINSTALL_KEY}" "NoModify" 1
  WriteRegDWORD HKLM "${UNINSTALL_KEY}" "NoRepair" 1
SectionEnd

Section "Uninstall"
  SetRegView 64
  SetShellVarContext all
  ; Stop the app/helper/engine if they are running.
  nsExec::ExecToLog 'taskkill /F /IM Badban.exe'
  Pop $0
  nsExec::ExecToLog 'taskkill /F /IM sing-box.exe'
  Pop $0
  nsExec::ExecToLog 'taskkill /F /IM aether.exe'
  Pop $0
  Sleep 500

  Delete "$DESKTOP\Badban.lnk"
  Delete "$DESKTOP\WindBro.lnk"
  Delete "$SMPROGRAMS\Badban\Badban.lnk"
  Delete "$SMPROGRAMS\Badban\Uninstall Badban.lnk"
  RMDir "$SMPROGRAMS\Badban"

  Delete "$INSTDIR\engine\sing-box.exe"
  Delete "$INSTDIR\engine\libcronet.dll"
  Delete "$INSTDIR\engine\wintun.dll"
  Delete "$INSTDIR\engine\aether.exe"
  Delete "$INSTDIR\engine\LICENSE-sing-box"
  Delete "$INSTDIR\engine\LICENSE-wintun"
  Delete "$INSTDIR\engine\LICENSE-aether"
  Delete "$INSTDIR\engine\THIRD-PARTY-NOTICES-aether"
  RMDir "$INSTDIR\engine"
  Delete "$INSTDIR\Badban.exe"
  Delete "$INSTDIR\badban.ico"
  Delete "$INSTDIR\WindBro.exe"
  Delete "$INSTDIR\README.md"
  Delete "$INSTDIR\THIRD-PARTY-NOTICES.md"
  Delete "$INSTDIR\CHANGELOG.md"
  Delete "$INSTDIR\uninstall.exe"
  RMDir "$INSTDIR"

  ; Engine logs/cache/run files go; the user's DPAPI session in their own
  ; profile is left alone so reinstalling keeps them signed in.
  RMDir /r "$COMMONAPPDATA\WindBro"

  DeleteRegKey HKLM "${UNINSTALL_KEY}"
SectionEnd
