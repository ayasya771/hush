Unicode true
RequestExecutionLevel user

!include "MUI2.nsh"

!define APP_NAME "hush"
!ifndef APP_VERSION
  !error APP_VERSION is required
!endif
!define APP_PUBLISHER "Hush"
!define UNINSTALL_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\hush"
!define APP_ICON "assets\hush.ico"

!define MUI_ICON "assets\hush.ico"
!define MUI_UNICON "assets\hush.ico"
!define MUI_HEADERIMAGE
!define MUI_HEADERIMAGE_RIGHT
!define MUI_HEADERIMAGE_BITMAP "assets\installer-header.bmp"
!define MUI_HEADERIMAGE_UNBITMAP "assets\installer-header.bmp"
!define MUI_WELCOMEFINISHPAGE_BITMAP "assets\installer-welcome.bmp"
!define MUI_UNWELCOMEFINISHPAGE_BITMAP "assets\installer-welcome.bmp"
!define MUI_FINISHPAGE_RUN
!define MUI_FINISHPAGE_RUN_FUNCTION LaunchApp
!define MUI_FINISHPAGE_RUN_TEXT "Launch ${APP_NAME}"
!define MUI_CUSTOMFUNCTION_GUIINIT HushGuiInit

!ifndef ARCH
  !error ARCH is required
!endif

!ifndef PAYLOAD_DIR
  !error PAYLOAD_DIR is required
!endif

Name "${APP_NAME} ${APP_VERSION}"
!ifndef OUTPUT_FILE
  !error OUTPUT_FILE is required
!endif

OutFile "${OUTPUT_FILE}"
InstallDir "$LOCALAPPDATA\Programs\${APP_NAME}"
BrandingText "${APP_NAME} ${APP_VERSION}"

VIProductVersion "${APP_VERSION}.0"
VIAddVersionKey "ProductName" "${APP_NAME}"
VIAddVersionKey "ProductVersion" "${APP_VERSION}"
VIAddVersionKey "CompanyName" "${APP_PUBLISHER}"
VIAddVersionKey "FileDescription" "${APP_NAME}"
VIAddVersionKey "FileVersion" "${APP_VERSION}"
VIAddVersionKey "LegalCopyright" "Copyright (c) 2026 Ayasya Kumar Batta. All rights reserved."

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_COMPONENTS
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_UNPAGE_FINISH
!insertmacro MUI_LANGUAGE "English"

Function HushGuiInit
  ReadRegStr $0 HKCU "Software\Microsoft\Windows\CurrentVersion\Themes\Personalize" "AppsUseLightTheme"
  StrCmp $0 "0" HushGuiDark HushGuiDone
HushGuiDark:
  File /oname=$PLUGINSDIR\installer-header-dark.bmp "assets\installer-header-dark.bmp"
  SetBrandingImage /IMGID=1046 /RESIZETOFIT "$PLUGINSDIR\installer-header-dark.bmp"
  File /oname=$PLUGINSDIR\modern-wizard.bmp "assets\installer-welcome-dark.bmp"
HushGuiDone:
FunctionEnd

Function LaunchApp
  ExecShell "" "$INSTDIR\${APP_NAME}.exe"
FunctionEnd

Section "hush" SecCore
  SectionIn RO
  SetShellVarContext current
  SetOutPath "$INSTDIR"
  File "${PAYLOAD_DIR}\hush.exe"
  File "${PAYLOAD_DIR}\hush-relay.exe"
  File "${PAYLOAD_DIR}\readme.txt"
  File "${PAYLOAD_DIR}\THIRD-PARTY-NOTICES.md"
  File "${APP_ICON}"
  WriteUninstaller "$INSTDIR\Uninstall hush.exe"
  CreateDirectory "$SMPROGRAMS\${APP_NAME}"
  CreateShortCut "$SMPROGRAMS\${APP_NAME}\hush.lnk" "$INSTDIR\hush.exe" "" "$INSTDIR\hush.ico" 0
  WriteRegStr HKCU "Software\Classes\hush" "" "URL:hush Protocol"
  WriteRegStr HKCU "Software\Classes\hush" "URL Protocol" ""
  WriteRegStr HKCU "Software\Classes\hush\shell\open\command" "" "$\"$INSTDIR\hush.exe$\" $\"%1$\""
  WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayName" "${APP_NAME}"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayVersion" "${APP_VERSION}"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "Publisher" "${APP_PUBLISHER}"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayIcon" "$INSTDIR\hush.ico"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "UninstallString" "$\"$INSTDIR\Uninstall hush.exe$\""
  WriteRegStr HKCU "${UNINSTALL_KEY}" "QuietUninstallString" "$\"$INSTDIR\Uninstall hush.exe$\" /S"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "NoModify" "1"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "NoRepair" "1"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "HushArchitecture" "${ARCH}"
SectionEnd

Section /o "Desktop shortcut" SecDesktop
  SetShellVarContext current
  CreateShortCut "$DESKTOP\${APP_NAME}.lnk" "$INSTDIR\hush.exe" "" "$INSTDIR\hush.ico" 0
SectionEnd

Section "Uninstall"
  SetShellVarContext current
  Delete "$INSTDIR\hush.exe"
  Delete "$INSTDIR\hush-relay.exe"
  Delete "$INSTDIR\readme.txt"
  Delete "$INSTDIR\THIRD-PARTY-NOTICES.md"
  Delete "$INSTDIR\hush.ico"
  Delete "$INSTDIR\Uninstall hush.exe"
  Delete "$SMPROGRAMS\${APP_NAME}\hush.lnk"
  Delete "$DESKTOP\${APP_NAME}.lnk"
  RMDir "$SMPROGRAMS\${APP_NAME}"
  RMDir "$INSTDIR"
  DeleteRegKey HKCU "Software\Classes\hush"
  DeleteRegKey HKCU "${UNINSTALL_KEY}"
SectionEnd
