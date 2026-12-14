Unicode true
RequestExecutionLevel user

!include "MUI2.nsh"

!define APP_NAME "hush"
!define APP_VERSION "1.0.0"
!define APP_PUBLISHER "Hush"
!define UNINSTALL_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\hush"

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

VIProductVersion "1.0.0.0"
VIAddVersionKey "ProductName" "${APP_NAME}"
VIAddVersionKey "ProductVersion" "${APP_VERSION}"
VIAddVersionKey "CompanyName" "${APP_PUBLISHER}"
VIAddVersionKey "FileDescription" "${APP_NAME}"
VIAddVersionKey "FileVersion" "${APP_VERSION}"
VIAddVersionKey "LegalCopyright" "${APP_PUBLISHER}"

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_COMPONENTS
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_UNPAGE_FINISH
!insertmacro MUI_LANGUAGE "English"

Section "hush" SecCore
  SectionIn RO
  SetShellVarContext current
  SetOutPath "$INSTDIR"
  File "${PAYLOAD_DIR}\hush.exe"
  File "${PAYLOAD_DIR}\hush-relay.exe"
  File "${PAYLOAD_DIR}\readme.txt"
  WriteUninstaller "$INSTDIR\Uninstall hush.exe"
  CreateDirectory "$SMPROGRAMS\${APP_NAME}"
  CreateShortCut "$SMPROGRAMS\${APP_NAME}\hush.lnk" "$INSTDIR\hush.exe"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayName" "${APP_NAME}"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayVersion" "${APP_VERSION}"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "Publisher" "${APP_PUBLISHER}"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayIcon" "$INSTDIR\hush.exe"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "UninstallString" "$\"$INSTDIR\Uninstall hush.exe$\""
  WriteRegStr HKCU "${UNINSTALL_KEY}" "QuietUninstallString" "$\"$INSTDIR\Uninstall hush.exe$\" /S"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "NoModify" "1"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "NoRepair" "1"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "HushArchitecture" "${ARCH}"
SectionEnd

Section /o "Desktop shortcut" SecDesktop
  SetShellVarContext current
  CreateShortCut "$DESKTOP\${APP_NAME}.lnk" "$INSTDIR\hush.exe"
SectionEnd

Section "Uninstall"
  SetShellVarContext current
  Delete "$INSTDIR\hush.exe"
  Delete "$INSTDIR\hush-relay.exe"
  Delete "$INSTDIR\readme.txt"
  Delete "$INSTDIR\Uninstall hush.exe"
  Delete "$SMPROGRAMS\${APP_NAME}\hush.lnk"
  Delete "$DESKTOP\${APP_NAME}.lnk"
  RMDir "$SMPROGRAMS\${APP_NAME}"
  RMDir "$INSTDIR"
  DeleteRegKey HKCU "${UNINSTALL_KEY}"
SectionEnd
