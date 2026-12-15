; hush installer icon and bitmaps (Edition VI). Include near the top of
; installer/hush.nsi, before !include "MUI2.nsh" and before any MUI page macro:
;   !include "hush-installer-icons.nsh"
; Paths are relative to the .nsi file; copy platforms/windows/ to installer/assets/.

!define MUI_ICON "assets\hush.ico"
!define MUI_UNICON "assets\hush.ico"
!define MUI_HEADERIMAGE
!define MUI_HEADERIMAGE_BITMAP "assets\installer-header.bmp"
!define MUI_HEADERIMAGE_UNBITMAP "assets\installer-header.bmp"
!define MUI_WELCOMEFINISHPAGE_BITMAP "assets\installer-welcome.bmp"
!define MUI_UNWELCOMEFINISHPAGE_BITMAP "assets\installer-welcome.bmp"

; In the install section, ship the icon and point Windows at it:
;   File "assets\hush.ico"
;   WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayIcon" "$INSTDIR\hush.ico"
;   CreateShortCut "$SMPROGRAMS\${APP_NAME}\hush.lnk" "$INSTDIR\hush.exe" "" "$INSTDIR\hush.ico" 0
;   CreateShortCut "$DESKTOP\${APP_NAME}.lnk" "$INSTDIR\hush.exe" "" "$INSTDIR\hush.ico" 0
; In the uninstall section:
;   Delete "$INSTDIR\hush.ico"
;
; hush.exe itself shows a generic icon in Explorer and the taskbar until the
; build embeds hush.ico as its icon resource (a build-script step, for example
; with the winresource crate). After that, DisplayIcon may point at
; "$INSTDIR\hush.exe,0".
