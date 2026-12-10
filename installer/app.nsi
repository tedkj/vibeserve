; VibeServe's installer: per user, no admin, the app's exe and its command line (VibeServe-cli.exe,
; for scripts and AI agents), with its licence and the third-party notices beside them. Built by
; installer\build.ps1:
;   makensis /DVERSION=0.1.0 /DVERSION4=0.1.0.0 /DEXE=<VibeServe.exe> /DCLI=<VibeServe-cli.exe>
;            /DLICENSE=<LICENSE> /DNOTICES=<THIRD-PARTY-NOTICES.txt> /DOUTFILE=<setup.exe> app.nsi
;
; Interactive: folder (inside the user's own profile only), install, finish (with "Run VibeServe").
; /S /RUN    silent (an updater), then VibeServe starts again.
; The two exes go in together or not at all: both are unpacked next to the old ones first, every
; check is made, and only then do the old ones step aside and the new ones move in. A failed step
; puts back what was there (on a first install: removes what was placed) and says "unchanged"
; only when every put-back step worked; otherwise it says the install is incomplete. With /RUN
; whichever VibeServe is then in place is started again. The uninstaller removes nothing until it
; holds both exes and their old copies and has marked them all for deletion (see Uninstall).

Unicode true
SetCompressor /SOLID lzma
RequestExecutionLevel user
ManifestDPIAware true

!include "MUI2.nsh"
!include "FileFunc.nsh"
!include "LogicLib.nsh"

; build.ps1 -Sign only (/DSIGN=<sign.json> /DSIGNED_UNINSTALLER=<copy>): sign.ps1 signs the
; uninstaller before it is packed (WriteUninstaller writes that signed file) and keeps a copy for
; build.ps1's check, then signs the finished installer. Any failure fails the build.
!ifdef SIGN
  !define SIGN_WITH '"$%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "${__FILEDIR__}\sign.ps1" -Config "${SIGN}"'
  !uninstfinalize '${SIGN_WITH} -File "%1" -Keep "${SIGNED_UNINSTALLER}"' = 0
  !finalize '${SIGN_WITH} -File "%1"' = 0
!endif

!define NAME "VibeServe"
!define PUBLISHER "Ted K. Johansen"
!define UNINSTALL_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\${NAME}"

Name "${NAME}"
OutFile "${OUTFILE}"
InstallDir "$LOCALAPPDATA\Programs\${NAME}"
InstallDirRegKey HKCU "${UNINSTALL_KEY}" "InstallLocation"
BrandingText "${NAME} ${VERSION}"

VIProductVersion "${VERSION4}"
VIAddVersionKey "ProductName" "${NAME}"
VIAddVersionKey "ProductVersion" "${VERSION}"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "FileDescription" "${NAME} installer"
VIAddVersionKey "CompanyName" "${PUBLISHER}"
VIAddVersionKey "LegalCopyright" "${PUBLISHER}"

!define MUI_ICON "..\assets\app.ico"
!define MUI_UNICON "..\assets\app.ico"
!define MUI_ABORTWARNING
!define MUI_FINISHPAGE_RUN "$INSTDIR\${NAME}.exe"
!define MUI_FINISHPAGE_RUN_TEXT "Run ${NAME}"
!define MUI_DIRECTORYPAGE_TEXT_TOP "Setup will install ${NAME} in the folder below. It has to be a folder inside your own user folder ($PROFILE), so no other account on this PC can change the app. For a folder anywhere else, Next stays greyed out."

!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"

; Started by an updater (/RUN): start VibeServe, whichever version is in place.
Function RestartIfAsked
  ${GetParameters} $R0
  ClearErrors
  ${GetOptions} $R0 "/RUN" $R1
  ${IfNot} ${Errors}
  ${AndIf} ${FileExists} "$INSTDIR\${NAME}.exe"
    Exec '"$INSTDIR\${NAME}.exe"'
  ${EndIf}
FunctionEnd

; Only a folder inside the user's own profile, $PROFILE or $LOCALAPPDATA: a
; folder made anywhere else, say C:\Tools\${NAME}, inherits the drive's "Authenticated Users:
; Modify", so another account on the PC could swap the exe. No ".." anywhere, so a path that
; starts in the profile can't climb out of it. $R8 is 1 when $INSTDIR is fine, else 0.
Function CheckInstDir
  StrCpy $R8 0
  StrLen $R6 $INSTDIR
  StrCpy $R5 0
  ${DoWhile} $R5 < $R6
    StrCpy $R4 $INSTDIR 2 $R5
    ${If} $R4 == ".."
      Return
    ${EndIf}
    IntOp $R5 $R5 + 1
  ${Loop}
  ${If} $PROFILE != ""
    StrLen $R5 "$PROFILE\"
    StrCpy $R4 $INSTDIR $R5
    ${If} $R4 == "$PROFILE\"
    ${AndIf} $R6 > $R5
      StrCpy $R8 1
    ${EndIf}
  ${EndIf}
  ${If} $LOCALAPPDATA != ""
    StrLen $R5 "$LOCALAPPDATA\"
    StrCpy $R4 $INSTDIR $R5
    ${If} $R4 == "$LOCALAPPDATA\"
    ${AndIf} $R6 > $R5
      StrCpy $R8 1
    ${EndIf}
  ${EndIf}
FunctionEnd

; The folder page: Next stays greyed out for a folder CheckInstDir refuses.
Function .onVerifyInstDir
  Call CheckInstDir
  ${If} $R8 != 1
    Abort
  ${EndIf}
FunctionEnd

!macro Fail code message
  Delete "$INSTDIR\${NAME}.exe.new"
  Delete "$INSTDIR\${NAME}-cli.exe.new"
  DetailPrint "${message}"
  Call RestartIfAsked
  SetErrorLevel ${code}
  Abort "${message}"
!macroend

; Rename $0 to $1, a few tries (an antivirus scan can hold a new file for a moment). Errors set
; when it never worked.
Function RenameRetry
  StrCpy $R3 0
  ${Do}
    ClearErrors
    Rename $0 $1
    ${IfNot} ${Errors}
      Return
    ${EndIf}
    IntOp $R3 $R3 + 1
    Sleep 300
  ${LoopWhile} $R3 < 10
  SetErrors
FunctionEnd

; The two exes go in together or not at all. What the swap has done so far: each old exe stepped
; aside (to $MainOld, $CliOld) and each new one moved in.
Var MainOld
Var CliOld
Var MainAside
Var CliAside
Var MainIn
Var CliIn
Var BackOk

; Undoes the swap so far, in reverse: a new exe already moved in moves back to its .new name
; (Fail then deletes the .new files), an old one that stepped aside goes back, each step as
; patiently as the swap's own (RenameRetry: an antivirus scan holding the fresh file for a moment
; must not leave a new VibeServe.exe beside an old VibeServe-cli.exe). Afterwards $BackOk is 1 when
; every one of those steps worked, so the exes are exactly the ones there before the install (on
; a first install: none).
Function PutBack
  StrCpy $BackOk 1
  ${If} $CliIn == 1
    StrCpy $0 "$INSTDIR\${NAME}-cli.exe"
    StrCpy $1 "$INSTDIR\${NAME}-cli.exe.new"
    Call RenameRetry
    ${If} ${Errors}
      StrCpy $BackOk 0
    ${EndIf}
  ${EndIf}
  ${If} $MainIn == 1
    StrCpy $0 "$INSTDIR\${NAME}.exe"
    StrCpy $1 "$INSTDIR\${NAME}.exe.new"
    Call RenameRetry
    ${If} ${Errors}
      StrCpy $BackOk 0
    ${EndIf}
  ${EndIf}
  ${If} $CliAside == 1
    StrCpy $0 $CliOld
    StrCpy $1 "$INSTDIR\${NAME}-cli.exe"
    Call RenameRetry
    ${If} ${Errors}
      StrCpy $BackOk 0
    ${EndIf}
  ${EndIf}
  ${If} $MainAside == 1
    StrCpy $0 $MainOld
    StrCpy $1 "$INSTDIR\${NAME}.exe"
    Call RenameRetry
    ${If} ${Errors}
      StrCpy $BackOk 0
    ${EndIf}
  ${EndIf}
FunctionEnd

; A step of the swap failed: everything is put back (PutBack), and the message says
; "unchanged" only when that worked; otherwise that the install is incomplete.
!macro Undo what
  Call PutBack
  ${If} $BackOk == 1
    !insertmacro Fail 4 "Could not put ${what} in place; the installed version is unchanged."
  ${EndIf}
  !insertmacro Fail 4 "Could not put ${what} in place, nor put everything back: the install is incomplete. Install again."
!macroend

Section "Install"
  ; Again here, before anything is made: a silent install (/S, /D=, an old install's folder from
  ; the registry) never shows the folder page.
  Call CheckInstDir
  ${If} $R8 != 1
    !insertmacro Fail 5 "${NAME} installs only inside your own user folder ($PROFILE), so no other account on this PC can change it; the installed version is unchanged."
  ${EndIf}
  SetOutPath "$INSTDIR"
  SetOverwrite on

  ; 1. Both new exes unpacked in full first, as .new beside the old ones: nothing in use is touched.
  Delete "$INSTDIR\${NAME}.exe.new"
  Delete "$INSTDIR\${NAME}-cli.exe.new"
  ClearErrors
  File "/oname=${NAME}.exe.new" "${EXE}"
  ${If} ${Errors}
    !insertmacro Fail 2 "Could not unpack ${NAME}.exe; the installed version is unchanged."
  ${EndIf}
  File "/oname=${NAME}-cli.exe.new" "${CLI}"
  ${If} ${Errors}
    !insertmacro Fail 2 "Could not unpack ${NAME}-cli.exe; the installed version is unchanged."
  ${EndIf}

  ; 2. Everything that can be checked, before either exe moves: the last update's old copies go
  ; unless something still runs them (the command line can run for as long as a script's scan
  ; takes), and each exe that is there has a free name to step aside to.
  Delete "$INSTDIR\${NAME}.exe.old"
  Delete "$INSTDIR\${NAME}.exe.old2"
  Delete "$INSTDIR\${NAME}-cli.exe.old"
  Delete "$INSTDIR\${NAME}-cli.exe.old2"
  StrCpy $MainOld "$INSTDIR\${NAME}.exe.old"
  ${If} ${FileExists} $MainOld
    StrCpy $MainOld "$INSTDIR\${NAME}.exe.old2"
  ${EndIf}
  StrCpy $CliOld "$INSTDIR\${NAME}-cli.exe.old"
  ${If} ${FileExists} $CliOld
    StrCpy $CliOld "$INSTDIR\${NAME}-cli.exe.old2"
  ${EndIf}
  ${If} ${FileExists} "$INSTDIR\${NAME}.exe"
  ${AndIf} ${FileExists} $MainOld
    !insertmacro Fail 3 "Older copies of ${NAME} are still running; close them and install again. The installed version is unchanged."
  ${EndIf}
  ${If} ${FileExists} "$INSTDIR\${NAME}-cli.exe"
  ${AndIf} ${FileExists} $CliOld
    !insertmacro Fail 3 "Older copies of ${NAME}-cli.exe are still running (a script may be using it); let them finish and install again. The installed version is unchanged."
  ${EndIf}

  ; 3. The old exes step aside (a running exe can be renamed, not overwritten), then both new ones
  ; move in. Any failure puts back what was there (Undo).
  StrCpy $MainAside 0
  StrCpy $CliAside 0
  StrCpy $MainIn 0
  StrCpy $CliIn 0
  ${If} ${FileExists} "$INSTDIR\${NAME}.exe"
    StrCpy $0 "$INSTDIR\${NAME}.exe"
    StrCpy $1 $MainOld
    Call RenameRetry
    ${If} ${Errors}
      !insertmacro Undo "the new ${NAME}.exe"
    ${EndIf}
    StrCpy $MainAside 1
  ${EndIf}
  ${If} ${FileExists} "$INSTDIR\${NAME}-cli.exe"
    StrCpy $0 "$INSTDIR\${NAME}-cli.exe"
    StrCpy $1 $CliOld
    Call RenameRetry
    ${If} ${Errors}
      !insertmacro Undo "the new ${NAME}-cli.exe"
    ${EndIf}
    StrCpy $CliAside 1
  ${EndIf}
  StrCpy $0 "$INSTDIR\${NAME}.exe.new"
  StrCpy $1 "$INSTDIR\${NAME}.exe"
  Call RenameRetry
  ${If} ${Errors}
    !insertmacro Undo "the new ${NAME}.exe"
  ${EndIf}
  StrCpy $MainIn 1
  StrCpy $0 "$INSTDIR\${NAME}-cli.exe.new"
  StrCpy $1 "$INSTDIR\${NAME}-cli.exe"
  Call RenameRetry
  ${If} ${Errors}
    !insertmacro Undo "the new ${NAME}-cli.exe"
  ${EndIf}
  StrCpy $CliIn 1
  ; Both new exes are in place. The old ones go now, or with the next install while something
  ; still runs them.
  Delete $MainOld
  Delete $CliOld
  ; VibeServe's licence (AGPL-3.0) and the third-party notices, next to the exe.
  File "/oname=LICENSE.txt" "${LICENSE}"
  File "/oname=THIRD-PARTY-NOTICES.txt" "${NOTICES}"
  WriteUninstaller "$INSTDIR\uninstall.exe"
  CreateShortcut "$SMPROGRAMS\${NAME}.lnk" "$INSTDIR\${NAME}.exe"

  WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayName" "${NAME}"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "Publisher" "${PUBLISHER}"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayIcon" "$INSTDIR\${NAME}.exe"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "UninstallString" '"$INSTDIR\uninstall.exe"'
  WriteRegStr HKCU "${UNINSTALL_KEY}" "QuietUninstallString" '"$INSTDIR\uninstall.exe" /S'
  WriteRegDWORD HKCU "${UNINSTALL_KEY}" "NoModify" 1
  WriteRegDWORD HKCU "${UNINSTALL_KEY}" "NoRepair" 1
  ${GetSize} "$INSTDIR" "/S=0K" $0 $1 $2
  WriteRegDWORD HKCU "${UNINSTALL_KEY}" "EstimatedSize" $0

  Call RestartIfAsked
SectionEnd

; The uninstaller's handles on the two exes and their old copies (0: not there), whether each is
; marked for deletion, and what stopped it.
Var H1
Var H2
Var H3
Var H4
Var H5
Var H6
Var D1
Var D2
Var D3
Var D4
Var D5
Var D6
Var Stop
Var StopWho
Var StopErr
Var Lost

; Takes hold of ${file}: opened for delete access with no sharing, so from now on nothing can
; start it or open it (Windows refuses even to run it). The name itself is opened, never what a
; link there points at (FILE_FLAG_OPEN_REPARSE_POINT, 0x00200000), so the delete mark can only
; land on a file in $INSTDIR. Opening succeeds even while it runs; it
; fails with a sharing violation (32) only when something holds it open, which is "in use" (${who}:
; app or command). Any other failure is kept as what it is ($StopErr). Not there: ${handle} = 0.
!macro Hold handle file who
  StrCpy ${handle} 0
  ${If} $Stop == ""
  ${AndIf} ${FileExists} "${file}"
    System::Call 'kernel32::CreateFileW(w "${file}", i 0x10000, i 0, p 0, i 3, i 0x00200000, p 0) p .r0 ?e'
    Pop $1
    ${If} $0 = -1
      StrCpy $StopWho "${who}"
      StrCpy $StopErr $1
      ${If} $1 = 32
        StrCpy $Stop "busy"
      ${Else}
        StrCpy $Stop "error"
      ${EndIf}
    ${Else}
      StrCpy ${handle} $0
    ${EndIf}
  ${EndIf}
!macroend

; Marks a held file for deletion (it goes when its handle closes). Windows refuses that for an exe
; that is running (error 5): kept in $Stop for the check after the handles are closed.
!macro Mark handle done file who
  StrCpy ${done} 0
  ${If} $Stop == ""
  ${AndIf} ${handle} != 0
    System::Call 'kernel32::SetFileInformationByHandle(p ${handle}, i 4, *i 1, i 1) i .r0 ?e'
    Pop $1
    ${If} $0 = 0
      StrCpy $Stop "mark"
      StrCpy $StopWho "${who}"
      StrCpy $StopErr $1
      StrCpy $R9 "${file}"
    ${Else}
      StrCpy ${done} 1
    ${EndIf}
  ${EndIf}
!macroend

; Takes a mark back (nothing is deleted when its handle closes). If Windows refuses, ${file} goes
; when its handle closes after all: kept in $Lost, so the message never says "Nothing was removed".
!macro Unmark handle done file
  ${If} ${done} = 1
    System::Call 'kernel32::SetFileInformationByHandle(p ${handle}, i 4, *i 0, i 1) i .r0'
    ${If} $0 = 0
      StrCpy $Lost "$Lost ${file}"
    ${EndIf}
  ${EndIf}
!macroend

; Adds ${name} to $R9 when it is still in $INSTDIR.
!macro Left name
  ${If} ${FileExists} "$INSTDIR\${name}"
    StrCpy $R9 "$R9 ${name}"
  ${EndIf}
!macroend

!macro Let handle
  ${If} ${handle} != 0
    System::Call 'kernel32::CloseHandle(p ${handle})'
  ${EndIf}
!macroend

; Settings (%APPDATA%\com.tedkj.vibeserve) and local state (%LOCALAPPDATA%\com.tedkj.vibeserve)
; stay: a reinstall finds them where they were. An install on a removable disk runs portable
; (portable.rs), and so does one with a file named portable beside the exe, so its settings are in
; ${NAME}-data beside the exe: they stay too, and the uninstaller says where.
Section "Uninstall"
  ; The check is the act: each exe and old copy is held (nothing can start it from then on) and
  ; marked for deletion; only when all six are held and marked are the handles closed, which
  ; deletes them all. If any one cannot be, every mark is taken back and every handle closed:
  ; nothing is removed, and the message names what stopped it.
  StrCpy $Stop ""
  StrCpy $Lost ""
  !insertmacro Hold $H1 "$INSTDIR\${NAME}.exe" "app"
  !insertmacro Hold $H2 "$INSTDIR\${NAME}.exe.old" "app"
  !insertmacro Hold $H3 "$INSTDIR\${NAME}.exe.old2" "app"
  !insertmacro Hold $H4 "$INSTDIR\${NAME}-cli.exe" "command"
  !insertmacro Hold $H5 "$INSTDIR\${NAME}-cli.exe.old" "command"
  !insertmacro Hold $H6 "$INSTDIR\${NAME}-cli.exe.old2" "command"
  !insertmacro Mark $H1 $D1 "$INSTDIR\${NAME}.exe" "app"
  !insertmacro Mark $H2 $D2 "$INSTDIR\${NAME}.exe.old" "app"
  !insertmacro Mark $H3 $D3 "$INSTDIR\${NAME}.exe.old2" "app"
  !insertmacro Mark $H4 $D4 "$INSTDIR\${NAME}-cli.exe" "command"
  !insertmacro Mark $H5 $D5 "$INSTDIR\${NAME}-cli.exe.old" "command"
  !insertmacro Mark $H6 $D6 "$INSTDIR\${NAME}-cli.exe.old2" "command"
  ${If} $Stop != ""
    !insertmacro Unmark $H1 $D1 "${NAME}.exe"
    !insertmacro Unmark $H2 $D2 "${NAME}.exe.old"
    !insertmacro Unmark $H3 $D3 "${NAME}.exe.old2"
    !insertmacro Unmark $H4 $D4 "${NAME}-cli.exe"
    !insertmacro Unmark $H5 $D5 "${NAME}-cli.exe.old"
    !insertmacro Unmark $H6 $D6 "${NAME}-cli.exe.old2"
  ${EndIf}
  !insertmacro Let $H1
  !insertmacro Let $H2
  !insertmacro Let $H3
  !insertmacro Let $H4
  !insertmacro Let $H5
  !insertmacro Let $H6
  ${If} $Stop == "mark"
    ; A mark refused: running (a running exe cannot be opened for writing: 32), or something else.
    System::Call 'kernel32::CreateFileW(w "$R9", i 0x40000000, i 7, p 0, i 3, i 0, p 0) p .r0 ?e'
    Pop $1
    ${If} $0 = -1
    ${AndIf} $1 = 32
      StrCpy $Stop "busy"
    ${Else}
      ${If} $0 != -1
        System::Call 'kernel32::CloseHandle(p r0)'
      ${EndIf}
      StrCpy $Stop "error"
    ${EndIf}
  ${EndIf}
  ${If} $Stop != ""
  ${AndIf} $Lost != ""
    MessageBox MB_OK|MB_ICONEXCLAMATION "${NAME} could not be uninstalled (one of its files is running or open in another program), and these may already be gone from $INSTDIR:$Lost. Install ${NAME} again to put them back, then uninstall." /SD IDOK
    SetErrorLevel 3
    Abort
  ${EndIf}
  ${If} $Stop == "busy"
  ${AndIf} $StopWho == "app"
    MessageBox MB_OK|MB_ICONEXCLAMATION "${NAME} is running or open in another program. Close it, then uninstall again. Nothing was removed." /SD IDOK
    SetErrorLevel 3
    Abort
  ${EndIf}
  ${If} $Stop == "busy"
    MessageBox MB_OK|MB_ICONEXCLAMATION "A ${NAME} command is still running, or ${NAME}-cli.exe is open in another program. Let it finish or close it, then uninstall again. Nothing was removed." /SD IDOK
    SetErrorLevel 3
    Abort
  ${EndIf}
  ${If} $Stop == "error"
    MessageBox MB_OK|MB_ICONEXCLAMATION "${NAME} could not be uninstalled: Windows refused to let its files go (error $StopErr). Nothing was removed." /SD IDOK
    SetErrorLevel 3
    Abort
  ${EndIf}
  ; The handles are closed: the six are gone. Said plainly if one is still there after all.
  StrCpy $R9 ""
  !insertmacro Left "${NAME}.exe"
  !insertmacro Left "${NAME}.exe.old"
  !insertmacro Left "${NAME}.exe.old2"
  !insertmacro Left "${NAME}-cli.exe"
  !insertmacro Left "${NAME}-cli.exe.old"
  !insertmacro Left "${NAME}-cli.exe.old2"
  ${If} $R9 != ""
    MessageBox MB_OK|MB_ICONEXCLAMATION "The uninstall is incomplete: these are still in $INSTDIR:$R9. Uninstall again." /SD IDOK
    SetErrorLevel 3
    Abort
  ${EndIf}
  Delete "$INSTDIR\${NAME}.exe.new"
  Delete "$INSTDIR\${NAME}-cli.exe.new"
  Delete "$INSTDIR\LICENSE.txt"
  Delete "$INSTDIR\THIRD-PARTY-NOTICES.txt"
  Delete "$INSTDIR\uninstall.exe"
  Delete "$SMPROGRAMS\${NAME}.lnk"
  RMDir "$INSTDIR"
  DeleteRegKey HKCU "${UNINSTALL_KEY}"
  ${If} ${FileExists} "$INSTDIR\${NAME}-data\*.*"
    DetailPrint "Your settings were kept in $INSTDIR\${NAME}-data."
    MessageBox MB_OK|MB_ICONINFORMATION "${NAME} is uninstalled. Your settings were kept in $INSTDIR\${NAME}-data. Delete that folder if you don't need them any more." /SD IDOK
  ${EndIf}
SectionEnd
