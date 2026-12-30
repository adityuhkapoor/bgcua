' bgcua_win_launch.vbs - Zero-console Windows Session-1 launcher
' Runs a target executable/script via WScript.Shell with WindowStyle = 0 (SW_HIDE)
' so SSH / schtasks NEVER flashes a visible console window on the desktop user's screen.
'
' Usage:
'   wscript.exe //B //NoLogo bgcua_win_launch.vbs [--self-delete] <command...>
Option Explicit
On Error Resume Next

Dim args, i, selfDelete, cmdLine, arg, sh, fso, rc
Set args = WScript.Arguments
If args.Count = 0 Then
    WScript.Quit 2
End If

selfDelete = False
cmdLine = ""
For i = 0 To args.Count - 1
    arg = args(i)
    If i = 0 And LCase(arg) = "--self-delete" Then
        selfDelete = True
    Else
        If cmdLine <> "" Then cmdLine = cmdLine & " "
        If InStr(arg, " ") > 0 Or InStr(arg, vbTab) > 0 Or InStr(arg, """") > 0 Then
            cmdLine = cmdLine & """" & Replace(arg, """", """""") & """"
        Else
            cmdLine = cmdLine & arg
        End If
    End If
Next

If cmdLine = "" Then
    WScript.Quit 2
End If

Set sh = CreateObject("WScript.Shell")
' WindowStyle = 0 (completely hidden), bWaitOnReturn = True
rc = sh.Run(cmdLine, 0, True)
If Err.Number <> 0 Then
    rc = 1
    Err.Clear
End If

If selfDelete Then
    Set fso = CreateObject("Scripting.FileSystemObject")
    If fso.FileExists(WScript.ScriptFullName) Then
        fso.DeleteFile WScript.ScriptFullName, True
    End If
End If

WScript.Quit rc
