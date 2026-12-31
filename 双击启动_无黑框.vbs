' Windows 静默启动器：隐藏控制台黑框运行 exe
' 双击本文件即可启动工具（推荐）
Set WshShell = CreateObject("WScript.Shell")
Set fso = CreateObject("Scripting.FileSystemObject")

' 获取脚本所在目录
strDir = fso.GetParentFolderName(WScript.ScriptFullName)
strExe = strDir & "\批量加解密工具_Windows.exe"

If Not fso.FileExists(strExe) Then
    MsgBox "未找到 批量加解密工具_Windows.exe" & vbCrLf & _
           "请确保本 vbs 文件与 exe 放在同一目录。", vbExclamation, "启动失败"
    WScript.Quit
End If

' 0 = 隐藏窗口运行
WshShell.Run """" & strExe & """", 0, False
