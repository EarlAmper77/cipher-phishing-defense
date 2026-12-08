Set WshShell = CreateObject("WScript.Shell")
Set fso = CreateObject("Scripting.FileSystemObject")
currentDir = fso.GetParentFolderName(WScript.ScriptFullName)

backendDir = currentDir & "\backend"
WshShell.CurrentDirectory = backendDir
WshShell.Run "python -m uvicorn main:app --host 127.0.0.1 --port 8000", 0, False

