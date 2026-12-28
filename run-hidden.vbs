Set WshShell = CreateObject("WScript.Shell")
WshShell.CurrentDirectory = "c:\Users\Lenovo\OneDrive\Music\Desktop\project"
WshShell.Run "cmd /c node server.js >> dmp-server.log 2>&1", 0, False
