@echo off
setlocal
rem Builds NanoAV.exe with the .NET Framework 4.x C# compiler (C# 5, .NET 4.8 runtime, x64).
set CSC=%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe
if not exist "%CSC%" (echo csc.exe not found & exit /b 1)

cd /d "%~dp0"
if not exist bin mkdir bin
"%CSC%" /nologo /target:winexe /platform:x64 /optimize+ /debug- /langversion:5 /warn:0 ^
  /win32manifest:src\NanoApp.manifest /out:bin\NanoAV.exe ^
  /reference:System.dll /reference:System.Core.dll /reference:System.Management.dll /reference:System.Security.dll /reference:System.ServiceProcess.dll /reference:System.Net.Http.dll /reference:System.Windows.Forms.dll /reference:System.Drawing.dll ^
  src\*.cs
if errorlevel 1 exit /b 1
echo Built bin\NanoAV.exe
