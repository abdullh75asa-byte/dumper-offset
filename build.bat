@echo off
setlocal EnableExtensions EnableDelayedExpansion
cd /d "%~dp0"

set "SRC=offset_dumper.cpp"
set "OUT=offset_dumper.exe"
set "LOG=build_log.txt"

echo ============================================
echo  offset_dumper - x64 build
echo ============================================
echo.

if not exist "%SRC%" (
    echo [X] %SRC% not found next to this script.
    goto :fail
)

where cl.exe >nul 2>nul
if not errorlevel 1 goto :compile

set "VSW=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if not exist "%VSW%" (
    echo [X] vswhere.exe not found - install VS with "Desktop development with C++".
    goto :fail
)

set "VSDIR="
for /f "usebackq delims=" %%i in (`"%VSW%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "VSDIR=%%i"

if not defined VSDIR (
    echo [X] No VS install with the C++ x64 toolset found.
    goto :fail
)

set "VCVARS=%VSDIR%\VC\Auxiliary\Build\vcvars64.bat"
if not exist "%VCVARS%" (
    echo [X] vcvars64.bat missing: "%VCVARS%"
    goto :fail
)

echo [i] using VS at: %VSDIR%
echo [i] loading x64 environment...
call "%VCVARS%" >nul 2>nul
if errorlevel 1 (
    echo [X] vcvars64.bat failed.
    goto :fail
)

where cl.exe >nul 2>nul
if errorlevel 1 (
    echo [X] cl.exe still not available after vcvars64.
    goto :fail
)

:compile
echo [i] compiling x64...
if exist "%OUT%" del /q "%OUT%"
if exist "*.obj" del /q "*.obj"

cl /nologo /std:c++17 /O2 /EHsc /MT /W3 "%SRC%" /link /MACHINE:X64 /SUBSYSTEM:CONSOLE shell32.lib user32.lib advapi32.lib /OUT:"%OUT%" > "%LOG%" 2>&1

if errorlevel 1 (
    echo.
    echo [X] BUILD FAILED - see %LOG%
    type "%LOG%"
    goto :fail
)
if not exist "%OUT%" (
    echo [X] link produced no %OUT% - see %LOG%
    type "%LOG%"
    goto :fail
)

del /q "*.obj" >nul 2>nul
echo.
echo [OK] built %OUT%
for %%f in ("%OUT%") do echo      size: %%~zf bytes   date: %%~tf
echo.

if /i "%~1"=="run"    ( echo [i] launching... & "%OUT%" & goto :done )
if /i "%~1"=="verify" ( if exist "build_offsets.json" ( "%OUT%" verify build_offsets.json ) else ( echo [X] build_offsets.json missing ) & goto :done )

echo Next: run it in-game (in a server, spawned):  %OUT%
echo Then:  %OUT% verify build_offsets.json
goto :done

:fail
echo.
echo Build aborted.
pause
exit /b 1

:done
echo.
pause
exit /b 0