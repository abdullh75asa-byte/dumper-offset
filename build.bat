@echo off
setlocal EnableExtensions EnableDelayedExpansion
cd /d "%~dp0"

set "SRC=offset_dumper.cpp"
set "OUT=offset_dumper.exe"
set "LOG=build_log.txt"
set "JSON=build_offsets.json"
set "CFLAGS=/nologo /std:c++17 /utf-8 /O2 /EHsc /MT /W3 /GS /Gy /Gw /permissive- /Fo:obj\ "
set "LFLAGS=/MACHINE:X64 /SUBSYSTEM:CONSOLE /OPT:REF /OPT:ICF shell32.lib user32.lib advapi32.lib"

set "MODE=%~1"
if /i "%MODE%"=="dump" set "MODE=run"
if /i "%MODE%"=="test" set "MODE=verify"

echo ============================================
echo  offset_dumper - x64 build   [mode=%MODE%]
echo ============================================
echo.

if /i "%MODE%"=="help"   goto :usage
if /i "%MODE%"=="clean"  goto :clean
if /i "%MODE%"=="verify" goto :verifypre
if /i "%MODE%"=="run"    goto :pre
if /i "%MODE%"=="replay" goto :pre
if not "%MODE%"=="" goto :usage
goto :pre

:usage
echo usage: build.bat [run ^| verify ^| replay ^<hex^> ^| clean ^| help]
echo.
echo   (no arg)      build only
echo   run           build then launch the dumper in-game
echo   run --replay 0xADDR   build then launch with a forced ReplayInterface
echo   verify        build then re-validate build_offsets.json
echo   clean         delete build artifacts and logs
goto :done

:clean
echo [i] cleaning...
if exist "obj" rd /s /q "obj" >nul 2>nul
if exist "%OUT%" del /f /q "%OUT%" >nul 2>nul
if exist "%LOG%" del /f /q "%LOG%" >nul 2>nul
if exist "*.obj" del /f /q "*.obj" >nul 2>nul
if exist "*.pdb" del /f /q "*.pdb" >nul 2>nul
if exist "dumper.log" del /f /q "dumper.log" >nul 2>nul
echo [OK] clean.
goto :done

:verifypre
if not exist "%JSON%" (
    echo [X] %JSON% missing - run a dump first.
    goto :fail
)

:pre
if not exist "%SRC%" (
    echo [X] %SRC% not found next to this script.
    goto :fail
)

if defined PROCESSOR_ARCHITEW6432 echo [^!] this cmd is 32-bit - cl must still target x64, continuing

rem ---- toolchain
where cl.exe >nul 2>nul
if not errorlevel 1 goto :toolok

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

:toolok
rem ---- confirm the compiler really produces x64 (top level, no block: parens stay literal)
where dumpbin.exe >nul 2>nul
if errorlevel 1 goto :archdone

echo int main(void){return 0;} > "%TEMP%\_archchk.c"
cl /nologo /c "%TEMP%\_archchk.c" /Fo:"%TEMP%\_archchk.obj" >nul 2>nul
if not exist "%TEMP%\_archchk.obj" goto :archclean

dumpbin /nologo /headers "%TEMP%\_archchk.obj" 2>nul | find /i "machine (x64)" >nul
if errorlevel 1 echo [X] cl is not targeting x64 - open a x64 prompt or fix vcvars64.
if errorlevel 1 goto :archfail

:archclean
del /q "%TEMP%\_archchk.c" "%TEMP%\_archchk.obj" >nul 2>nul
goto :archdone

:archfail
del /q "%TEMP%\_archchk.c" "%TEMP%\_archchk.obj" >nul 2>nul
goto :fail

:archdone
rem ---- compile
echo [i] compiling x64...
if exist "obj" rd /s /q "obj" >nul 2>nul
mkdir "obj" >nul 2>nul
if exist "%OUT%" del /f /q "%OUT%" >nul 2>nul
if exist "%OUT%" (
    echo [^!] could not delete %OUT% - close it if it is running.
    goto :fail
)
if exist "*.obj" del /f /q "*.obj" >nul 2>nul

cl %CFLAGS%"%SRC%" /link %LFLAGS% /PDB:"obj\%~n0.pdb" /OUT:"%OUT%" > "%LOG%" 2>&1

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

rem ---- warning report (non fatal)
find /i "warning" "%LOG%" >nul 2>nul
if not errorlevel 1 for /f %%c in ('find /c /i "warning" ^< "%LOG%"') do echo [^!] warnings: %%c  (see %LOG%)

del /f /q "obj\*.obj" >nul 2>nul
echo.
echo [OK] built %OUT%
for %%f in ("%OUT%") do echo      size: %%~zf bytes   date: %%~tf
echo      log:  %LOG%
echo.

if /i "%MODE%"=="verify" goto :doverify
if /i "%MODE%"=="run"    goto :dorun
if /i "%MODE%"=="replay" goto :doreplay

echo Next: spawn in a server, then:  %OUT%
echo Then:  %OUT% verify %JSON%
goto :done

:doverify
echo [i] verifying %JSON% ...
"%OUT%" verify "%JSON%"
set "RC=!ERRORLEVEL!"
echo.
if not "!RC!"=="0" echo [^!] verify returned !RC! - check dumper.log
goto :done

:dorun
echo [i] launching %OUT% ...
"%OUT%"
goto :done

:doreplay
if "%~2"=="" (
    echo [X] replay mode needs an address: build.bat replay 0x1FBD4F0
    goto :fail
)
echo [i] launching with forced replay %~2 ...
"%OUT%" --replay %~2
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
