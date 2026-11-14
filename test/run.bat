@echo off
rem Offline test of Conviction.Guard: a fake game (Conviction_game.exe) and three fake mods that hook
rem the same code, chain, clash and crash. Run build.bat Guard first.
setlocal
for %%I in ("%~dp0..\..\..") do set "ROOT=%%~fI"
if not exist "%ROOT%\out\scripts\Conviction.Guard.asi" (
    echo Run build.bat Guard first. 1>&2
    exit /b 2
)
call "%ROOT%\common\msvc.bat"
if errorlevel 1 exit /b 1
set "OBJ=%ROOT%\out\obj\Guard-tests"
if exist "%OBJ%" rmdir /s /q "%OBJ%"
mkdir "%OBJ%\scripts"
copy /y "%ROOT%\out\scripts\Conviction.Guard.*" "%OBJ%\scripts\" >nul
for %%M in (ModA ModB ModC) do (
    cl /nologo /O1 /MT /LD "%~dp0guard_mod.cpp" /Fo"%OBJ%\%%M.obj" /Fe"%OBJ%\scripts\%%M.asi" /link /DYNAMICBASE >nul
    if errorlevel 1 exit /b 1
)
cl /nologo /O1 /MT /EHsc "%~dp0guard_test.cpp" /Fo"%OBJ%\\" /Fe"%OBJ%\Conviction_game.exe" /link /DYNAMICBASE:NO >nul
if errorlevel 1 exit /b 1
"%OBJ%\Conviction_game.exe"
