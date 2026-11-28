@echo off
setlocal
rem Usage: run_android_ghidra_export.bat <so-path> <client-name>
set "GHIDRA=E:\ghidra_12.2_PUBLIC_20261016\ghidra_12.2_PUBLIC"
set "JAVA_HOME=E:\jdk-25.0.5.0.2_windows-x64_bin\jdk-25.0.5.0.2"
set "SCRIPTS=E:\RobloxClientRecomp\rcr\scripts"
set "LIBDIR=E:\RobloxClientRecomp\Minecraft - Pocket Edition 0.13.2 (780130201) (x86)\lib\x86"
set "PROJROOT=E:\RobloxClientRecomp\rcr\work"
set "OUTROOT=E:\RobloxClientRecomp\rcr\out"

set "SO=%~1"
set "CLIENT=%~2"
set "PROJECT=%PROJROOT%\ghidra_%CLIENT%"
set "OUT=%OUTROOT%\%CLIENT%\ghidra_export"

if not exist "%OUT%" mkdir "%OUT%"
if not exist "%PROJECT%" mkdir "%PROJECT%"

echo [%CLIENT%] importing %SO% > "%OUT%\_export.log" 2>&1
call "%GHIDRA%\support\analyzeHeadless.bat" "%PROJECT%" "%CLIENT%" ^
    -import "%SO%" ^
    -scriptPath "%SCRIPTS%" ^
    -postScript ghidra_rcr_export.java "%OUT%" ^
    -deleteProject ^
    -max-cpu 6 >> "%OUT%\_export.log" 2>&1
echo [%CLIENT%] exit=%ERRORLEVEL% >> "%OUT%\_export.log" 2>&1
