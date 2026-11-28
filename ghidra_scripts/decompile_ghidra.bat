@echo off
setlocal
rem Decompile one binary with Ghidra headless and write the pseudocode out.
rem
rem   decompile_ghidra.bat <exe> <output.jsonl> [project-dir] [project-name]
rem
rem The project directory is kept between runs so the analysis is done
rem once: re-importing the same binary means paying for the analysis
rem again, and the analysis is the slow part.

set "GHIDRA=E:\ghidra_12.2_PUBLIC_20261016\ghidra_12.2_PUBLIC"
set "JAVA_HOME=E:\jdk-25.0.5.0.2_windows-x64_bin\jdk-25.0.5.0.2"
set "SCRIPTS=E:\RobloxClientRecomp\rcr\ghidra_scripts"

set "EXE=%~1"
set "OUT=%~2"
set "PROJ=%~3"
if "%PROJ%"=="" set "PROJ=%TEMP%\rcr-ghidra-projects"
set "NAME=%~4"
if "%NAME%"=="" set "NAME=rcrproj"

if not exist "%PROJ%" mkdir "%PROJ%"

echo importing %EXE
call "%GHIDRA%\support\analyzeHeadless.bat" "%PROJ%" %NAME% ^
    -import "%EXE%" ^
    -scriptPath "%SCRIPTS%" ^
    -postScript DecompDump.java "%OUT%" ^
    -deleteProject ^
    -max-cpu 4
echo done: %OUT%
