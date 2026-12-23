@echo off
setlocal
set "GCC=gcc"
where gcc >nul 2>nul
if errorlevel 1 (
    if exist "C:\Program Files\JetBrains\CLion 2024.2.2\bin\mingw\bin\gcc.exe" (
        set "PATH=C:\Program Files\JetBrains\CLion 2024.2.2\bin\mingw\bin;%PATH%"
        set "GCC=gcc"
    )
)

if not exist data mkdir data
if not exist results mkdir results

"%GCC%" -std=c11 -O2 -Wall -Wextra -Wpedantic -Iinclude ^
    src\main.c src\log_types.c src\metrics.c src\algorithms.c src\triage.c src\log_io.c src\benchmark.c src\tests.c ^
    -o log_analyzer.exe -lpsapi -lm

if errorlevel 1 (
    echo [HATA] Derleme basarisiz!
    exit /b 1
)
echo [OK] Derleme basarili: log_analyzer.exe
