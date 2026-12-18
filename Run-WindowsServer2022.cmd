@echo off
setlocal
set "PS=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
set "SELF=%~f0"
set "ARGS=%*"
set "RAW_URL=https://raw.githubusercontent.com/jyu6058-eng/windows-server-2022/main/Invoke-WindowsServer2022.ps1"

"%SystemRoot%\System32\net.exe" session >nul 2>&1
if %errorlevel% neq 0 (
    echo Requesting Administrator privileges...
    "%PS%" -NoProfile -Command "$q=[char]34; $extra=''; if($env:ARGS){$extra=' '+$env:ARGS}; $a='/d /c '+$q+$q+$env:SELF+$q+$extra+$q; Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\cmd.exe') -Verb RunAs -ArgumentList $a"
    exit /b %errorlevel%
)

if exist "%~dp0Invoke-WindowsServer2022.ps1" (
    "%PS%" -NoExit -NoProfile -ExecutionPolicy Bypass -File "%~dp0Invoke-WindowsServer2022.ps1" %*
) else (
    if exist "%SystemRoot%\System32\curl.exe" (
        "%SystemRoot%\System32\curl.exe" -fsSLo "%TEMP%\Invoke-WindowsServer2022.ps1" "%RAW_URL%"
    ) else (
        "%PS%" -NoProfile -Command "[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072; Invoke-WebRequest -UseBasicParsing -Uri $env:RAW_URL -OutFile (Join-Path $env:TEMP 'Invoke-WindowsServer2022.ps1')"
    )
    if %errorlevel% neq 0 (
        echo Failed to download Invoke-WindowsServer2022.ps1 from GitHub.
        pause
        exit /b %errorlevel%
    )
    "%PS%" -NoExit -NoProfile -ExecutionPolicy Bypass -File "%TEMP%\Invoke-WindowsServer2022.ps1" %*
)
endlocal
