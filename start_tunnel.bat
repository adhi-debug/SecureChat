@echo off
pushd "%~dp0"

echo ========================================================
echo  Starting SecureChat + Permanent ngrok Tunnel...
echo ========================================================
echo.

docker info >nul 2>&1
if errorlevel 1 (
    echo ERROR: Docker is not available or its engine is not running.
    echo Start Docker Desktop, wait for the engine to finish starting, then retry.
    goto failed
)

docker compose up -d --build
if errorlevel 1 (
    echo.
    echo ERROR: SecureChat could not be started. Review the Docker error above.
    goto failed
)

echo.
docker compose ps
echo.
echo ========================================================
echo  Your ngrok domain is configured in .env.
echo  Check ngrok status/logs with: docker compose logs -f ngrok
echo ========================================================
echo.
echo If the link is offline, check the ngrok container:
echo docker compose logs --tail=100 ngrok
echo.
pause
popd
exit /b 0

:failed
echo.
pause
popd
exit /b 1
