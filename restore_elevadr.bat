@echo off
setlocal
cd /d "%~dp0"
if "%~1"=="" (
  echo Usage: restore_elevadr.bat ^<backup^> --yes [--allow-unencrypted]
  echo Restore replaces the current eleVADR MongoDB database and storage directory.
  exit /b 2
)
if /I not "%~2"=="--yes" (
  echo ERROR: Restore is destructive. Re-run with --yes after validating the backup.
  exit /b 2
)
call check_elevadr_database.bat
if errorlevel 1 exit /b 1
rem Set ELEVADR_BACKUP_PASSPHRASE first for encrypted backups. A plain (unencrypted) archive
rem cannot be authenticated, so restoring one needs the extra --allow-unencrypted confirmation.
python -m backend.auth.env_runner backend.auth.backup_restore restore "%~1" --yes %3
exit /b %errorlevel%
