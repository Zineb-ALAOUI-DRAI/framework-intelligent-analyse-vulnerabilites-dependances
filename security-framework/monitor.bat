@echo off
REM ============================================================
REM  Surveillance des dependances - un passage (Planificateur Windows)
REM  Re-scanne les SBOM en base, envoie le mail d'alerte s'il y a
REM  du nouveau, puis se ferme. monitor --once ne recalcule pas
REM  l'atteignabilite, donc JAVA_HOME n'est pas necessaire ici.
REM ============================================================
cd /d "C:\Users\alaou\Downloads\vulnshop\vulnshop\security-framework"
if not exist logs mkdir logs
".venv\Scripts\python.exe" scripts\monitor.py --once >> "logs\monitor.log" 2>&1
