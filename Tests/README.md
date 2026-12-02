# Monitoring V1 developer test tools

Keep this Tests directory at the repository root. Scripts use Windows PowerShell 5.1 unless noted. Run from an authorized development environment with least-privilege accounts. No test runs automatically. Output can contain private inventory, serial numbers and event data; never commit it. Results/ is ignored. Use a read-only SQL login and select the correct database in SSMS for Database scripts.

## Tests

- Database/Test-WindowsEventGrouping.sql: original Windows counter and index check.
- Database/Test-EventDeduplication.sql: event row counts (optional collector filter), global duplicate groups and unique-index inspection. No data changes. Duplicate counts should be zero; inspect expected indexes manually.
- Dashboard/Test-DashboardApi.ps1: JSON smoke test with current Windows identity; requires authorized customer with inventory. HTTP is supported for existing LAN deployments; prefer HTTPS. Example: `powershell.exe -NoProfile -File .\Dashboard\Test-DashboardApi.ps1 -BaseUrl https://dashboard.example.test -ExpectedCustomerId 1`.
- Dashboard/Test-DashboardPublishIntegrity.ps1: compares source and publish app.js SHA256, optionally `-DeployedRoot <path>`. Not a complete deployment verification.
- Hardware/Test-RedfishHardware.ps1: prompts for credential per host, GET-only inventory and log sampling; `-Targets bmc.example.test` (or multiple names from PowerShell). TLS verification on by default; `-SkipCertificateCheck` only for isolated lab. Original scanner examines first system and limited log entries; incomplete endpoint support is possible. CSV is written to Results by default. Do not share raw output publicly.
- Diagnostics/Test-TcpConnectivity.ps1: `-ComputerName server.example.test -Ports 443,5986` (from PowerShell); TCP only, not application authentication.
- Diagnostics/Test-PublishOutputs.ps1: checks expected EXE/DLL/runtime files in five Release_V1.1 outputs; no runtime execution. Paths assume current repository layout.

## Maintenance — NOT tests

Do not run these as part of automated tests. Reset-CollectorEvents.sql preserves the original destructive reset and global schema/index changes, but requires explicit collector ID, Apply=1 and confirmation phrase. Preview first, full backup, stop ingestion and review incoming/archive replay. Do not run on production without authorization. Global index creation can fail if other customers have duplicates. Select database explicitly.

Deploy-DashboardToIIS.ps1 replaces the old publish/deploy script: requires explicit publish, IIS, pool and backup paths; preview default, -Apply to change IIS. Does not build/publish; preserves existing root appsettings*.json and web.config, copies without removing stale files, does not automatically roll back. On copy/verification failure the pool is left stopped; operator must restore backup manually. Backup may contain secrets; store outside repo with restricted ACL. Verify the pool is dedicated and run API smoke test afterwards.

## Validation status

Source transformation and static review only. Windows PowerShell, SQL Server, Redfish and IIS runtime tests have not been executed here. Verify on a disposable environment before production. No credentials or environment-specific addresses intentionally included. Project configuration and publish profiles were sanitized separately for the repository handover.
