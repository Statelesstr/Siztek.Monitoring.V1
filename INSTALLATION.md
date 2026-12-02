# Monitoring Platform — Installation & Deployment Guide

**Release:** V1.1 | **Audience:** Developers and system administrators | **Status:** Developer handover; deployment validation required

This guide describes the intended installation sequence from a clean source checkout to an operational monitoring environment. Build, Collector publishing, Dashboard publishing and Collector installer generation were demonstrated during handover. A clean database installation, Central service registration and end-to-end deployment have not been validated. Steps marked **Developer validation required** are not guaranteed installation procedures.

## 1. Deployment overview

```text
Monitored location                        Central environment
Windows / VMware / Backup / Hardware     SQL Server
              |                               ^
       Collector Worker ---- transport ---> Central.DB.Insert.Service
              ^                               |
       Configurator                    Dashboard + Alert service
```

The diagram is logical; confirm the actual transport, authentication, ports and file/API endpoints from the current source and configuration. Do not assume that an earlier architecture proposal describes the implemented transport.

Install and validate the Central environment first, then register and configure a test Collector, then validate ingestion, Dashboard and alerts. Keep production systems isolated until acceptance tests pass.

## 2. Prepare the developer workstation

- Windows x64, Visual Studio with **.NET desktop development** and **ASP.NET and web development** workloads.
- .NET 10 SDK, accessible NuGet package sources, Git access to the repository.
- Inno Setup 6 or 7 with `ISCC.exe` discoverable by the packaging script.
- SQL Server management tools (for example SSMS), and authorized lab infrastructure.

Clone into a short local path outside OneDrive, for example `C:\GitHub\Monitoring`. Open the root `.slnx` file. Check installed SDKs with `dotnet --list-sdks`. Review SDK selection on clean checkout; do not change target frameworks simply because a newer SDK is installed.

Restore packages, choose **Release**, then **Build > Rebuild Solution**. Expect six projects to build. Audit dependencies with `dotnet list package --vulnerable --include-transitive` from the solution directory. Resolve security warnings and document package versions before release; do not blindly upgrade major versions. Confirm the solution references projects inside the checkout, not older copies elsewhere.

## 3. Publish all five applications

In Solution Explorer, right-click each executable project and select **Publish**. Choose its saved folder profile. If missing, create a Folder profile using the table below. Each project is published separately; `Collector.Core` is a referenced library and is not published independently.

| Project | Target framework | Folder relative to project directory |
|---|---|---|
| Infrastructure.CollectorV1 | net10.0-windows | `..\Release_V1.1\Collector\` |
| Collector.Configurator | net10.0-windows | `..\Release_V1.1\Configurator\` |
| Central.DB.Insert.Service | net10.0 | `..\Release_V1.1\Central\` |
| Siztek.Infrastructure.Dashboard | net10.0-windows | `..\Release_V1.1\Dashboard\` |
| Siztek.Infrastructure.AlertV1 | net10.0 | `..\Release_V1.1\Alert\` |

For every profile: Release, self-contained, win-x64; single-file, trimming and ReadyToRun disabled. Preserve the actual project framework. Save portable `.pubxml` profiles under `Properties/PublishProfiles`; do not commit `.pubxml.user` or secrets. Do not embed a workstation-specific SQL connection string in a publish profile.

If the Dashboard profile is not visible, verify the ASP.NET web workload. A profile named `FolderProfile` can also be invoked from its project directory with `dotnet publish -c Release -p:PublishProfile=FolderProfile`.

If publish fails with MSB3231/access denied, stop processes using the output directory and check permissions. The handover succeeded with **Delete all existing files prior to publish** disabled; this can retain obsolete files. Before producing a release, clean the dedicated output folder manually after confirming it contains only generated files, and republish. Long-path errors in `obj` can be avoided by using a short checkout path and rebuilding generated files.

From the repository root, inspect publish outputs:

```powershell
powershell.exe -NoProfile -File .\Tests\Diagnostics\Test-PublishOutputs.ps1
```

This verifies file presence only. Do not package outputs containing customer configuration or credentials.

## 4. Prepare Central infrastructure

**Developer validation required.** Provision a Windows host (or isolated hosts) for ingestion, Dashboard and alert processing, plus a compatible SQL Server instance. Establish DNS, TLS certificates, network reachability, service accounts, secure storage, disk space, logging and backups. Confirm the actual Windows and SQL versions supported by the implementation. Use a dedicated SQL database and least-privilege identities; do not use a domain administrator account for routine services.

### 4.1 Database

No initial database creation or migration package is included. The developer must derive or obtain the baseline schema from the implementation and authorized schema exports, prepare a repeatable initialization procedure and validate tables, keys, indexes and permissions. Do not use customer data as seed data. SQL diagnostics in `Tests/Database/` require an existing compatible database; maintenance reset scripts are destructive and are not installation steps.

### 4.2 Configuration

Review actual configuration files and startup code for each Central project. Set the correct SQL host, database and authentication, ingestion endpoint or file paths, Dashboard hosting settings, alert destinations and credentials. Configuration keys are intentionally not invented here. Use environment-specific configuration and approved secret storage. Restrict ACLs on configuration and incoming/archive directories; never commit credentials or production inventory.

The shipped appsettings.json files are generic templates. Set these keys in the deployed application's configuration (or use the standard .NET environment variable names shown below). Keep actual values outside Git.

| Component | Configuration keys |
|---|---|
| Central | `ConnectionStrings:SiztekMonitoring`, `Monitoring:RootPath`, `Monitoring:IncomingPath`, `Monitoring:ArchivePath`, `Monitoring:ErrorPath`, `Monitoring:LogPath` |
| Dashboard | `ConnectionStrings:SiztekMonitoring`, `Dashboard:OperatorGroup`, `Dashboard:CustomerGroups` (customer ID to Windows group mapping) |
| Dashboard report mail | `Dashboard:EventReportEmail:Enabled`, `TenantId`, `ClientId`, `CertificateThumbprint`, `Sender`, `AllowedRecipientDomains` (under the same section) |
| Alert | `SiztekAlert:ConnectionString`, `SiztekAlert:Root`, `SiztekAlert:EngineEnabled`, `SiztekAlert:DeliveryEnabled`, `SiztekAlert:Graph` (TenantId, ClientId, CertificateThumbprint, Sender, To, Cc) |

Examples of environment variable names: `ConnectionStrings__SiztekMonitoring`, `Dashboard__OperatorGroup`, `Dashboard__CustomerGroups__1`, `SiztekAlert__Graph__To__0`. Use a real SQL connection string with encryption and trusted certificate validation; no live credentials are supplied. Graph requires environment-specific certificate and app permissions. Configure Windows Authentication and customer group access before testing API access. Keep email disabled until configuration and recipient scope are verified. `Monitoring:VMwareReconciliation:EnableDelete` is false in the handover template; enable only after inventory reconciliation is verified.

Existing code includes TLS certificate-validation bypasses in some hardware/VMware clients; review and remediate trust handling before production. Verify SFTP host identity checks, secret storage and tenant isolation.

Validate SQL connections under the actual service identity. Prefer trusted certificates and encrypted connections; do not copy development certificate bypass settings into production.

## 5. Install Central components

**Developer validation required.** There is no verified unified Central installer in this handover. Deploy published files to dedicated directories outside the source checkout; retain environment-specific configuration separately and back it up.

### 5.1 Central ingestion

Copy the contents of Central `Release_V1.1\Central` to the intended deployment directory. Configure the database connection, incoming data location/transport and any processing/archive settings required by the actual code. Startup code registers Windows Service hosting with the name `Siztek Central DB Insert Service`; verify the actual SCM name and service identity in the target environment. Register it using the validated service deployment method; do not guess service registration arguments. Start and inspect logs, connectivity and permissions. Confirm that malformed or repeated input is handled safely in a lab.

### 5.2 Dashboard

Copy Central `Release_V1.1\Dashboard` to a dedicated application directory. For IIS hosting, provision IIS, a compatible ASP.NET Core Hosting Bundle/ASP.NET Core Module (even for self-contained IIS deployments), a dedicated application pool and a site with an appropriate HTTPS binding. Configure the pool for ASP.NET Core hosting and the application authentication model, and grant only necessary file and SQL permissions to the identity. Validate `web.config`, hosting model and environment configuration. Alternatively, validate an authorized standalone hosting configuration if supported by the application. Open the configured site and inspect application logs. Confirm unauthorized users cannot access customer data.

The optional `Tests/Maintenance/Deploy-DashboardToIIS.ps1` is for updating an already configured IIS destination, not provisioning IIS. It previews by default and requires explicit paths and `-Apply` to modify deployment files. It preserves existing root configuration, does not remove stale files or automatically roll back; review its README before use.

### 5.3 Alert service

Copy Central `Release_V1.1\Alert` into its own deployment directory. Configure SQL access, alert destinations, credentials and any rule/schedule options defined by the implementation. Startup code registers Windows Service hosting with the name `SiztekAlertService`; verify registration and service identity before installing. Initially route notifications only to test recipients. Start after Central ingestion is healthy and verify alert evaluation, delivery, suppression and recovery behavior before enabling production destinations.

## 6. Generate the Collector installer

On the development workstation, publish Collector and Configurator as described in section 3. In the Collector parent directory verify that the following files exist:

```text
Siztek.Infrastructure.CollectorV1/
  Release_V1.1/Collector/
  Release_V1.1/Configurator/
  Build-Server-Installer.cmd
  Build-Server-Installer.ps1
  SiztekCollectorServer.iss
```

Double-click `Build-Server-Installer.cmd`. It sets the working directory and launches PowerShell with a process-scoped execution policy bypass. Review the script before running. The PowerShell script validates existing published binaries and runtimes, locates Inno Setup and calls its compiler; it does not build or publish. It compiles to a temporary directory and replaces the previous installer only after successful compilation.

Expected output: `InstallerOutput\SiztekCollectorServerV1Setup.exe` under the Collector parent directory. Confirm success in the console and verify the newly generated executable. Inno Setup is needed only on the build machine. The installer uses self-contained outputs, so separate .NET runtime installation is not expected on the Collector host. Review version metadata before distributing: the current `.iss` sets AppVersion to `1.0.0`, although the release folder is V1.1. Keep the existing AppId and service identity unless a deliberate upgrade/migration is planned.

## 7. Install and configure a test Collector

**Developer validation required.** Use an authorized x64 Windows Server 2019/2022/2025 lab host with Desktop Experience, as intended by the installer. The actual installer performs a server/build-range check, not a full Desktop Experience validation. Give the host access only to required managed endpoints and the configured Central transport. Verify DNS and time synchronization. Use minimum required integration permissions for Windows, VMware, backup and Redfish hardware according to supported methods in the code.

1. Copy the generated setup EXE to the lab server and run it with administrative rights. No Visual Studio or Inno Setup is needed on this server.
2. Complete installation. The installer places Configurator at `C:\Program Files\Siztek\CollectorConfigurator` and the worker payload under `WorkerPayload` within it. It offers to launch Configurator.
3. In Central, prepare the required customer/site/Collector identity using the supported administrative workflow. Confirm the identity and settings match the Collector configuration; actual registration order must be validated against code.
4. Open Configurator and follow its implemented workflow. Enter only lab endpoint and credential information, test connectivity and review discovered inventory before approval. Configure Central transport and scheduling as supported. Do not assume the UI field names or sequence without testing.
5. Verify that Configurator or the supported service-installation workflow deploys and registers the worker. The installer definition itself packages files but does not explicitly create the service. Expected legacy service name: `SiztekInfrastructureCollector`; intended worker installation directory: `C:\Program Files\Siztek\InfrastructureCollector`. Confirm these against the current worker and Configurator code. Do not use legacy manual service scripts unless the developer explicitly validates them.
6. Verify the Windows Service exists, runs under the intended account and starts successfully after configuration approval. Check local logs and observe successful delivery to Central. Reboot in the lab and confirm expected startup behavior.

## 8. Acceptance tests

Run from authorized test systems. See `Tests/README.md` for exact parameters, restrictions and script behavior. Never run `Tests/Maintenance/` as part of automated validation.

| Check | Expected outcome |
|---|---|
| Publish outputs | Expected binaries and runtime files present. |
| TCP connectivity | Required endpoints/ports reachable; authentication tested separately. |
| Collector discovery | Only authorized devices discovered and approved. |
| Central ingestion | Test data reaches the correct customer/site; heartbeat and inventory are updated. |
| Dashboard | Correct JSON responses and visible inventory; tenant boundaries enforced. |
| SQL event grouping | Counters and uniqueness checked; replay does not produce unexpected duplicates. |
| Hardware/Redfish | Supported component health and event collection confirmed against actual hardware. |
| Alerting | Test notification delivered; no unintended real recipients. |
| Outage/recovery | Validate retry, backlog and duplicate handling against implemented transport. |
| Upgrade/uninstall | Existing settings handled safely; service and binaries removed as intended. |

Example commands from repository root (replace example parameters with lab values):

```powershell
.\Tests\Diagnostics\Test-TcpConnectivity.ps1 -ComputerName server.example.test -Ports 443
.\Tests\Dashboard\Test-DashboardApi.ps1 -BaseUrl https://dashboard.example.test -ExpectedCustomerId 1
```

Use `Tests/Database/Test-WindowsEventGrouping.sql` and `Test-EventDeduplication.sql` with a read-only SQL login in the correct database. Use `Tests/Hardware/Test-RedfishHardware.ps1` only on authorized devices. Do not publish raw results, inventory or secrets. Backup protected-host matching is a known V1.1 limitation and should not be represented as a completed feature.

## 9. Upgrade, rollback and removal

Before upgrading, stop affected services, back up SQL and environment configuration, record installed versions and retain the previous verified artifacts. Test the upgrade and rollback together on a lab copy before production. Never replay archives indiscriminately. Coordinate schema compatibility with executable rollback; restoring binaries alone may not undo a migration.

For Collector removal, use Windows installed-apps uninstall. The `.iss` definition attempts to stop and delete `SiztekInfrastructureCollector` and removes the dedicated worker directory. Verify actual service removal and determine whether separate configuration/log locations need manual retention or removal. Back up required data before uninstall. For Central, use the validated service and IIS removal procedures, preserving database and backups unless explicitly authorized to remove them. Do not reset or drop the database as a routine uninstall step.

## 10. Release and handover checklist

- [ ] Clean clone builds with no unresolved security warnings; all five publish outputs verified.
- [ ] Initial SQL provisioning and migration strategy implemented and tested by developer.
- [ ] Central identities, deployment, transport and configuration documented with actual key names and ports.
- [ ] Collector installer created; clean install, service registration, upgrade and uninstall tested.
- [ ] End-to-end acceptance and tenant isolation tests pass; known limitations recorded.
- [ ] Version metadata reconciled; rollback and backups tested.
- [ ] Repository excludes `bin`, `obj`, `.vs`, publish outputs, installers, credentials and test results.
- [ ] Release artifacts and environment-specific instructions approved before production use.

This guide intentionally does not provide a fabricated database creation script, unverified service commands, fixed customer endpoints or production credentials. Complete the marked validation items and update the guide from actual deployment evidence before handing it to production operators.
