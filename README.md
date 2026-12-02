# Monitoring Platform — V1.1

## Overview

A centralized infrastructure health monitoring platform for multiple customers and locations. It collects Windows Server, VMware ESXi, backup and server hardware health information and presents operational status through a central dashboard. The collector runs at the monitored location; central ingestion, dashboard and alerting are separate components.

This repository is a developer handover of the existing implementation, not a production-ready deployment guarantee.

## Solution structure

| Project | Responsibility |
|---|---|
| Infrastructure.CollectorV1 | Collector worker service |
| Collector.Core | Shared collector functionality |
| Collector.Configurator | Collector configuration application |
| Central.DB.Insert.Service | Central data ingestion and SQL persistence |
| Siztek.Infrastructure.Dashboard | ASP.NET Core dashboard and API |
| Siztek.Infrastructure.AlertV1 | Central alert processing |

The root solution groups the six projects into Central and Collector. `Tests/` contains diagnostic, validation and maintenance tools.

## Development prerequisites

- Windows x64 development environment.
- Visual Studio with .NET desktop development and ASP.NET and web development workloads.
- .NET 10 SDK and NuGet package access.
- Inno Setup for generating the Collector installer (its command-line compiler must be discoverable by the packaging script).
- SQL Server and appropriate access for central components.
- Authorized access to monitored systems for integration tests.

Clone the repository into a short local path, preferably outside synchronized folders. Open the root `.slnx` solution, restore NuGet packages, select Release and build the solution. Review build warnings and dependency vulnerability reports before deployment.

## Publishing

Use the individual project Publish profiles in Visual Studio. Select Release, self-contained, win-x64, and leave single-file publishing and trimming disabled. Publish each application separately. Preserve project-specific target frameworks.

| Application | Output relative to its Central or Collector parent directory |
|---|---|
| Infrastructure.CollectorV1 | `Release_V1.1/Collector/` |
| Collector.Configurator | `Release_V1.1/Configurator/` |
| Central.DB.Insert.Service | `Release_V1.1/Central/` |
| Siztek.Infrastructure.Dashboard | `Release_V1.1/Dashboard/` |
| Siztek.Infrastructure.AlertV1 | `Release_V1.1/Alert/` |

Collector.Core is a library and does not require a separate publish. Publish profiles should use portable relative paths, not developer-specific absolute paths. If publishing fails while deleting existing outputs, stop processes using those files and check directory permissions before cleaning the target directory. Ensure outputs are fresh before packaging.

## Collector installer

After publishing both Collector applications, run `Build-Server-Installer.cmd` from the Collector parent directory. It invokes `Build-Server-Installer.ps1`, which packages the existing publish outputs using `SiztekCollectorServer.iss` and Inno Setup. It does not replace Visual Studio publishing.

The setup executable is generated under `InstallerOutput/`. Inno Setup is required on the build machine, not the target server. Installation, service registration, configuration, upgrade and uninstall must be verified on a supported Windows Server test machine. The installer generation was verified during handover; runtime installation was not.

## Central configuration and deployment

Configure database connections, service identities, endpoints, credentials, transport settings and alert destinations for the target environment. Review each project's configuration files and startup code for the actual required keys. Do not commit production credentials, customer data or private configuration. Use appropriate secret storage and least-privilege accounts.

The dashboard can be published to a folder; the developer must determine and validate the appropriate hosting configuration, including IIS if required. Central ingestion and alert service installation and operation also require environment-specific validation.

Configuration templates intentionally leave SQL connections, operator/customer groups and Graph identities/recipients empty. Set them in deployment configuration or environment variables before starting services. Alert engine and delivery and Dashboard report email remain disabled; VMware reconciliation deletion is disabled as a safer handover default. See [INSTALLATION.md](INSTALLATION.md) for exact keys. Product names, service names, namespaces and installer identity remain unchanged.

## Database

No initial database creation or migration package is included. The developer is responsible for deriving or obtaining the baseline schema, validating compatibility with application code, and establishing a safe deployment procedure. SQL files under `Tests/Database` are diagnostics, not provisioning scripts; maintenance resets are destructive and must never be used for initial setup.

## Tests and diagnostics

See the documentation in `Tests/` for the available SQL validation, dashboard API, hardware/Redfish, connectivity and publish-output checks. Maintenance tools are separate from read-only tests and may modify databases or deployment files. Review parameters and use an isolated test environment.

## Known limitations and handover status

- All six projects previously built successfully in the reorganized solution; Collector and Dashboard publishing and Collector installer generation were also verified during handover.
- Revalidate the entire build and publish process on a clean clone, including all Central applications and package versions.
- Complete fresh database provisioning, service deployment and end-to-end integration testing remain developer responsibilities.
- Dashboard V1.1 includes overview statistics, Top Problems and dynamic per-server summary cards. Backup protected-host matching was intentionally not implemented in that release.
- Verify security, tenant isolation, permissions, credential handling, transport behavior, deduplication, and alert processing against actual source code and test environments. The final archive received a static configuration and portability review, not a complete security or runtime audit.

## Repository hygiene

Keep source code, solution/project files, portable publish profiles, SQL tests and installer scripts under version control. Exclude `.vs/`, `bin/`, `obj/`, `Release_V1.1/`, `InstallerOutput/`, user-specific profile files, logs, generated test results and private credentials. Review the root `.gitignore` and staged files before committing. Distribute generated installers separately if needed.
