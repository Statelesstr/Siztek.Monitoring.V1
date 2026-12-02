# Read-only Redfish diagnostic; Windows PowerShell 5.1 + curl.exe.
[CmdletBinding()]
param([Parameter(Mandatory=$true)][string[]]$Targets,
      [string]$OutputFile = (Join-Path $PSScriptRoot '../Results/Redfish.csv'),
      [switch]$SkipCertificateCheck)
$ErrorActionPreference = 'Stop'
if (-not (Get-Command curl.exe -ErrorAction SilentlyContinue)) { throw 'curl.exe required' }
if ($SkipCertificateCheck) { Write-Warning 'TLS verification disabled. Use only on an isolated trusted lab network.' }
$Devices = @(foreach ($target in $Targets) {
    if ($target -notmatch '^[a-zA-Z0-9][a-zA-Z0-9.-]*$') { throw "Invalid target: $target (IPv4 or DNS name only)" }
    [PSCustomObject]@{ IP=$target; Label=$target }
})
New-Item -ItemType Directory -Force -Path (Split-Path ([IO.Path]::GetFullPath($OutputFile))) | Out-Null
$Rows = New-Object System.Collections.Generic.List[object]
$EndpointFailureCache = @{}
$CollectionIssues = New-Object System.Collections.Generic.List[object]

function Add-Row {
    param(
        [string]$IP,[string]$HostName,[string]$Model,[string]$ServiceTag,
        [string]$Category,[string]$Component,[string]$Health,[string]$State,
        [string]$Value,[string]$PartNo,[string]$Serial,[string]$Message,[string]$Endpoint
    )
    $Rows.Add([PSCustomObject]@{
        Time       = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
        IP         = $IP
        HostName   = $HostName
        Model      = $Model
        ServiceTag = $ServiceTag
        Category   = $Category
        Component  = $Component
        Health     = $Health
        State      = $State
        Value      = $Value
        PartNo     = $PartNo
        Serial     = $Serial
        Message    = $Message
        Endpoint   = $Endpoint
    })
}

function Invoke-RedfishJson {
    param([string]$IP,[string]$Path,[string]$Basic,[switch]$AllowFailure,[int]$TimeoutSec = 0)
    $cacheKey = "$IP|$Path"
    if ($AllowFailure -and $EndpointFailureCache.ContainsKey($cacheKey)) { return $null }
    try {
        # Mandatory/root calls get a legacy-friendly timeout; optional detail calls stay fast.
        if ($TimeoutSec -le 0) {
            if ($AllowFailure) { $TimeoutSec = 6 } else { $TimeoutSec = 20 }
        }
        $connectTimeout = if ($AllowFailure) { 3 } else { 8 }
        # -f makes HTTP 4xx/5xx fail immediately; -s suppresses curl progress/noise.
        if ($Path -notmatch '^/redfish/' -or $Path -match '[\\
]') { throw 'Unexpected Redfish path' }
        $tls = @(); if ($SkipCertificateCheck) { $tls += '--insecure' }
        # Pass auth header via stdin, not the process command line.
        $config = 'header = "Authorization: Basic ' + $Basic + '"'
        $raw = $config | & curl.exe --config - @tls -s -f --connect-timeout $connectTimeout --max-time $TimeoutSec `
            -H "Accept: application/json" "https://$IP$Path" 2>$null
        if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace(($raw -join "`n"))) {
            throw "Redfish request failed (curl=$LASTEXITCODE): $Path"
        }
        return (($raw -join "`n") | ConvertFrom-Json)
    } catch {
        if ($AllowFailure) {
            $EndpointFailureCache[$cacheKey] = $true
            $CollectionIssues.Add([PSCustomObject]@{
                IP = $IP
                Endpoint = $Path
                Reason = if ($LASTEXITCODE -eq 28) { "Timeout" } else { "Unsupported/Request Failed" }
            })
            return $null
        }
        throw
    }
}

function Get-BasicToken {
    param([System.Management.Automation.PSCredential]$Credential)
    $pair = "{0}:{1}" -f $Credential.UserName,$Credential.GetNetworkCredential().Password
    return [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes($pair))
}

function Get-RfHealth { param($x) if ($null -ne $x -and $null -ne $x.Status) { return [string]$x.Status.Health } return "" }
function Get-RfState { param($x) if ($null -ne $x -and $null -ne $x.Status) { return [string]$x.Status.State } return "" }

function Add-MemberDetails {
    param(
        [string]$IP,[string]$Basic,$Collection,[string]$Category,
        [string]$HostName,[string]$Model,[string]$ServiceTag
    )
    if ($null -eq $Collection -or $null -eq $Collection.Members) { return }
    foreach ($member in $Collection.Members) {
        $path = [string]$member.'@odata.id'
        if ([string]::IsNullOrWhiteSpace($path)) { continue }
        $d = Invoke-RedfishJson $IP $path $Basic -AllowFailure
        if ($null -eq $d) { continue }

        $name = if ($d.DeviceLocator) { [string]$d.DeviceLocator } elseif ($d.Name) { [string]$d.Name } elseif ($d.Id) { [string]$d.Id } else { $path }
        $valueParts = @()
        if ($d.CapacityMiB) { $valueParts += ("{0:N1} GB" -f ([double]$d.CapacityMiB / 1024)) }
        if ($d.ProcessorType) { $valueParts += [string]$d.ProcessorType }
        if ($d.Model) { $valueParts += [string]$d.Model }
        if ($d.SpeedMHz) { $valueParts += ("{0} MHz" -f $d.SpeedMHz) }
        if ($d.LinkStatus) { $valueParts += ("Link=" + [string]$d.LinkStatus) }
        if ($d.LinkSpeedMbps) { $valueParts += ("LinkSpeed=" + [string]$d.LinkSpeedMbps + "Mbps") }

        Add-Row $IP $HostName $Model $ServiceTag $Category $name (Get-RfHealth $d) (Get-RfState $d) `
            ($valueParts -join "; ") ([string]$d.PartNumber) ([string]$d.SerialNumber) "" $path
    }
}

function Scan-Device {
    param($Device)

    $EndpointFailureCache.Clear()
    $CollectionIssues.Clear()
    $deviceRowStart = $Rows.Count
    $scanWatch = [System.Diagnostics.Stopwatch]::StartNew()

    Write-Host ""
    Write-Host "============================================================"
    Write-Host ("SERVER HARDWARE TEST : {0}" -f $Device.IP)
    Write-Host ("Discovery            : {0}" -f $Device.Label)
    Write-Host "============================================================"
    Write-Host "Bu cihaz icin Redfish kullanici adi/parolasini acilan pencerede girin."
    $cred = Get-Credential -Message ("Redfish credential - {0} - {1}" -f $Device.IP,$Device.Label)
    if ($null -eq $cred) {
        Write-Warning "Credential girilmedi; cihaz atlandi."
        return
    }
    $basic = Get-BasicToken $cred

    # Service root + Systems collection; do not hard-code System.Embedded.1.
    $root = Invoke-RedfishJson $Device.IP "/redfish/v1/" $basic -TimeoutSec 20
    $systemsPath = if ($root.Systems.'@odata.id') { [string]$root.Systems.'@odata.id' } else { "/redfish/v1/Systems" }
    $systems = Invoke-RedfishJson $Device.IP $systemsPath $basic -TimeoutSec 20
    $systemPath = [string]$systems.Members[0].'@odata.id'
    if ([string]::IsNullOrWhiteSpace($systemPath)) { throw "Redfish Systems endpoint bos." }
    $sys = Invoke-RedfishJson $Device.IP $systemPath $basic -TimeoutSec 20

    $hostName = if ($sys.HostName) { [string]$sys.HostName } elseif ($sys.Name) { [string]$sys.Name } else { "" }
    $model = [string]$sys.Model
    $tag = if ($sys.SKU) { [string]$sys.SKU } elseif ($sys.SerialNumber) { [string]$sys.SerialNumber } else { "" }

    Add-Row $Device.IP $hostName $model $tag "System" "Overall Health" (Get-RfHealth $sys) (Get-RfState $sys) `
        ("Power=" + [string]$sys.PowerState + "; BIOS=" + [string]$sys.BiosVersion) "" ([string]$sys.SerialNumber) "" $systemPath

    if ($sys.ProcessorSummary) {
        Add-Row $Device.IP $hostName $model $tag "CPU" "Processor Summary" `
            ([string]$sys.ProcessorSummary.Status.Health) ([string]$sys.ProcessorSummary.Status.State) `
            ("Count=" + [string]$sys.ProcessorSummary.Count + "; Model=" + [string]$sys.ProcessorSummary.Model) "" "" "" $systemPath
    }
    if ($sys.MemorySummary) {
        Add-Row $Device.IP $hostName $model $tag "Memory" "Memory Summary" `
            ([string]$sys.MemorySummary.Status.Health) ([string]$sys.MemorySummary.Status.State) `
            ("TotalGiB=" + [string]$sys.MemorySummary.TotalSystemMemoryGiB) "" "" "" $systemPath
    }

    Write-Host "  CPU..." -ForegroundColor DarkGray
    # CPU details
    $processorsPath = if ($sys.Processors.'@odata.id') { [string]$sys.Processors.'@odata.id' } else { "$systemPath/Processors" }
    $processors = Invoke-RedfishJson $Device.IP $processorsPath $basic -AllowFailure
    Add-MemberDetails $Device.IP $basic $processors "CPU" $hostName $model $tag

    Write-Host "  Memory/DIMMs..." -ForegroundColor DarkGray
    # DIMMs
    $memoryPath = if ($sys.Memory.'@odata.id') { [string]$sys.Memory.'@odata.id' } else { "$systemPath/Memory" }
    $memory = Invoke-RedfishJson $Device.IP $memoryPath $basic -AllowFailure
    Add-MemberDetails $Device.IP $basic $memory "Memory" $hostName $model $tag

    Write-Host "  NIC..." -ForegroundColor DarkGray
    # NICs / adapters (try standard collections)
    foreach ($nicPath in @("$systemPath/NetworkInterfaces","$systemPath/EthernetInterfaces")) {
        $nics = Invoke-RedfishJson $Device.IP $nicPath $basic -AllowFailure
        if ($null -ne $nics -and $nics.Members.Count -gt 0) {
            Add-MemberDetails $Device.IP $basic $nics "NIC" $hostName $model $tag
        }
    }

    Write-Host "  Storage/RAID/Disks..." -ForegroundColor DarkGray
    # Storage controllers, drives and volumes
    $storagePath = if ($sys.Storage.'@odata.id') { [string]$sys.Storage.'@odata.id' } else { "$systemPath/Storage" }
    $storage = Invoke-RedfishJson $Device.IP $storagePath $basic -AllowFailure
    if ($null -ne $storage -and $null -ne $storage.Members) {
        foreach ($sm in $storage.Members) {
            $sp = [string]$sm.'@odata.id'
            $sd = Invoke-RedfishJson $Device.IP $sp $basic -AllowFailure
            if ($null -eq $sd) { continue }

            $controllerName = if ($sd.Name) { [string]$sd.Name } elseif ($sd.Id) { [string]$sd.Id } else { $sp }
            Add-Row $Device.IP $hostName $model $tag "RAID Controller" $controllerName (Get-RfHealth $sd) (Get-RfState $sd) `
                ([string]$sd.Description) ([string]$sd.PartNumber) ([string]$sd.SerialNumber) "" $sp

            if ($sd.StorageControllers) {
                foreach ($ctl in $sd.StorageControllers) {
                    Add-Row $Device.IP $hostName $model $tag "RAID Controller" `
                        ([string]$ctl.Name) (Get-RfHealth $ctl) (Get-RfState $ctl) ([string]$ctl.Model) `
                        ([string]$ctl.PartNumber) ([string]$ctl.SerialNumber) "" $sp
                }
            }

            if ($sd.Drives) {
                foreach ($driveRef in $sd.Drives) {
                    $dp = [string]$driveRef.'@odata.id'
                    $drive = Invoke-RedfishJson $Device.IP $dp $basic -AllowFailure
                    if ($null -eq $drive) { continue }
                    $dv = @()
                    if ($drive.CapacityBytes) { $dv += ("{0:N1} GB" -f ([double]$drive.CapacityBytes / 1GB)) }
                    if ($drive.MediaType) { $dv += [string]$drive.MediaType }
                    if ($drive.Protocol) { $dv += [string]$drive.Protocol }
                    if ($drive.FailurePredicted -ne $null) { $dv += ("FailurePredicted=" + [string]$drive.FailurePredicted) }
                    $driveName = if ($null -ne $drive.Name -and -not [string]::IsNullOrWhiteSpace([string]$drive.Name)) { [string]$drive.Name } elseif ($null -ne $drive.Id) { [string]$drive.Id } else { $dp }
                    Add-Row $Device.IP $hostName $model $tag "Physical Disk" `
                        $driveName (Get-RfHealth $drive) (Get-RfState $drive) `
                        ($dv -join "; ") ([string]$drive.PartNumber) ([string]$drive.SerialNumber) `
                        ([string]$drive.IndicatorLED) $dp
                }
            }

            $volPath = if ($sd.Volumes.'@odata.id') { [string]$sd.Volumes.'@odata.id' } else { "$sp/Volumes" }
            $vols = Invoke-RedfishJson $Device.IP $volPath $basic -AllowFailure
            if ($null -ne $vols) {
                Add-MemberDetails $Device.IP $basic $vols "RAID / Virtual Disk" $hostName $model $tag
            }
        }
    }

    Write-Host "  Chassis/Power/Thermal..." -ForegroundColor DarkGray
    # Chassis collection -> Power and Thermal
    $chassisPath = if ($root.Chassis.'@odata.id') { [string]$root.Chassis.'@odata.id' } else { "/redfish/v1/Chassis" }
    $chassis = Invoke-RedfishJson $Device.IP $chassisPath $basic -AllowFailure
    if ($null -ne $chassis -and $null -ne $chassis.Members) {
        foreach ($cm in $chassis.Members) {
            $cp = [string]$cm.'@odata.id'
            $ch = Invoke-RedfishJson $Device.IP $cp $basic -AllowFailure
            if ($null -ne $ch) {
                $chassisName = if ($null -ne $ch.Name -and -not [string]::IsNullOrWhiteSpace([string]$ch.Name)) { [string]$ch.Name } elseif ($null -ne $ch.Id) { [string]$ch.Id } else { $cp }
                Add-Row $Device.IP $hostName $model $tag "Chassis" `
                    $chassisName (Get-RfHealth $ch) (Get-RfState $ch) `
                    ([string]$ch.ChassisType) ([string]$ch.PartNumber) ([string]$ch.SerialNumber) "" $cp
            }

            $powerPath = if ($null -ne $ch -and $null -ne $ch.Power -and $ch.Power.'@odata.id') { [string]$ch.Power.'@odata.id' } else { "$cp/Power" }
            $power = Invoke-RedfishJson $Device.IP $powerPath $basic -AllowFailure
            if ($null -ne $power) {
                foreach ($psu in @($power.PowerSupplies)) {
                    if ($null -eq $psu) { continue }
                    $pv = @()
                    if ($psu.PowerCapacityWatts) { $pv += ("Capacity=" + $psu.PowerCapacityWatts + "W") }
                    if ($psu.LastPowerOutputWatts) { $pv += ("Output=" + $psu.LastPowerOutputWatts + "W") }
                    if ($psu.LineInputVoltage) { $pv += ("Input=" + $psu.LineInputVoltage + "V") }
                    Add-Row $Device.IP $hostName $model $tag "Power Supply" `
                        ([string]$psu.Name) (Get-RfHealth $psu) (Get-RfState $psu) ($pv -join "; ") `
                        ([string]$psu.PartNumber) ([string]$psu.SerialNumber) "" $powerPath
                }
            }

            $thermalPath = if ($null -ne $ch -and $null -ne $ch.Thermal -and $ch.Thermal.'@odata.id') { [string]$ch.Thermal.'@odata.id' } else { "$cp/Thermal" }
            $thermal = Invoke-RedfishJson $Device.IP $thermalPath $basic -AllowFailure
            if ($null -ne $thermal) {
                foreach ($fan in @($thermal.Fans)) {
                    if ($null -eq $fan) { continue }
                    $reading = if ($fan.ReadingRPM) { "$($fan.ReadingRPM) RPM" } elseif ($fan.Reading) { "$($fan.Reading) $($fan.ReadingUnits)" } else { "" }
                    Add-Row $Device.IP $hostName $model $tag "Fan" ([string]$fan.Name) (Get-RfHealth $fan) (Get-RfState $fan) `
                        $reading ([string]$fan.PartNumber) ([string]$fan.SerialNumber) "" $thermalPath
                }
                foreach ($temp in @($thermal.Temperatures)) {
                    if ($null -eq $temp) { continue }
                    $tv = @()
                    if ($temp.ReadingCelsius -ne $null) { $tv += ("Reading=" + $temp.ReadingCelsius + "C") }
                    if ($temp.UpperThresholdCritical -ne $null) { $tv += ("Critical=" + $temp.UpperThresholdCritical + "C") }
                    if ($temp.UpperThresholdFatal -ne $null) { $tv += ("Fatal=" + $temp.UpperThresholdFatal + "C") }
                    Add-Row $Device.IP $hostName $model $tag "Temperature" ([string]$temp.Name) (Get-RfHealth $temp) (Get-RfState $temp) `
                        ($tv -join "; ") "" "" "" $thermalPath
                }
            }
        }
    }

    Write-Host "  Management/Hardware Logs..." -ForegroundColor DarkGray
    # Managers: capture manager health and try standard log services.
    $mgrPath = if ($root.Managers.'@odata.id') { [string]$root.Managers.'@odata.id' } else { "/redfish/v1/Managers" }
    $mgrs = Invoke-RedfishJson $Device.IP $mgrPath $basic -AllowFailure
    if ($null -ne $mgrs -and $null -ne $mgrs.Members) {
        foreach ($mm in $mgrs.Members) {
            $mp = [string]$mm.'@odata.id'
            $mgr = Invoke-RedfishJson $Device.IP $mp $basic -AllowFailure
            if ($null -eq $mgr) { continue }
            Add-Row $Device.IP $hostName $model $tag "Management Controller" `
                ([string]$mgr.Name) (Get-RfHealth $mgr) (Get-RfState $mgr) ([string]$mgr.FirmwareVersion) "" "" "" $mp

            $logs = Invoke-RedfishJson $Device.IP "$mp/LogServices" $basic -AllowFailure
            if ($null -ne $logs -and $null -ne $logs.Members) {
                foreach ($lr in $logs.Members) {
                    $lp = [string]$lr.'@odata.id'
                    $entries = Invoke-RedfishJson $Device.IP "$lp/Entries" $basic -AllowFailure
                    if ($null -eq $entries -or $null -eq $entries.Members) { continue }
                    foreach ($e in @($entries.Members | Select-Object -First 50)) {
                        $severity = [string]$e.Severity
                        if ([string]::IsNullOrWhiteSpace($severity)) { $severity = "Unknown" }
                        # Keep warning/critical events; avoid flooding CSV with informational lifecycle entries.
                        if ($severity -notmatch 'Warning|Critical|Error') { continue }
                        Add-Row $Device.IP $hostName $model $tag "Hardware Event" `
                            ([string]$e.Name) $severity "" ([string]$e.Created) "" "" ([string]$e.Message) "$lp/Entries"
                    }
                }
            }
        }
    }

    # Make missing/unsupported data explicit; never treat "no data" as healthy.
    $uniqueIssues = @($CollectionIssues | Group-Object Endpoint | ForEach-Object { $_.Group[0] })
    foreach ($issue in $uniqueIssues) {
        $category = "Collection"
        if ($issue.Endpoint -match "/LogServices|/Entries") { $category = "Hardware Logs" }
        elseif ($issue.Endpoint -match "/Thermal") { $category = "Thermal" }
        elseif ($issue.Endpoint -match "/Power") { $category = "Power" }
        elseif ($issue.Endpoint -match "/Storage|/Drives|/Volumes") { $category = "Storage" }
        elseif ($issue.Endpoint -match "/Memory") { $category = "Memory" }
        elseif ($issue.Endpoint -match "/Processors") { $category = "CPU" }
        elseif ($issue.Endpoint -match "/NetworkInterfaces|/EthernetInterfaces") { $category = "NIC" }

        $legacyHint = if ($model -match "R[0-9]20|R[0-9]10") { "Legacy/slow BMC; " } else { "" }
        Add-Row $Device.IP $hostName $model $tag $category "Collection Status" "Not Available" "" "" "" "" `
            ($legacyHint + $issue.Reason + "; endpoint could not be collected") $issue.Endpoint
    }

    $deviceRows = $Rows.Count - $deviceRowStart
    $collectionStatus = if ($deviceRows -le 0) { "Failed" } elseif ($uniqueIssues.Count -gt 0) { "Partial" } else { "Complete" }
    $statusMessage = if ($collectionStatus -eq "Complete") {
        "All requested hardware data collected."
    } elseif ($collectionStatus -eq "Partial") {
        ("Hardware data collected with {0} unavailable/failed endpoint(s)." -f $uniqueIssues.Count)
    } else {
        "Hardware collection failed."
    }
    Add-Row $Device.IP $hostName $model $tag "Monitoring" "Collection Result" $collectionStatus "" `
        ("Rows=" + [string]$deviceRows) "" "" $statusMessage ""

    $scanWatch.Stop()
    $statusColor = if ($collectionStatus -eq "Complete") { "Green" } elseif ($collectionStatus -eq "Partial") { "Yellow" } else { "Red" }
    Write-Host ("Tamamlandi: {0} | {1} | {2} | {3} | {4:N1} sn" -f $Device.IP,$model,$tag,$collectionStatus,$scanWatch.Elapsed.TotalSeconds) -ForegroundColor $statusColor
}

foreach ($device in $Devices) {
    try {
        Scan-Device $device
    } catch {
        Write-Warning ("{0} taranamadi: {1}" -f $device.IP,$_.Exception.Message)
        Add-Row $device.IP "" "" "" "Monitoring" "Collection Result" "Failed" "" "" "" "" $_.Exception.Message "/redfish/v1/"
    }
}

$Rows | Export-Csv -Path $OutputFile -NoTypeInformation -Encoding UTF8

Write-Host ""
Write-Host "============================================================"
Write-Host ("TEST TAMAMLANDI - {0} satir" -f $Rows.Count) -ForegroundColor Green
Write-Host ("CSV: {0}" -f $OutputFile) -ForegroundColor Green
Write-Host "Health != OK satirlari:"
$Rows | Where-Object { -not [string]::IsNullOrWhiteSpace($_.Health) -and $_.Health -ne "OK" } |
    Format-Table IP,Model,Category,Component,Health,State,Value -AutoSize
Write-Host "============================================================"
