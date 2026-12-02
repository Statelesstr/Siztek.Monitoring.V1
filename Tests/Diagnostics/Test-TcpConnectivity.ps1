# Test explicitly supplied authorized endpoints, no credentials.
param([Parameter(Mandatory=$true)][string]$ComputerName,
      [Parameter(Mandatory=$true)][ValidateRange(1,65535)][int[]]$Ports)
$failed=$false
foreach ($port in $Ports) {
  $ok=Test-NetConnection -ComputerName $ComputerName -Port $port -InformationLevel Quiet -WarningAction SilentlyContinue
  [pscustomobject]@{HostName=$ComputerName; Port=$port; Reachable=$ok}
  if (!$ok) {$failed=$true}
}
if ($failed) { throw 'One or more TCP ports unreachable.' }
