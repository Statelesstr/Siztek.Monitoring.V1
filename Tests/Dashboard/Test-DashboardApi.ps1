# Read-only Dashboard API smoke test. Run on a domain-joined LAN client.
# Never logs passwords. Requires an active Windows session authorized for the dashboard.
param(
    [Parameter(Mandatory=$true)][uri]$BaseUrl,
    [Parameter(Mandatory=$true)][ValidateRange(1,2147483647)][int]$ExpectedCustomerId
)
$ErrorActionPreference = 'Stop'
if ($BaseUrl.Scheme -notin @('http','https')) { throw 'HTTP(S) URL required.' }
$BaseUrl = $BaseUrl.AbsoluteUri.TrimEnd('/')

function Read-DashboardApi([string]$Endpoint) {
    $uri = $BaseUrl + $Endpoint
    try {
        $response = Invoke-WebRequest -Uri $uri -UseDefaultCredentials -UseBasicParsing -MaximumRedirection 0 -TimeoutSec 30 -Headers @{ Accept='application/json' } -ErrorAction Stop
        $body = [string]$response.Content
        $contentType = [string]$response.Headers['Content-Type']
        Write-Host "$Endpoint => HTTP $($response.StatusCode), bytes=$($response.RawContentLength), type=$contentType"
        if (-not $body.Trim()) {
            throw "The API returned an empty body (HTTP $($response.StatusCode))."
        }
        if ($contentType -notmatch 'application/json') {
            throw "Expected application/json but received '$contentType'."
        }
        try { $data = ConvertFrom-Json -InputObject $body -ErrorAction Stop }
        catch { throw "Invalid JSON response: $($_.Exception.Message)" }
        return $data
    }
    catch {
        throw "API check failed for $uri : $($_.Exception.Message)"
    }
}

Write-Host "Client identity: $(whoami)"
$customers = @(Read-DashboardApi '/api/central/customers')
$collectors = @(Read-DashboardApi '/api/central/collectors')
$detail = Read-DashboardApi "/api/central/customers/$ExpectedCustomerId"
$dashboard = Read-DashboardApi "/api/dashboard?customerId=$ExpectedCustomerId"

if (-not ($customers | Where-Object { $_.CustomerId -eq $ExpectedCustomerId })) {
    throw "CustomerId=$ExpectedCustomerId was missing from the customer list."
}
if (-not ($collectors | Where-Object { $_.CustomerId -eq $ExpectedCustomerId })) {
    throw "CustomerId=$ExpectedCustomerId was missing from the collector list."
}
if ($detail.customer.CustomerId -ne $ExpectedCustomerId) {
    throw 'Customer details did not match the requested customer.'
}
if (-not $dashboard.summary -or $dashboard.summary.inventory -lt 1) {
    throw 'Dashboard summary contains no inventory; check Collector ingestion and SQL separately.'
}
Write-Host "SUCCESS: $($customers.Count) customers, $($collectors.Count) collectors, customer $ExpectedCustomerId inventory=$($dashboard.summary.inventory)" -ForegroundColor Green
