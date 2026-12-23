# Runs scve on a real Windows Server: finds missing updates, then does the
# same through a manager and the agent as a service. It installs no update.
# Usage: run.ps1 SCVE.EXE   (administrator, on a machine without scve)
param([string]$Scve)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
if (Test-Path "$env:ProgramData\scve\agent.json") { throw 'this host is enrolled: the test would replace it' }
$work = Join-Path $env:RUNNER_TEMP 'scve-windows'; New-Item -ItemType Directory $work | Out-Null
Copy-Item $Scve "$work\scve.exe"; $Scve = "$work\scve.exe"
$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
"$($cv.ProductName) $($cv.InstallationType) 10.0.$($cv.CurrentBuild).$($cv.UBR)"

& $Scve db update --data "$work\db"
Get-ChildItem "$work\db\osv" | Format-Table Name, Length
& $Scve doctor --offline --data "$work\db"
& $Scve scan --data "$work\db" --json --out "$work\report.json"
$report = Get-Content "$work\report.json" -Raw | ConvertFrom-Json
"scan: $($report.findings.Count) findings"; $report.repos | Format-Table; $report.notes
$report.findings | Group-Object fixed_version, update, fix | Format-Table Count, Name

# The same question, asked without scve: this month's document of Microsoft.
$months = (Invoke-RestMethod 'https://api.msrc.microsoft.com/cvrf/v3.0/updates' -Headers @{Accept = 'application/json'}).value |
  Where-Object ID -match '^20\d\d-' | Sort-Object { [datetime]$_.InitialReleaseDate } | Select-Object -Last 3
$name = 'Windows Server ' + @{ '20348' = '2022'; '26100' = '2025' }[$cv.CurrentBuild]
$want = @{}; $here = [version]"10.0.$($cv.CurrentBuild).$($cv.UBR)"
foreach ($m in $months) {
  $doc = Invoke-RestMethod "https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/$($m.ID)" -Headers @{Accept = 'application/json'}
  $ids = @($doc.ProductTree.FullProductName | Where-Object Value -eq $name | ForEach-Object ProductID)
  foreach ($v in $doc.Vulnerability) { foreach ($r in $v.Remediations) {
    if ($r.Type -ne 2 -or $r.SubType -match 'Hotpatch|Servicing' -or $r.FixedBuild -notmatch "^10\.0\.$($cv.CurrentBuild)\.\d+$") { continue }
    if (-not ($r.ProductID | Where-Object { $ids -contains $_ })) { continue }
    if ($v.CVE -like 'CVE-*' -and $here -lt [version]$r.FixedBuild) { $want[$v.CVE] = 1 }
  } }
}
$got = @{}; $report.findings | ForEach-Object { $got[$_.id] = 1 }
$missing = @($want.Keys | Where-Object { -not $got[$_] })
"asked without scve: $($want.Count) in the last three months, missing from scve: $($missing.Count)"
if ($missing.Count) { throw "missing: $($missing[0..5])" }

$data = "$work\manager"; New-Item -ItemType Directory $data | Out-Null; Copy-Item -Recurse "$work\db" "$data\vulndb"
$bytes = New-Object byte[] 24; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes); $pw = [Convert]::ToBase64String($bytes)
$env:SCVE_TEST_PASSWORD = $pw
python "$PSScriptRoot\admin.py" $Scve $data
$url = 'https://127.0.0.1:18543'
$server = Start-Process $Scve -ArgumentList 'serve', '--data', $data, '--listen', '127.0.0.1:18543' -RedirectStandardOutput "$work\serve.log" -RedirectStandardError "$work\serve.err" -PassThru
try {
  $skip = @{ SkipCertificateCheck = $true; ContentType = 'application/json' }
  foreach ($i in 1..60) { try { Invoke-WebRequest "$url/" -SkipCertificateCheck | Out-Null; break } catch { Start-Sleep 1 } }
  $login = Invoke-RestMethod "$url/api/v1/session" -Method Post -Body (@{ name = 'admin'; password = $pw } | ConvertTo-Json) -SessionVariable web @skip
  $head = @{ 'X-CSRF-Token' = $login.csrf_token }
  $token = (Invoke-RestMethod "$url/api/v1/tokens" -Method Post -Body '{"kind":"enroll"}' -WebSession $web -Headers $head @skip).token
  $fp = [regex]::Match((Get-Content "$work\serve.log" -Raw), '[0-9a-f]{64}').Value
  & $Scve agent enroll --server $url --token $token --fingerprint $fp
  & $Scve agent install-service
  foreach ($i in 1..90) {
    $hosts = @(Invoke-RestMethod "$url/api/v1/hosts" -WebSession $web @skip)
    if ($hosts.Count -and $hosts[0].hostname) { break }
    Start-Sleep 10
  }
  Get-Service scve-agent | Format-Table Name, Status, StartType
  $hosts | Format-List hostname, os, ecosystem, agent_version, auto_updates, reboot_required
  $all = (Invoke-WebRequest "$url/api/v1/findings.json" -WebSession $web @skip).Content | ConvertFrom-Json -NoEnumerate
  "manager: $($all.Count) findings"
  if ($hosts.Count -ne 1 -or $hosts[0].ecosystem -ne $report.host.ecosystem) { throw 'the host is missing' }
  if ($all.Count -ne $report.findings.Count) { throw "the manager has $($all.Count) findings, the scan $($report.findings.Count)" }
} finally {
  Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'scve-agent' } -MaxEvents 5 -ErrorAction SilentlyContinue | Format-List Message
  & $Scve agent remove-service
  Stop-Process $server.Id
  Remove-Item "$env:ProgramData\scve\agent.json" -ErrorAction SilentlyContinue
}
if (Get-Service scve-agent -ErrorAction SilentlyContinue) { throw 'the service is still there' }
'WINDOWS TEST PASSED'
