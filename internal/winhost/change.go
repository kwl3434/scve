package winhost

import (
	"errors"
	"fmt"
	"regexp"
)

var (
	updateID = regexp.MustCompile(`^[0-9A-Fa-f]{8}(-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}$`)
	build    = regexp.MustCompile(`^10\.0\.([0-9]{5})\.([0-9]{1,6})$`)
)

// finish turns the outcome of a script into {"error": "..."}.
const finish = `
} catch { $e = [string]$_.Exception.Message; if (-not $e) { $e = 'unknown error' } }
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false
@{ error = $e } | ConvertTo-Json -Compress
`

// installScript downloads and installs exactly one update. Nothing restarts.
func installScript(o Offer) (string, error) {
	// The values come from Windows, but they end up in a script.
	if !updateID.MatchString(o.ID) || !kbName.MatchString(o.KB) || o.Revision < 0 {
		return "", errors.New("the update has no usable identity")
	}
	return fmt.Sprintf(`
$ErrorActionPreference = 'Stop'; $e = ''
try {
  $session = New-Object -ComObject Microsoft.Update.Session
  $session.ClientApplicationID = 'scve'
  $found = $session.CreateUpdateSearcher().Search("UpdateID='%s' and RevisionNumber=%d")
  if ($found.Updates.Count -ne 1) { throw '%s is not offered any more' }
  $u = $found.Updates.Item(0)
  if (-not $u.EulaAccepted) { throw '%s has licence terms that a person must accept in Windows Update' }
  $list = New-Object -ComObject Microsoft.Update.UpdateColl
  [void]$list.Add($u)
  if (-not $u.IsDownloaded) {
    $d = $session.CreateUpdateDownloader(); $d.Updates = $list
    $r = $d.Download()
    if ($r.ResultCode -ne 2) { throw ('download failed: result {0}, 0x{1:X8}' -f $r.ResultCode, $r.HResult) }
  }
  $i = $session.CreateUpdateInstaller(); $i.Updates = $list; $i.AllowSourcePrompts = $false; $i.ForceQuiet = $true
  $r = $i.Install()
  if ($r.ResultCode -ne 2) { throw ('installation failed: result {0}, 0x{1:X8}' -f $r.ResultCode, $r.GetUpdateResult(0).HResult) }
`, o.ID, o.Revision, o.KB, o.KB) + finish, nil
}

// removeScript removes the cumulative update of one build, the way Microsoft
// documents it for updates that contain a servicing stack.
// https://learn.microsoft.com/en-us/windows-server/administration/server-core/server-core-servicing
func removeScript(b string) (string, error) {
	m := build.FindStringSubmatch(b)
	if m == nil {
		return "", errors.New("the build is not known")
	}
	return fmt.Sprintf(`
$ErrorActionPreference = 'Stop'; $e = ''
try {
  $p = @(Get-WindowsPackage -Online | Where-Object { $_.PackageName -match '^Package_for_RollupFix~.*~~%s\.%s\.' -and "$($_.PackageState)" -in 'Installed', 'InstallPending' })
  if ($p.Count -ne 1) { throw ('found {0} packages of build %s.%s' -f $p.Count) }
  [void](Remove-WindowsPackage -Online -PackageName $p[0].PackageName -NoRestart)
`, m[1], m[2], m[1], m[2]) + finish, nil
}
