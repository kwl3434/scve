// Package winhost talks to the Windows Update Agent of a Windows Server.
package winhost

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/url"
	"regexp"
	"unicode/utf16"

	"github.com/kwl3434/scve/internal/match"
	"github.com/kwl3434/scve/internal/repo"
)

// Offer is an update that Windows Update or the company's WSUS offers now.
type Offer struct {
	KB         string `json:"kb"`
	Title      string `json:"title"`
	Downloaded bool   `json:"downloaded"`
	Size       uint64 `json:"size"`
	ID         string `json:"id"`
	Revision   int    `json:"revision"`
}

// Updates is the state of Windows Update.
type Updates struct {
	Offers        []Offer `json:"offers"`
	Server        string  `json:"server"` // WSUS address, "" for Microsoft
	Automatic     bool    `json:"automatic"`
	RebootPending bool    `json:"reboot_pending"`
	Error         string  `json:"error"`
}

// searchScript asks the Windows Update Agent. It only reads. Searching online
// takes a while; Windows caches nothing between searches.
// https://learn.microsoft.com/en-us/windows/win32/wua_sdk/searching--downloading--and-installing-updates
const searchScript = `
$ErrorActionPreference = 'Stop'
$r = [ordered]@{ offers = @(); server = ''; automatic = $true; reboot_pending = $false; error = '' }
$au = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' -ErrorAction SilentlyContinue
if ($au) {
  if ($au.NoAutoUpdate -eq 1 -or ($au.AUOptions -ge 1 -and $au.AUOptions -le 3)) { $r.automatic = $false }
  if ($au.UseWUServer -eq 1) {
    $wu = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' -ErrorAction SilentlyContinue
    if ($wu) { $r.server = [string]$wu.WUServer }
  }
}
$r.reboot_pending = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
  (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
try {
  $session = New-Object -ComObject Microsoft.Update.Session
  $session.ClientApplicationID = 'scve'
  $found = $session.CreateUpdateSearcher().Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
  $r.offers = @(foreach ($u in $found.Updates) {
    foreach ($kb in $u.KBArticleIDs) {
      [ordered]@{ kb = 'KB' + $kb; title = [string]$u.Title; downloaded = [bool]$u.IsDownloaded; size = [uint64]$u.MaxDownloadSize; id = [string]$u.Identity.UpdateID; revision = [int]$u.Identity.RevisionNumber }
    }
  })
} catch { $r.error = [string]$_.Exception.Message }
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false
$r | ConvertTo-Json -Depth 4 -Compress
`

// PowerShell returns the arguments that run a script without a file, which
// keeps other users from changing it.
func PowerShell(script string) []string {
	units := utf16.Encode([]rune("$ProgressPreference = 'SilentlyContinue'\n" + script))
	b := make([]byte, 2*len(units))
	for i, u := range units {
		binary.LittleEndian.PutUint16(b[2*i:], u)
	}
	return []string{"-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", base64.StdEncoding.EncodeToString(b)}
}

var kbName = regexp.MustCompile(`^KB[0-9]{5,8}$`)

// ParseUpdates reads the answer of searchScript.
func ParseUpdates(b []byte) (Updates, error) {
	var u Updates
	if err := json.Unmarshal(b, &u); err != nil {
		return Updates{}, errors.New("the Windows Update Agent gave no readable answer")
	}
	ok := u.Offers[:0]
	for _, o := range u.Offers {
		if kbName.MatchString(o.KB) {
			ok = append(ok, o)
		}
	}
	u.Offers = ok
	return u, nil
}

// Repo describes where updates come from, like a package repository.
func (u Updates) Repo() repo.Repo {
	r := repo.Repo{Kind: "windows-update", URL: "https://windowsupdate.microsoft.com", Enabled: true, Location: "external"}
	if u.Server == "" {
		return r
	}
	r.URL, r.Location = u.Server, "internal"
	if p, err := url.Parse(u.Server); err != nil || p.Host == "" {
		r.Location = "unknown"
	}
	return r
}

var titleBuild = regexp.MustCompile(`\(([0-9]{5})\.([0-9]+)\)`)

// Build is the build that an offered update installs, "" when it is not a
// cumulative update of the system. builds comes from the vulnerability data;
// the title names the build of updates that are newer than the data.
func (o Offer) Build(builds map[string]string) string {
	if b := builds[o.KB]; b != "" {
		return b
	}
	if m := titleBuild.FindStringSubmatch(o.Title); m != nil {
		return "10.0." + m[1] + "." + m[2]
	}
	return ""
}

// Availability tells whether an offered build has the fix of a finding.
func Availability(f match.Finding, ecosystem string, offered []string, location string) string {
	if f.FixedVersion == "" {
		return "no-fix"
	}
	for _, b := range offered {
		if c, err := match.CompareVersions(ecosystem, b, f.FixedVersion); b != "" && err == nil && c >= 0 {
			if location == "internal" {
				return "fixable-internal"
			}
			return "fixable-external"
		}
	}
	return "needs-import"
}
