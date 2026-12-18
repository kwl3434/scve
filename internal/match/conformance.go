//go:build ignore

// Run offline with go run ./internal/match/conformance.go
package main

import (
	"fmt"
	"hash/crc32"
	"strings"

	"github.com/kwl3434/scve/internal/inventory"
	"github.com/kwl3434/scve/internal/match"
	"github.com/kwl3434/scve/internal/vulndb"
)

func main() {
	// Comparison and parsing cases from
	// https://github.com/guillemj/dpkg/blob/main/lib/dpkg/t/t-version.c
	check("Debian:12", []pair{
		{"0-00", "00-0", 0}, {"0", "0:0", 0}, {"0", "0:0-0", 0},
		{"0-0", "1:0-0", -1}, {"a-0", "b-0", -1}, {"0-a", "0-b", -1}, {"1-1", "2-1", -1},
		{"1.0~rc1", "1.0", -1}, {"1.0-1~bpo12", "1.0-1", -1}, {"1.0a", "1.0+", -1},
	})
	// https://github.com/rpm-software-management/rpm/blob/master/tests/rpmvercmp.at
	check("Rocky Linux:9", []pair{
		{"2.0.1", "2.0.1a", -1}, {"5.5p2", "5.5p10", -1}, {"10xyz", "10.1xyz", -1},
		{"xyz.4", "8", -1}, {"10a2", "10b2", -1}, {"10.0001", "10.1", 0},
		{"2.0", "2_0", 0}, {"a+", "a_", 0}, {"+a", "_a", 0},
		{"1.0~rc1~git123", "1.0~rc1", -1}, {"1.0", "1.0^", -1},
		{"1.0^git1", "1.01", -1}, {"1.0~rc1", "1.0~rc1^git1", -1},
		{"1.0^git1~pre", "1.0^git1", -1},
	})
	line := "openssl-libs\t1:3.0.7-27.el9\tx86_64\topenssl-3.0.7-27.el9.src.rpm\r\n"
	p, err := inventory.ParseRPMList(strings.NewReader(line))
	if err != nil || len(p) != 1 || p[0].SourceName != "openssl" || p[0].SourceVersion != "1:3.0.7-27.el9" {
		panic(fmt.Sprintf("CRLF RPM source: %v, %v", p, err))
	}
	checkDebEpoch()
	checkRHELStreams()
	checkCVSS()
}

func checkRHELStreams() {
	db := vulndb.New()
	for _, stream := range []string{"9::baseos", "9::appstream", "9::crb", "8::crb", "90::baseos"} {
		record := fmt.Sprintf(`{"id":"RHSA-%s","affected":[{"package":{
			"ecosystem":"Red Hat:enterprise_linux:%s","name":"example-devel"},"versions":["1.0-1.el9"]}]}`, stream, stream)
		if err := db.AddOSV(strings.NewReader(record)); err != nil {
			panic(err)
		}
	}
	got, err := match.Match(inventory.OS{ID: "rhel", VersionID: "9.4"},
		[]inventory.Package{{Name: "example-devel", Version: "0:1.0-1.el9"}}, db, nil, nil)
	if err != nil || len(got) != 3 || got[0].ID != "RHSA-9::appstream" || got[1].ID != "RHSA-9::baseos" || got[2].ID != "RHSA-9::crb" {
		panic(fmt.Sprintf("RHEL 9 streams: %+v (%v)", got, err))
	}
	fmt.Println("RHEL 9 stream selection passed")
}

func checkDebEpoch() {
	for _, tc := range []struct{ distro, eco, version, epoch, srcEpoch, installed, source string }{
		{"debian-12", "Debian:12", "1.2.13.dfsg-1", "1", "1", "1:1.2.13.dfsg-1", "1:1.2.13.dfsg-1"},
		{"ubuntu-22.04", "Ubuntu:22.04:LTS", "2%3A1.2.13.dfsg-1", "2", "1", "2:1.2.13.dfsg-1", "1:1.2.13.dfsg-1"},
	} {
		sbom := fmt.Sprintf(`{"components":[{"purl":"pkg:deb/%s/zlib1g@%s?distro=%s&epoch=%s",
			"properties":[{"name":"aquasecurity:trivy:SrcName","value":"zlib"},
			{"name":"aquasecurity:trivy:SrcVersion","value":"1.2.13.dfsg"},
			{"name":"aquasecurity:trivy:SrcRelease","value":"1"},
			{"name":"aquasecurity:trivy:SrcEpoch","value":"%s"}]}]}`,
			strings.Split(tc.distro, "-")[0], tc.version, tc.distro, tc.epoch, tc.srcEpoch)
		o, pkgs, err := inventory.ParseCycloneDX(strings.NewReader(sbom))
		if err != nil || len(pkgs) != 1 || pkgs[0].Version != tc.installed || pkgs[0].SourceVersion != tc.source {
			panic(fmt.Sprintf("%s epoch: %+v, %v", tc.eco, pkgs, err))
		}
		for _, fixed := range []string{tc.source, "1:1.2.13.dfsg-2"} {
			db := vulndb.New()
			record := fmt.Sprintf(`{"id":"OSV-example","affected":[{"package":{"ecosystem":"%s","name":"zlib"},
				"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"%s"}]}]}]}`, tc.eco, fixed)
			if err := db.AddOSV(strings.NewReader(record)); err != nil {
				panic(err)
			}
			got, err := match.Match(o, pkgs, db, nil, nil)
			want := 0
			if fixed != tc.source {
				want = 1
			}
			if err != nil || len(got) != want || want == 1 && got[0].InstalledVersion != tc.installed {
				panic(fmt.Sprintf("%s fixed at %s: got %+v (%v), want %d", tc.eco, fixed, got, err, want))
			}
		}
		fmt.Println(tc.eco, "Trivy epochs and fix boundaries passed")
	}
}

type pair struct {
	a, b string
	want int
}

func check(eco string, cases []pair) {
	for _, c := range cases {
		for _, p := range []pair{c, {c.b, c.a, -c.want}, {c.a, c.a, 0}} {
			got, err := match.CompareVersions(eco, p.a, p.b)
			if err != nil || got != p.want {
				panic(fmt.Sprintf("%s %q vs %q: got %d (%v), want %d", eco, p.a, p.b, got, err, p.want))
			}
		}
	}
	fmt.Println(eco, len(cases)*3, "comparisons passed")
}

// Reference: https://github.com/FIRSTdotorg/cvss-v4-calculator/blob/main/cvss_score.js
// Enumerate all base vectors in the order below. For each, set E/CR/IR/AR
// to X and record 10 * cvss_score(..., macroVector(metrics)) as one byte.
func checkCVSS() {
	keys := strings.Fields("AV AC AT PR UI VC VI VA SC SI SA")
	values := strings.Fields("NALP LH NP NLH NPA HLN HLN HLN HLN HLN HLN")
	var scores []byte
	var walk func(int, string)
	walk = func(i int, vector string) {
		if i == len(keys) {
			scores = append(scores, byte(match.CVSSBaseScore(vector)*10))
			return
		}
		for _, v := range values[i] {
			walk(i+1, vector+"/"+keys[i]+":"+string(v))
		}
	}
	walk(0, "CVSS:4.0")
	if got := crc32.ChecksumIEEE(scores); got != 0x8787cf92 {
		panic(fmt.Sprintf("CVSS 4.0 checksum %08x, want 8787cf92", got))
	}
	fmt.Println(len(scores), "CVSS 4.0 base scores matched the regression checksum")
}
