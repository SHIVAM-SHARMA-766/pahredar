package feeds

import (
	"slices"
	"testing"
)

func TestIOCs(t *testing.T) {
	text := `Indicators of compromise: C2 at 45.142.212[.]61 and hxxps://evil-cdn[.]com/payload.bin; also bad[.]example[.]org.
	Updated to version 10.0.0.1 and see https://www.cisa.gov/advisory and 192.168.1.10.
	SHA256 3f786850e387550fdab836ed7e6dc881de23001b6ee2b3e5c1f1d7c3a4e3f5a1
	commit 3f786850e387550fdab836ed7e6dc881de23001b`
	ips, domains, urls, hashes := IOCs(text)
	if !slices.Equal(ips, []string{"45.142.212.61"}) {
		t.Errorf("ips = %v (private, version-like must be skipped)", ips)
	}
	if !slices.Contains(urls, "https://evil-cdn.com/payload.bin") || len(urls) != 1 {
		t.Errorf("urls = %v (only defanged URLs)", urls)
	}
	if !slices.Contains(domains, "evil-cdn.com") || !slices.Contains(domains, "bad.example.org") || slices.Contains(domains, "www.cisa.gov") {
		t.Errorf("domains = %v", domains)
	}
	if len(hashes) != 1 || len(hashes[0]) != 64 {
		t.Errorf("hashes = %v (40-hex without SHA-1 mention is a commit)", hashes)
	}
}

func TestExtract(t *testing.T) {
	x := NewExtractor(Dictionary{
		Actors:     []DictEntry{{Ref: Ref{ID: "G0007", Name: "APT28"}, Names: []string{"APT28", "Fancy Bear", "Bear"}}},
		Malware:    []DictEntry{{Ref: Ref{ID: "S0154", Name: "Cobalt Strike"}, Names: []string{"Cobalt Strike"}}, {Ref: Ref{Name: "Mirai", Type: "url"}, Names: []string{"Mirai"}}, {Ref: Ref{Name: "Maze"}, Names: []string{"Maze"}}},
		Vendors:    []DictEntry{{Ref: Ref{ID: "fortinet", Name: "Fortinet"}, Names: []string{"Fortinet"}}, {Ref: Ref{ID: "microsoft", Name: "Microsoft"}, Names: []string{"Microsoft"}}},
		Techniques: map[string]string{"T1190": "Exploit Public-Facing Application"},
	})
	e := x.Extract("Fancy Bear exploits Fortinet zero-day to drop Cobalt Strike", "Ransomware gang follows; Mirai botnet grows.", "Uses T1190 and T9999. A maze of servers.")
	if len(e.Actors) != 1 || e.Actors[0].ID != "G0007" {
		t.Errorf("actors = %v", e.Actors)
	}
	if len(e.Malware) != 2 {
		t.Errorf("malware = %v (Maze is a stop name)", e.Malware)
	}
	if len(e.Vendors) != 1 || e.Vendors[0].ID != "fortinet" {
		t.Errorf("vendors = %v", e.Vendors)
	}
	if len(e.Techniques) != 1 {
		t.Errorf("techniques = %v (unknown ids dropped)", e.Techniques)
	}
	for _, want := range []string{"vulnerability", "apt", "ransomware", "malware"} {
		if !slices.Contains(e.Topics, want) {
			t.Errorf("topics = %v, missing %s", e.Topics, want)
		}
	}
}

func TestIOCsNeedContext(t *testing.T) {
	// A vendor advisory with package checksums and an example IP.
	text := `Updated packages. SHA-256: 3f786850e387550fdab836ed7e6dc881de23001b6ee2b3e5c1f1d7c3a4e3f5a1
	The server listens on 8.8.8.8 by default. A remote attacker could send malicious input.`
	ips, _, _, hashes := IOCs(text)
	if len(ips) != 0 || len(hashes) != 0 {
		t.Errorf("no IOC context: ips=%v hashes=%v", ips, hashes)
	}
	ips, _, _, _ = IOCs("Seen from 8.8.8[.]8 yesterday")
	if len(ips) != 1 {
		t.Errorf("defanged IP must count without context: %v", ips)
	}
}
