package ghsa

import "testing"

func TestConvert(t *testing.T) {
	raw := rawAdvisory{
		GHSAID: "GHSA-aaaa-bbbb-cccc", CVEID: "CVE-2024-1", Summary: "Bad bug",
		Severity: "HIGH", PublishedAt: "2024-06-01T10:00:00Z", HTMLURL: "https://github.com/advisories/x",
		CWEs: []struct {
			CWEID string `json:"cwe_id"`
		}{{CWEID: "CWE-79"}, {CWEID: "CWE-89"}},
		Vulnerabilities: []struct {
			Package struct {
				Ecosystem string `json:"ecosystem"`
				Name      string `json:"name"`
			} `json:"package"`
		}{
			{Package: struct {
				Ecosystem string `json:"ecosystem"`
				Name      string `json:"name"`
			}{"npm", "lodash"}},
			{Package: struct {
				Ecosystem string `json:"ecosystem"`
				Name      string `json:"name"`
			}{"npm", "lodash"}}, // dup
			{Package: struct {
				Ecosystem string `json:"ecosystem"`
				Name      string `json:"name"`
			}{"pip", "django"}},
		},
	}
	a := convert(raw)
	if a.GHSAID != "GHSA-aaaa-bbbb-cccc" || a.Severity != "high" || a.CVEID != "CVE-2024-1" {
		t.Errorf("basics = %+v", a)
	}
	if a.Published == nil {
		t.Error("published not parsed")
	}
	if len(a.CWEIDs) != 2 {
		t.Errorf("cwes = %v", a.CWEIDs)
	}
	if len(a.Ecosystems) != 2 || len(a.Packages) != 2 { // npm+pip; lodash deduped
		t.Errorf("eco=%v pkgs=%v", a.Ecosystems, a.Packages)
	}
}

func TestNextLink(t *testing.T) {
	h := `<https://api.github.com/advisories?after=ABC&per_page=100>; rel="next", <https://api.github.com/advisories?before=XYZ>; rel="prev"`
	m := nextRe.FindStringSubmatch(h)
	if m == nil || m[1] != "https://api.github.com/advisories?after=ABC&per_page=100" {
		t.Errorf("next link parse = %v", m)
	}
}
