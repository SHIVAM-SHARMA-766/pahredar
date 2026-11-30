package easm

import "testing"

func TestParseRequirementsTxt(t *testing.T) {
	content := "# comment\nDjango==4.2.1\nrequests == 2.31.0  # inline\nflask>=2.0  (unpinned, skip)\n-r other.txt\nurllib3==2.0.7\n"
	m := depMap(parseRequirementsTxt(content))
	if m["django"].Version != "4.2.1" || m["django"].Ecosystem != "PyPI" {
		t.Errorf("django = %+v", m["django"])
	}
	if m["requests"].Version != "2.31.0" || m["urllib3"].Version != "2.0.7" {
		t.Errorf("requests/urllib3 = %+v", m)
	}
	if _, ok := m["flask"]; ok {
		t.Error("unpinned flask must be skipped")
	}
	if len(m) != 3 {
		t.Errorf("want 3, got %d", len(m))
	}
}

func TestParseTOMLPackages(t *testing.T) {
	cargo := `
[[package]]
name = "serde"
version = "1.0.197"

[[package]]
name = "tokio"
version = "1.36.0"
dependencies = ["x"]
`
	m := depMap(parseTOMLPackages(cargo, "crates.io"))
	if m["serde"].Version != "1.0.197" || m["serde"].Ecosystem != "crates.io" {
		t.Errorf("serde = %+v", m["serde"])
	}
	if m["tokio"].Version != "1.36.0" {
		t.Errorf("tokio = %+v", m["tokio"])
	}
	if len(m) != 2 {
		t.Errorf("want 2, got %d", len(m))
	}
}

func TestParseComposerLock(t *testing.T) {
	data := []byte(`{"packages":[{"name":"monolog/monolog","version":"2.9.1"},{"name":"php","version":"8.1"},{"name":"ext-json","version":"*"}],"packages-dev":[{"name":"phpunit/phpunit","version":"v10.5.0"}]}`)
	comps, err := parseComposerLock(data)
	if err != nil {
		t.Fatal(err)
	}
	m := depMap(comps)
	if m["monolog/monolog"].Version != "2.9.1" || m["monolog/monolog"].Ecosystem != "Packagist" {
		t.Errorf("monolog = %+v", m["monolog/monolog"])
	}
	if m["phpunit/phpunit"].Version != "10.5.0" { // v stripped
		t.Errorf("phpunit = %+v", m["phpunit/phpunit"])
	}
	if _, ok := m["php"]; ok {
		t.Error("platform req php must be skipped")
	}
	if len(comps) != 2 {
		t.Errorf("want 2, got %d (%+v)", len(comps), comps)
	}
}

func TestParseGradleLockfile(t *testing.T) {
	content := "# gradle lockfile\norg.springframework:spring-core:5.3.30=runtimeClasspath\ncom.google.guava:guava:32.1.3-jre=compileClasspath\nempty=\n"
	m := depMap(parseGradleLockfile(content))
	if m["org.springframework:spring-core"].Version != "5.3.30" || m["org.springframework:spring-core"].Ecosystem != "Maven" {
		t.Errorf("spring = %+v", m["org.springframework:spring-core"])
	}
	if m["com.google.guava:guava"].Version != "32.1.3-jre" {
		t.Errorf("guava = %+v", m["com.google.guava:guava"])
	}
	if len(m) != 2 {
		t.Errorf("want 2, got %d", len(m))
	}
}

func TestParsePomXML(t *testing.T) {
	content := `<project><dependencies>
	<dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>2.14.1</version></dependency>
	<dependency><groupId>com.x</groupId><artifactId>y</artifactId><version>${y.version}</version></dependency>
	</dependencies></project>`
	comps := parsePomXML(content)
	m := depMap(comps)
	if m["org.apache.logging.log4j:log4j-core"].Version != "2.14.1" {
		t.Errorf("log4j = %+v", m["org.apache.logging.log4j:log4j-core"])
	}
	if len(comps) != 1 { // property-version dep skipped
		t.Errorf("want 1 (property dep skipped), got %d (%+v)", len(comps), comps)
	}
}

func TestPurlToComp(t *testing.T) {
	cases := []struct {
		purl, eco, name, ver string
		ok                   bool
	}{
		{"pkg:npm/lodash@4.17.21", "npm", "lodash", "4.17.21", true},
		{"pkg:pypi/django@4.2.1", "PyPI", "django", "4.2.1", true},
		{"pkg:maven/org.springframework/spring-core@5.3.30", "Maven", "org.springframework:spring-core", "5.3.30", true},
		{"pkg:golang/golang.org/x/crypto@v0.59.0", "Go", "golang.org/x/crypto", "0.59.0", true}, // v stripped
		{"pkg:cargo/serde@1.0.197?foo=bar", "crates.io", "serde", "1.0.197", true},              // qualifiers stripped
		{"pkg:npm/lodash", "", "", "", false},                                                   // no version
		{"lodash@1.0.0", "", "", "", false},                                                     // not a purl
		{"pkg:unknownx/foo@1.0", "", "", "", false},                                             // unmapped type
	}
	for _, c := range cases {
		got, ok := purlToComp(c.purl)
		if ok != c.ok || got.Ecosystem != c.eco || got.Name != c.name || got.Version != c.ver {
			t.Errorf("purlToComp(%q) = %+v,%v want {%q %q %q},%v", c.purl, got, ok, c.eco, c.name, c.ver, c.ok)
		}
	}
}

func TestParseCycloneDXAndSPDX(t *testing.T) {
	cdx := []byte(`{"components":[{"name":"lodash","version":"4.17.21","purl":"pkg:npm/lodash@4.17.21"},{"name":"noversion","purl":"pkg:npm/x"}]}`)
	comps, err := parseCycloneDX(cdx)
	if err != nil || len(comps) != 1 || comps[0].Name != "lodash" {
		t.Errorf("cyclonedx = %+v err=%v", comps, err)
	}
	spdx := []byte(`{"packages":[{"name":"django","versionInfo":"4.2.1","externalRefs":[{"referenceType":"purl","referenceLocator":"pkg:pypi/django@4.2.1"}]}]}`)
	comps2, err := parseSPDX(spdx)
	if err != nil || len(comps2) != 1 || comps2[0].Ecosystem != "PyPI" {
		t.Errorf("spdx = %+v err=%v", comps2, err)
	}
}
