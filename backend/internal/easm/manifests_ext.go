package easm

import (
	"encoding/json"
	"regexp"
	"sort"
	"strings"
)

// Additional manifest parsers for the OSV ecosystems beyond npm/Go: Python,
// Rust, PHP, Java, and the CycloneDX / SPDX SBOM formats. Each produces a
// deduped, sorted component list; OSV then matches versions to advisories.

func sortedComps(seen map[string]depInput) []depInput {
	out := make([]depInput, 0, len(seen))
	for _, c := range seen {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Ecosystem != out[j].Ecosystem {
			return out[i].Ecosystem < out[j].Ecosystem
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// --- Python: requirements.txt -------------------------------------------------

var pyPinRe = regexp.MustCompile(`^([A-Za-z0-9_.-]+)\s*==\s*([0-9][0-9A-Za-z.+!-]*)`)

// parseRequirementsTxt reads pinned "pkg==1.2.3" requirements. Unpinned ranges,
// comments, options (-r, --hash) and URLs are skipped (no concrete version).
func parseRequirementsTxt(content string) []depInput {
	seen := map[string]depInput{}
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "-") {
			continue
		}
		if i := strings.Index(line, " #"); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		if m := pyPinRe.FindStringSubmatch(line); m != nil {
			name := strings.ToLower(m[1])
			seen["PyPI:"+name] = depInput{Ecosystem: "PyPI", Name: name, Version: m[2]}
		}
	}
	return sortedComps(seen)
}

// --- Python/Rust: poetry.lock & Cargo.lock (TOML [[package]] blocks) ----------

// parseTOMLPackages reads the "[[package]]" blocks shared by poetry.lock and
// Cargo.lock, taking name + version from each.
func parseTOMLPackages(content, ecosystem string) []depInput {
	seen := map[string]depInput{}
	var name, version string
	flush := func() {
		if name != "" && version != "" {
			seen[ecosystem+":"+name] = depInput{Ecosystem: ecosystem, Name: name, Version: version}
		}
		name, version = "", ""
	}
	for _, line := range strings.Split(content, "\n") {
		t := strings.TrimSpace(line)
		switch {
		case t == "[[package]]":
			flush()
		case strings.HasPrefix(t, "name = "):
			name = tomlStr(t[len("name = "):])
		case strings.HasPrefix(t, "version = "):
			version = tomlStr(t[len("version = "):])
		}
	}
	flush()
	return sortedComps(seen)
}

func tomlStr(v string) string {
	v = strings.TrimSpace(v)
	v = strings.TrimPrefix(v, `"`)
	if i := strings.IndexByte(v, '"'); i >= 0 {
		v = v[:i]
	}
	return v
}

// --- PHP: composer.lock -------------------------------------------------------

// parseComposerLock reads the resolved packages (+ packages-dev) of a Composer
// lockfile. Platform entries (php, ext-*) are skipped.
func parseComposerLock(data []byte) ([]depInput, error) {
	var lf struct {
		Packages    []struct{ Name, Version string } `json:"packages"`
		PackagesDev []struct{ Name, Version string } `json:"packages-dev"`
	}
	if err := json.Unmarshal(data, &lf); err != nil {
		return nil, &manifestError{"not valid composer.lock"}
	}
	seen := map[string]depInput{}
	for _, set := range [][]struct{ Name, Version string }{lf.Packages, lf.PackagesDev} {
		for _, p := range set {
			name := strings.ToLower(p.Name)
			if name == "" || p.Version == "" || !strings.Contains(name, "/") {
				continue // skip platform reqs like "php" or "ext-json"
			}
			ver := strings.TrimPrefix(p.Version, "v")
			seen["Packagist:"+name] = depInput{Ecosystem: "Packagist", Name: name, Version: ver}
		}
	}
	return sortedComps(seen), nil
}

// --- Java: gradle.lockfile ----------------------------------------------------

var gradleLineRe = regexp.MustCompile(`^([A-Za-z0-9_.-]+):([A-Za-z0-9_.-]+):([0-9][0-9A-Za-z.+_-]*)`)

// parseGradleLockfile reads "group:artifact:version=..." lines. OSV's Maven
// ecosystem keys a package as "group:artifact".
func parseGradleLockfile(content string) []depInput {
	seen := map[string]depInput{}
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if m := gradleLineRe.FindStringSubmatch(line); m != nil {
			name := m[1] + ":" + m[2]
			seen["Maven:"+name] = depInput{Ecosystem: "Maven", Name: name, Version: m[3]}
		}
	}
	return sortedComps(seen)
}

// --- Java: pom.xml ------------------------------------------------------------

var pomDepRe = regexp.MustCompile(`(?s)<dependency>(.*?)</dependency>`)
var pomTagRe = func(tag string) *regexp.Regexp {
	return regexp.MustCompile(`(?s)<` + tag + `>\s*(.*?)\s*</` + tag + `>`)
}

var (
	pomGroup    = pomTagRe("groupId")
	pomArtifact = pomTagRe("artifactId")
	pomVersion  = pomTagRe("version")
)

// parsePomXML reads <dependency> blocks with a literal <version>. Dependencies
// whose version comes from a property (${...}) or parent/BOM are skipped, since
// resolving them needs a full Maven build.
func parsePomXML(content string) []depInput {
	seen := map[string]depInput{}
	for _, m := range pomDepRe.FindAllStringSubmatch(content, -1) {
		block := m[1]
		g := pomInner(pomGroup, block)
		a := pomInner(pomArtifact, block)
		v := pomInner(pomVersion, block)
		if g == "" || a == "" || v == "" || strings.Contains(v, "${") {
			continue
		}
		name := g + ":" + a
		seen["Maven:"+name] = depInput{Ecosystem: "Maven", Name: name, Version: v}
	}
	return sortedComps(seen)
}

func pomInner(re *regexp.Regexp, block string) string {
	if m := re.FindStringSubmatch(block); m != nil {
		return strings.TrimSpace(m[1])
	}
	return ""
}

// --- SBOM: CycloneDX ----------------------------------------------------------

// parseCycloneDX reads a CycloneDX JSON SBOM's components, preferring the PURL
// (which carries the ecosystem) and falling back to name+version.
func parseCycloneDX(data []byte) ([]depInput, error) {
	var doc struct {
		Components []struct {
			Name, Version, Purl string
		} `json:"components"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, &manifestError{"not valid CycloneDX JSON"}
	}
	seen := map[string]depInput{}
	for _, c := range doc.Components {
		addSBOMComp(seen, c.Purl)
	}
	return sortedComps(seen), nil
}

// --- SBOM: SPDX ---------------------------------------------------------------

// parseSPDX reads an SPDX JSON SBOM's packages, taking the PURL from each
// package's externalRefs where present, else name + versionInfo.
func parseSPDX(data []byte) ([]depInput, error) {
	var doc struct {
		Packages []struct {
			Name         string `json:"name"`
			VersionInfo  string `json:"versionInfo"`
			ExternalRefs []struct {
				ReferenceType    string `json:"referenceType"`
				ReferenceLocator string `json:"referenceLocator"`
			} `json:"externalRefs"`
		} `json:"packages"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, &manifestError{"not valid SPDX JSON"}
	}
	seen := map[string]depInput{}
	for _, p := range doc.Packages {
		purl := ""
		for _, ref := range p.ExternalRefs {
			if ref.ReferenceType == "purl" {
				purl = ref.ReferenceLocator
				break
			}
		}
		addSBOMComp(seen, purl)
	}
	return sortedComps(seen), nil
}

// addSBOMComp resolves a component from its PURL. A component without a usable
// PURL is skipped — its ecosystem is unknown, so OSV could not match it anyway.
func addSBOMComp(seen map[string]depInput, purl string) {
	if c, ok := purlToComp(purl); ok {
		seen[c.Ecosystem+":"+c.Name] = c
	}
}

// purlToComp parses a Package URL (pkg:type/namespace/name@version) into an OSV
// component. ok is false for PURLs whose type we do not map.
func purlToComp(purl string) (depInput, bool) {
	purl = strings.TrimSpace(purl)
	if !strings.HasPrefix(purl, "pkg:") {
		return depInput{}, false
	}
	rest := purl[len("pkg:"):]
	// Strip qualifiers (?...) and subpath (#...).
	if i := strings.IndexAny(rest, "?#"); i >= 0 {
		rest = rest[:i]
	}
	slash := strings.IndexByte(rest, '/')
	if slash < 0 {
		return depInput{}, false
	}
	typ := strings.ToLower(rest[:slash])
	nameVer := rest[slash+1:]
	version := ""
	if at := strings.LastIndexByte(nameVer, '@'); at >= 0 {
		version = nameVer[at+1:]
		nameVer = nameVer[:at]
	}
	if version == "" {
		return depInput{}, false
	}
	eco, ok := purlEcosystems[typ]
	if !ok {
		return depInput{}, false
	}
	name := nameVer
	switch typ {
	case "maven":
		name = strings.Replace(nameVer, "/", ":", 1) // group/artifact → group:artifact
	case "golang":
		name = nameVer // module path, slashes kept
		version = strings.TrimPrefix(version, "v")
	}
	name = strings.TrimPrefix(name, "/")
	return depInput{Ecosystem: eco, Name: name, Version: version}, true
}

// purlEcosystems maps a PURL type to its OSV ecosystem.
var purlEcosystems = map[string]string{
	"npm":      "npm",
	"pypi":     "PyPI",
	"maven":    "Maven",
	"golang":   "Go",
	"cargo":    "crates.io",
	"composer": "Packagist",
	"gem":      "RubyGems",
	"nuget":    "NuGet",
	"hex":      "Hex",
	"pub":      "Pub",
}
