package frameworks

import (
	"fmt"
	"io/fs"
	"regexp"
	"strings"
	"testing"
)

// The written guidance is the product here, so its depth is tested: every
// detailed control must carry every section at a minimum depth, every
// document it names must exist, and every template must be a full sample.

var (
	evidenceTypes = map[string]bool{"document": true, "record": true, "config": true, "log": true, "report": true, "ticket": true, "screenshot": true, "interview": true, "export": true}
	frequencies   = map[string]bool{"once": true, "annual": true, "semiannual": true, "quarterly": true, "monthly": true, "weekly": true, "daily": true, "continuous": true, "per-event": true, "per certification cycle": true}
	docKinds      = map[string]bool{"policy": true, "procedure": true, "plan": true, "register": true, "record": true, "report": true, "statement": true, "standard": true}
	exclusions    = map[string]bool{"never": true, "rare": true, "possible": true}
)

func TestLibraryParses(t *testing.T) {
	if err := LibraryError(); err != nil {
		t.Fatal(err)
	}
}

func TestDetailDepth(t *testing.T) {
	l := load()
	for fw, ds := range l.details {
		known := map[string]bool{}
		if cs, err := loadEmbedded(fw); err == nil {
			for _, c := range cs {
				known[c.ID] = true
			}
		}
		for id, d := range ds {
			p := func(format string, a ...any) { t.Errorf("%s %s: %s", fw, id, fmt.Sprintf(format, a...)) }
			if len(known) > 0 && !known[id] {
				p("not a control of the framework")
			}
			min := func(name string, n, want int) {
				if n < want {
					p("%s has %d, want at least %d", name, n, want)
				}
			}
			min("summary chars", len(d.Summary), 200)
			min("intent chars", len(d.Intent), 120)
			min("requirements", len(d.Requirements), 3)
			min("risks", len(d.Risks), 3)
			min("implement.small", len(d.Implement.Small), 3)
			min("implement.growing", len(d.Implement.Growing), 3)
			min("implement.enterprise", len(d.Implement.Enterprise), 3)
			min("implement.examples", len(d.Implement.Examples), 1)
			min("documents", len(d.Documents), 1)
			min("evidence", len(d.Evidence), 3)
			min("audit.questions", len(d.Audit.Questions), 4)
			min("audit.inspect", len(d.Audit.Inspect), 2)
			min("audit.nonconformities.major", len(d.Audit.Nonconformities.Major), 1)
			min("audit.nonconformities.minor", len(d.Audit.Nonconformities.Minor), 2)
			min("pitfalls", len(d.Pitfalls), 3)
			min("related", len(d.Related), 2)
			min("mappings", len(d.Mappings), 2)
			if strings.TrimSpace(d.Audit.Sampling) == "" {
				p("audit.sampling is empty")
			}
			if !exclusions[d.Applicability.Exclusion] || d.Applicability.Notes == "" {
				p("applicability needs exclusion (never|rare|possible) and notes")
			}
			if len(d.Maturity) != 5 {
				p("maturity has %d levels, want 0–4", len(d.Maturity))
			}
			for i, m := range d.Maturity {
				if m.Level != i || m.Name == "" || len(m.Text) < 30 {
					p("maturity level %d incomplete", i)
				}
			}
			for _, r := range d.Documents {
				if _, ok := l.documents[fw][r.Slug]; !ok {
					p("document %q has no template", r.Slug)
				}
				if r.Why == "" {
					p("document %q has no reason", r.Slug)
				}
			}
			seen := map[string]bool{}
			for _, e := range d.Evidence {
				q := func(format string, a ...any) { p("evidence %q: %s", e.ID, fmt.Sprintf(format, a...)) }
				if e.ID == "" || seen[e.ID] {
					q("missing or duplicate id")
				}
				seen[e.ID] = true
				if e.Name == "" || !evidenceTypes[e.Type] {
					q("needs a name and a known type (got %q)", e.Type)
				}
				if len(e.Good) < 60 {
					q("good is too thin")
				}
				if len(e.Collect) == 0 {
					q("no collection steps")
				}
				if !frequencies[e.Frequency] {
					q("unknown frequency %q", e.Frequency)
				}
				if e.Owner == "" || e.Retention == "" {
					q("needs owner and retention")
				}
				if len(e.Sample) < 40 {
					q("sample is too thin")
				}
			}
		}
	}
}

func TestDocuments(t *testing.T) {
	for fw, docs := range load().documents {
		for slug, d := range docs {
			p := func(format string, a ...any) { t.Errorf("%s document %s: %s", fw, slug, fmt.Sprintf(format, a...)) }
			if !docKinds[d.Kind] {
				p("unknown kind %q", d.Kind)
			}
			if d.Owner == "" || d.Approver == "" || d.Review == "" || len(d.Purpose) < 40 {
				p("needs owner, approver, review and purpose")
			}
			if len(d.Clauses)+len(d.Controls) == 0 {
				p("not linked to any clause or control")
			}
			if len(d.Tips) < 2 {
				p("needs at least 2 tips")
			}
			if len(d.Body) < 1500 || !strings.Contains(d.Body, "SAMPLE") {
				p("body must be a full sample (≥1500 chars) marked SAMPLE; has %d chars", len(d.Body))
			}
		}
	}
}

func TestGuide(t *testing.T) {
	for fw, g := range load().guides {
		if len(g.Overview) < 200 || len(g.Journey) < 6 {
			t.Errorf("%s guide: overview or journey too thin", fw)
		}
		for _, s := range g.Journey {
			if s.Key == "" || s.Title == "" || len(s.Steps) < 3 || len(s.Outputs) < 1 {
				t.Errorf("%s guide: stage %q incomplete", fw, s.Key)
			}
		}
	}
}

// TestNoSilentYAMLComments catches a plain YAML value with " #" in it: YAML
// reads the rest of the line as a comment and the text is cut off without
// an error (e.g. "Slack #security-report"). Such values must be quoted.
func TestNoSilentYAMLComments(t *testing.T) {
	plain := regexp.MustCompile(`^(\s*)(-\s+|[\w-]+:\s+)(.*)$`)
	blockStart := regexp.MustCompile(`(^-|:)\s*[|>][-+]?\s*$`)
	files, _ := fs.Glob(detailFS, "data/*/controls/*.yaml")
	guides, _ := fs.Glob(detailFS, "data/*/guide.yaml")
	docs, _ := fs.Glob(detailFS, "data/*/documents/*.md")
	for _, f := range append(append(files, guides...), docs...) {
		raw, _ := fs.ReadFile(detailFS, f)
		text := string(raw)
		if strings.HasSuffix(f, ".md") {
			text = strings.SplitN(strings.TrimPrefix(text, "---\n"), "\n---\n", 2)[0]
		}
		block := -1
		for i, line := range strings.Split(text, "\n") {
			indent := len(line) - len(strings.TrimLeft(line, " "))
			if block >= 0 {
				if strings.TrimSpace(line) == "" || indent > block {
					continue
				}
				block = -1
			}
			trimmed := strings.TrimSpace(line)
			if blockStart.MatchString(trimmed) {
				block = indent
				continue
			}
			m := plain.FindStringSubmatch(line)
			if m == nil || m[3] == "" || strings.ContainsAny(m[3][:1], "\"'|>[{") {
				continue
			}
			if strings.Contains(m[3], " #") {
				t.Errorf("%s:%d: unquoted value contains \" #\" and is cut off — quote it", f, i+1)
			}
		}
	}
}
