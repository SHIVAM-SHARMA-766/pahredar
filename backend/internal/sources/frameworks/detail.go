package frameworks

import (
	"bytes"
	"embed"
	"fmt"
	"io/fs"
	"path"
	"sort"
	"strings"
	"sync"

	"go.yaml.in/yaml/v3"
)

// Detailed guidance for a framework, written for Pahredar and compiled into
// the binary (no sync needed): per-control detail (data/<fw>/controls/*.yaml),
// document templates with a full sample (data/<fw>/documents/*.md, YAML front
// matter + Markdown body) and a framework guide (data/<fw>/guide.yaml) with
// the certification journey. Summary frameworks keep to original wording.

//go:embed all:data
var detailFS embed.FS

// Detail is everything Pahredar knows about doing one control.
type Detail struct {
	ID            string            `yaml:"id" json:"id"`
	Summary       string            `yaml:"summary" json:"summary"`
	Intent        string            `yaml:"intent" json:"intent"`
	Requirements  []string          `yaml:"requirements" json:"requirements"`
	Risks         []string          `yaml:"risks" json:"risks"`
	Attributes    map[string]any    `yaml:"attributes" json:"attributes"`
	Applicability Applicability     `yaml:"applicability" json:"applicability"`
	Implement     Implement         `yaml:"implement" json:"implement"`
	Maturity      []MaturityLevel   `yaml:"maturity" json:"maturity"`
	Documents     []DocRef          `yaml:"documents" json:"documents"`
	Evidence      []Evidence        `yaml:"evidence" json:"evidence"`
	Audit         Audit             `yaml:"audit" json:"audit"`
	Pitfalls      []string          `yaml:"pitfalls" json:"pitfalls"`
	Related       []string          `yaml:"related" json:"related"`
	Mappings      map[string]any    `yaml:"mappings" json:"mappings"`
	Pahredar      []PahredarFeature `yaml:"pahredar" json:"pahredar"`
}

type Applicability struct {
	Exclusion string   `yaml:"exclusion" json:"exclusion"` // never | rare | possible
	Notes     string   `yaml:"notes" json:"notes"`
	Examples  []string `yaml:"examples" json:"examples"`
}

type Implement struct {
	Small      []string  `yaml:"small" json:"small"`
	Growing    []string  `yaml:"growing" json:"growing"`
	Enterprise []string  `yaml:"enterprise" json:"enterprise"`
	Examples   []Example `yaml:"examples" json:"examples"`
}

type Example struct {
	Title string `yaml:"title" json:"title"`
	Text  string `yaml:"text" json:"text"`
	Code  string `yaml:"code" json:"code,omitempty"`
}

type MaturityLevel struct {
	Level int    `yaml:"level" json:"level"`
	Name  string `yaml:"name" json:"name"`
	Text  string `yaml:"text" json:"text"`
}

type DocRef struct {
	Slug      string `yaml:"slug" json:"slug"`
	Mandatory bool   `yaml:"mandatory" json:"mandatory"`
	Why       string `yaml:"why" json:"why"`
}

type Evidence struct {
	ID        string    `yaml:"id" json:"id"`
	Name      string    `yaml:"name" json:"name"`
	Type      string    `yaml:"type" json:"type"`
	Good      string    `yaml:"good" json:"good"`
	Collect   []string  `yaml:"collect" json:"collect"`
	Commands  []Example `yaml:"commands" json:"commands,omitempty"`
	Frequency string    `yaml:"frequency" json:"frequency"`
	Owner     string    `yaml:"owner" json:"owner"`
	Retention string    `yaml:"retention" json:"retention"`
	Sample    string    `yaml:"sample" json:"sample"`
}

type Audit struct {
	Questions       []string        `yaml:"questions" json:"questions"`
	Inspect         []string        `yaml:"inspect" json:"inspect"`
	Sampling        string          `yaml:"sampling" json:"sampling"`
	Nonconformities Nonconformities `yaml:"nonconformities" json:"nonconformities"`
	Tips            []string        `yaml:"tips" json:"tips"`
}

type Nonconformities struct {
	Major []string `yaml:"major" json:"major"`
	Minor []string `yaml:"minor" json:"minor"`
}

type PahredarFeature struct {
	Feature  string `yaml:"feature" json:"feature"`
	Provides string `yaml:"provides" json:"provides"`
	Path     string `yaml:"path" json:"path"`
}

// Document is a template with a complete sample for a fictional company.
type Document struct {
	Slug      string   `yaml:"slug" json:"slug"`
	Title     string   `yaml:"title" json:"title"`
	Kind      string   `yaml:"kind" json:"kind"` // policy | procedure | plan | register | record | report | statement
	Mandatory bool     `yaml:"mandatory" json:"mandatory"`
	Clauses   []string `yaml:"clauses" json:"clauses"`
	Controls  []string `yaml:"controls" json:"controls"`
	Owner     string   `yaml:"owner" json:"owner"`
	Approver  string   `yaml:"approver" json:"approver"`
	Review    string   `yaml:"review" json:"review"`
	Purpose   string   `yaml:"purpose" json:"purpose"`
	Audience  string   `yaml:"audience" json:"audience"`
	Tips      []string `yaml:"tips" json:"tips"`
	Body      string   `yaml:"-" json:"body,omitempty"`
	UsedBy    []string `yaml:"-" json:"used_by"` // controls whose detail lists it
}

// Guide is the framework-level walkthrough.
type Guide struct {
	Overview  string         `yaml:"overview" json:"overview"`
	Structure []GuideSection `yaml:"structure" json:"structure"`
	Journey   []JourneyStage `yaml:"journey" json:"journey"`
	Audits    []GuideSection `yaml:"audits" json:"audits"`
	Roles     []GuideSection `yaml:"roles" json:"roles"`
	Timeline  []GuideSection `yaml:"timeline" json:"timeline"`
	FAQ       []GuideSection `yaml:"faq" json:"faq"`
	Detailed  []string       `yaml:"-" json:"detailed"` // ids that have detail
	Mandatory []Document     `yaml:"-" json:"mandatory_documents"`
}

type GuideSection struct {
	Title string   `yaml:"title" json:"title"`
	Text  string   `yaml:"text" json:"text"`
	Items []string `yaml:"items" json:"items,omitempty"`
}

type JourneyStage struct {
	Key      string   `yaml:"key" json:"key"`
	Title    string   `yaml:"title" json:"title"`
	Duration string   `yaml:"duration" json:"duration"`
	What     string   `yaml:"what" json:"what"`
	Steps    []string `yaml:"steps" json:"steps"`
	Outputs  []string `yaml:"outputs" json:"outputs"`
	Clauses  []string `yaml:"clauses" json:"clauses"`
	Tips     []string `yaml:"tips" json:"tips"`
}

type library struct {
	details   map[string]map[string]Detail
	documents map[string]map[string]Document
	guides    map[string]*Guide
	err       error
}

var (
	libOnce sync.Once
	lib     library
)

func load() library {
	libOnce.Do(func() { lib = parseLibrary(detailFS) })
	return lib
}

func parseLibrary(fsys fs.FS) library {
	l := library{details: map[string]map[string]Detail{}, documents: map[string]map[string]Document{}, guides: map[string]*Guide{}}
	dirs, err := fs.ReadDir(fsys, "data")
	if err != nil {
		l.err = err
		return l
	}
	for _, d := range dirs {
		if !d.IsDir() {
			continue
		}
		fw := d.Name()
		base := path.Join("data", fw)
		if files, err := fs.Glob(fsys, base+"/controls/*.yaml"); err == nil {
			for _, f := range files {
				raw, _ := fs.ReadFile(fsys, f)
				var det Detail
				if err := yaml.Unmarshal(raw, &det); err != nil {
					l.err = fmt.Errorf("%s: %w", f, err)
					return l
				}
				if l.details[fw] == nil {
					l.details[fw] = map[string]Detail{}
				}
				l.details[fw][det.ID] = det
			}
		}
		if files, err := fs.Glob(fsys, base+"/documents/*.md"); err == nil {
			for _, f := range files {
				raw, _ := fs.ReadFile(fsys, f)
				doc, err := parseDocument(raw)
				if err != nil {
					l.err = fmt.Errorf("%s: %w", f, err)
					return l
				}
				if l.documents[fw] == nil {
					l.documents[fw] = map[string]Document{}
				}
				l.documents[fw][doc.Slug] = doc
			}
		}
		if raw, err := fs.ReadFile(fsys, base+"/guide.yaml"); err == nil {
			var g Guide
			if err := yaml.Unmarshal(raw, &g); err != nil {
				l.err = fmt.Errorf("%s/guide.yaml: %w", base, err)
				return l
			}
			l.guides[fw] = &g
		}
	}
	// Back-links: which controls use each document.
	for fw, ds := range l.details {
		for id, det := range ds {
			for _, r := range det.Documents {
				if doc, ok := l.documents[fw][r.Slug]; ok {
					doc.UsedBy = append(doc.UsedBy, id)
					l.documents[fw][r.Slug] = doc
				}
			}
		}
	}
	for fw, docs := range l.documents {
		for slug, doc := range docs {
			sort.Strings(doc.UsedBy)
			l.documents[fw][slug] = doc
		}
	}
	return l
}

func parseDocument(raw []byte) (Document, error) {
	var doc Document
	if !bytes.HasPrefix(raw, []byte("---\n")) {
		return doc, fmt.Errorf("missing front matter")
	}
	rest := raw[4:]
	end := bytes.Index(rest, []byte("\n---\n"))
	if end < 0 {
		return doc, fmt.Errorf("unterminated front matter")
	}
	if err := yaml.Unmarshal(rest[:end], &doc); err != nil {
		return doc, err
	}
	doc.Body = strings.TrimSpace(string(rest[end+5:]))
	if doc.Slug == "" || doc.Title == "" {
		return doc, fmt.Errorf("slug and title are required")
	}
	return doc, nil
}

// LibraryError reports a broken data file (tests and startup check it).
func LibraryError() error { return load().err }

// ControlDetail returns the detail for one control, if written.
func ControlDetail(framework, id string) (*Detail, bool) {
	d, ok := load().details[framework][id]
	if !ok {
		return nil, false
	}
	return &d, true
}

// Documents lists a framework's templates without their bodies.
func Documents(framework string) []Document {
	out := []Document{}
	for _, d := range load().documents[framework] {
		d.Body = ""
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Mandatory != out[j].Mandatory {
			return out[i].Mandatory
		}
		return out[i].Title < out[j].Title
	})
	return out
}

// DocumentBySlug returns one template with its sample body.
func DocumentBySlug(framework, slug string) (*Document, bool) {
	d, ok := load().documents[framework][slug]
	if !ok {
		return nil, false
	}
	return &d, true
}

// FrameworkGuide returns the walkthrough, the ids that have detail, and the
// mandatory documents.
func FrameworkGuide(framework string) (*Guide, bool) {
	l := load()
	g, ok := l.guides[framework]
	if !ok {
		return nil, false
	}
	out := *g
	out.Detailed = []string{}
	for id := range l.details[framework] {
		out.Detailed = append(out.Detailed, id)
	}
	sort.Strings(out.Detailed)
	out.Mandatory = []Document{}
	for _, d := range Documents(framework) {
		if d.Mandatory {
			out.Mandatory = append(out.Mandatory, d)
		}
	}
	return &out, true
}
