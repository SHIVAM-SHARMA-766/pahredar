package intel

import (
	"net/http"

	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/db"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/platform"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/sources/frameworks"
)

// Security frameworks for the Standards explorer.

type frameworkInfo struct {
	frameworks.Meta
	Count int            `json:"count"` // entries other than families
	Kinds map[string]int `json:"kinds"`
}

func knownFramework(id string) bool {
	for _, m := range frameworks.Registry {
		if m.ID == id {
			return true
		}
	}
	return false
}

// frameworksList returns every framework's metadata with its entry count.
func (s *Service) frameworksList(w http.ResponseWriter, r *http.Request) {
	counts, err := s.Store.FrameworkKindCounts(r.Context())
	if err != nil {
		platform.InternalError(w, r, err)
		return
	}
	out := make([]frameworkInfo, len(frameworks.Registry))
	for i, m := range frameworks.Registry {
		kinds := counts[m.ID]
		if kinds == nil {
			kinds = map[string]int{}
		}
		n := 0
		for k, v := range kinds {
			if k != "family" {
				n += v
			}
		}
		out[i] = frameworkInfo{Meta: m, Count: n, Kinds: kinds}
	}
	platform.WriteJSON(w, http.StatusOK, map[string]any{"items": out})
}

func (s *Service) frameworkControls(w http.ResponseWriter, r *http.Request) {
	fw := r.PathValue("framework")
	if !knownFramework(fw) {
		platform.WriteError(w, http.StatusNotFound, "unknown framework")
		return
	}
	items, err := s.Store.ListFrameworkControls(r.Context(), fw)
	if err != nil {
		platform.InternalError(w, r, err)
		return
	}
	platform.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Service) frameworkControl(w http.ResponseWriter, r *http.Request) {
	fw := r.PathValue("framework")
	if !knownFramework(fw) {
		platform.WriteError(w, http.StatusNotFound, "unknown framework")
		return
	}
	d, err := s.Store.GetFrameworkControl(r.Context(), fw, r.PathValue("id"))
	if err != nil {
		platform.WriteError(w, http.StatusNotFound, "control not found")
		return
	}
	// The written guidance (implement, documents, evidence, audit) rides along.
	out := struct {
		*db.FrameworkControlDetail
		Detail *frameworks.Detail `json:"detail,omitempty"`
	}{FrameworkControlDetail: d}
	if det, ok := frameworks.ControlDetail(fw, d.Control.ID); ok {
		out.Detail = det
	}
	platform.WriteJSON(w, http.StatusOK, out)
}

// frameworkGuide is the framework walkthrough: certification journey,
// audits, roles, and which controls have detailed guidance.
func (s *Service) frameworkGuide(w http.ResponseWriter, r *http.Request) {
	g, ok := frameworks.FrameworkGuide(r.PathValue("framework"))
	if !ok {
		platform.WriteError(w, http.StatusNotFound, "no guide for this framework")
		return
	}
	platform.WriteJSON(w, http.StatusOK, g)
}

func (s *Service) frameworkDocuments(w http.ResponseWriter, r *http.Request) {
	platform.WriteJSON(w, http.StatusOK, map[string]any{"items": frameworks.Documents(r.PathValue("framework"))})
}

func (s *Service) frameworkDocument(w http.ResponseWriter, r *http.Request) {
	d, ok := frameworks.DocumentBySlug(r.PathValue("framework"), r.PathValue("slug"))
	if !ok {
		platform.WriteError(w, http.StatusNotFound, "document not found")
		return
	}
	platform.WriteJSON(w, http.StatusOK, d)
}
