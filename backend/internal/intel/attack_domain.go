package intel

import (
	"net/http"
	"strings"

	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/platform"
)

// validDomain limits the domain path to the non-Enterprise matrices we ingest.
func validDomain(d string) bool { return d == "ics" || d == "mobile" }

// attackDomainMatrix returns one domain's (ICS/Mobile) tactics and techniques.
func (s *Service) attackDomainMatrix(w http.ResponseWriter, r *http.Request) {
	domain := strings.ToLower(r.PathValue("domain"))
	if !validDomain(domain) {
		platform.WriteError(w, http.StatusNotFound, "unknown ATT&CK domain")
		return
	}
	tactics, techniques, err := s.Store.DomainMatrix(r.Context(), domain)
	if err != nil {
		platform.InternalError(w, r, err)
		return
	}
	platform.WriteJSON(w, http.StatusOK, map[string]any{"tactics": tactics, "techniques": techniques})
}

// attackDomainTechnique returns one technique (with sub-techniques) in a domain.
func (s *Service) attackDomainTechnique(w http.ResponseWriter, r *http.Request) {
	domain := strings.ToLower(r.PathValue("domain"))
	if !validDomain(domain) {
		platform.WriteError(w, http.StatusNotFound, "unknown ATT&CK domain")
		return
	}
	id := strings.ToUpper(strings.TrimSpace(r.PathValue("id")))
	tech, subs, err := s.Store.DomainTechnique(r.Context(), domain, id)
	if err != nil {
		platform.WriteError(w, http.StatusNotFound, "technique not found")
		return
	}
	platform.WriteJSON(w, http.StatusOK, map[string]any{"technique": tech, "sub_techniques": subs})
}
