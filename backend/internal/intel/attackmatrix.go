package intel

import (
	"net/http"

	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/platform"
)

// attackMatrix returns the full ATT&CK Enterprise matrix (tactics + techniques)
// for the knowledge-base explorer.
func (s *Service) attackMatrix(w http.ResponseWriter, r *http.Request) {
	tactics, techniques, err := s.Store.AttackMatrix(r.Context())
	if err != nil {
		platform.InternalError(w, r, err)
		return
	}
	platform.WriteJSON(w, http.StatusOK, map[string]any{"tactics": tactics, "techniques": techniques})
}

// attackTechnique returns one technique with its sub-techniques and mapped CVEs.
func (s *Service) attackTechnique(w http.ResponseWriter, r *http.Request) {
	detail, err := s.Store.GetAttackTechnique(r.Context(), r.PathValue("id"))
	if err != nil {
		platform.WriteError(w, http.StatusNotFound, "technique not found")
		return
	}
	platform.WriteJSON(w, http.StatusOK, detail)
}
