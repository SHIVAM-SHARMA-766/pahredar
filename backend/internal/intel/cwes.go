package intel

import (
	"net/http"
	"strings"

	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/platform"
)

// cwes lists CWE weaknesses (id, name, description, matching-CVE count) for the
// CWE explorer, ordered by how many tracked CVEs reference each. Optional ?q
// filters by id or name; ?limit caps the result.
func (s *Service) cwes(w http.ResponseWriter, r *http.Request) {
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	limit := platform.BoundedInt(r, "limit", 300, 1, 1000)
	items, err := s.Store.ListCWEs(r.Context(), q, limit)
	if err != nil {
		platform.InternalError(w, r, err)
		return
	}
	platform.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

// cweDetail returns one weakness with its full parsed detail.
func (s *Service) cweDetail(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !strings.HasPrefix(id, "CWE-") {
		id = "CWE-" + id
	}
	c, err := s.Store.GetCWE(r.Context(), id)
	if err != nil {
		platform.WriteError(w, http.StatusNotFound, "weakness not found")
		return
	}
	platform.WriteJSON(w, http.StatusOK, c)
}
