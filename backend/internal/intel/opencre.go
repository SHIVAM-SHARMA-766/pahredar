package intel

import (
	"net/http"

	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/platform"
)

// opencreList returns the OpenCRE topics with their standard links, for the
// knowledge-base cross-reference browse.
func (s *Service) opencreList(w http.ResponseWriter, r *http.Request) {
	items, err := s.Store.ListOpenCRE(r.Context())
	if err != nil {
		platform.InternalError(w, r, err)
		return
	}
	platform.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}
