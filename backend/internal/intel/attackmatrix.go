package intel

import (
	"context"
	"net/http"

	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/db"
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

// Knowledge-base entity lists.
func (s *Service) attackGroups(w http.ResponseWriter, r *http.Request) {
	s.listKB(w, r, s.Store.ListAttackGroups)
}
func (s *Service) attackSoftwareList(w http.ResponseWriter, r *http.Request) {
	s.listKB(w, r, s.Store.ListAttackSoftware)
}
func (s *Service) attackMitigations(w http.ResponseWriter, r *http.Request) {
	s.listKB(w, r, s.Store.ListAttackMitigations)
}
func (s *Service) attackCampaigns(w http.ResponseWriter, r *http.Request) {
	s.listKB(w, r, s.Store.ListAttackCampaigns)
}
func (s *Service) listKB(w http.ResponseWriter, r *http.Request, fn func(context.Context) ([]db.AttackEntityRef, error)) {
	items, err := fn(r.Context())
	if err != nil {
		platform.InternalError(w, r, err)
		return
	}
	platform.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}
func (s *Service) attackDataSources(w http.ResponseWriter, r *http.Request) {
	items, err := s.Store.ListAttackDataSources(r.Context())
	if err != nil {
		platform.InternalError(w, r, err)
		return
	}
	platform.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

// Knowledge-base entity details.
func (s *Service) attackGroup(w http.ResponseWriter, r *http.Request) {
	g, err := s.Store.GetAttackGroup(r.Context(), r.PathValue("id"))
	if err != nil {
		platform.WriteError(w, http.StatusNotFound, "group not found")
		return
	}
	platform.WriteJSON(w, http.StatusOK, g)
}
func (s *Service) attackSoftware(w http.ResponseWriter, r *http.Request) {
	sw, err := s.Store.GetAttackSoftware(r.Context(), r.PathValue("id"))
	if err != nil {
		platform.WriteError(w, http.StatusNotFound, "software not found")
		return
	}
	platform.WriteJSON(w, http.StatusOK, sw)
}
func (s *Service) attackMitigation(w http.ResponseWriter, r *http.Request) {
	m, err := s.Store.GetAttackMitigation(r.Context(), r.PathValue("id"))
	if err != nil {
		platform.WriteError(w, http.StatusNotFound, "mitigation not found")
		return
	}
	platform.WriteJSON(w, http.StatusOK, m)
}
func (s *Service) attackCampaign(w http.ResponseWriter, r *http.Request) {
	c, err := s.Store.GetAttackCampaign(r.Context(), r.PathValue("id"))
	if err != nil {
		platform.WriteError(w, http.StatusNotFound, "campaign not found")
		return
	}
	platform.WriteJSON(w, http.StatusOK, c)
}
