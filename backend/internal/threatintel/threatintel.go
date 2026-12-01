// Package threatintel serves the threat-intelligence IOC feed (Module 2):
// malicious IPs, domains, URLs and file hashes ingested from public feeds. Read
// endpoints are viewer-level; ingestion is handled by the sync scheduler.
package threatintel

import (
	"net/http"

	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/db"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/platform"
)

type Service struct{ *platform.Platform }

func New(p *platform.Platform) *Service { return &Service{Platform: p} }

func (s *Service) Name() string { return "threatintel" }

func (s *Service) Routes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/threats", platform.Guard(platform.RoleViewer, s.list))
	mux.HandleFunc("GET /api/v1/threats/stats", platform.Guard(platform.RoleViewer, s.stats))
}

// list returns IOCs filtered by type/source/query, with pagination + total.
func (s *Service) list(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit := platform.BoundedInt(r, "limit", 100, 1, 500)
	offset := platform.BoundedInt(r, "offset", 0, 0, 1_000_000)
	iocs, total, err := s.Store.ListIOCs(r.Context(), db.IOCFilter{
		Type:       q.Get("type"),
		Source:     q.Get("source"),
		Query:      q.Get("q"),
		Malware:    q.Get("malware"),
		ThreatType: q.Get("threat_type"),
		Limit:      limit,
		Offset:     offset,
	})
	if err != nil {
		platform.InternalError(w, r, err)
		return
	}
	platform.WriteJSON(w, http.StatusOK, map[string]any{"items": iocs, "total": total, "limit": limit, "offset": offset})
}

// stats returns the total IOC count and breakdowns by type and source.
func (s *Service) stats(w http.ResponseWriter, r *http.Request) {
	total, byType, bySource, err := s.Store.IOCStats(r.Context())
	if err != nil {
		platform.InternalError(w, r, err)
		return
	}
	ins, err := s.Store.IOCInsights(r.Context())
	if err != nil {
		platform.InternalError(w, r, err)
		return
	}
	platform.WriteJSON(w, http.StatusOK, map[string]any{"total": total, "by_type": byType, "by_source": bySource, "insights": ins})
}
