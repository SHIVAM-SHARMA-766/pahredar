package intel

import (
	"errors"
	"net/http"
	"sort"
	"time"

	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/db"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/platform"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/syncer"
)

const recentRunsLimit = 20

type syncStatusResponse struct {
	SchedulerEnabled bool           `json:"scheduler_enabled"`
	Sources          []db.SyncState `json:"sources"`
	RecentRuns       []db.SyncRun   `json:"recent_runs"`
}

func (s *Service) syncStatus(w http.ResponseWriter, r *http.Request) {
	states, err := s.Store.SyncStates(r.Context())
	if err != nil {
		platform.InternalError(w, r, err)
		return
	}
	runs, err := s.Store.RecentRuns(r.Context(), recentRunsLimit)
	if err != nil {
		platform.InternalError(w, r, err)
		return
	}
	if states == nil {
		states = []db.SyncState{}
	}
	if runs == nil {
		runs = []db.SyncRun{}
	}
	platform.WriteJSON(w, http.StatusOK, syncStatusResponse{SchedulerEnabled: s.sched != nil, Sources: states, RecentRuns: runs})
}

// triggerSync queues an immediate run of one source. The run itself happens
// in the scheduler; poll /sync/status for the outcome.
func (s *Service) triggerSync(w http.ResponseWriter, r *http.Request) {
	if s.sched == nil {
		platform.WriteError(w, http.StatusConflict, "sync scheduler is disabled (SYNC_ENABLED=false)")
		return
	}
	source := r.PathValue("source")
	if err := s.sched.Trigger(source); errors.Is(err, syncer.ErrUnknownSource) {
		platform.WriteError(w, http.StatusNotFound, "unknown source")
		return
	}
	platform.WriteJSON(w, http.StatusAccepted, map[string]string{"status": "queued", "source": source})
}

func (s *Service) dashboard(w http.ResponseWriter, r *http.Request) {
	d, err := s.Store.Dashboard(r.Context(), time.Now())
	if err != nil {
		platform.InternalError(w, r, err)
		return
	}
	platform.WriteJSON(w, http.StatusOK, d)
}

// SourceHealth is one source's sync health for the per-section sources
// views: freshness against its schedule, recent runs and what it holds.
type SourceHealth struct {
	Source          string       `json:"source"`
	LastSuccessAt   *time.Time   `json:"last_success_at"`
	IntervalSeconds int64        `json:"interval_seconds"` // 0 when not scheduled
	Records         *int64       `json:"records"`
	Runs            []db.SyncRun `json:"runs"` // newest first
}

// syncSources returns the health of every known source (scheduled ones and
// any with recorded state or runs).
func (s *Service) syncSources(w http.ResponseWriter, r *http.Request) {
	states, err := s.Store.SyncStates(r.Context())
	if err != nil {
		platform.InternalError(w, r, err)
		return
	}
	runs, err := s.Store.SourceRuns(r.Context(), 20)
	if err != nil {
		platform.InternalError(w, r, err)
		return
	}
	records := s.Store.SourceRecords(r.Context())
	intervals := map[string]time.Duration{}
	if s.sched != nil {
		intervals = s.sched.Intervals()
	}
	byName := map[string]*SourceHealth{}
	get := func(name string) *SourceHealth {
		if h, ok := byName[name]; ok {
			return h
		}
		h := &SourceHealth{Source: name, Runs: []db.SyncRun{}}
		byName[name] = h
		return h
	}
	for name, iv := range intervals {
		get(name).IntervalSeconds = int64(iv.Seconds())
	}
	for _, st := range states {
		get(st.Source).LastSuccessAt = st.LastSuccessAt
	}
	for name, rs := range runs {
		get(name).Runs = rs
	}
	out := make([]SourceHealth, 0, len(byName))
	for name, h := range byName {
		if n, ok := records[name]; ok {
			h.Records = &n
		}
		out = append(out, *h)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Source < out[j].Source })
	platform.WriteJSON(w, http.StatusOK, map[string]any{"scheduler_enabled": s.sched != nil, "sources": out})
}
