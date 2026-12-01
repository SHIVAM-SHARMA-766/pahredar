package auth

import (
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/db"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/platform"
)

var slugStrip = regexp.MustCompile(`[^a-z0-9]+`)

// slugify turns a name into a url-safe slug (lowercase, hyphenated).
func slugify(s string) string {
	return strings.Trim(slugStrip.ReplaceAllString(strings.ToLower(strings.TrimSpace(s)), "-"), "-")
}

// listClients returns the clients the caller may access: all of them for an
// admin, the assigned ones otherwise.
func (s *Service) listClients(w http.ResponseWriter, r *http.Request) {
	p := platform.PrincipalFrom(r.Context())
	var (
		clients []db.Client
		err     error
	)
	if p.AllClients {
		clients, err = s.Store.ListClients(r.Context())
	} else {
		clients, err = s.Store.ClientsForUser(r.Context(), p.UserID)
	}
	if err != nil {
		platform.InternalError(w, r, err)
		return
	}
	platform.WriteJSON(w, http.StatusOK, map[string]any{"items": clients})
}

func (s *Service) createClient(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Slug string `json:"slug"`
		db.ClientProfile
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10)).Decode(&body); err != nil {
		platform.WriteError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	body.Name = strings.TrimSpace(body.Name)
	if body.Name == "" {
		platform.WriteError(w, http.StatusBadRequest, "name is required")
		return
	}
	slug := slugify(body.Slug)
	if slug == "" {
		slug = slugify(body.Name)
	}
	if slug == "" {
		platform.WriteError(w, http.StatusBadRequest, "could not derive a slug; give one explicitly")
		return
	}
	c, err := s.Store.CreateClient(r.Context(), body.Name, slug, body.Notes)
	if err == db.ErrClientExists {
		platform.WriteError(w, http.StatusConflict, "a client with that slug already exists")
		return
	}
	if err != nil {
		platform.InternalError(w, r, err)
		return
	}
	if body.Status == "" {
		body.Status = "onboarding"
	}
	if clientStatuses[body.Status] {
		body.Name = c.Name
		if c2, err := s.Store.UpdateClientProfile(r.Context(), c.ID, body.ClientProfile); err == nil {
			c = c2
		}
	}
	_ = s.Store.LogClientEvent(r.Context(), c.ID, platform.PrincipalFrom(r.Context()).Name, "created", "Client created", nil)
	s.Log.Info("admin created client", "client_id", c.ID, "slug", c.Slug)
	platform.WriteJSON(w, http.StatusCreated, c)
}

// patchClient updates a client's name, notes and engagement profile; fields
// left out of the body keep their value.
func (s *Service) patchClient(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	c, err := s.Store.GetClient(r.Context(), id)
	if err != nil {
		platform.WriteError(w, http.StatusNotFound, "no such client")
		return
	}
	p := db.ClientProfile{Name: c.Name, Notes: c.Notes, Engagement: c.Engagement, ContactName: c.ContactName,
		ContactEmail: c.ContactEmail, Scope: c.Scope, StartedOn: c.StartedOn, Status: c.Status}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10)).Decode(&p); err != nil {
		platform.WriteError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	p.Name = strings.TrimSpace(p.Name)
	if p.Name == "" || !clientStatuses[p.Status] {
		platform.WriteError(w, http.StatusBadRequest, "name is required and status must be onboarding, active, paused or offboarded")
		return
	}
	if p.Status == "offboarded" && c.Status != "offboarded" {
		platform.WriteError(w, http.StatusBadRequest, "use Offboard to offboard a client")
		return
	}
	if c.Status == "offboarded" && p.Status != "offboarded" {
		platform.WriteError(w, http.StatusBadRequest, "use Reactivate to bring an offboarded client back")
		return
	}
	out, err := s.Store.UpdateClientProfile(r.Context(), id, p)
	if err != nil {
		platform.WriteError(w, http.StatusBadRequest, "could not save: check the start date (YYYY-MM-DD)")
		return
	}
	actor := platform.PrincipalFrom(r.Context()).Name
	if c.Status != out.Status {
		_ = s.Store.LogClientEvent(r.Context(), id, actor, "status", "Status "+c.Status+" → "+out.Status, map[string]string{"from": c.Status, "to": out.Status})
	} else {
		_ = s.Store.LogClientEvent(r.Context(), id, actor, "profile", "Engagement details updated", nil)
	}
	platform.WriteJSON(w, http.StatusOK, out)
}

var clientStatuses = map[string]bool{"onboarding": true, "active": true, "paused": true, "offboarded": true}

// clientInScope parses {id} and checks the caller may see that client.
func clientInScope(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, ok := pathID(w, r)
	if !ok {
		return 0, false
	}
	if !platform.PrincipalFrom(r.Context()).CanAccessClient(id) {
		platform.WriteError(w, http.StatusNotFound, "no such client")
		return 0, false
	}
	return id, true
}

// clientOverview is the client's workflow view: onboarding steps, the
// numbers behind them, the people with access and recent activity.
func (s *Service) clientOverview(w http.ResponseWriter, r *http.Request) {
	id, ok := clientInScope(w, r)
	if !ok {
		return
	}
	o, err := s.Store.ClientOverview(r.Context(), id)
	if db.IsNotFound(err) {
		platform.WriteError(w, http.StatusNotFound, "no such client")
		return
	}
	if err != nil {
		platform.InternalError(w, r, err)
		return
	}
	platform.WriteJSON(w, http.StatusOK, o)
}

var manualSteps = map[string]bool{"access": true, "monitoring": true}

// setClientStep confirms (or clears) a step that can be done by hand.
func (s *Service) setClientStep(w http.ResponseWriter, r *http.Request) {
	id, ok := clientInScope(w, r)
	if !ok {
		return
	}
	step := r.PathValue("step")
	var body struct {
		Done bool `json:"done"`
	}
	if !manualSteps[step] || json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&body) != nil {
		platform.WriteError(w, http.StatusBadRequest, "unknown step or bad body")
		return
	}
	if err := s.Store.SetClientStep(r.Context(), id, step, body.Done, platform.PrincipalFrom(r.Context()).Name); err != nil {
		platform.InternalError(w, r, err)
		return
	}
	_ = s.Store.LogClientEvent(r.Context(), id, platform.PrincipalFrom(r.Context()).Name, "step", map[bool]string{true: "Confirmed ", false: "Cleared "}[body.Done]+step, nil)
	platform.WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// clientUser adds (PUT) or removes (DELETE) one user's access to a client.
func (s *Service) clientUser(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	uid, err := strconv.ParseInt(r.PathValue("uid"), 10, 64)
	if err != nil {
		platform.WriteError(w, http.StatusBadRequest, "bad user id")
		return
	}
	if r.Method == http.MethodDelete {
		err = s.Store.RemoveUserClient(r.Context(), uid, id)
	} else {
		err = s.Store.AddUserClient(r.Context(), uid, id)
	}
	if err != nil {
		platform.InternalError(w, r, err)
		return
	}
	who := fmt.Sprintf("user #%d", uid)
	if email, err := s.Store.UserEmail(r.Context(), uid); err == nil {
		who = email
	}
	_ = s.Store.LogClientEvent(r.Context(), id, platform.PrincipalFrom(r.Context()).Name, "access", map[bool]string{true: "Removed access for ", false: "Gave access to "}[r.Method == http.MethodDelete]+who, map[string]int64{"user_id": uid})
	platform.WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Service) deleteClient(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	n, err := s.Store.DeleteClient(r.Context(), id)
	if err != nil {
		platform.InternalError(w, r, err)
		return
	}
	if n == 0 {
		platform.WriteError(w, http.StatusNotFound, "no such client")
		return
	}
	s.Log.Info("admin deleted client", "client_id", id)
	platform.WriteJSON(w, http.StatusOK, map[string]any{"deleted": 1})
}

// getUserClients returns the clients assigned to a user (admin view).
func (s *Service) getUserClients(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	clients, err := s.Store.ClientsForUser(r.Context(), id)
	if err != nil {
		platform.InternalError(w, r, err)
		return
	}
	platform.WriteJSON(w, http.StatusOK, map[string]any{"items": clients})
}

// setUserClients replaces a user's client assignments.
func (s *Service) setUserClients(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var body struct {
		ClientIDs []int64 `json:"client_ids"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&body); err != nil {
		platform.WriteError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if err := s.Store.SetUserClients(r.Context(), id, body.ClientIDs); err != nil {
		platform.InternalError(w, r, err)
		return
	}
	s.Log.Info("admin set user clients", "user_id", id, "count", len(body.ClientIDs))
	platform.WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// offboardClient ends an engagement: optionally revokes every user's access,
// disables the client's alert channels and retires its active assets (which
// stops scanning), then marks the client offboarded with the reason. What
// it changed is logged so Reactivate can undo it.
func (s *Service) offboardClient(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	c, err := s.Store.GetClient(r.Context(), id)
	if err != nil {
		platform.WriteError(w, http.StatusNotFound, "no such client")
		return
	}
	if c.Status == "offboarded" {
		platform.WriteError(w, http.StatusConflict, "already offboarded")
		return
	}
	var o db.OffboardOptions
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&o); err != nil {
		platform.WriteError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	res, err := s.Store.OffboardClient(r.Context(), id, o, platform.PrincipalFrom(r.Context()).Name)
	if err != nil {
		platform.InternalError(w, r, err)
		return
	}
	s.Log.Info("admin offboarded client", "client_id", id)
	platform.WriteJSON(w, http.StatusOK, res)
}

func (s *Service) reactivateClient(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var body struct {
		Restore bool `json:"restore"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&body)
	if err := s.Store.ReactivateClient(r.Context(), id, body.Restore, platform.PrincipalFrom(r.Context()).Name); err != nil {
		platform.InternalError(w, r, err)
		return
	}
	platform.WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
}
