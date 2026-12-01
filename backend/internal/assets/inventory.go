package assets

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/db"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/platform"
)

// Inventory routes: accounts, editing an asset's document, its links to
// other assets, its change history and its SBOMs.

// relationKinds are the allowed link verbs (from <kind> to).
var relationKinds = map[string]bool{
	"runs_on": true, "resolves_to": true, "served_at": true, "exposes": true, "part_of": true,
	"uses": true, "stores_data_in": true, "backs_up_to": true, "in_network": true,
	"built_from": true, "depends_on": true, "attached_to": true, "deploys_from": true,
}

var accountKinds = map[string]bool{"cloud": true, "onprem": true, "saas": true}

func (s *Service) inventoryRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/accounts", platform.Guard(platform.RoleViewer, s.listAccounts))
	mux.HandleFunc("POST /api/v1/accounts", platform.Guard(platform.RoleOperator, s.createAccount))
	mux.HandleFunc("PUT /api/v1/accounts/{id}", platform.Guard(platform.RoleOperator, s.updateAccount))
	mux.HandleFunc("DELETE /api/v1/accounts/{id}", platform.Guard(platform.RoleOperator, s.deleteAccount))
	mux.HandleFunc("GET /api/v1/inventory/relations", platform.Guard(platform.RoleViewer, s.relations))
	mux.HandleFunc("PUT /api/v1/assets/{id}", platform.Guard(platform.RoleOperator, s.update))
	mux.HandleFunc("POST /api/v1/assets/{id}/verify", platform.Guard(platform.RoleOperator, s.verify))
	mux.HandleFunc("GET /api/v1/assets/{id}/links", platform.Guard(platform.RoleViewer, s.links))
	mux.HandleFunc("POST /api/v1/assets/{id}/links", platform.Guard(platform.RoleOperator, s.addLink))
	mux.HandleFunc("DELETE /api/v1/assets/{id}/links", platform.Guard(platform.RoleOperator, s.deleteLink))
	mux.HandleFunc("GET /api/v1/assets/{id}/history", platform.Guard(platform.RoleViewer, s.history))
	mux.HandleFunc("GET /api/v1/assets/{id}/sboms", platform.Guard(platform.RoleViewer, s.assetSBOMs))
	mux.HandleFunc("GET /api/v1/clients/{id}/export", platform.Guard(platform.RoleViewer, s.exportClient))
	mux.HandleFunc("POST /api/v1/clients/{id}/import", platform.Guard(platform.RoleOperator, s.importClient))
}

// accountInClient reports whether accountID (when set) belongs to clientID.
func (s *Service) accountInClient(r *http.Request, accountID *int64, clientID int64) bool {
	if accountID == nil {
		return true
	}
	a, err := s.Store.GetAccount(r.Context(), *accountID)
	return err == nil && a.ClientID == clientID
}

func (s *Service) listAccounts(w http.ResponseWriter, r *http.Request) {
	p := platform.PrincipalFrom(r.Context())
	out, err := s.Store.ListAccounts(r.Context(), p.AllClients, p.ClientIDs)
	if err != nil {
		platform.InternalError(w, r, err)
		return
	}
	platform.WriteJSON(w, http.StatusOK, map[string]any{"items": out})
}

func decodeAccount(w http.ResponseWriter, r *http.Request) (int64, db.AccountIn, bool) {
	var body struct {
		ClientID int64 `json:"client_id"`
		db.AccountIn
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10)).Decode(&body); err != nil {
		platform.WriteError(w, http.StatusBadRequest, "invalid request body")
		return 0, body.AccountIn, false
	}
	body.Name = strings.TrimSpace(body.Name)
	if body.Kind == "" {
		body.Kind = "cloud"
	}
	if body.Name == "" || !accountKinds[body.Kind] {
		platform.WriteError(w, http.StatusBadRequest, "name is required and kind must be cloud, onprem or saas")
		return 0, body.AccountIn, false
	}
	return body.ClientID, body.AccountIn, true
}

func (s *Service) createAccount(w http.ResponseWriter, r *http.Request) {
	clientID, in, ok := decodeAccount(w, r)
	if !ok {
		return
	}
	if _, err := s.Store.GetClient(r.Context(), clientID); err != nil {
		platform.WriteError(w, http.StatusBadRequest, "unknown client")
		return
	}
	if !platform.PrincipalFrom(r.Context()).CanAccessClient(clientID) {
		platform.WriteError(w, http.StatusForbidden, "you do not have access to that client")
		return
	}
	id, err := s.Store.UpsertAccount(r.Context(), clientID, in)
	if err != nil {
		platform.InternalError(w, r, err)
		return
	}
	platform.WriteJSON(w, http.StatusCreated, map[string]any{"id": id})
}

func (s *Service) accessibleAccount(w http.ResponseWriter, r *http.Request) (*db.Account, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		platform.WriteError(w, http.StatusBadRequest, "id must be a number")
		return nil, false
	}
	a, err := s.Store.GetAccount(r.Context(), id)
	if err != nil || !platform.PrincipalFrom(r.Context()).CanAccessClient(a.ClientID) {
		platform.WriteError(w, http.StatusNotFound, "account not found")
		return nil, false
	}
	return a, true
}

func (s *Service) updateAccount(w http.ResponseWriter, r *http.Request) {
	a, ok := s.accessibleAccount(w, r)
	if !ok {
		return
	}
	_, in, ok := decodeAccount(w, r)
	if !ok {
		return
	}
	if err := s.Store.UpdateAccount(r.Context(), a.ID, in); err != nil {
		platform.InternalError(w, r, err)
		return
	}
	platform.WriteJSON(w, http.StatusOK, map[string]any{"id": a.ID})
}

func (s *Service) deleteAccount(w http.ResponseWriter, r *http.Request) {
	a, ok := s.accessibleAccount(w, r)
	if !ok {
		return
	}
	if err := s.Store.DeleteAccount(r.Context(), a.ID); err != nil {
		platform.InternalError(w, r, err)
		return
	}
	platform.WriteJSON(w, http.StatusOK, map[string]any{"deleted": a.ID})
}

func (s *Service) relations(w http.ResponseWriter, r *http.Request) {
	p := platform.PrincipalFrom(r.Context())
	out, err := s.Store.ClientRelations(r.Context(), p.AllClients, p.ClientIDs)
	if err != nil {
		platform.InternalError(w, r, err)
		return
	}
	platform.WriteJSON(w, http.StatusOK, map[string]any{"items": out})
}

func (s *Service) update(w http.ResponseWriter, r *http.Request) {
	a, ok := s.accessibleAsset(w, r)
	if !ok {
		return
	}
	var doc db.AssetDoc
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&doc); err != nil {
		platform.WriteError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if len(doc.Attrs) > 0 && !json.Valid(doc.Attrs) {
		platform.WriteError(w, http.StatusBadRequest, "attrs must be a JSON object")
		return
	}
	if a.ClientID == nil || !s.accountInClient(r, doc.AccountID, *a.ClientID) {
		platform.WriteError(w, http.StatusBadRequest, "account does not belong to the asset's client")
		return
	}
	n, err := s.Store.UpdateAssetDoc(r.Context(), a.ID, doc, platform.PrincipalFrom(r.Context()).Name)
	if err != nil {
		platform.InternalError(w, r, err)
		return
	}
	platform.WriteJSON(w, http.StatusOK, map[string]any{"id": a.ID, "changes": n})
}

func (s *Service) verify(w http.ResponseWriter, r *http.Request) {
	a, ok := s.accessibleAsset(w, r)
	if !ok {
		return
	}
	if err := s.Store.MarkAssetVerified(r.Context(), a.ID, platform.PrincipalFrom(r.Context()).Name); err != nil {
		platform.InternalError(w, r, err)
		return
	}
	platform.WriteJSON(w, http.StatusOK, map[string]any{"id": a.ID})
}

func (s *Service) links(w http.ResponseWriter, r *http.Request) {
	a, ok := s.accessibleAsset(w, r)
	if !ok {
		return
	}
	out, err := s.Store.AssetLinks(r.Context(), a.ID)
	if err != nil {
		platform.InternalError(w, r, err)
		return
	}
	// Hide links to assets of clients the caller cannot see.
	p := platform.PrincipalFrom(r.Context())
	vis := out[:0]
	for _, l := range out {
		if l.ClientID == nil || p.CanAccessClient(*l.ClientID) {
			vis = append(vis, l)
		}
	}
	platform.WriteJSON(w, http.StatusOK, map[string]any{"items": vis})
}

func (s *Service) addLink(w http.ResponseWriter, r *http.Request) {
	a, ok := s.accessibleAsset(w, r)
	if !ok {
		return
	}
	var body struct {
		ToID int64  `json:"to_id"`
		Kind string `json:"kind"`
		Note string `json:"note"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&body); err != nil || !relationKinds[body.Kind] || body.ToID == a.ID {
		platform.WriteError(w, http.StatusBadRequest, "to_id and a known kind are required")
		return
	}
	to, err := s.Store.GetAsset(r.Context(), body.ToID)
	if err != nil || !canAccessAsset(platform.PrincipalFrom(r.Context()), to) {
		platform.WriteError(w, http.StatusBadRequest, "unknown target asset")
		return
	}
	if err := s.Store.AddAssetRelation(r.Context(), a.ID, to.ID, body.Kind, body.Note, platform.PrincipalFrom(r.Context()).Name); err != nil {
		platform.InternalError(w, r, err)
		return
	}
	platform.WriteJSON(w, http.StatusCreated, map[string]any{"ok": true})
}

func (s *Service) deleteLink(w http.ResponseWriter, r *http.Request) {
	a, ok := s.accessibleAsset(w, r)
	if !ok {
		return
	}
	to, err := strconv.ParseInt(r.URL.Query().Get("to"), 10, 64)
	if err != nil {
		platform.WriteError(w, http.StatusBadRequest, "to must be an asset id")
		return
	}
	if err := s.Store.DeleteAssetRelation(r.Context(), a.ID, to, r.URL.Query().Get("kind"), platform.PrincipalFrom(r.Context()).Name); err != nil {
		platform.InternalError(w, r, err)
		return
	}
	platform.WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Service) history(w http.ResponseWriter, r *http.Request) {
	a, ok := s.accessibleAsset(w, r)
	if !ok {
		return
	}
	out, err := s.Store.AssetChanges(r.Context(), a.ID, platform.BoundedInt(r, "limit", 100, 1, 500))
	if err != nil {
		platform.InternalError(w, r, err)
		return
	}
	platform.WriteJSON(w, http.StatusOK, map[string]any{"items": out})
}

func (s *Service) assetSBOMs(w http.ResponseWriter, r *http.Request) {
	a, ok := s.accessibleAsset(w, r)
	if !ok {
		return
	}
	out, err := s.Store.AssetSBOMs(r.Context(), a.ID)
	if err != nil {
		platform.InternalError(w, r, err)
		return
	}
	platform.WriteJSON(w, http.StatusOK, map[string]any{"items": out})
}

// clientIDInScope parses {id} as a client the caller may access.
func clientIDInScope(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || !platform.PrincipalFrom(r.Context()).CanAccessClient(id) {
		platform.WriteError(w, http.StatusNotFound, "no such client")
		return 0, false
	}
	return id, true
}

// exportClient downloads the client as an inventory document (the same
// shape `pahredar inventory import` and the Import button read).
func (s *Service) exportClient(w http.ResponseWriter, r *http.Request) {
	id, ok := clientIDInScope(w, r)
	if !ok {
		return
	}
	c, err := ExportClient(r.Context(), s.Store, id)
	if err != nil {
		platform.WriteError(w, http.StatusNotFound, "no such client")
		return
	}
	_ = s.Store.LogClientEvent(r.Context(), id, platform.PrincipalFrom(r.Context()).Name, "export", fmt.Sprintf("Exported %d accounts and %d assets", len(c.Accounts), len(c.Assets)), nil)
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="pahredar-%s-%s.json"`, c.Slug, time.Now().Format("20060102")))
	platform.WriteJSON(w, http.StatusOK, InvFile{Clients: []InvClient{*c}})
}

// importClient loads an inventory document into this client. The body is a
// document ({"clients": [...]}, first client used) or one client object;
// it always lands in the client of the URL. SBOM files are not read here.
func (s *Service) importClient(w http.ResponseWriter, r *http.Request) {
	id, ok := clientIDInScope(w, r)
	if !ok {
		return
	}
	cur, err := s.Store.GetClient(r.Context(), id)
	if err != nil {
		platform.WriteError(w, http.StatusNotFound, "no such client")
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 8<<20))
	if err != nil {
		platform.WriteError(w, http.StatusBadRequest, "body too large or unreadable")
		return
	}
	var doc InvFile
	var one InvClient
	if json.Unmarshal(raw, &doc) == nil && len(doc.Clients) > 0 {
		one = doc.Clients[0]
	} else if err := json.Unmarshal(raw, &one); err != nil {
		platform.WriteError(w, http.StatusBadRequest, "body must be an inventory document")
		return
	}
	one.Slug = cur.Slug
	// The engagement profile is admin-only (as on PATCH), and the status never
	// changes through an import: offboarding has its own flow.
	if platform.PrincipalFrom(r.Context()).Role != platform.RoleAdmin {
		one.Profile = nil
	}
	if one.Profile != nil {
		one.Profile.Status = cur.Status
	} else {
		one.Name, one.Notes = cur.Name, cur.Notes
	}
	if one.Name == "" {
		one.Name = cur.Name
	}
	res, err := ImportClient(r.Context(), s.Store, nil, one, platform.PrincipalFrom(r.Context()).Name, nil)
	if err != nil {
		platform.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	platform.WriteJSON(w, http.StatusOK, res)
}
