package sbom

import (
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/platform"
)

// maxUpload bounds the SBOM upload body.
const maxUpload = 24 << 20

// upload ingests a CycloneDX SBOM (the request body), scans its components
// against OSV, and stores the result. ?name names it; ?client_id attaches it.
func (s *Service) upload(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxUpload))
	if err != nil {
		platform.WriteError(w, http.StatusBadRequest, "could not read body")
		return
	}
	comps, err := parseCycloneDX(body)
	if err != nil {
		platform.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}

	name := strings.TrimSpace(r.URL.Query().Get("name"))
	if name == "" {
		name = "SBOM"
	}
	var clientID *int64
	if cs := strings.TrimSpace(r.URL.Query().Get("client_id")); cs != "" {
		id, err := strconv.ParseInt(cs, 10, 64)
		if err != nil {
			platform.WriteError(w, http.StatusBadRequest, "bad client_id")
			return
		}
		if !platform.PrincipalFrom(r.Context()).CanAccessClient(id) {
			platform.WriteError(w, http.StatusForbidden, "no access to that client")
			return
		}
		clientID = &id
	}

	// ?asset_id attaches it to the asset it describes (an application, a
	// VM); the asset's client wins over ?client_id.
	var assetID *int64
	if as := strings.TrimSpace(r.URL.Query().Get("asset_id")); as != "" {
		id, err := strconv.ParseInt(as, 10, 64)
		if err != nil {
			platform.WriteError(w, http.StatusBadRequest, "bad asset_id")
			return
		}
		a, err := s.Store.GetAsset(r.Context(), id)
		if err != nil || a.ClientID == nil || !platform.PrincipalFrom(r.Context()).CanAccessClient(*a.ClientID) {
			platform.WriteError(w, http.StatusBadRequest, "unknown asset")
			return
		}
		assetID, clientID = &id, a.ClientID
	}

	scanned, err := scanOSV(r.Context(), s.http, comps)
	if err != nil {
		platform.InternalError(w, r, err)
		return
	}
	id, err := s.Store.CreateAssetSBOM(r.Context(), clientID, assetID, name, "cyclonedx",
		strings.TrimSpace(r.URL.Query().Get("version")), strings.TrimSpace(r.URL.Query().Get("source")), scanned)
	if err != nil {
		platform.InternalError(w, r, err)
		return
	}
	detail, err := s.Store.GetSBOM(r.Context(), id)
	if err != nil {
		platform.InternalError(w, r, err)
		return
	}
	platform.WriteJSON(w, http.StatusCreated, detail)
}

func (s *Service) list(w http.ResponseWriter, r *http.Request) {
	items, err := s.Store.ListSBOMs(r.Context())
	if err != nil {
		platform.InternalError(w, r, err)
		return
	}
	platform.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Service) get(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		platform.WriteError(w, http.StatusBadRequest, "bad id")
		return
	}
	d, err := s.Store.GetSBOM(r.Context(), id)
	if err != nil {
		platform.WriteError(w, http.StatusNotFound, "sbom not found")
		return
	}
	platform.WriteJSON(w, http.StatusOK, d)
}

func (s *Service) remove(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		platform.WriteError(w, http.StatusBadRequest, "bad id")
		return
	}
	n, err := s.Store.DeleteSBOM(r.Context(), id)
	if err != nil {
		platform.InternalError(w, r, err)
		return
	}
	platform.WriteJSON(w, http.StatusOK, map[string]any{"deleted": n})
}
