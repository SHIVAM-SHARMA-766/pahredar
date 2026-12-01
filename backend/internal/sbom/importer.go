package sbom

import (
	"context"
	"net/http"

	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/db"
)

// Import parses a CycloneDX document, checks its components against OSV and
// stores it attached to an asset. Used by the inventory importer.
func Import(ctx context.Context, store *db.Store, hc *http.Client, body []byte, clientID, assetID *int64, name, version, source string) (int64, error) {
	comps, err := parseCycloneDX(body)
	if err != nil {
		return 0, err
	}
	scanned, err := scanOSV(ctx, hc, comps)
	if err != nil {
		return 0, err
	}
	return store.CreateAssetSBOM(ctx, clientID, assetID, name, "cyclonedx", version, source, scanned)
}
