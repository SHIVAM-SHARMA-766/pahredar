package easm

import (
	"context"
	"net/http"
	"net/url"

	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/db"
)

// caaCollector checks the domain's CAA records (which CAs may issue certificates
// for it) via DNS-over-HTTPS — Go's stdlib resolver cannot query CAA. Spec P03;
// a missing CAA record is a (low) finding, since without it any CA may issue.
type caaCollector struct{ client *http.Client }

func (caaCollector) Name() string { return "caa" }

func (c caaCollector) Collect(ctx context.Context, domain string) ([]db.AssetRecord, error) {
	values, err := dohCAA(ctx, c.client, domain)
	if err != nil {
		return nil, nil // resolver error → record nothing (don't fail the scan)
	}
	data := map[string]any{"present": len(values) > 0, "records": values}
	evidence := "no CAA record"
	if len(values) > 0 {
		evidence = "CAA via DNS-over-HTTPS"
	}
	return []db.AssetRecord{rec("caa", "caa", "doh", data, evidence)}, nil
}

// dohCAA queries CAA (type 257) over Google DNS-over-HTTPS JSON and returns the
// record data strings (e.g. `0 issue "letsencrypt.org"`).
func dohCAA(ctx context.Context, client *http.Client, domain string) ([]string, error) {
	u := "https://dns.google/resolve?type=CAA&name=" + url.QueryEscape(domain)
	var resp struct {
		Answer []struct {
			Type int    `json:"type"`
			Data string `json:"data"`
		} `json:"Answer"`
	}
	if err := getJSON(ctx, client, u, &resp); err != nil {
		return nil, err
	}
	out := []string{}
	for _, a := range resp.Answer {
		if a.Type == 257 && a.Data != "" { // 257 = CAA
			out = append(out, a.Data)
		}
	}
	return out, nil
}
