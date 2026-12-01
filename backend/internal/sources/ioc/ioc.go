// Package ioc fetches threat-intelligence indicators of compromise from public
// abuse.ch feeds (Feodo Tracker botnet C2, ThreatFox multi-type IOCs). All
// abuse.ch endpoints take an Auth-Key header; without a key the fetch is skipped.
package ioc

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	SourceFeodo     = "feodo"
	SourceThreatFox = "threatfox"
	SourceURLhaus   = "urlhaus"
	SourceBazaar    = "malwarebazaar"

	feodoURL     = "https://feodotracker.abuse.ch/downloads/ipblocklist.json"
	threatfoxURL = "https://threatfox-api.abuse.ch/api/v1/"
	urlhausURL   = "https://urlhaus-api.abuse.ch/v1/urls/recent/limit/1000/"
	bazaarURL    = "https://mb-api.abuse.ch/api/v1/"
)

// Indicator is one IOC in a source-neutral shape (the syncer maps it to db.IOC).
type Indicator struct {
	Type       string // ip | domain | url | hash
	Value      string
	Source     string
	ThreatType string
	Malware    string
	Confidence int
	Reference  string
	FirstSeen  *time.Time
	LastSeen   *time.Time
	Detail     map[string]any // extra feed fields (port, asn, tags, …)
}

// compact drops empty values so stored detail stays small.
func compact(m map[string]any) map[string]any {
	for k, v := range m {
		switch x := v.(type) {
		case string:
			if x == "" {
				delete(m, k)
			}
		case int:
			if x == 0 {
				delete(m, k)
			}
		case []string:
			if len(x) == 0 {
				delete(m, k)
			}
		case nil:
			delete(m, k)
		}
	}
	return m
}

// Fetch pulls indicators from the enabled feeds. A per-feed failure is tolerated
// (the other feeds still return); an empty authKey yields no indicators.
func Fetch(ctx context.Context, client *http.Client, authKey string) ([]Indicator, error) {
	if authKey == "" {
		return nil, nil
	}
	var out []Indicator
	if feodo, err := fetchFeodo(ctx, client, authKey); err == nil {
		out = append(out, feodo...)
	}
	if tf, err := fetchThreatFox(ctx, client, authKey); err == nil {
		out = append(out, tf...)
	}
	if uh, err := fetchURLhaus(ctx, client, authKey); err == nil {
		out = append(out, uh...)
	}
	if mb, err := fetchBazaar(ctx, client, authKey); err == nil {
		out = append(out, mb...)
	}
	return out, nil
}

func fetchFeodo(ctx context.Context, client *http.Client, authKey string) ([]Indicator, error) {
	body, err := get(ctx, client, http.MethodGet, feodoURL, authKey, nil)
	if err != nil {
		return nil, err
	}
	return parseFeodo(body), nil
}

type feodoEntry struct {
	IP        string `json:"ip_address"`
	Port      int    `json:"port"`
	Hostname  string `json:"hostname"`
	ASNumber  int    `json:"as_number"`
	ASName    string `json:"as_name"`
	Country   string `json:"country"`
	Status    string `json:"status"`
	Malware   string `json:"malware"`
	FirstSeen string `json:"first_seen"`
	LastOnl   string `json:"last_online"`
}

func parseFeodo(body []byte) []Indicator {
	var entries []feodoEntry
	if json.Unmarshal(body, &entries) != nil {
		return nil
	}
	out := make([]Indicator, 0, len(entries))
	for _, e := range entries {
		if e.IP == "" {
			continue
		}
		out = append(out, Indicator{
			Type: "ip", Value: e.IP, Source: SourceFeodo,
			ThreatType: "botnet_cc", Malware: e.Malware, Confidence: 100,
			Reference: "https://feodotracker.abuse.ch/browse/host/" + e.IP + "/",
			FirstSeen: parseTime(e.FirstSeen), LastSeen: parseTime(e.LastOnl),
			Detail: compact(map[string]any{"port": e.Port, "hostname": e.Hostname, "as_number": e.ASNumber, "as_name": e.ASName, "country": e.Country, "status": e.Status}),
		})
	}
	return out
}

func fetchThreatFox(ctx context.Context, client *http.Client, authKey string) ([]Indicator, error) {
	reqBody, _ := json.Marshal(map[string]any{"query": "get_iocs", "days": 3})
	body, err := get(ctx, client, http.MethodPost, threatfoxURL, authKey, reqBody)
	if err != nil {
		return nil, err
	}
	return parseThreatFox(body), nil
}

type tfEntry struct {
	ID             string   `json:"id"`
	IOC            string   `json:"ioc"`
	IOCType        string   `json:"ioc_type"`
	IOCTypeDesc    string   `json:"ioc_type_desc"`
	ThreatType     string   `json:"threat_type"`
	ThreatTypeDesc string   `json:"threat_type_desc"`
	Malware        string   `json:"malware_printable"`
	MalwareAlias   string   `json:"malware_alias"`
	Malpedia       string   `json:"malware_malpedia"`
	Confidence     int      `json:"confidence_level"`
	FirstSeen      string   `json:"first_seen"`
	LastSeen       string   `json:"last_seen"`
	Reference      string   `json:"reference"`
	Reporter       string   `json:"reporter"`
	Tags           []string `json:"tags"`
}

func parseThreatFox(body []byte) []Indicator {
	var resp struct {
		Status string    `json:"query_status"`
		Data   []tfEntry `json:"data"`
	}
	if json.Unmarshal(body, &resp) != nil || resp.Status != "ok" {
		return nil
	}
	out := make([]Indicator, 0, len(resp.Data))
	for _, e := range resp.Data {
		typ, val := normalizeTFIOC(e.IOCType, e.IOC)
		if typ == "" || val == "" {
			continue
		}
		port := 0
		if e.IOCType == "ip:port" && len(val) < len(e.IOC) {
			port, _ = strconv.Atoi(e.IOC[len(val)+1:])
		}
		feed := ""
		if e.ID != "" {
			feed = "https://threatfox.abuse.ch/ioc/" + e.ID + "/"
		}
		out = append(out, Indicator{
			Type: typ, Value: val, Source: SourceThreatFox,
			ThreatType: e.ThreatType, Malware: e.Malware, Confidence: e.Confidence,
			Reference: e.Reference, FirstSeen: parseTime(e.FirstSeen), LastSeen: parseTime(e.LastSeen),
			Detail: compact(map[string]any{
				"feed_id": e.ID, "feed_url": feed, "ioc_type": e.IOCType, "ioc_type_desc": e.IOCTypeDesc, "port": port,
				"threat_type_desc": e.ThreatTypeDesc, "malware_alias": e.MalwareAlias, "malpedia": e.Malpedia,
				"reporter": e.Reporter, "tags": e.Tags,
			}),
		})
	}
	return out
}

// normalizeTFIOC maps a ThreatFox ioc_type + raw value to our (type, value).
func normalizeTFIOC(iocType, raw string) (string, string) {
	switch iocType {
	case "ip:port":
		if i := strings.LastIndexByte(raw, ':'); i >= 0 {
			return "ip", raw[:i]
		}
		return "ip", raw
	case "domain":
		return "domain", raw
	case "url":
		return "url", raw
	case "md5_hash", "sha1_hash", "sha256_hash":
		return "hash", raw
	default:
		return "", ""
	}
}

// parseTime parses the abuse.ch timestamp formats, returning nil on failure.
func parseTime(s string) *time.Time {
	s = strings.TrimSpace(strings.TrimSuffix(s, " UTC"))
	if s == "" {
		return nil
	}
	for _, layout := range []string{"2006-01-02 15:04:05", "2006-01-02", time.RFC3339} {
		if t, err := time.Parse(layout, s); err == nil {
			return &t
		}
	}
	return nil
}

// --- URLhaus: malware distribution URLs ------------------------------------

func fetchURLhaus(ctx context.Context, client *http.Client, authKey string) ([]Indicator, error) {
	body, err := get(ctx, client, http.MethodGet, urlhausURL, authKey, nil)
	if err != nil {
		return nil, err
	}
	return parseURLhaus(body), nil
}

type uhEntry struct {
	ID         json.Number       `json:"id"`
	Reference  string            `json:"urlhaus_reference"`
	URL        string            `json:"url"`
	Status     string            `json:"url_status"`
	Host       string            `json:"host"`
	DateAdded  string            `json:"date_added"`
	Threat     string            `json:"threat"`
	Blacklists map[string]string `json:"blacklists"`
	Reporter   string            `json:"reporter"`
	Tags       []string          `json:"tags"`
}

// Tags that describe the file or platform, not the malware family.
var genericTag = map[string]bool{}

func init() {
	for _, t := range strings.Fields("elf exe dll zip rar 7z gz doc docx xls xlsx js vbs ps1 hta sh bat cmd msi apk jar iso img lnk pdf html arm arm4 arm5 arm6 arm7 mips mipsel mpsl m68k sh4 sparc powerpc ppc x86 x86-64 x86_64 amd64 i686 32-bit 64-bit ascii opendir payload malware_download encrypted botnetdomain dropped-by-mozi github gitlab bitbucket dropbox discord onedrive google-drive googledrive mediafire vscode ua-wget wget curl powershell python lua 32 64 bot botnet malware trojan") {
		genericTag[t] = true
	}
}

// familyFromTags picks the first tag that names a malware family.
func familyFromTags(tags []string) string {
	for _, t := range tags {
		if !genericTag[strings.ToLower(t)] {
			return t
		}
	}
	return ""
}

func parseURLhaus(body []byte) []Indicator {
	var resp struct {
		Status string    `json:"query_status"`
		URLs   []uhEntry `json:"urls"`
	}
	if json.Unmarshal(body, &resp) != nil || resp.Status != "ok" {
		return nil
	}
	out := make([]Indicator, 0, len(resp.URLs))
	for _, e := range resp.URLs {
		if e.URL == "" {
			continue
		}
		listed := []string{}
		for k, v := range e.Blacklists {
			if v != "" && v != "not listed" {
				listed = append(listed, k+": "+v)
			}
		}
		threat := e.Threat
		if threat == "malware_download" {
			threat = "payload_delivery"
		}
		out = append(out, Indicator{
			Type: "url", Value: e.URL, Source: SourceURLhaus,
			ThreatType: threat, Malware: familyFromTags(e.Tags), Reference: e.Reference,
			FirstSeen: parseTime(e.DateAdded),
			Detail: compact(map[string]any{
				"feed_id": e.ID.String(), "feed_url": e.Reference, "url_status": e.Status, "host": e.Host,
				"reporter": e.Reporter, "tags": e.Tags, "blacklists": listed,
			}),
		})
	}
	return out
}

// --- MalwareBazaar: malware samples (file hashes) ---------------------------

func fetchBazaar(ctx context.Context, client *http.Client, authKey string) ([]Indicator, error) {
	form := url.Values{"query": {"get_recent"}, "selector": {"time"}}
	body, err := post(ctx, client, bazaarURL, authKey, "application/x-www-form-urlencoded", []byte(form.Encode()))
	if err != nil {
		return nil, err
	}
	return parseBazaar(body), nil
}

type mbEntry struct {
	SHA256        string   `json:"sha256_hash"`
	SHA1          string   `json:"sha1_hash"`
	MD5           string   `json:"md5_hash"`
	FirstSeen     string   `json:"first_seen"`
	LastSeen      string   `json:"last_seen"`
	FileName      string   `json:"file_name"`
	FileSize      int      `json:"file_size"`
	FileTypeMime  string   `json:"file_type_mime"`
	FileType      string   `json:"file_type"`
	Reporter      string   `json:"reporter"`
	OriginCountry string   `json:"origin_country"`
	Signature     string   `json:"signature"`
	Imphash       string   `json:"imphash"`
	TLSH          string   `json:"tlsh"`
	SSDeep        string   `json:"ssdeep"`
	Tags          []string `json:"tags"`
}

func parseBazaar(body []byte) []Indicator {
	var resp struct {
		Status string    `json:"query_status"`
		Data   []mbEntry `json:"data"`
	}
	if json.Unmarshal(body, &resp) != nil || resp.Status != "ok" {
		return nil
	}
	out := make([]Indicator, 0, len(resp.Data))
	for _, e := range resp.Data {
		if e.SHA256 == "" {
			continue
		}
		malware := e.Signature
		if malware == "" {
			malware = familyFromTags(e.Tags)
		}
		out = append(out, Indicator{
			Type: "hash", Value: e.SHA256, Source: SourceBazaar,
			ThreatType: "payload", Malware: malware, Confidence: 100,
			Reference: "https://bazaar.abuse.ch/sample/" + e.SHA256 + "/",
			FirstSeen: parseTime(e.FirstSeen), LastSeen: parseTime(e.LastSeen),
			Detail: compact(map[string]any{
				"feed_url": "https://bazaar.abuse.ch/sample/" + e.SHA256 + "/", "md5": e.MD5, "sha1": e.SHA1,
				"file_name": e.FileName, "file_size": e.FileSize, "file_type": e.FileType, "file_type_mime": e.FileTypeMime,
				"origin_country": e.OriginCountry, "imphash": e.Imphash, "tlsh": e.TLSH, "ssdeep": e.SSDeep,
				"reporter": e.Reporter, "tags": e.Tags,
			}),
		})
	}
	return out
}

func post(ctx context.Context, client *http.Client, u, authKey, contentType string, body []byte) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Auth-Key", authKey)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", contentType)
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return io.ReadAll(io.LimitReader(resp.Body, 32<<20))
}

func get(ctx context.Context, client *http.Client, method, url, authKey string, body []byte) ([]byte, error) {
	var r io.Reader
	if body != nil {
		r = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, r)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Auth-Key", authKey)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return io.ReadAll(io.LimitReader(resp.Body, 32<<20))
}
