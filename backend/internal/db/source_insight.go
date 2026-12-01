package db

import (
	"context"
	"sync"
	"time"
)

// Source insight: what each sync source has actually put into Pahredar,
// beyond a row count. A few labelled facts (coverage, what arrived lately)
// and the newest records it brought, each linking to the page that shows
// it. Computed on demand and cached for a few minutes, since the sources
// views poll.

// SourceFact is one labelled number about a source's data.
type SourceFact struct {
	Label string `json:"label"`
	Value int64  `json:"value"`
}

// SourceSample is one recent record a source brought in.
type SourceSample struct {
	Title string     `json:"title"`
	Sub   string     `json:"sub,omitempty"`
	Link  string     `json:"link,omitempty"` // internal path, or an http URL
	At    *time.Time `json:"at,omitempty"`
}

type SourceInsight struct {
	Facts  []SourceFact   `json:"facts"`
	Latest []SourceSample `json:"latest"`
}

type insightQuery struct {
	facts  [][2]string // label, scalar count query
	latest string      // rows of (title, sub, link, at)
}

func exploitInsight(src string) insightQuery {
	return insightQuery{
		facts: [][2]string{
			{"CVEs covered", `SELECT count(DISTINCT cve_id) FROM exploit WHERE source = '` + src + `'`},
			{"added in 30 days", `SELECT count(*) FROM exploit WHERE source = '` + src + `' AND published_at > now() - interval '30 days'`},
		},
		// Some sources carry no dates; the newest-imported rows stand in.
		latest: `SELECT coalesce(nullif(title, ''), source_ref), cve_id, '/cves/' || cve_id, published_at FROM exploit
			WHERE source = '` + src + `' ORDER BY published_at DESC NULLS LAST, id DESC LIMIT 4`,
	}
}

func ruleInsight(src string) insightQuery {
	return insightQuery{
		facts: [][2]string{
			{"CVEs covered", `SELECT count(DISTINCT c) FROM detection_rule, unnest(cve_ids) c WHERE source = '` + src + `'`},
			{"rules naming a CVE", `SELECT count(*) FROM detection_rule WHERE source = '` + src + `' AND cardinality(cve_ids) > 0`},
		},
		// Rules carry no dates; show the ones covering the newest CVEs.
		latest: `SELECT r.title, c.id, '/cves/' || c.id, c.date_published FROM detection_rule r
			JOIN LATERAL (SELECT id, date_published FROM cve WHERE id = ANY(r.cve_ids) ORDER BY date_published DESC NULLS LAST LIMIT 1) c ON true
			WHERE r.source = '` + src + `' AND cardinality(r.cve_ids) > 0 ORDER BY c.date_published DESC NULLS LAST LIMIT 4`,
	}
}

var sourceInsights = map[string]insightQuery{
	"cvelist": {
		facts: [][2]string{
			{"published in 7 days", `SELECT count(*) FROM cve WHERE date_published > now() - interval '7 days'`},
			{"updated in 7 days", `SELECT count(*) FROM cve WHERE date_updated > now() - interval '7 days'`},
			{"rejected", `SELECT count(*) FROM cve WHERE state = 'REJECTED'`},
		},
		latest: `SELECT id, coalesce(nullif(title, ''), left(description, 140)), '/cves/' || id, date_published FROM cve
			WHERE date_published IS NOT NULL ORDER BY date_published DESC NULLS LAST, id DESC LIMIT 4`,
	},
	"nvd": {
		facts: [][2]string{
			{"analysed", `SELECT count(*) FROM cve WHERE nvd_status = 'Analyzed'`},
			{"awaiting analysis", `SELECT count(*) FROM cve WHERE nvd_status IN ('Awaiting Analysis', 'Received', 'Undergoing Analysis')`},
			{"changed in 7 days", `SELECT count(*) FROM cve WHERE nvd_last_modified > now() - interval '7 days'`},
		},
		latest: `SELECT id, coalesce(nvd_status, '') || coalesce(' · ' || severity, '') || coalesce(' ' || coalesce(cvss_v4_score, cvss_v3_score, cvss_v2_score)::text, ''), '/cves/' || id, nvd_last_modified FROM cve
			WHERE nvd_last_modified IS NOT NULL ORDER BY nvd_last_modified DESC LIMIT 4`,
	},
	"kev": {
		facts: [][2]string{
			{"added in 30 days", `SELECT count(*) FROM kev WHERE date_added > now() - interval '30 days'`},
			{"used by ransomware", `SELECT count(*) FROM kev WHERE known_ransomware_use = 'Known'`},
			{"due in 30 days", `SELECT count(*) FROM kev WHERE due_date BETWEEN current_date AND current_date + 30`},
		},
		latest: `SELECT cve_id, vendor_project || ' ' || product || ' — ' || vulnerability_name, '/cves/' || cve_id, date_added::timestamptz FROM kev
			ORDER BY date_added DESC, cve_id DESC LIMIT 4`,
	},
	"epss": {
		facts: [][2]string{
			{"score ≥ 10%", `SELECT count(*) FROM epss WHERE score >= 0.1`},
			{"rising this week", `SELECT count(*) FROM epss WHERE delta_7d >= 0.05`},
		},
		// The biggest risers say more than the newest rows (all refresh daily).
		latest: `SELECT cve_id, 'EPSS ' || round(score * 100, 1) || '% (+' || round(delta_7d * 100, 1) || ' pts in 7 days)', '/cves/' || cve_id, score_date::timestamptz FROM epss
			WHERE delta_7d IS NOT NULL ORDER BY delta_7d DESC NULLS LAST LIMIT 4`,
	},
	"euvd": {
		facts: [][2]string{
			{"added in 30 days", `SELECT count(*) FROM euvd_exploited WHERE exploited_since > now() - interval '30 days'`},
			{"not in CISA KEV", `SELECT count(*) FROM euvd_exploited e WHERE NOT EXISTS (SELECT 1 FROM kev k WHERE k.cve_id = e.cve_id)`},
		},
		latest: `SELECT cve_id, euvd_id || coalesce(' — ' || left(description, 120), ''), '/cves/' || cve_id, exploited_since::timestamptz FROM euvd_exploited
			ORDER BY exploited_since DESC NULLS LAST LIMIT 4`,
	},
	"vulncheck": {
		facts: [][2]string{
			{"added in 30 days", `SELECT count(*) FROM vulncheck_kev WHERE date_added > now() - interval '30 days'`},
			{"not in CISA KEV", `SELECT count(*) FROM vulncheck_kev v WHERE NOT EXISTS (SELECT 1 FROM kev k WHERE k.cve_id = v.cve_id)`},
		},
		latest: `SELECT cve_id, coalesce(vendor || ' ' || product, name), '/cves/' || cve_id, date_added::timestamptz FROM vulncheck_kev
			ORDER BY date_added DESC NULLS LAST LIMIT 4`,
	},
	"ghsa": {
		facts: [][2]string{
			{"published in 7 days", `SELECT count(*) FROM advisory WHERE published > now() - interval '7 days'`},
			{"with a CVE", `SELECT count(*) FROM advisory WHERE cve_id IS NOT NULL`},
			{"critical", `SELECT count(*) FROM advisory WHERE severity = 'critical'`},
		},
		latest: `SELECT ghsa_id, coalesce(array_to_string(ecosystems, ', ') || ' · ', '') || left(summary, 120),
			CASE WHEN cve_id IS NOT NULL THEN '/cves/' || cve_id ELSE url END, published FROM advisory
			ORDER BY published DESC NULLS LAST LIMIT 4`,
	},
	"debian": {
		facts: [][2]string{
			{"CVEs tracked", `SELECT count(DISTINCT cve_id) FROM debian_status`},
			{"fixed", `SELECT count(*) FROM debian_status WHERE status = 'resolved'`},
			{"still open", `SELECT count(*) FROM debian_status WHERE status = 'open'`},
		},
	},
	"exploitdb":  exploitInsight("exploitdb"),
	"metasploit": exploitInsight("metasploit"),
	"nuclei":     exploitInsight("nuclei"),
	"github":     exploitInsight("github"),
	"trickest":   exploitInsight("trickest"),
	"sigma":      ruleInsight("sigma"),
	"suricata":   ruleInsight("suricata"),
	"snort":      ruleInsight("snort"),
	"nmap":       ruleInsight("nmap"),
	"splunk":     ruleInsight("splunk"),
	"elastic":    ruleInsight("elastic"),
	"yara":       ruleInsight("yara"),
	"greenbone":  ruleInsight("greenbone"),
	"ioc": {
		facts: [][2]string{
			{"IPs", `SELECT count(*) FROM ioc WHERE type = 'ip'`},
			{"domains", `SELECT count(*) FROM ioc WHERE type = 'domain'`},
			{"URLs", `SELECT count(*) FROM ioc WHERE type = 'url'`},
			{"hashes", `SELECT count(*) FROM ioc WHERE type = 'hash'`},
			{"first seen in 24 h", `SELECT count(*) FROM ioc WHERE first_seen > now() - interval '24 hours'`},
		},
		latest: `SELECT value, type || coalesce(' · ' || malware, '') || ' · ' || source, '/threats/' || id, first_seen FROM ioc
			WHERE first_seen IS NOT NULL ORDER BY first_seen DESC LIMIT 4`,
	},
	"feeds": {
		facts: [][2]string{
			{"new in 24 h", `SELECT count(*) FROM feed_article WHERE first_seen_at > now() - interval '24 hours'`},
			{"new in 7 days", `SELECT count(*) FROM feed_article WHERE first_seen_at > now() - interval '7 days'`},
			{"name a CVE", `SELECT count(*) FROM feed_article WHERE cardinality(cve_ids) > 0`},
			{"feeds", `SELECT count(DISTINCT feed) FROM feed_article`},
		},
		latest: `SELECT title, feed, '/news/' || id, coalesce(published_at, first_seen_at) FROM feed_article
			ORDER BY coalesce(published_at, first_seen_at) DESC LIMIT 4`,
	},
	"attack": {
		facts: [][2]string{
			{"CVEs mapped", `SELECT count(DISTINCT cve_id) FROM attack_mapping`},
			{"techniques used", `SELECT count(DISTINCT technique_id) FROM attack_mapping`},
		},
	},
	"attack_matrix": {
		facts: [][2]string{
			{"sub-techniques", `SELECT count(*) FROM attack_technique WHERE domain = 'enterprise' AND is_sub`},
			{"with detection notes", `SELECT count(*) FROM attack_technique WHERE domain = 'enterprise' AND coalesce(detection, '') <> ''`},
		},
	},
	"attack_domains": {
		facts: [][2]string{
			{"ICS", `SELECT count(*) FROM attack_technique WHERE domain = 'ics'`},
			{"Mobile", `SELECT count(*) FROM attack_technique WHERE domain = 'mobile'`},
		},
	},
	"capec": {
		facts: [][2]string{
			{"linked to a CWE", `SELECT count(*) FROM capec WHERE cardinality(cwes) > 0`},
			{"high severity", `SELECT count(*) FROM capec WHERE severity IN ('High', 'Very High')`},
		},
	},
	"cwe": {
		facts: [][2]string{
			{"seen on CVEs", `SELECT count(DISTINCT c) FROM cve, unnest(cwe_ids) c`},
		},
	},
	"d3fend": {
		facts: [][2]string{
			{"tactics", `SELECT count(DISTINCT tactic) FROM d3fend_technique`},
		},
	},
	"d3fend_map": {
		facts: [][2]string{
			{"techniques answered", `SELECT count(DISTINCT technique_id) FROM attack_d3fend`},
			{"countermeasures used", `SELECT count(DISTINCT d3fend_id) FROM attack_d3fend`},
		},
	},
	"car": {
		facts: [][2]string{
			{"techniques covered", `SELECT count(DISTINCT t) FROM car_analytic, jsonb_array_elements(techniques) t`},
		},
	},
	"controls": {
		facts: [][2]string{
			{"controls", `SELECT count(DISTINCT control_id) FROM attack_control`},
			{"techniques", `SELECT count(DISTINCT technique_id) FROM attack_control`},
		},
	},
	"frameworks": {
		facts: [][2]string{
			{"frameworks", `SELECT count(DISTINCT framework) FROM framework_control`},
		},
	},
	"opencre": {
		facts: [][2]string{
			{"groups", `SELECT count(DISTINCT grp) FROM opencre_topic`},
		},
	},
	"asvs": {
		facts: [][2]string{
			{"chapters", `SELECT count(DISTINCT chapter_id) FROM asvs_requirement`},
			{"level 1", `SELECT count(*) FROM asvs_requirement WHERE level = 1`},
		},
	},
	"masvs": {
		facts: [][2]string{
			{"groups", `SELECT count(DISTINCT group_id) FROM masvs_control`},
		},
	},
	"wstg": {
		facts: [][2]string{
			{"categories", `SELECT count(DISTINCT category_id) FROM wstg_test`},
		},
	},
	"csf": {
		facts: [][2]string{
			{"functions", `SELECT count(*) FROM csf_element WHERE kind = 'function'`},
			{"subcategories", `SELECT count(*) FROM csf_element WHERE kind = 'subcategory'`},
		},
	},
}

var insightCache struct {
	sync.Mutex
	at         time.Time
	data       map[string]SourceInsight
	refreshing bool
}

const insightTTL = 5 * time.Minute

// SourceInsights returns every source's facts and newest records. The
// first call computes them; later calls get the cached set and, once it is
// older than the TTL, trigger a background refresh. A query that fails (a
// table not there yet) is skipped, not fatal.
func (s *Store) SourceInsights(ctx context.Context) map[string]SourceInsight {
	insightCache.Lock()
	data, at := insightCache.data, insightCache.at
	if data != nil {
		if time.Since(at) >= insightTTL && !insightCache.refreshing {
			insightCache.refreshing = true
			go func() {
				bg, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
				defer cancel()
				fresh := s.computeInsights(bg)
				insightCache.Lock()
				insightCache.data, insightCache.at, insightCache.refreshing = fresh, time.Now(), false
				insightCache.Unlock()
			}()
		}
		insightCache.Unlock()
		return data
	}
	defer insightCache.Unlock()
	data = s.computeInsights(ctx)
	insightCache.data, insightCache.at = data, time.Now()
	return data
}

func (s *Store) computeInsights(ctx context.Context) map[string]SourceInsight {
	out := make(map[string]SourceInsight, len(sourceInsights))
	for src, q := range sourceInsights {
		in := SourceInsight{Facts: []SourceFact{}, Latest: []SourceSample{}}
		for _, f := range q.facts {
			var n int64
			if err := s.pool.QueryRow(ctx, f[1]).Scan(&n); err == nil {
				in.Facts = append(in.Facts, SourceFact{Label: f[0], Value: n})
			}
		}
		if q.latest != "" {
			if rows, err := s.pool.Query(ctx, q.latest); err == nil {
				for rows.Next() {
					var title, sub, link *string
					var at *time.Time
					if rows.Scan(&title, &sub, &link, &at) != nil || title == nil {
						continue
					}
					in.Latest = append(in.Latest, SourceSample{Title: *title, Sub: deref(sub), Link: deref(link), At: at})
				}
				rows.Close()
			}
		}
		out[src] = in
	}
	return out
}

func deref(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}
