package ioc

import "testing"

func TestParseFeodo(t *testing.T) {
	body := []byte(`[
	  {"ip_address":"1.2.3.4","port":443,"status":"online","malware":"Dridex","first_seen":"2024-01-01 10:00:00","last_online":"2024-06-01"},
	  {"ip_address":"","malware":"x"}
	]`)
	got := parseFeodo(body)
	if len(got) != 1 {
		t.Fatalf("want 1 (empty IP skipped), got %d", len(got))
	}
	i := got[0]
	if i.Type != "ip" || i.Value != "1.2.3.4" || i.Source != SourceFeodo || i.Malware != "Dridex" || i.ThreatType != "botnet_cc" {
		t.Errorf("feodo indicator = %+v", i)
	}
	if i.FirstSeen == nil || i.LastSeen == nil {
		t.Errorf("timestamps not parsed: %+v", i)
	}
	if i.Detail["port"] != 443 || i.Detail["status"] != "online" {
		t.Errorf("feodo detail = %+v", i.Detail)
	}
	if _, ok := i.Detail["hostname"]; ok {
		t.Error("empty hostname should be dropped from detail")
	}
}

func TestParseThreatFox(t *testing.T) {
	body := []byte(`{"query_status":"ok","data":[
	  {"ioc":"5.6.7.8:1234","ioc_type":"ip:port","threat_type":"botnet_cc","malware_printable":"Cobalt Strike","confidence_level":90,"first_seen":"2024-06-01 00:00:00 UTC","reference":"https://x"},
	  {"ioc":"evil.example.com","ioc_type":"domain","threat_type":"payload_delivery","malware_printable":"Emotet","confidence_level":75},
	  {"ioc":"http://bad.com/x","ioc_type":"url","threat_type":"payload_delivery","confidence_level":50},
	  {"ioc":"abc123","ioc_type":"sha256_hash","malware_printable":"Agent Tesla"},
	  {"ioc":"skip","ioc_type":"email","malware_printable":"x"}
	]}`)
	got := parseThreatFox(body)
	byVal := map[string]Indicator{}
	for _, i := range got {
		byVal[i.Value] = i
	}
	if ip := byVal["5.6.7.8"]; ip.Type != "ip" || ip.Confidence != 90 || ip.Detail["port"] != 1234 { // port kept in detail
		t.Errorf("ip:port = %+v", ip)
	}
	if d := byVal["evil.example.com"]; d.Type != "domain" || d.Malware != "Emotet" {
		t.Errorf("domain = %+v", d)
	}
	if u := byVal["http://bad.com/x"]; u.Type != "url" {
		t.Errorf("url = %+v", u)
	}
	if h := byVal["abc123"]; h.Type != "hash" {
		t.Errorf("hash = %+v", h)
	}
	if _, ok := byVal["skip"]; ok {
		t.Error("unknown ioc_type (email) must be skipped")
	}
	if len(got) != 4 {
		t.Errorf("want 4, got %d", len(got))
	}
}

func TestParseThreatFoxErrorStatus(t *testing.T) {
	if got := parseThreatFox([]byte(`{"query_status":"no_result","data":[]}`)); got != nil {
		t.Errorf("non-ok status should yield nil, got %+v", got)
	}
}

func TestNormalizeTFIOC(t *testing.T) {
	cases := []struct{ typ, raw, wantT, wantV string }{
		{"ip:port", "1.2.3.4:80", "ip", "1.2.3.4"},
		{"ip:port", "1.2.3.4", "ip", "1.2.3.4"},
		{"domain", "x.com", "domain", "x.com"},
		{"md5_hash", "deadbeef", "hash", "deadbeef"},
		{"email", "a@b.c", "", ""},
	}
	for _, c := range cases {
		gt, gv := normalizeTFIOC(c.typ, c.raw)
		if gt != c.wantT || gv != c.wantV {
			t.Errorf("normalizeTFIOC(%q,%q) = (%q,%q) want (%q,%q)", c.typ, c.raw, gt, gv, c.wantT, c.wantV)
		}
	}
}
