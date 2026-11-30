package asvs

import "testing"

const sample = `{"requirements":[
 {"chapter_id":"V1","chapter_name":"Encoding and Sanitization","section_id":"V1.1","section_name":"Architecture","req_id":"V1.1.1","req_description":"Verify that input is decoded only once.","L":"2"},
 {"chapter_id":"V1","chapter_name":"Encoding and Sanitization","section_id":"V1.2","section_name":"Injection Prevention","req_id":"V1.2.1","req_description":"Verify that output encoding is used.","L":"1"},
 {"chapter_id":"V6","chapter_name":"Authentication","section_id":"V6.1","section_name":"Passwords","req_id":"V6.1.1","req_description":"Verify passwords are at least 8 chars.","L":""}
]}`

func TestParse(t *testing.T) {
	rs, err := parse([]byte(sample))
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) != 3 {
		t.Fatalf("want 3, got %d", len(rs))
	}
	if rs[0].ReqID != "V1.1.1" || rs[0].Level != 2 || rs[0].ChapterName != "Encoding and Sanitization" {
		t.Errorf("r0 = %+v", rs[0])
	}
	if rs[1].Level != 1 || rs[1].SectionName != "Injection Prevention" {
		t.Errorf("r1 = %+v", rs[1])
	}
	if rs[2].Level != 0 {
		t.Errorf("r2 level = %d, want 0 for empty", rs[2].Level)
	}
}
