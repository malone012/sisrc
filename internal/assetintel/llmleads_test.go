package assetintel

import "testing"

func TestJSONObject(t *testing.T) {
	cases := []struct {
		in   string
		want bool
		key  string
	}{
		{`{"domains":["a.com"]}`, true, "domains"},
		{"```json\n{\"domains\":[\"a.com\"]}\n```", true, "domains"},
		{"\ufeff{\"brands\":[\"x\"]}", true, "brands"},
		{"not json", false, ""},
		{"", false, ""},
		{"{} trailing", true, ""},
	}
	for _, c := range cases {
		got := JSONObject(c.in)
		if (got != nil) != c.want {
			t.Errorf("JSONObject(%q) nil=%v, want non-nil=%v", c.in, got == nil, c.want)
			continue
		}
		if c.want && c.key != "" {
			if _, ok := got[c.key]; !ok {
				t.Errorf("JSONObject(%q) missing key %s", c.in, c.key)
			}
		}
	}
}

func TestLLMLeadsFanNoProviders(t *testing.T) {
	leads, warn := LLMLeadsFan(t.Context(), nil, "某机构", nil, []string{"example.com"})
	if leads.OK {
		t.Fatal("no providers should not yield OK leads")
	}
	if warn == "" {
		t.Fatal("no providers should return a graceful-degrade warning")
	}
}

func TestBuildConsensus(t *testing.T) {
	lists := [][]string{
		{"a.com", "b.com"},
		{"a.com", "b.com"},
		{"a.com", "c.com"},
	}
	rep := BuildConsensus(lists)
	if rep.Voters != 3 {
		t.Fatalf("voters = %d, want 3", rep.Voters)
	}
	if len(rep.Agreed) == 0 || rep.Agreed[0] != "a.com" {
		t.Fatalf("agreed = %v, want a.com first", rep.Agreed)
	}
	empty := BuildConsensus(nil)
	if !empty.Empty {
		t.Fatal("nil lists should be empty")
	}
}

func TestMajorityPreserve(t *testing.T) {
	lists := [][]string{
		{"Foo", "Bar"},
		{"foo", "Baz"},
		{"FOO"},
	}
	got := MajorityPreserve(lists, 2)
	if len(got) != 1 || got[0] != "Foo" {
		t.Fatalf("MajorityPreserve = %v, want [Foo] (case-insensitive, original casing)", got)
	}
}

func TestLeadsGet(t *testing.T) {
	l := Leads{Domains: []string{"a.com"}, Apps: []string{"app"}, Brands: []string{"b"}}
	if len(l.Get("domains")) != 1 || l.Get("domains")[0] != "a.com" {
		t.Fatal("domains mismatch")
	}
	if len(l.Get("unknown")) != 0 {
		t.Fatal("unknown key should be empty")
	}
}

func TestLeadList(t *testing.T) {
	obj := map[string]any{"domains": []any{"a.com", float64(123), true, nil}}
	got := leadList(obj, "domains")
	if len(got) != 2 || got[0] != "a.com" || got[1] != "123" {
		t.Fatalf("leadList = %v, want [a.com 123] (non-string/float values ignored)", got)
	}
}

func TestLLMLeadsFanStats(t *testing.T) {
	if LLMLeadsFanStats(1) != "单模型" {
		t.Fatal("1 voter should be 单模型")
	}
	if LLMLeadsFanStats(3) != "3 模型交叉验证" {
		t.Fatal("3 voters mismatch")
	}
}
