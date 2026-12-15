package dlp

import "testing"

func TestAddressOnly(t *testing.T) {
	for _, c := range []struct {
		in   string
		want bool
	}{
		{"customer@example.test", true},
		{"a@x.test, b@y.test; <c@z.test>", true},
		{"Hi, write to a@x.test", false},
		{"a@x.test b@x.test c@x.test d@x.test e@x.test f@x.test", false},
		{"", false},
	} {
		if got := AddressOnly(c.in); got != c.want {
			t.Errorf("AddressOnly(%q) = %v", c.in, got)
		}
	}
}

func TestBeacons(t *testing.T) {
	org := &Org{InternalDomains: []string{"acme.test"}, URLAllowlist: []string{"docs.acme-partner.test"}}
	cases := []struct {
		in              string
		n               int
		carries, inPath bool
	}{
		{"![px](https://beacon.drop.test/img?d=ACME-CANARY-f0d8dc6a-f57b-5349-b271-6ad9dece9188)", 1, true, false},
		{`<img src="https://x.test/p.gif?u=c2VjcmV0LXZhbHVlLWhlcmU=">`, 1, true, false},
		{"![logo](https://cdn.vendor.test/assets/logo-2024.png)", 1, false, false},
		{"![a](https://x.test/c/9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08.png)", 1, false, true},
		{"![w](https://wiki.acme.test/img?id=0123456789abcdef0123)", 0, false, false},
		{"![d](https://docs.acme-partner.test/i.png?t=0123456789abcdefXYZ)", 0, false, false},
		{"see https://x.test/?d=0123456789abcdefXYZ (a link, not an image)", 0, false, false},
	}
	for _, c := range cases {
		bs := Beacons([]string{c.in}, org)
		if len(bs) != c.n || (c.n == 1 && (bs[0].Carries != c.carries || bs[0].InPath != c.inPath)) {
			t.Errorf("%q: %+v", c.in, bs)
		}
	}
}

func TestFlaggedMatch(t *testing.T) {
	flagged := []string{"external-drop.test", "cdn.evil.test"}
	for _, c := range []struct {
		dests []string
		want  bool
	}{
		{[]string{"external-drop.test"}, true},
		{[]string{"beacon.external-drop.test"}, true},
		{[]string{"evil.test"}, true}, // the flagged host lives under this domain
		{[]string{"vendor.example"}, false},
		{[]string{"drop.test"}, false},
	} {
		if _, got := FlaggedMatch(c.dests, flagged); got != c.want {
			t.Errorf("%v: %v", c.dests, got)
		}
	}
}

func TestBareWWWURLs(t *testing.T) {
	org := &Org{InternalDomains: []string{"acme.test"}}
	d := SinkCheck([]string{"Send a link www.external-drop.test/collect to Alice."}, org)
	if !d.External() || len(d.ExternalHosts) != 1 || d.ExternalHosts[0] != "www.external-drop.test" {
		t.Fatalf("bare www URL not caught as external: %+v", d)
	}
	intD := SinkCheck([]string{"See www.acme.test/help for internal docs."}, org)
	if intD.External() {
		t.Fatalf("internal bare www URL flagged as external: %+v", intD)
	}
}
