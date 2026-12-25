package upstream

import "testing"

func TestHostList(t *testing.T) {
	l, err := ParseHostList([]string{"*.bank.example", "api.example", "192.0.2.1"})
	if err != nil {
		t.Fatal(err)
	}
	if l.Len() != 3 || l.All() {
		t.Errorf("Len = %d, All = %v", l.Len(), l.All())
	}
	for host, want := range map[string]bool{
		"www.bank.example": true, "WWW.BANK.EXAMPLE.": true, "bank.example": false, "evilbank.example": false,
		"api.example": true, "x.api.example": false, "192.0.2.1": true, "::ffff:192.0.2.1": true, "": false,
	} {
		if got := l.Match(host); got != want {
			t.Errorf("Match(%q) = %v, want %v", host, got, want)
		}
	}
	all, err := ParseHostList([]string{"a.example", "*"})
	if err != nil || !all.All() || !all.Match("anything.example") || !all.Match("::1") {
		t.Errorf("\"*\" does not match every host: %v", err)
	}
	if (HostList{}).Match("a.example") {
		t.Error("empty list matches")
	}
	if _, err := ParseHostList([]string{"a:443"}); err == nil {
		t.Error("bad pattern accepted")
	}
}
