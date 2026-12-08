package pipeline

import "testing"

func TestParseATTACK(t *testing.T) {
	cases := []struct {
		in       string
		wantID   string
		wantName string
		wantOK   bool
	}{
		{"T1190 Exploit Public-Facing Application", "T1190", "Exploit Public-Facing Application", true},
		{"T1059.001 PowerShell", "T1059.001", "PowerShell", true},
		{"  t1210  Exploitation of Remote Services ", "T1210", "Exploitation of Remote Services", true},
		{"T1190", "T1190", "", true}, // id only, no name
		{"", "", "", false},
		{"1190 Exploit", "", "", false}, // missing T
		{"T119 Short", "", "", false},   // only 3 digits
		{"TX190 Nope", "", "", false},   // non-digit
		{"T1059.1 Bad", "", "", false},  // sub id not 3 digits
		{"Exploit Something", "", "", false},
	}
	for _, c := range cases {
		id, name, ok := ParseATTACK(c.in)
		if id != c.wantID || name != c.wantName || ok != c.wantOK {
			t.Errorf("ParseATTACK(%q)=(%q,%q,%v) want (%q,%q,%v)", c.in, id, name, ok, c.wantID, c.wantName, c.wantOK)
		}
	}
}

func TestValidateATTACK(t *testing.T) {
	// Valid (no issues).
	for _, v := range []string{
		"",
		"T1190 Exploit Public-Facing Application",
		"T1059.001 PowerShell",
	} {
		if issues := ValidateATTACK(v); len(issues) != 0 {
			t.Errorf("ValidateATTACK(%q) flagged valid: %v", v, issues)
		}
	}
	// Invalid (at least one issue).
	for _, v := range []string{
		"1190 Exploit",       // malformed id
		"T1190",              // missing name
		"T1059.1 PowerShell", // malformed sub id
		"T1059.000 Bad",      // .000 sub-technique
	} {
		if issues := ValidateATTACK(v); len(issues) == 0 {
			t.Errorf("ValidateATTACK(%q) should be flagged", v)
		}
	}
}
