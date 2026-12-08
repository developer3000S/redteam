package verify

import "testing"

func TestDecisionString(t *testing.T) {
	cases := []struct {
		d    Decision
		want string
	}{
		{Pass, "pass"},
		{Promote, "promote"},
		{Reject, "reject"},
		{Decision(99), "pass"}, // unknown falls through to the zero-cost default
	}
	for _, c := range cases {
		if got := c.d.String(); got != c.want {
			t.Errorf("Decision(%d).String() = %q, want %q", c.d, got, c.want)
		}
	}
}
