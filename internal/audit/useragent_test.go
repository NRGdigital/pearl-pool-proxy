package audit

import "testing"

func TestParseUserAgentCanonicalizesBzMiner(t *testing.T) {
	cases := []struct{ in, name, ver string }{
		{"bzminer-v100.93-0.1", "BzMiner", "100.93"},
		{"bzminer-v100.82-0.1", "BzMiner", "100.82"},
		{"BzMiner/v100.93", "BzMiner", "100.93"},
		{"BzMiner/100.82", "BzMiner", "100.82"},
		{"BzMiner 100.93", "BzMiner", "100.93"},
		{"SRBMiner-MULTI/3.9.3", "SRBMiner-MULTI", "3.9.3"},
		{"srbminer-multi/3.8.9", "SRBMiner-MULTI", "3.8.9"},
		{"tw-pearl-miner/3.6.0", "tw-pearl-miner", "3.6.0"},
	}
	for _, c := range cases {
		n, v := ParseUserAgent(c.in)
		if n != c.name || v != c.ver {
			t.Errorf("ParseUserAgent(%q) = (%q,%q), want (%q,%q)", c.in, n, v, c.name, c.ver)
		}
	}
}
