package config

import "testing"

func TestResolveProductVersion(t *testing.T) {
	valid := "9.8.7-test.1"
	other := "9.8.7-other"
	empty := ""
	leadingV := "v9.8.7-test.1"

	tests := []struct {
		name     string
		embedded string
		override *string
		want     string
		wantErr  bool
	}{
		{name: "development fallback", embedded: "development", want: "development"},
		{name: "development explicit release", embedded: "development", override: &valid, want: valid},
		{name: "embedded release", embedded: valid, want: valid},
		{name: "matching release override", embedded: valid, override: &valid, want: valid},
		{name: "blank embedded", embedded: "", wantErr: true},
		{name: "malformed embedded", embedded: "9.8", wantErr: true},
		{name: "leading v embedded", embedded: leadingV, wantErr: true},
		{name: "blank explicit override", embedded: valid, override: &empty, wantErr: true},
		{name: "leading v override", embedded: valid, override: &leadingV, wantErr: true},
		{name: "conflicting release override", embedded: valid, override: &other, wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := resolveProductVersion(tc.embedded, tc.override)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("resolveProductVersion(%q) unexpectedly succeeded with %q", tc.embedded, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("resolveProductVersion(%q): %v", tc.embedded, err)
			}
			if got != tc.want {
				t.Fatalf("resolveProductVersion(%q)=%q, want %q", tc.embedded, got, tc.want)
			}
		})
	}
}
