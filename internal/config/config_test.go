package config

import "testing"

func TestGetUnquotes(t *testing.T) {
	t.Setenv("X_Q1", `'ab$cd#e'`)
	t.Setenv("X_Q2", `"plain"`)
	t.Setenv("X_Q3", `it's`)
	if get("X_Q1", "") != "ab$cd#e" || get("X_Q2", "") != "plain" || get("X_Q3", "") != "it's" {
		t.Fatal(get("X_Q1", ""), get("X_Q2", ""), get("X_Q3", ""))
	}
}
