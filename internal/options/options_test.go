package options

import (
	"slices"
	"testing"
)

type config struct{ calls []string }

type option func(*config)

func TestApply(t *testing.T) {
	var cfg config
	add := func(name string) option {
		return func(c *config) { c.calls = append(c.calls, name) }
	}
	Apply(&cfg, []option{add("a"), nil, add("b")})
	if !slices.Equal(cfg.calls, []string{"a", "b"}) {
		t.Fatalf("calls = %v, want the options in order without the nil one", cfg.calls)
	}
	Apply[config, option](&cfg, nil)
}
