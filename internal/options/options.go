// Package options applies functional options.
package options

// Apply calls each option on cfg, in order, and skips the nil ones.
func Apply[C any, O ~func(*C)](cfg *C, opts []O) {
	for _, opt := range opts {
		if opt != nil {
			opt(cfg)
		}
	}
}
