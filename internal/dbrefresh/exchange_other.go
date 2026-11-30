//go:build !linux

package dbrefresh

import "errors"

func exchange(a, b string) error { return errors.New("exchange not supported") }
