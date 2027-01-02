//go:build !unix

package runutil

import "errors"

func FreeSpace(string) (uint64, error) { return 0, errors.New("free space check not supported") }
