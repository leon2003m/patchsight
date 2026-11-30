//go:build race

package vendor

// raceEnabled: the race detector slows queries ~10x, so speed limits are not checked.
const raceEnabled = true
