//go:build race

package assetfeed

// raceEnabled: the race detector slows parsing several times, so speed limits are not checked.
const raceEnabled = true
