//go:build race

package mcpapi

// raceEnabled: the race detector adds shadow memory per allocation, so allocation limits are not checked.
const raceEnabled = true
