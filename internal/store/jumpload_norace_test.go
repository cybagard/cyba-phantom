//go:build !race

package store

// loadRace is false with no race detector. T-U-27 then bounds the time of one
// step call.
const loadRace = false
