//go:build race

package store

// loadRace is true with the race detector. T-U-27 then logs the time of one
// step call and sets no bound on it, because the detector adds time.
const loadRace = true
