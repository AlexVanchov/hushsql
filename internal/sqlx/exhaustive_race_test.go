//go:build race

package sqlx

// One shorter under the race detector, which is several times slower.
const exhaustiveLen = 4
