package slack

import "time"

// SetMinIntervalForTest removes the pause between messages for a test.
func SetMinIntervalForTest(d time.Duration) func() {
	orig := minInterval
	minInterval = d
	return func() { minInterval = orig }
}
