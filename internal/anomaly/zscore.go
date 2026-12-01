package anomaly

import (
	"math"
)

// CalculateStdDev calculates standard deviation from variance with a minimum floor of 1.0
// to prevent divide-by-zero or instability on zero/near-zero variance.
func CalculateStdDev(variance float64) float64 {
	return math.Sqrt(math.Max(1.0, variance))
}

// CalculateZScore computes the standard score (z-score) deviation:
// z = round2((currentRate - ewma) / stddev)
func CalculateZScore(currentRate, ewma, stddev float64) float64 {
	if stddev <= 0 {
		stddev = 1.0
	}
	diff := currentRate - ewma
	return Round2(diff / stddev)
}
