package anomaly

import (
	"math"
)

// Round2 rounds a float64 to two decimal places, matching JavaScript Math.round(x * 100) / 100.
func Round2(val float64) float64 {
	return math.Round(val*100) / 100
}

// CalculateEWMA computes the next EWMA estimate using smoothing factor alpha:
// ewma_t = round2(alpha * currentRate + (1 - alpha) * ewma_{t-1})
func CalculateEWMA(alpha, currentRate, prevEWMA float64) float64 {
	return Round2(alpha*currentRate + (1-alpha)*prevEWMA)
}

// CalculateVariance computes the updated variance estimate using Welford's EWMA update:
// variance_t = round2((1 - alpha) * (variance_{t-1} + alpha * (currentRate - prevEWMA)^2))
func CalculateVariance(alpha, currentRate, prevEWMA, prevVariance float64) float64 {
	diff := currentRate - prevEWMA
	return Round2((1 - alpha) * (prevVariance + alpha*diff*diff))
}
