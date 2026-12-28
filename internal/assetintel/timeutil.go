package assetintel

import "time"

func NowSec() float64 {
	return float64(time.Now().UnixNano()) / 1e9
}
