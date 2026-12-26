package main

import (
	"fmt"
	"math"
)

const maxWasmPayloadBytes = 128 << 20 // 128 MiB (100 MiB Drop-Box limit + encryption framing overhead)

func validateWasmByteLength(raw float64) (int, error) {
	if math.IsNaN(raw) || math.IsInf(raw, 0) {
		return 0, fmt.Errorf("Uint8Array byteLength must be a finite number")
	}
	if raw < 0 || math.Trunc(raw) != raw {
		return 0, fmt.Errorf("Uint8Array byteLength must be a non-negative integer (got %v)", raw)
	}
	if raw > float64(maxWasmPayloadBytes) {
		return 0, fmt.Errorf("Uint8Array payload size %.0f exceeds maximum allowed limit of %d bytes", raw, maxWasmPayloadBytes)
	}
	return int(raw), nil
}
