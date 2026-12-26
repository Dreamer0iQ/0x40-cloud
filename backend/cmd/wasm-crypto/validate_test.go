package main

import (
	"math"
	"testing"
)

func TestValidateWasmByteLength(t *testing.T) {
	validCases := []struct {
		name string
		in   float64
		want int
	}{
		{name: "zero", in: 0, want: 0},
		{name: "small", in: 4096, want: 4096},
		{name: "exact_max_limit", in: float64(maxWasmPayloadBytes), want: maxWasmPayloadBytes},
	}
	for _, tc := range validCases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := validateWasmByteLength(tc.in)
			if err != nil {
				t.Fatalf("validateWasmByteLength(%v) unexpected error: %v", tc.in, err)
			}
			if got != tc.want {
				t.Fatalf("validateWasmByteLength(%v) = %d, want %d", tc.in, got, tc.want)
			}
		})
	}

	invalidCases := []struct {
		name string
		in   float64
	}{
		{name: "negative_one", in: -1},
		{name: "fractional", in: 12.5},
		{name: "nan", in: math.NaN()},
		{name: "pos_inf", in: math.Inf(1)},
		{name: "neg_inf", in: math.Inf(-1)},
		{name: "over_max_by_one", in: float64(maxWasmPayloadBytes + 1)},
		{name: "huge_value", in: 1e15},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := validateWasmByteLength(tc.in); err == nil {
				t.Fatalf("validateWasmByteLength(%v) = %d, want error", tc.in, got)
			}
		})
	}
}
