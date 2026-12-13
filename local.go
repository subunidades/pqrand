package main

import (
	"context"
	"crypto/rand"
	"math/big"
)

// source is where the service gets its numbers.
type source func(ctx context.Context, n, min, max int32) ([]int32, error)

// integers returns n uniform values in [min, max] from the OS's secure generator.
func integers(_ context.Context, n, min, max int32) ([]int32, error) {
	span := big.NewInt(int64(max) - int64(min) + 1)
	out := make([]int32, n)
	for i := range out {
		v, err := rand.Int(rand.Reader, span)
		if err != nil {
			return nil, err
		}
		out[i] = int32(v.Int64() + int64(min))
	}
	return out, nil
}
