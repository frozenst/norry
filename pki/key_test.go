package pki

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewSerial(t *testing.T) {
	first := newSerial()
	second := newSerial()

	require.NotNil(t, first)
	require.NotNil(t, second)

	assert.True(t, first.Sign() >= 0, "serial number must be non-negative")
	assert.LessOrEqual(t, first.BitLen(), 128, "serial number must not exceed 128 bits")
	assert.NotZero(t, first.Cmp(second), "serial numbers should be unique")
}
