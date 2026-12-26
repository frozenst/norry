package pki

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCheckPerm(t *testing.T) {
	tests := []struct {
		name string
		got  os.FileMode
		want os.FileMode
		err  bool
	}{
		{
			name: "same permissions",
			got:  0600,
			want: 0600,
			err:  false,
		},
		{
			name: "stricter permissions",
			got:  0400,
			want: 0600,
			err:  false,
		},
		{
			name: "more open permissions",
			got:  0644,
			want: 0600,
			err:  true,
		},
		{
			name: "group permissions exceed allowed",
			got:  0640,
			want: 0600,
			err:  true,
		},
		{
			name: "zero permissions",
			got:  0000,
			want: 0600,
			err:  false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := checkPerm("test.key", tt.got, tt.want)

			if tt.err {
				require.Error(t, err)
				assert.ErrorContains(t, err, "permissions too open")
			} else {
				require.NoError(t, err)
			}
		})
	}
}
