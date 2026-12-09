package tfregion

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestProviders(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		in   string
		want string
		err  error
	}{
		"1件を読む":             {"  region = \"ap-northeast-1\"\n", "ap-northeast-1", nil},
		"同じ値の複数件を読む":        {"  region = \"ap-northeast-1\"\n  region = \"ap-northeast-1\"\n", "ap-northeast-1", nil},
		"0件なら失敗する":          {"provider \"aws\" {}\n", "", ErrNotOne},
		"値が食い違えば失敗する":       {"  region = \"ap-northeast-1\"\n  region = \"us-east-1\"\n", "", ErrNotOne},
		"同じ値でも形が誤っていれば失敗する": {"  region = \"Tokyo\"\n  region = \"Tokyo\"\n", "", ErrMalformed},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got, err := Providers(tc.in)
			if tc.err != nil {
				require.ErrorIs(t, err, tc.err)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}
