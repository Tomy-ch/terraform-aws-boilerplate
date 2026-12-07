package awstime

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParse(t *testing.T) {
	t.Parallel()

	t.Run("欠けた欄と null は零値", func(t *testing.T) {
		t.Parallel()

		got, err := Parse(nil)
		require.NoError(t, err)
		assert.True(t, got.IsZero())

		got, err = Parse(json.RawMessage("null"))
		require.NoError(t, err)
		assert.True(t, got.IsZero())
	})

	t.Run("秒の数は 9999-12-31T23:59:59Z まで読む", func(t *testing.T) {
		t.Parallel()

		got, err := Parse(json.RawMessage(`253402300799`))
		require.NoError(t, err)
		assert.Equal(t, time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC), got)
	})

	t.Run("ISO 8601 の文字列と秒の数を同じ時刻に読む", func(t *testing.T) {
		t.Parallel()

		want := time.Date(2027, 1, 4, 0, 0, 0, 500000000, time.UTC)

		s, err := Parse(json.RawMessage(`"2027-01-04T00:00:00.5Z"`))
		require.NoError(t, err)
		assert.True(t, want.Equal(s))

		n, err := Parse(json.RawMessage(`1799020800.5`))
		require.NoError(t, err)
		assert.True(t, want.Equal(n), n)
	})

	for _, raw := range []string{`"tomorrow"`, `0`, `-1`, `true`, `1e999`, `253402300800`, `1e30`, `""`, `"1735689600"`, `"2027-01-04T00:00:00"`, `{}`, `[]`} {
		t.Run(raw+" は読まず ErrFormat", func(t *testing.T) {
			t.Parallel()

			_, err := Parse(json.RawMessage(raw))
			require.ErrorIs(t, err, ErrFormat)
		})
	}
}
