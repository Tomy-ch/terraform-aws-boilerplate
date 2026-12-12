package regotest

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	conftestVersion = "Conftest: 0.71.1\nOPA: 1.21.1\n"
	opaVersion      = "Version: 1.21.1\nBuild Commit: x\nRego Version: v1\n"
)

func TestVersionLine(t *testing.T) {
	t.Parallel()

	t.Run("prefix で始まる最初の行の残りを返す", func(t *testing.T) {
		t.Parallel()
		got, ok := VersionLine("Conftest: 0.71.1\nOPA: 1.21.1\n", "OPA:")
		require.True(t, ok)
		assert.Equal(t, "1.21.1", got)
	})

	t.Run("prefix を行の途中に含む行は当たらず、行頭の行を返す", func(t *testing.T) {
		t.Parallel()
		got, ok := VersionLine("Rego Version: v1\nVersion: 1.21.1\n", "Version:")
		require.True(t, ok)
		assert.Equal(t, "1.21.1", got)
	})

	t.Run("値の無い行は当たらない", func(t *testing.T) {
		t.Parallel()
		_, ok := VersionLine("OPA:\n", "OPA:")
		assert.False(t, ok)
	})

	t.Run("行が無ければ当たらない", func(t *testing.T) {
		t.Parallel()
		_, ok := VersionLine("Conftest: 0.71.1\n", "OPA:")
		assert.False(t, ok)
	})
}

func TestParity(t *testing.T) {
	t.Parallel()

	t.Run("版が同じなら、その版を返す", func(t *testing.T) {
		t.Parallel()
		v, err := Parity(conftestVersion, opaVersion)
		require.NoError(t, err)
		assert.Equal(t, "1.21.1", v)
	})

	t.Run("版が違えば ErrFailed", func(t *testing.T) {
		t.Parallel()
		_, err := Parity(conftestVersion, "Version: 1.20.0\n")
		require.ErrorIs(t, err, ErrFailed)
		assert.Contains(t, err.Error(), "opa の版 1.20.0 が、Conftest の内蔵の OPA の版 1.21.1 と違います")
	})

	t.Run("行が読めなければ ErrRead（道具が起動できず何も出さなかったとき）", func(t *testing.T) {
		t.Parallel()
		_, err := Parity("", opaVersion)
		require.ErrorIs(t, err, ErrRead)
		_, err = Parity(conftestVersion, "")
		require.ErrorIs(t, err, ErrRead)
	})
}
