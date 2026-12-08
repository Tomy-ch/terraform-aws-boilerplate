package replica_test

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
)

func TestWriteResult(t *testing.T) {
	t.Parallel()

	t.Run("終了コードを results/<段> へ書く", func(t *testing.T) {
		t.Parallel()

		h := newHarness()

		require.NoError(t, replica.WriteResult(h.files(), work, "e2e", 1))
		assert.Equal(t, "1\n", string(h.fs.Files[resultPath("e2e")]))
		assert.Equal(t, []string{filepath.Join(work, replica.ResultsDir)}, h.fs.Dirs)
	})

	t.Run("apply も、ほかの段の結果を変えない", func(t *testing.T) {
		t.Parallel()

		h := newHarness()
		allResults(h, "0")

		require.NoError(t, replica.WriteResult(h.files(), work, "apply", 1))

		for _, s := range testSteps[1:] {
			assert.Equal(t, "0\n", string(h.fs.Files[resultPath(s)]), s)
		}
	})

	t.Run("置き場を作れなければ replica.ErrPrecondition", func(t *testing.T) {
		t.Parallel()

		h := newHarness()
		h.fs.FailMkdir = true

		require.ErrorIs(t, replica.WriteResult(h.files(), work, "e2e", 0), replica.ErrPrecondition)
	})

	t.Run("書けなければ replica.ErrPrecondition", func(t *testing.T) {
		t.Parallel()

		h := newHarness()
		h.fs.FailWrite[resultPath("e2e")] = true

		require.ErrorIs(t, replica.WriteResult(h.files(), work, "e2e", 0), replica.ErrPrecondition)
	})
}

func TestResetResults(t *testing.T) {
	t.Parallel()

	t.Run("前の run の結果を、すべての段で2に置き直す", func(t *testing.T) {
		t.Parallel()

		h := newHarness()
		allResults(h, "0")

		require.NoError(t, replica.ResetResults(h.files(), work, testSteps))

		for _, s := range testSteps {
			assert.Equal(t, "2\n", string(h.fs.Files[resultPath(s)]), s)
		}
	})

	t.Run("1つでも置き直せなければ replica.ErrPrecondition", func(t *testing.T) {
		t.Parallel()

		h := newHarness()
		h.fs.FailWrite[resultPath("residue")] = true

		require.ErrorIs(t, replica.ResetResults(h.files(), work, testSteps), replica.ErrPrecondition)
	})
}
