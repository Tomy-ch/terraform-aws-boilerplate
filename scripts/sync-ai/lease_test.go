package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/testenv"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_acquireLease(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 6, 1, 2, 3, 0, time.UTC)

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("置き場が無くても作ってリースを取り、pid と時刻を残し、手放せば消える", func(t *testing.T) {
			t.Parallel()

			root := t.TempDir()
			release, err := acquireLease(root, 42, now)
			require.NoError(t, err)

			body, err := os.ReadFile(filepath.Join(root, leaseFile))
			require.NoError(t, err)
			assert.Equal(t, "sync-ai (pid 42) 2026-12-06T01:02:03Z\n", string(body))

			require.NoError(t, release())
			assert.NoFileExists(t, filepath.Join(root, leaseFile))
		})

		t.Run("手放した後は取り直せる", func(t *testing.T) {
			t.Parallel()

			root := t.TempDir()
			release, err := acquireLease(root, 1, now)
			require.NoError(t, err)
			require.NoError(t, release())

			_, err = acquireLease(root, 2, now)
			require.NoError(t, err)
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		t.Run("保持されていれば errLeaseHeld を返し、保持者と消すパスを添え、中身を変えない", func(t *testing.T) {
			t.Parallel()

			root := t.TempDir()
			_, err := acquireLease(root, 1, now)
			require.NoError(t, err)

			_, err = acquireLease(root, 2, now)
			require.ErrorIs(t, err, errLeaseHeld)
			assert.Contains(t, err.Error(), "pid 1")
			assert.Contains(t, err.Error(), filepath.Join(root, leaseFile))

			body, err := os.ReadFile(filepath.Join(root, leaseFile))
			require.NoError(t, err)
			assert.Contains(t, string(body), "pid 1")
		})

		t.Run("古いリースも取り直さず errLeaseHeld", func(t *testing.T) {
			t.Parallel()

			root := t.TempDir()
			writeFile(t, root, leaseFile, "sync-ai (pid 1) 2000-01-01T00:00:00Z\n")
			old := time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
			require.NoError(t, os.Chtimes(filepath.Join(root, leaseFile), old, old))

			_, err := acquireLease(root, 2, now)
			require.ErrorIs(t, err, errLeaseHeld)
		})

		t.Run("置き場を作れなければ errLeaseHeld ではないエラー", func(t *testing.T) {
			t.Parallel()
			testenv.RequireNonRoot(t, "書き込み権を落としたディレクトリへ root は書けてしまう")

			root := t.TempDir()
			require.NoError(t, os.Chmod(root, 0o500))
			t.Cleanup(func() { _ = os.Chmod(root, 0o700) })

			_, err := acquireLease(root, 1, now)
			require.Error(t, err)
			require.NotErrorIs(t, err, errLeaseHeld)
		})
	})
}
