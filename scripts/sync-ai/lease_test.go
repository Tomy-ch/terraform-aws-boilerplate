package main

import (
	"os"
	"path/filepath"
	"syscall"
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

		t.Run("tmp 自身が symlink なら、その先に置き場を作ってリースを取る", func(t *testing.T) {
			t.Parallel()

			root := t.TempDir()
			elsewhere := t.TempDir()
			require.NoError(t, os.Symlink(elsewhere, filepath.Join(root, "tmp")))

			release, err := acquireLease(root, 1, now)
			require.NoError(t, err)
			assert.FileExists(t, filepath.Join(elsewhere, "skills/sync-ai/.handoff.lock"))
			require.NoError(t, release())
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

		for _, rel := range placeDirs {
			t.Run("置き場の段の "+rel+" が symlink なら、その先に何も作らず errLeaseHeld ではないエラー", func(t *testing.T) {
				t.Parallel()

				root := t.TempDir()
				outside := t.TempDir()
				require.NoError(t, os.MkdirAll(filepath.Dir(filepath.Join(root, filepath.FromSlash(rel))), 0o750))
				require.NoError(t, os.Symlink(outside, filepath.Join(root, filepath.FromSlash(rel))))

				_, err := acquireLease(root, 1, now)
				require.Error(t, err)
				require.NotErrorIs(t, err, errLeaseHeld)

				entries, err := os.ReadDir(outside)
				require.NoError(t, err)
				assert.Empty(t, entries)
			})
		}

		t.Run("リースが symlink なら、指す先を読まずに errLeaseHeld で、symlink を残す", func(t *testing.T) {
			t.Parallel()

			root := t.TempDir()
			secret := filepath.Join(t.TempDir(), "secret")
			require.NoError(t, os.WriteFile(secret, []byte("秘密の中身\n"), 0o600))
			require.NoError(t, os.MkdirAll(filepath.Join(root, contractDir), 0o750))
			require.NoError(t, os.Symlink(secret, filepath.Join(root, leaseFile)))

			_, err := acquireLease(root, 1, now)
			require.ErrorIs(t, err, errLeaseHeld)
			assert.NotContains(t, err.Error(), "秘密の中身")
			assert.Contains(t, err.Error(), "通常のファイルではない")

			info, err := os.Lstat(filepath.Join(root, leaseFile))
			require.NoError(t, err)
			assert.NotZero(t, info.Mode()&os.ModeSymlink)
		})

		t.Run("リースが FIFO なら、読みに行って止まらずに errLeaseHeld", func(t *testing.T) {
			t.Parallel()

			root := t.TempDir()
			require.NoError(t, os.MkdirAll(filepath.Join(root, contractDir), 0o750))
			require.NoError(t, syscall.Mkfifo(filepath.Join(root, leaseFile), 0o600))

			_, err := acquireLease(root, 1, now)
			require.ErrorIs(t, err, errLeaseHeld)
			assert.Contains(t, err.Error(), "通常のファイルではない")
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

func Test_leaseHolder(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("通常のファイルなら、前後の空白を落とした中身", func(t *testing.T) {
			t.Parallel()

			root := t.TempDir()
			writeFile(t, root, "lock", "sync-ai (pid 1)\n")

			assert.Equal(t, "sync-ai (pid 1)", leaseHolder(filepath.Join(root, "lock")))
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		t.Run("symlink なら指す先を読まずに種別", func(t *testing.T) {
			t.Parallel()

			root := t.TempDir()
			writeFile(t, root, "secret", "秘密の中身")
			require.NoError(t, os.Symlink(filepath.Join(root, "secret"), filepath.Join(root, "lock")))

			got := leaseHolder(filepath.Join(root, "lock"))
			assert.NotContains(t, got, "秘密の中身")
			assert.Contains(t, got, "通常のファイルではない")
		})

		t.Run("無ければ確かめられないと書く", func(t *testing.T) {
			t.Parallel()

			assert.Contains(t, leaseHolder(filepath.Join(t.TempDir(), "lock")), "確かめられません")
		})

		t.Run("読めなければ読めないと書く", func(t *testing.T) {
			t.Parallel()
			testenv.RequireNonRoot(t, "読めないファイルを root は読めてしまう")

			root := t.TempDir()
			writeFile(t, root, "lock", "x")
			require.NoError(t, os.Chmod(filepath.Join(root, "lock"), 0o000))

			assert.Contains(t, leaseHolder(filepath.Join(root, "lock")), "読めません")
		})
	})
}
