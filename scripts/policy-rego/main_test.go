package main

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"terraform-aws-boilerplate/scripts/lib/regotest"
	"terraform-aws-boilerplate/scripts/lib/xerrors"
)

func Test_run(t *testing.T) {
	t.Parallel()

	t.Run("サブコマンドが無いか知らなければ ErrUsage", func(t *testing.T) {
		t.Parallel()
		require.ErrorIs(t, run(nil, &bytes.Buffer{}, t.TempDir()), regotest.ErrUsage)
		require.ErrorIs(t, run([]string{"apply"}, &bytes.Buffer{}, t.TempDir()), regotest.ErrUsage)
	})

	t.Run("各サブコマンドへ渡す", func(t *testing.T) {
		t.Parallel()
		for _, sub := range []string{"shard", "verify"} {
			var out bytes.Buffer
			require.ErrorIs(t, run([]string{sub, "-no-such-flag"}, &out, t.TempDir()), regotest.ErrUsage)
			assert.Contains(t, out.String(), "-no-such-flag", "%s の flag の解釈に届いている", sub)
		}
		err := run([]string{"check", "x"}, &bytes.Buffer{}, t.TempDir())
		require.ErrorIs(t, err, regotest.ErrUsage)
		assert.Contains(t, err.Error(), "check は引数を取りません")
	})
}

func Test_exitCode(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		err  error
		want int
	}{
		"成功は 0":        {nil, 0},
		"落ちた検査は 1":     {xerrors.Wrap(regotest.ErrFailed, "x"), 1},
		"0件は 2":        {xerrors.Wrap(regotest.ErrNoInput, "x"), 2},
		"読めない入力は 2":    {xerrors.Wrap(regotest.ErrRead, "x"), 2},
		"使い方の誤りは 2":    {xerrors.Wrap(regotest.ErrUsage, "x"), 2},
		"道具を起動できないは 2": {xerrors.Wrap(errTool, "x"), 2},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, exitCode(c.err))
		})
	}
}
