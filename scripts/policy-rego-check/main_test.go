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

	t.Run("コードと workflow が決めた形なら成功し、読んだファイルの数を出す", func(t *testing.T) {
		t.Parallel()
		var w bytes.Buffer
		require.NoError(t, run(nil, &w, fixture(t, nil)))
		assert.Equal(t, "✅ 届く Go のファイル 4 件が opa と Conftest のほかを起動せず、CI の Rego のテストの job が決めた形だけです\n", w.String())
	})

	t.Run("違反を名指して ErrFailed", func(t *testing.T) {
		t.Parallel()
		var w bytes.Buffer
		err := run(nil, &w, fixture(t, map[string]string{"scripts/lib/helper/helper.go": "package helper\n\nimport \"os/exec\"\n\nvar X = exec.Command(\"terraform\", \"init\")\n"}))
		require.ErrorIs(t, err, regotest.ErrFailed)
		assert.Contains(t, w.String(), "scripts/lib/helper/helper.go:3: os/exec は scripts/policy-rego/tool.go のほかで使えません")
	})

	t.Run("workflow を読めなければ ErrRead", func(t *testing.T) {
		t.Parallel()
		require.ErrorIs(t, run(nil, &bytes.Buffer{}, fixture(t, map[string]string{".github/workflows/terraform-gates.yaml": "name: x\n"})), regotest.ErrRead)
	})

	t.Run("引数を渡せば ErrUsage", func(t *testing.T) {
		t.Parallel()
		require.ErrorIs(t, run([]string{"x"}, &bytes.Buffer{}, t.TempDir()), regotest.ErrUsage)
	})
}

func Test_exitCode(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		err  error
		want int
	}{
		"成功は 0":     {nil, 0},
		"違反は 1":     {xerrors.Wrap(regotest.ErrFailed, "x"), 1},
		"読めない入力は 2": {xerrors.Wrap(regotest.ErrRead, "x"), 2},
		"使い方の誤りは 2": {xerrors.Wrap(regotest.ErrUsage, "x"), 2},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, exitCode(c.err))
		})
	}
}
