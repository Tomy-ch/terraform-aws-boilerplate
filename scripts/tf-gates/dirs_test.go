package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var roots3 = []string{"usecases", "modules", "env"}

func Test_listDirs(t *testing.T) {
	t.Parallel()

	t.Run(".tf を持つディレクトリを辞書順に返し、tests と .terraform の下を除く", func(t *testing.T) {
		t.Parallel()
		base := tree(t, map[string]string{
			"usecases/b/main.tf": "", "usecases/b/tests/setup/main.tf": "", "usecases/b/README.md": "",
			"modules/a/x.tf": "", "modules/a/y.tf": "", "modules/a/.terraform/m/main.tf": "",
			"env/dev/main.tf": "", "env/dev/identity/main.tf": "", "env/only.md/x.md": "",
		})
		got, err := listDirs(scan{base: base, roots: roots3, log: io.Discard})
		require.NoError(t, err)
		var rels []string
		for _, g := range got {
			rels = append(rels, g.rel)
			assert.Equal(t, filepath.Join(base, g.rel), g.path)
		}
		assert.Equal(t, []string{"env/dev", "env/dev/identity", "modules/a", "usecases/b"}, rels)
	})

	t.Run("検証の fixture（usecases/<x>/tests/integration/<名前>）を含め、ほかの tests の下と fixture の .terraform は除く", func(t *testing.T) {
		t.Parallel()
		base := tree(t, map[string]string{
			"usecases/b/main.tf":                                     "",
			"usecases/b/tests/integration/replica/main.tf":           "",
			"usecases/b/tests/integration/backend-write/backend.tf":  "",
			"usecases/b/tests/integration/replica/.terraform/m/x.tf": "",
			"usecases/b/tests/integration/replica/sub/main.tf":       "",
			"usecases/b/tests/integration/replica/tests/main.tf":     "",
			"usecases/b/tests/integration/main.tf":                   "",
			"usecases/b/tests/setup/main.tf":                         "",
			"usecases/b/tests/other/f/main.tf":                       "",
			"usecases/b/internal/i/tests/integration/f/main.tf":      "",
			"modules/a/tests/integration/f/main.tf":                  "",
			"env/dev/tests/integration/f/main.tf":                    "",
		})
		got, err := listDirs(scan{base: base, roots: roots3, log: io.Discard})
		require.NoError(t, err)
		var rels []string
		for _, g := range got {
			rels = append(rels, g.rel)
		}
		assert.Equal(t, []string{"usecases/b", "usecases/b/tests/integration/backend-write", "usecases/b/tests/integration/replica"}, rels)
	})

	t.Run("走査の root が usecases の下でも、fixture を基点からの相対パスで判定する", func(t *testing.T) {
		t.Parallel()
		base := tree(t, map[string]string{"usecases/b/tests/integration/f/main.tf": "", "usecases/b/tests/setup/main.tf": ""})
		got, err := listDirs(scan{base: base, roots: []string{"usecases/b"}, log: io.Discard})
		require.NoError(t, err)
		require.Len(t, got, 1)
		assert.Equal(t, "usecases/b/tests/integration/f", got[0].rel)
	})

	t.Run("setup module だけなら0件", func(t *testing.T) {
		t.Parallel()
		base := tree(t, map[string]string{"modules/a/tests/setup/main.tf": "", "usecases/.keep": "", "env/.keep": ""})
		got, err := listDirs(scan{base: base, roots: roots3, log: io.Discard})
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	t.Run("既定では、宣言した root が1つでも無ければ errMissingRoot", func(t *testing.T) {
		t.Parallel()
		base := tree(t, map[string]string{"modules/a/x.tf": ""})
		_, err := listDirs(scan{base: base, roots: []string{"modules", "usecases"}, log: io.Discard})
		require.ErrorIs(t, err, errMissingRoot)
		assert.Contains(t, err.Error(), "usecases")
	})

	t.Run("allowMissing のときだけ、無い root を名指して飛ばす", func(t *testing.T) {
		t.Parallel()
		base := tree(t, map[string]string{"modules/a/x.tf": ""})
		var log bytes.Buffer
		got, err := listDirs(scan{base: base, roots: []string{"modules", "usecases"}, allowMissing: true, log: &log})
		require.NoError(t, err)
		require.Len(t, got, 1)
		assert.Equal(t, "modules/a", got[0].rel)
		assert.Equal(t, "走査の root usecases が無いので飛ばします（"+filepath.Join(base, "usecases")+"）\n", log.String())
	})

	t.Run("allowMissing でも、ファイルの root は errMissingRoot", func(t *testing.T) {
		t.Parallel()
		base := tree(t, map[string]string{"modules/a/x.tf": "", "env": ""})
		_, err := listDirs(scan{base: base, roots: []string{"modules", "env"}, allowMissing: true, log: io.Discard})
		require.ErrorIs(t, err, errMissingRoot)
	})

	t.Run("root がファイルなら errMissingRoot", func(t *testing.T) {
		t.Parallel()
		base := tree(t, map[string]string{"modules/a/x.tf": "", "env": ""})
		_, err := listDirs(scan{base: base, roots: []string{"modules", "env"}, log: io.Discard})
		require.ErrorIs(t, err, errMissingRoot)
	})

	t.Run("読めないディレクトリは errWalk", func(t *testing.T) {
		t.Parallel()
		if os.Geteuid() == 0 {
			t.Skip("特権実行では読めないディレクトリも読めるため検証できない")
		}
		base := tree(t, map[string]string{"modules/a/sub/x.tf": ""})
		sub := filepath.Join(base, "modules/a/sub")
		require.NoError(t, os.Chmod(sub, 0o000))
		t.Cleanup(func() { _ = os.Chmod(sub, 0o750) })
		_, err := listDirs(scan{base: base, roots: []string{"modules"}, log: io.Discard})
		require.ErrorIs(t, err, errWalk)
	})
}

func Test_requireDirs(t *testing.T) {
	t.Parallel()

	t.Run("allowMissing で root を全部飛ばした結果の0件も errNoTargets", func(t *testing.T) {
		t.Parallel()
		_, err := requireDirs(scan{base: t.TempDir(), roots: []string{"usecases", "modules", "env"}, allowMissing: true, log: io.Discard})
		require.ErrorIs(t, err, errNoTargets)
	})

	t.Run("検証の fixture だけが見つかれば errNoTargets", func(t *testing.T) {
		t.Parallel()
		base := tree(t, map[string]string{"usecases/u/tests/integration/f/main.tf": ""})
		targets, err := listDirs(scan{base: base, roots: []string{"usecases"}, log: io.Discard})
		require.NoError(t, err)
		require.Len(t, targets, 1)
		_, err = requireDirs(scan{base: base, roots: []string{"usecases"}, log: io.Discard})
		require.ErrorIs(t, err, errNoTargets)
	})

	t.Run("fixture でないディレクトリが1件でもあれば、fixture も含めて返す", func(t *testing.T) {
		t.Parallel()
		base := tree(t, map[string]string{"usecases/u/main.tf": "", "usecases/u/tests/integration/f/main.tf": ""})
		got, err := requireDirs(scan{base: base, roots: []string{"usecases"}, log: io.Discard})
		require.NoError(t, err)
		require.Len(t, got, 2)
		assert.Equal(t, []string{"usecases/u", "usecases/u/tests/integration/f"}, []string{got[0].rel, got[1].rel})
	})

	t.Run("0件は errNoTargets", func(t *testing.T) {
		t.Parallel()
		base := tree(t, map[string]string{"modules/a/README.md": ""})
		_, err := requireDirs(scan{base: base, roots: []string{"modules"}, log: io.Discard})
		require.ErrorIs(t, err, errNoTargets)
		assert.Contains(t, err.Error(), "対象ディレクトリが0件")
	})

	t.Run("在れば返す", func(t *testing.T) {
		t.Parallel()
		base := tree(t, map[string]string{"modules/a/x.tf": ""})
		got, err := requireDirs(scan{base: base, roots: []string{"modules"}, log: io.Discard})
		require.NoError(t, err)
		assert.Len(t, got, 1)
	})
}

func Test_isRoot(t *testing.T) {
	t.Parallel()

	for rel, want := range map[string]bool{
		"env/dev":                true,
		"env/dev/identity":       true,
		"usecases/x/reference":   true,
		"env/dev/other":          false,
		"env":                    false,
		"usecases/x":             false,
		"usecases/x/reference/m": false,
		"modules/a":              false,
		"modules/x/reference":    false,
	} {
		t.Run(rel, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, want, isRoot(rel))
		})
	}
}

func Test_isFixture(t *testing.T) {
	t.Parallel()

	for rel, want := range map[string]bool{
		"usecases/x/tests/integration/f":        true,
		"usecases/x/tests/integration":          false,
		"usecases/x/tests/integration/f/sub":    false,
		"usecases/x/tests/setup/f":              false,
		"usecases/x/internal/tests/integration": false,
		"modules/x/tests/integration/f":         false,
		"env/x/tests/integration/f":             false,
	} {
		t.Run(rel, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, want, isFixture(rel))
		})
	}
}

func Test_isFixtureParent(t *testing.T) {
	t.Parallel()

	for rel, want := range map[string]bool{
		"usecases/x/tests":             true,
		"usecases/x/internal/i/tests":  false,
		"usecases/x/tests/integration": false,
		"modules/x/tests":              false,
		"env/x/tests":                  false,
		"usecases/tests":               false,
	} {
		t.Run(rel, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, want, isFixtureParent(rel))
		})
	}
}

func Test_hasTests(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		files map[string]string
		want  bool
	}{
		"直下に持つ":          {files: map[string]string{"m/a.tftest.hcl": ""}, want: true},
		"tests/ に持つ":     {files: map[string]string{"m/tests/a.tftest.hcl": ""}, want: true},
		"持たない":           {files: map[string]string{"m/main.tf": "", "m/tests/x.tf": ""}, want: false},
		"深い所は数えない":       {files: map[string]string{"m/tests/s/a.tftest.hcl": ""}, want: false},
		"名前のディレクトリは数えない": {files: map[string]string{"m/a.tftest.hcl/x": ""}, want: false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			base := tree(t, c.files)
			got, err := hasTests(filepath.Join(base, "m"))
			require.NoError(t, err)
			assert.Equal(t, c.want, got)
		})
	}
}

func Test_parseCommon(t *testing.T) {
	t.Parallel()

	t.Run("-base と root を読み、root を正規化する。既定は無い root を飛ばさない", func(t *testing.T) {
		t.Parallel()
		s, err := parseCommon("x", []string{"-base", "b", "./modules", "env/"}, &bytes.Buffer{}, nil)
		require.NoError(t, err)
		assert.Equal(t, "b", s.base)
		assert.Equal(t, []string{"modules", "env"}, s.roots)
		assert.False(t, s.allowMissing)
	})

	t.Run("-allow-missing-roots を読む", func(t *testing.T) {
		t.Parallel()
		s, err := parseCommon("x", []string{"-base", "b", "-allow-missing-roots", "modules"}, &bytes.Buffer{}, nil)
		require.NoError(t, err)
		assert.True(t, s.allowMissing)
	})

	for name, args := range map[string][]string{
		"-base が無い": {"modules"},
		"root が無い":  {"-base", "b"},
		"知らないフラグ":   {"-x"},
	} {
		t.Run(name+"は errUsage", func(t *testing.T) {
			t.Parallel()
			_, err := parseCommon("x", args, &bytes.Buffer{}, nil)
			require.ErrorIs(t, err, errUsage)
		})
	}
}

func Test_runDirs(t *testing.T) {
	t.Parallel()

	t.Run("対象を1行ずつ出す", func(t *testing.T) {
		t.Parallel()
		base := tree(t, map[string]string{"modules/a/x.tf": "", "modules/b/x.tf": ""})
		var out bytes.Buffer
		require.NoError(t, runDirs([]string{"-base", base, "modules"}, &out))
		assert.Equal(t, filepath.Join(base, "modules/a")+"\n"+filepath.Join(base, "modules/b")+"\n", out.String())
	})

	t.Run("0件は errNoTargets", func(t *testing.T) {
		t.Parallel()
		base := tree(t, map[string]string{"modules/.keep": ""})
		require.ErrorIs(t, runDirs([]string{"-base", base, "modules"}, &bytes.Buffer{}), errNoTargets)
	})
}

func Test_runNone(t *testing.T) {
	t.Parallel()

	t.Run("0件なら成功する", func(t *testing.T) {
		t.Parallel()
		base := tree(t, map[string]string{"modules/a/tests/setup/main.tf": ""})
		require.NoError(t, runNone([]string{"-base", base, "modules"}, &bytes.Buffer{}))
	})

	t.Run("対象が在れば errTargets", func(t *testing.T) {
		t.Parallel()
		base := tree(t, map[string]string{"modules/a/x.tf": ""})
		require.ErrorIs(t, runNone([]string{"-base", base, "modules"}, &bytes.Buffer{}), errTargets)
	})

	t.Run("root が無ければ errMissingRoot（skip しない）", func(t *testing.T) {
		t.Parallel()
		require.ErrorIs(t, runNone([]string{"-base", t.TempDir(), "modules"}, &bytes.Buffer{}), errMissingRoot)
	})

	t.Run("root がファイルなら errMissingRoot（skip しない）", func(t *testing.T) {
		t.Parallel()
		base := tree(t, map[string]string{"modules": ""})
		require.ErrorIs(t, runNone([]string{"-base", base, "modules"}, &bytes.Buffer{}), errMissingRoot)
	})

	t.Run("引数の誤りは errUsage", func(t *testing.T) {
		t.Parallel()
		require.ErrorIs(t, runNone(nil, &bytes.Buffer{}), errUsage)
	})
}
