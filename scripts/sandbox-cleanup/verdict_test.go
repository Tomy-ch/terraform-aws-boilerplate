package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_options_step(t *testing.T) {
	t.Parallel()

	for _, c := range []struct {
		name string
		o    options
		want string
	}{
		{"guard は guard", options{mode: "guard"}, "guard"},
		{"nuke は -mode を続ける", options{mode: "nuke", nukeMode: modeDryRun}, "nuke-dry-run"},
		{"nuke の削除の mode", options{mode: "nuke", nukeMode: modeRemove}, "nuke-remove"},
		{"schedule-keys は schedule-keys", options{mode: "schedule-keys"}, "schedule-keys"},
		{"verdict は結果を置かない", options{mode: "verdict"}, ""},
		{"読めなかった引数は結果を置かない", options{}, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, c.want, c.o.step())
		})
	}

	t.Run("結果を置く入口の名前は ownSteps に在り、steps は照合の leftovers を先頭に、削除の後の照合の postcheck を末尾に足したもの", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, ownSteps, []string{
			options{mode: "guard"}.step(), options{mode: "nuke", nukeMode: modeDryRun}.step(),
			options{mode: "nuke", nukeMode: modeRemove}.step(), options{mode: "schedule-keys"}.step(),
		})
		assert.Equal(t, append(append([]string{"leftovers"}, ownSteps...), "postcheck"), steps)
	})
}

func Test_writeResult(t *testing.T) {
	t.Parallel()

	t.Run("results/<目的> へ終了コードを 0600 で書く", func(t *testing.T) {
		t.Parallel()

		d, _, _, work := testDeps(t, nil)
		require.NoError(t, writeResult(d, work, "guard", 1))
		assert.Equal(t, "1", readResult(t, work, "guard"))

		info, err := os.Stat(filepath.Join(work, resultsDir, "guard"))
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	})

	t.Run("置き場を作れなければ errPrecondition", func(t *testing.T) {
		t.Parallel()

		d, _, _, work := testDeps(t, nil)
		d.mkdirAll = func(string, os.FileMode) error { return errors.New("作れない") }
		require.ErrorIs(t, writeResult(d, work, "guard", 0), errPrecondition)
	})

	t.Run("書けなければ errPrecondition", func(t *testing.T) {
		t.Parallel()

		d, _, _, work := testDeps(t, nil)
		d.writeFile = failingWrite("guard")
		require.ErrorIs(t, writeResult(d, work, "guard", 0), errPrecondition)
	})
}

func Test_resetResults(t *testing.T) {
	t.Parallel()

	t.Run("この道具の目的の結果を2で置き直し、照合と削除の後の照合の結果は消さない", func(t *testing.T) {
		t.Parallel()

		d, _, _, work := testDeps(t, nil)

		for _, s := range steps {
			require.NoError(t, writeResult(d, work, s, 0))
		}

		require.NoError(t, resetResults(d, work))

		for _, s := range ownSteps {
			assert.Equal(t, "2", readResult(t, work, s), s)
		}

		assert.Equal(t, "0", readResult(t, work, "leftovers"))
		assert.Equal(t, "0", readResult(t, work, "postcheck"))
	})

	t.Run("書けなければ errPrecondition", func(t *testing.T) {
		t.Parallel()

		d, _, _, work := testDeps(t, nil)
		d.writeFile = failingWrite("nuke-dry-run")
		require.ErrorIs(t, resetResults(d, work), errPrecondition)
	})
}

func allZero() map[string]string {
	return map[string]string{"leftovers": "0", "guard": "0", "nuke-dry-run": "0", "nuke-remove": "0", "schedule-keys": "0", "postcheck": "0"}
}

func Test_readStepResult(t *testing.T) {
	t.Parallel()

	read := func(t *testing.T, body *string) (int, bool) {
		t.Helper()

		d, _, _, work := testDeps(t, nil)
		if body != nil {
			require.NoError(t, os.MkdirAll(filepath.Join(work, resultsDir), 0o700))
			require.NoError(t, os.WriteFile(filepath.Join(work, resultsDir, "guard"), []byte(*body), 0o600))
		}

		return readStepResult(d.readFile, work, "guard")
	}

	for body, want := range map[string]int{"0\n": 0, "1": 1, "2\n": 2} {
		t.Run("結果 "+body+" を読む", func(t *testing.T) {
			t.Parallel()

			code, found := read(t, &body)
			assert.True(t, found)
			assert.Equal(t, want, code)
		})
	}

	for _, body := range []string{"3\n", "-1\n", "x\n", ""} {
		t.Run("0・1・2 でない結果 "+body+" は在るが2と読む", func(t *testing.T) {
			t.Parallel()

			code, found := read(t, &body)
			assert.True(t, found)
			assert.Equal(t, 2, code)
		})
	}

	t.Run("結果が無ければ found が false で2", func(t *testing.T) {
		t.Parallel()

		code, found := read(t, nil)
		assert.False(t, found)
		assert.Equal(t, 2, code)
	})
}

func Test_requireResult(t *testing.T) {
	t.Parallel()

	setup := func(t *testing.T, body string) (deps, string) {
		t.Helper()

		d, _, _, work := testDeps(t, nil)
		require.NoError(t, os.MkdirAll(filepath.Join(work, resultsDir), 0o700))
		require.NoError(t, os.WriteFile(filepath.Join(work, resultsDir, "nuke-remove"), []byte(body), 0o600))

		return d, work
	}

	t.Run("結果が want のどれかなら通す", func(t *testing.T) {
		t.Parallel()

		for _, body := range []string{"0\n", "1\n"} {
			d, work := setup(t, body)
			require.NoError(t, requireResult(d.readFile, work, "nuke-remove", 0, 1), body)
		}
	})

	t.Run("want に無い結果は errPrecondition", func(t *testing.T) {
		t.Parallel()

		for _, body := range []string{"2\n", "x\n"} {
			d, work := setup(t, body)
			require.ErrorIs(t, requireResult(d.readFile, work, "nuke-remove", 0, 1), errPrecondition, body)
		}
	})

	t.Run("結果が無ければ errPrecondition", func(t *testing.T) {
		t.Parallel()

		d, _, _, work := testDeps(t, nil)
		require.ErrorIs(t, requireResult(d.readFile, work, "nuke-remove", 0, 1, 2), errPrecondition)
	})
}

func Test_verdict(t *testing.T) {
	t.Parallel()

	setup := func(t *testing.T, codes map[string]string) (deps, string) {
		t.Helper()

		d, _, _, work := testDeps(t, nil)
		require.NoError(t, os.MkdirAll(filepath.Join(work, resultsDir), 0o700))

		for s, c := range codes {
			require.NoError(t, os.WriteFile(filepath.Join(work, resultsDir, s), []byte(c+"\n"), 0o600))
		}

		return d, work
	}

	t.Run("すべて0なら nil", func(t *testing.T) {
		t.Parallel()

		d, work := setup(t, allZero())

		var out bytes.Buffer
		require.NoError(t, verdict(d, work, &out))
		assert.Equal(t, "✅ leftovers: 0\n✅ guard: 0\n✅ nuke-dry-run: 0\n✅ nuke-remove: 0\n✅ schedule-keys: 0\n✅ postcheck: 0\n", out.String())
	})

	for _, step := range steps {
		t.Run(step+" だけが1なら errNG", func(t *testing.T) {
			t.Parallel()

			codes := allZero()
			codes[step] = "1"
			d, work := setup(t, codes)

			var out bytes.Buffer
			require.ErrorIs(t, verdict(d, work, &out), errNG)
		})

		t.Run(step+" の結果だけが無ければ2と読む", func(t *testing.T) {
			t.Parallel()

			codes := allZero()
			delete(codes, step)
			d, work := setup(t, codes)

			var out bytes.Buffer
			require.ErrorIs(t, verdict(d, work, &out), errUndecided)
			assert.Contains(t, out.String(), "❌ "+step+": 結果が無い")
		})
	}

	t.Run("1と2なら errUndecided", func(t *testing.T) {
		t.Parallel()

		d, work := setup(t, map[string]string{"guard": "1", "nuke-dry-run": "2"})

		var out bytes.Buffer
		require.ErrorIs(t, verdict(d, work, &out), errUndecided)
	})

	t.Run("結果の無い目的は2と読む", func(t *testing.T) {
		t.Parallel()

		d, work := setup(t, map[string]string{"guard": "0"})

		var out bytes.Buffer
		require.ErrorIs(t, verdict(d, work, &out), errUndecided)
		assert.Contains(t, out.String(), "❌ nuke-dry-run: 結果が無い")
	})

	t.Run("0・1・2 でない結果は2と読む", func(t *testing.T) {
		t.Parallel()

		for _, c := range []string{"3", "-1", "x", ""} {
			d, work := setup(t, map[string]string{"guard": "0", "nuke-dry-run": c})

			var out bytes.Buffer
			require.ErrorIs(t, verdict(d, work, &out), errUndecided, c)
		}
	})

	t.Run("目的の名前でない結果が在れば2と読む", func(t *testing.T) {
		t.Parallel()

		d, work := setup(t, map[string]string{"guard": "0", "nuke-dry-run": "0", "nuke-delete": "0"})

		var out bytes.Buffer
		require.ErrorIs(t, verdict(d, work, &out), errUndecided)
		assert.Contains(t, out.String(), "目的の名前でない結果が 1 個在る")
	})

	t.Run("置き場が無ければ2と読む", func(t *testing.T) {
		t.Parallel()

		d, _, _, work := testDeps(t, nil)

		var out bytes.Buffer
		require.ErrorIs(t, verdict(d, work, &out), errUndecided)
		assert.Contains(t, out.String(), "置き場を読めない")
	})
}
