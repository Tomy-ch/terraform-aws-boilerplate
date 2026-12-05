package main

import (
	"bytes"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func resultPath(step string) string {
	return filepath.Join(work, resultsDir, step)
}

// allResults は、steps のすべての段に code の結果を置く。
func allResults(h *harness, code string) {
	for _, s := range steps {
		h.fs.files[resultPath(s)] = []byte(code + "\n")
	}
}

func Test_options_step(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		o    options
		want string
	}{
		"段の入口は入口の名前":             {options{mode: "residue"}, "residue"},
		"destroy は -expect を続ける": {options{mode: "destroy", expect: expectNotEmpty}, "destroy-not-empty"},
		"project は結果を置かない":       {options{mode: "project"}, ""},
		"verdict は結果を置かない":       {options{mode: "verdict"}, ""},
		"読めなかった引数は結果を置かない":       {options{}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, c.want, c.o.step())
		})
	}

	t.Run("make が起動するどの段も steps に在る", func(t *testing.T) {
		t.Parallel()

		for _, mode := range []string{"apply", "present", "drift", "backend-write", "e2e", "deny", "empty-versions", "residue"} {
			assert.Contains(t, steps, options{mode: mode}.step())
		}

		for _, expect := range []string{expectNotEmpty, expectClean} {
			assert.Contains(t, steps, options{mode: "destroy", expect: expect}.step())
		}
	})
}

func Test_writeResult(t *testing.T) {
	t.Parallel()

	t.Run("終了コードを results/<段> へ書く", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)

		require.NoError(t, writeResult(h.d, work, "e2e", 1))
		assert.Equal(t, "1\n", string(h.fs.files[resultPath("e2e")]))
		assert.Equal(t, []string{filepath.Join(work, resultsDir)}, h.fs.dirs)
	})

	t.Run("apply は、前の run の結果をほかの段から消し、判定できないで置き直す", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)
		for _, s := range steps {
			h.fs.files[resultPath(s)] = []byte("0\n")
		}

		require.NoError(t, writeResult(h.d, work, "apply", 0))
		assert.Equal(t, "0\n", string(h.fs.files[resultPath("apply")]))

		for _, s := range steps[1:] {
			assert.Equal(t, "2\n", string(h.fs.files[resultPath(s)]), s)
		}
	})

	t.Run("apply でない段は、ほかの段の結果を変えない", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)
		h.fs.files[resultPath("present")] = []byte("0\n")

		require.NoError(t, writeResult(h.d, work, "e2e", 1))
		assert.Equal(t, "0\n", string(h.fs.files[resultPath("present")]))
	})

	t.Run("apply がほかの段を置き直せなければ errPrecondition", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)
		h.fs.failWrite[resultPath("residue")] = true

		require.ErrorIs(t, writeResult(h.d, work, "apply", 0), errPrecondition)
	})

	t.Run("置き場を作れなければ errPrecondition", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)
		h.fs.failMkdir = true

		require.ErrorIs(t, writeResult(h.d, work, "e2e", 0), errPrecondition)
	})

	t.Run("書けなければ errPrecondition", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)
		h.fs.failWrite[resultPath("e2e")] = true

		require.ErrorIs(t, writeResult(h.d, work, "e2e", 0), errPrecondition)
	})
}

func Test_verdict(t *testing.T) {
	t.Parallel()

	t.Run("すべての段が0なら nil で、段ごとの行を出す", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)
		allResults(h, "0")

		var out bytes.Buffer

		require.NoError(t, verdict(h.d, work, &out))
		assert.Equal(t, "✅ apply: 0\n✅ present: 0\n✅ drift: 0\n✅ backend-write: 0\n✅ e2e: 0\n✅ deny: 0\n"+
			"✅ destroy-not-empty: 0\n✅ empty-versions: 0\n✅ destroy-clean: 0\n✅ residue: 0\n", out.String())
		assertPublic(t, out.String())
	})

	t.Run("最も悪い値が1なら errNG", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)
		allResults(h, "0")
		h.fs.files[resultPath("deny")] = []byte("1\n")

		var out bytes.Buffer

		require.ErrorIs(t, verdict(h.d, work, &out), errNG)
		assert.Contains(t, out.String(), "❌ deny: 1\n")
	})

	t.Run("1と2があれば2（errUndecided）", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)
		allResults(h, "1")
		h.fs.files[resultPath("residue")] = []byte("2\n")

		err := verdict(h.d, work, &bytes.Buffer{})
		require.ErrorIs(t, err, errUndecided)
		assert.NotErrorIs(t, err, errNG)
	})

	t.Run("結果の無い段は2と読む", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)
		allResults(h, "0")
		delete(h.fs.files, resultPath("destroy-clean"))

		var out bytes.Buffer

		require.ErrorIs(t, verdict(h.d, work, &out), errUndecided)
		assert.Contains(t, out.String(), "❌ destroy-clean: 結果が無い（2 と読む）\n")
	})

	t.Run("結果が1つも無ければ2", func(t *testing.T) {
		t.Parallel()

		require.ErrorIs(t, verdict(newHarness(t, nil).d, work, &bytes.Buffer{}), errUndecided)
	})

	for name, raw := range map[string]string{"範囲の外の値": "3\n", "負の値": "-1\n", "数でない": "ok\n", "空": ""} {
		t.Run(name+"の結果は2と読む", func(t *testing.T) {
			t.Parallel()

			h := newHarness(t, nil)
			allResults(h, "0")
			h.fs.files[resultPath("e2e")] = []byte(raw)

			var out bytes.Buffer

			require.ErrorIs(t, verdict(h.d, work, &out), errUndecided)
			assert.Contains(t, out.String(), "❌ e2e: 2\n")
		})
	}
}
