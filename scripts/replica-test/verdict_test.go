package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/leftover"
)

func resultPath(step string) string {
	return filepath.Join(work, replica.ResultsDir, step)
}

func allResults(h *harness, code string) {
	for _, s := range testSteps {
		h.fs.Files[resultPath(s)] = []byte(code + "\n")
	}
}

func Test_options_step(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		o    options
		want string
	}{
		"段の入口は入口の名前":                {options{mode: "residue"}, "residue"},
		"destroy は -expect を続ける":    {options{mode: "destroy", expect: expectNotEmpty}, "destroy-not-empty"},
		"project は結果を置かない":          {options{mode: "project"}, ""},
		"verdict は結果を置かない":          {options{mode: "verdict"}, ""},
		"leftovers-report は結果を置かない": {options{mode: "leftovers-report"}, ""},
		"leftovers は掃除の照合の結果":       {options{mode: "leftovers"}, leftover.Step},
		"postcheck は削除の後の照合の結果":     {options{mode: "postcheck"}, leftover.PostcheckStep},
		"読めなかった引数は結果を置かない":          {options{}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, c.want, c.o.step())
		})
	}

	t.Run("modeFlags の段の入口が結果を置く段と、検証の driver が名前を持つ段が過不足なく一致する", func(t *testing.T) {
		t.Parallel()

		var got []string

		for mode := range modeFlags {
			switch {
			case options{mode: mode}.step() == "", mode == "leftovers", mode == "postcheck":
				// leftovers と postcheck は掃除の作業ディレクトリへ書き、掃除の driver の verdict が読む（steps の外）。
				continue
			case mode == "destroy":
				for _, expect := range []string{expectNotEmpty, expectClean} {
					got = append(got, options{mode: mode, expect: expect}.step())
				}
			default:
				got = append(got, options{mode: mode}.step())
			}
		}

		assert.ElementsMatch(t, replica.CommonSteps(), got)
	})
}

func Test_verdict(t *testing.T) {
	t.Parallel()

	t.Run("すべての段が0なら nil で、段ごとの行を出す", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)
		allResults(h, "0")

		var out bytes.Buffer

		require.NoError(t, verdict(h.d, work, testSteps, &out))
		assert.Equal(t, "✅ apply: 0\n✅ present: 0\n✅ drift: 0\n✅ backend-write: 0\n✅ e2e: 0\n✅ deny: 0\n"+
			"✅ destroy-not-empty: 0\n✅ empty-versions: 0\n✅ destroy-clean: 0\n✅ residue: 0\n", out.String())
		assertPublic(t, out.String())
	})

	t.Run("最も悪い値が1なら replica.ErrNG", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)
		allResults(h, "0")
		h.fs.Files[resultPath("deny")] = []byte("1\n")

		var out bytes.Buffer

		require.ErrorIs(t, verdict(h.d, work, testSteps, &out), replica.ErrNG)
		assert.Contains(t, out.String(), "❌ deny: 1\n")
	})

	t.Run("1と2があれば2（errUndecided）", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)
		allResults(h, "1")
		h.fs.Files[resultPath("residue")] = []byte("2\n")

		err := verdict(h.d, work, testSteps, &bytes.Buffer{})
		require.ErrorIs(t, err, errUndecided)
		assert.NotErrorIs(t, err, replica.ErrNG)
	})

	t.Run("結果の無い段は2と読む", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)
		allResults(h, "0")
		delete(h.fs.Files, resultPath("destroy-clean"))

		var out bytes.Buffer

		require.ErrorIs(t, verdict(h.d, work, testSteps, &out), errUndecided)
		assert.Contains(t, out.String(), "❌ destroy-clean: 結果が無い（2 と読む）\n")
	})

	t.Run("段の名前でない結果が置き場に在れば、すべての段が0でも2", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)
		allResults(h, "0")
		h.fs.Files[resultPath("destroy")] = []byte("0\n")

		var out bytes.Buffer

		require.ErrorIs(t, verdict(h.d, work, testSteps, &out), errUndecided)
		assert.Contains(t, out.String(), "❌ 段の名前でない結果が 1 個在る（2 と読む）\n")
		assertPublic(t, out.String())
	})

	t.Run("置き場を読めなければ、すべての段が0でも2", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)
		allResults(h, "0")
		h.fs.FailRead[filepath.Join(work, replica.ResultsDir)] = true

		var out bytes.Buffer

		require.ErrorIs(t, verdict(h.d, work, testSteps, &out), errUndecided)
		assert.Contains(t, out.String(), "❌ 段の結果の置き場を読めない（2 と読む）\n")
	})

	t.Run("段の一覧が空なら、置き場が空の directory でも errUndecided", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)
		h.d.readDir = func(string) ([]os.DirEntry, error) { return nil, nil }

		var out bytes.Buffer

		require.ErrorIs(t, verdict(h.d, work, nil, &out), errUndecided)
		assert.Equal(t, "❌ 段の一覧が空（2 と読む）\n", out.String())
	})

	t.Run("結果が1つも無ければ2", func(t *testing.T) {
		t.Parallel()

		require.ErrorIs(t, verdict(newHarness(t, nil).d, work, testSteps, &bytes.Buffer{}), errUndecided)
	})

	for name, raw := range map[string]string{"範囲の外の値": "3\n", "負の値": "-1\n", "数でない": "ok\n", "空": ""} {
		t.Run(name+"の結果は2と読む", func(t *testing.T) {
			t.Parallel()

			h := newHarness(t, nil)
			allResults(h, "0")
			h.fs.Files[resultPath("e2e")] = []byte(raw)

			var out bytes.Buffer

			require.ErrorIs(t, verdict(h.d, work, testSteps, &out), errUndecided)
			assert.Contains(t, out.String(), "❌ e2e: 2\n")
		})
	}
}

func Test_emit(t *testing.T) {
	t.Parallel()

	t.Run("形に当たらない行は、そのまま出して true", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		assert.True(t, emit(&out, "✅ backend-write: 0"))
		assert.Equal(t, "✅ backend-write: 0\n", out.String())
	})

	t.Run("形に当たる行は、固定の文に置き換えて false", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		assert.False(t, emit(&out, "✅ vpc-deadbeef: 0"))
		assert.Equal(t, replica.Withheld+"\n", out.String())
	})

	t.Run("run の字面は見ない（verdict は -run を持たない）", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		assert.True(t, emit(&out, "✅ "+thisRun+": 0"))
	})
}
