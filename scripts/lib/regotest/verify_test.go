package regotest

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCountTests(t *testing.T) {
	t.Parallel()

	t.Run("テストの rego の行頭の test_ だけを数える", func(t *testing.T) {
		t.Parallel()
		got := CountTests([]File{
			{Rel: "p.rego", Src: "test_not_counted if true\n"},
			{Rel: "p_test.rego", Src: "test_a if true\n  test_indented if true\ntest_b if true\nx := `\ntest_in_string\n`\n", Test: true},
		})
		assert.Equal(t, 3, got, "字下げした行は数えず、文字列の中の行頭は数える（conftest が走らせる数とずれ、verify-result が落とす）")
	})
}

func opaPass(name string, ns int64) string {
	return fmt.Sprintf(`{"location":{"file":"p_test.rego","row":1,"col":1},"package":"data.p_test","name":%q,"duration":%d}`, name, ns)
}

func TestJudgeVerify(t *testing.T) {
	t.Parallel()

	t.Run("落ちたテストが無く、通った数が宣言と同じなら成功", func(t *testing.T) {
		t.Parallel()
		passed, failed, err := JudgeVerify([]byte("["+opaPass("test_a", 1)+","+opaPass("test_b", 2)+"]"), 2)
		require.NoError(t, err)
		assert.Equal(t, 2, passed)
		assert.Empty(t, failed)
	})

	t.Run("fail のケースを名指して ErrFailed", func(t *testing.T) {
		t.Parallel()
		_, failed, err := JudgeVerify([]byte(`[`+opaPass("test_a", 1)+`,{"package":"data.p_test","name":"test_x","fail":true,"duration":1}]`), 2)
		require.ErrorIs(t, err, ErrFailed)
		assert.Contains(t, err.Error(), "Rego のテストが落ちました（1 件）")
		assert.Equal(t, []string{"p_test.test_x"}, failed)
	})

	t.Run("時間切れ（error）のケースを、理由とともに名指して ErrFailed", func(t *testing.T) {
		t.Parallel()
		report := `[` + opaPass("test_a", 1) + `,{"package":"data.p_test","name":"test_slow","error":{"code":"eval_cancel_error","message":"context deadline exceeded"},"duration":5000000000}]`
		passed, failed, err := JudgeVerify([]byte(report), 2)
		require.ErrorIs(t, err, ErrFailed)
		assert.Equal(t, 1, passed, "error のケースは通った数に入れない")
		assert.Equal(t, []string{"p_test.test_slow: eval_cancel_error: context deadline exceeded"}, failed)
	})

	t.Run("code を持たない error も落ちたケースとして名指す", func(t *testing.T) {
		t.Parallel()
		_, failed, err := JudgeVerify([]byte(`[{"package":"data.p_test","name":"test_e","error":"boom","duration":1}]`), 1)
		require.ErrorIs(t, err, ErrFailed)
		assert.Equal(t, []string{`p_test.test_e: "boom"`}, failed)
	})

	t.Run("skip のケースは通った数に入れず、宣言とずれて ErrFailed", func(t *testing.T) {
		t.Parallel()
		passed, _, err := JudgeVerify([]byte(`[`+opaPass("test_a", 1)+`,{"package":"data.p_test","name":"todo_test_b","skip":true,"duration":0}]`), 2)
		require.ErrorIs(t, err, ErrFailed)
		assert.Equal(t, 1, passed)
		assert.Contains(t, err.Error(), "通った Rego のテストが 1 件で、宣言された 2 件と一致しません")
	})

	t.Run("通った数が宣言と違えば ErrFailed", func(t *testing.T) {
		t.Parallel()
		_, _, err := JudgeVerify([]byte("["+opaPass("test_a", 1)+"]"), 3)
		require.ErrorIs(t, err, ErrFailed)
		assert.Contains(t, err.Error(), "通った Rego のテストが 1 件で、宣言された 3 件と一致しません")
	})

	t.Run("null の要素を通った数に入れず ErrRead（件数が宣言と合っていても）", func(t *testing.T) {
		t.Parallel()
		_, _, err := JudgeVerify([]byte("[null,null]"), 2)
		require.ErrorIs(t, err, ErrRead)
	})

	t.Run("0件の配列は、宣言とずれて ErrFailed", func(t *testing.T) {
		t.Parallel()
		_, _, err := JudgeVerify([]byte("[]"), 1)
		require.ErrorIs(t, err, ErrFailed)
	})

	for name, report := range map[string]string{
		"空の結果（opa がコンパイルの誤りで stdout に何も書かなかった）": "",
		"JSON でない結果": "1 error occurred: p.rego:1: rego_parse_error",
		"null":       "null",
		"配列でない JSON": `{"package":"data.p_test","name":"test_a"}`,
		"壊れた配列":      `[{"package":`,
	} {
		t.Run(name+"は ErrRead", func(t *testing.T) {
			t.Parallel()
			_, _, err := JudgeVerify([]byte(report), 1)
			require.ErrorIs(t, err, ErrRead)
		})
	}
}

func TestSlowest(t *testing.T) {
	t.Parallel()

	parse := func(t *testing.T, report string) []Entry {
		t.Helper()
		entries, err := ParseVerify([]byte(report))
		require.NoError(t, err)
		return entries
	}

	t.Run("時間の長い順に n 件を返し、渡した並びは変えない", func(t *testing.T) {
		t.Parallel()
		entries := parse(t, "["+opaPass("test_a", 1_000_000)+","+opaPass("test_b", 3_000_000)+","+opaPass("test_c", 2_000_000)+"]")
		assert.Equal(t, []string{"p_test.test_b 3ms", "p_test.test_c 2ms"}, Slowest(entries, 2))
		assert.Equal(t, "test_a", entries[0].Name, "集めた報告の並びは、続く判定と表示が使う")
	})

	t.Run("n より少なければあるだけ返す", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, []string{"p_test.test_a 1ms"}, Slowest(parse(t, "["+opaPass("test_a", 1_000_000)+"]"), 3))
	})

	t.Run("要素が無ければ何も返さない", func(t *testing.T) {
		t.Parallel()
		assert.Empty(t, Slowest(nil, 3))
	})
}

func TestOver(t *testing.T) {
	t.Parallel()

	entries, err := ParseVerify([]byte("[" + opaPass("test_eq", 30_000_000_000) + "," + opaPass("test_a", 30_000_000_001) + "," +
		opaPass("test_short", 1_000_000) + "," + opaPass("test_b", 45_000_000_000) + "]"))
	require.NoError(t, err)

	t.Run("limit を厳密に超えたケースだけを、長い順にすべて返す（ちょうどは含めない）", func(t *testing.T) {
		t.Parallel()
		got := Over(entries, 30*time.Second)
		names := make([]string, 0, len(got))
		for _, e := range got {
			names = append(names, e.Name)
		}
		assert.Equal(t, []string{"test_b", "test_a"}, names)
		assert.Equal(t, "test_eq", entries[0].Name, "渡した並びは変えない")
	})

	t.Run("超えたケースが無ければ空", func(t *testing.T) {
		t.Parallel()
		assert.Empty(t, Over(entries, time.Minute))
		assert.Empty(t, Over(nil, time.Second))
	})
}

func TestUnmeasured(t *testing.T) {
	t.Parallel()

	t.Run("通ったケースのうち所要が無い・null・負のものを返し、落ちたケースと skip は見ない", func(t *testing.T) {
		t.Parallel()
		entries, err := ParseVerify([]byte(`[` + opaPass("test_ok", 1) + `,{"package":"data.p_test","name":"test_missing"},` +
			`{"package":"data.p_test","name":"test_null","duration":null},` + opaPass("test_neg", -1) + `,` +
			`{"package":"data.p_test","name":"test_fail","fail":true},{"package":"data.p_test","name":"todo_test_x","skip":true}]`))
		require.NoError(t, err)
		assert.Equal(t, []string{"p_test.test_missing", "p_test.test_null", "p_test.test_neg"}, Unmeasured(entries))
	})

	t.Run("すべて所要があれば空", func(t *testing.T) {
		t.Parallel()
		entries, err := ParseVerify([]byte("[" + opaPass("test_ok", 1) + "]"))
		require.NoError(t, err)
		assert.Empty(t, Unmeasured(entries))
	})
}

func TestEntry_CaseName(t *testing.T) {
	t.Parallel()

	t.Run("data. を除いた package と名前をつなぐ", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, "plan.p_test.test_a", Entry{Package: "data.plan.p_test", Name: "test_a"}.CaseName())
	})
}

func TestEntry_Elapsed(t *testing.T) {
	t.Parallel()

	t.Run("ミリ秒に丸める", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, 30001*time.Millisecond, Entry{Duration: 30_000_600_000}.Elapsed())
	})
}

func Test_byDuration(t *testing.T) {
	t.Parallel()

	t.Run("長い順に並べ、同じ所要は元の順を保ち、渡した並びは変えない", func(t *testing.T) {
		t.Parallel()
		in := []Entry{{Name: "a", Duration: 1}, {Name: "b", Duration: 3}, {Name: "c", Duration: 1}}
		got := byDuration(in)
		assert.Equal(t, []string{"b", "a", "c"}, []string{got[0].Name, got[1].Name, got[2].Name})
		assert.Equal(t, "a", in[0].Name)
	})
}

func TestEntry_failure(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		entry Entry
		want  string
		ok    bool
	}{
		"通ったケースは落ちていない":                   {entry: Entry{Package: "data.p", Name: "test_a"}, ok: false},
		"error が null なら落ちていない":           {entry: Entry{Package: "data.p", Name: "test_a", Error: []byte("null")}, ok: false},
		"fail は名前だけで落ちる":                  {entry: Entry{Package: "data.p", Name: "test_a", Fail: true}, want: "p.test_a", ok: true},
		"error は code と message を添えて落ちる":  {entry: Entry{Package: "data.p", Name: "test_a", Error: []byte(`{"code":"eval_cancel_error","message":"timed out"}`)}, want: "p.test_a: eval_cancel_error: timed out", ok: true},
		"error と fail の両方なら error の理由を出す": {entry: Entry{Package: "data.p", Name: "test_a", Fail: true, Error: []byte(`{"code":"c","message":"m"}`)}, want: "p.test_a: c: m", ok: true},
		"skip は落ちていない":                    {entry: Entry{Package: "data.p", Name: "todo_test_a", Skip: true}, ok: false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, ok := c.entry.failure()
			assert.Equal(t, c.ok, ok)
			assert.Equal(t, c.want, got)
		})
	}
}

func TestParseVerify(t *testing.T) {
	t.Parallel()

	t.Run("配列の要素を読む", func(t *testing.T) {
		t.Parallel()
		got, err := ParseVerify([]byte("\n  [" + opaPass("test_a", 7) + "]\n"))
		require.NoError(t, err)
		require.Len(t, got, 1)
		assert.Equal(t, Entry{Package: "data.p_test", Name: "test_a", Duration: 7}, got[0])
	})

	for name, report := range map[string]string{"null": "null", "オブジェクト": "{}", "文字列": `"x"`, "空": ""} {
		t.Run("配列でなければ、JSON として正しくても ErrRead: "+name, func(t *testing.T) {
			t.Parallel()
			_, err := ParseVerify([]byte(report))
			require.ErrorIs(t, err, ErrRead)
		})
	}

	t.Run("壊れた配列は ErrRead", func(t *testing.T) {
		t.Parallel()
		_, err := ParseVerify([]byte("[{"))
		require.ErrorIs(t, err, ErrRead)
	})

	for name, report := range map[string]string{
		"null の要素":      "[" + opaPass("test_a", 1) + ",null]",
		"空のオブジェクトの要素":   "[{}]",
		"name の無い要素":    `[{"package":"data.p_test","duration":1}]`,
		"package の無い要素": `[{"name":"test_a","duration":1}]`,
	} {
		t.Run(name+"は、通った1件に数えずに ErrRead", func(t *testing.T) {
			t.Parallel()
			_, err := ParseVerify([]byte(report))
			require.ErrorIs(t, err, ErrRead)
		})
	}
}

func TestJudgeEntries(t *testing.T) {
	t.Parallel()

	t.Run("集めた要素を、落ちたテストと宣言の数で判定する", func(t *testing.T) {
		t.Parallel()
		entries := []Entry{{Package: "data.p_test", Name: "test_a"}, {Package: "data.p_test", Name: "test_b", Fail: true}}
		passed, failed, err := JudgeEntries(entries, 2)
		require.ErrorIs(t, err, ErrFailed)
		assert.Equal(t, 1, passed)
		assert.Equal(t, []string{"p_test.test_b"}, failed)
	})

	t.Run("要素が0件なら、宣言の数とずれて ErrFailed", func(t *testing.T) {
		t.Parallel()
		_, _, err := JudgeEntries(nil, 1)
		require.ErrorIs(t, err, ErrFailed)
	})
}
