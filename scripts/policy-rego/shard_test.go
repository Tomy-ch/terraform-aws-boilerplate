package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"terraform-aws-boilerplate/scripts/lib/regotest"
)

func repo(t *testing.T, extra map[string]string) string {
	t.Helper()
	files := map[string]string{"conftest/plan/p.rego": policyOK, "conftest/plan/p_test.rego": policyTestOK, timeoutDecl: "# 上限\n\nPOLICY_TEST_TIMEOUT = 60s\n"}
	for k, v := range extra {
		files[k] = v
	}
	return tree(t, files)
}

func Test_readTimeout(t *testing.T) {
	t.Parallel()

	t.Run("宣言の POLICY_TEST_TIMEOUT の値を返す", func(t *testing.T) {
		t.Parallel()
		got, err := readTimeout(repo(t, nil))
		require.NoError(t, err)
		assert.Equal(t, "60s", got)
	})

	for name, body := range map[string]string{
		"行が無い":    "# x\n",
		"ほかの行がある": "X = 1\nPOLICY_TEST_TIMEOUT = 60s\n",
		"行末が \\ のコメントで宣言を隠す": "# x \\\nPOLICY_TEST_TIMEOUT = 60s\n",
		"define で再定義する":      "POLICY_TEST_TIMEOUT = 60s\ndefine POLICY_TEST_TIMEOUT\n5s\nendef\n",
		"ターゲットごとに代入する":       "POLICY_TEST_TIMEOUT = 60s\ntf-policy-rego: POLICY_TEST_TIMEOUT = 5s\n",
		"形が違う":               "POLICY_TEST_TIMEOUT = 60\n",
		"2行ある":               "POLICY_TEST_TIMEOUT = 60s\nPOLICY_TEST_TIMEOUT = 5s\n",
		"式で組んでいる":            "POLICY_TEST_TIMEOUT = $(X)\n",
		"別の形の代入が後にある":        "POLICY_TEST_TIMEOUT = 60s\nPOLICY_TEST_TIMEOUT := 5m\n",
		"override で上書きする":    "POLICY_TEST_TIMEOUT = 60s\noverride POLICY_TEST_TIMEOUT = 5m\n",
		"?= で置く":             "POLICY_TEST_TIMEOUT ?= 60s\n",
	} {
		t.Run(name+"なら ErrRead", func(t *testing.T) {
			t.Parallel()
			_, err := readTimeout(repo(t, map[string]string{timeoutDecl: body}))
			require.ErrorIs(t, err, regotest.ErrRead)
		})
	}

	t.Run("宣言のファイルが無ければ ErrRead", func(t *testing.T) {
		t.Parallel()
		_, err := readTimeout(t.TempDir())
		require.ErrorIs(t, err, regotest.ErrRead)
	})
}

func Test_cpuModel(t *testing.T) {
	t.Parallel()

	t.Run("最初の model name を返す", func(t *testing.T) {
		t.Parallel()
		dir := tree(t, map[string]string{"cpuinfo": "processor\t: 0\nmodel name\t: AMD EPYC 7763 64-Core Processor\nmodel name\t: other\n"})
		assert.Equal(t, "AMD EPYC 7763 64-Core Processor", cpuModel(filepath.Join(dir, "cpuinfo")))
	})

	t.Run("読めなければ空", func(t *testing.T) {
		t.Parallel()
		assert.Empty(t, cpuModel(filepath.Join(t.TempDir(), "none")))
	})
}

func Test_clearReports(t *testing.T) {
	t.Parallel()

	t.Run("shard の報告だけを消す", func(t *testing.T) {
		t.Parallel()
		dir := tree(t, map[string]string{"verify-1-of-2.json": "[]", "verify-2-of-2.json": "[]", "keep.txt": "x"})
		require.NoError(t, clearReports(dir))
		left, err := os.ReadDir(dir)
		require.NoError(t, err)
		require.Len(t, left, 1)
		assert.Equal(t, "keep.txt", left[0].Name())
	})
}

func Test_runShard(t *testing.T) {
	t.Run("形の検査と版の突き合わせを通り、その shard のテストを走らせ、報告を書いて自分の分を突き合わせる", func(t *testing.T) {
		log := fakeTools(t, report(pass("test_violation_b")))
		root := repo(t, map[string]string{"tmp/tf-policy/reports/verify-1-of-2.json": "stale"})
		var w bytes.Buffer
		require.NoError(t, runShard([]string{"-shard", "2/2"}, &w, root, ciEnv{}))
		assert.Contains(t, w.String(), "✅ opa 1.21.1 は Conftest の内蔵の OPA と同じ版です\n")
		assert.Contains(t, w.String(), "✅ shard 2/2 の報告が、割り当てと名前で一致しました\n✅ Rego のテスト 1 件\n")
		raw, err := os.ReadFile(filepath.Clean(log))
		require.NoError(t, err)
		assert.Contains(t, string(raw), `--timeout 60s --run ^data\..*[b]$`)
		written, err := os.ReadFile(filepath.Join(root, reportsDir, "verify-2-of-2.json"))
		require.NoError(t, err)
		assert.Equal(t, report(pass("test_violation_b")), string(written))
		assert.NoFileExists(t, filepath.Join(root, reportsDir, "verify-1-of-2.json"), "前の起動の報告は消す")
	})

	t.Run("宣言の上限の 1/10 を超えたケースを警告し、成功で返す", func(t *testing.T) {
		fakeTools(t, report(took("test_violation_b", 7_000_000_000)))
		var w bytes.Buffer
		require.NoError(t, runShard([]string{"-shard", "2/2"}, &w, repo(t, nil), ciEnv{}))
		assert.Contains(t, w.String(), "⚠️ plan.p_test.test_violation_b が 7s で、上限 1m0s の 1/10（6s）を超えました")
		assert.Contains(t, w.String(), "上限 1m0s の 1/10（6s）を超えたケース: 1 件\n")
	})

	t.Run("上限が時間として読めなければ、opa test を起動せずに ErrRead", func(t *testing.T) {
		log := fakeTools(t, "[]")
		root := repo(t, map[string]string{timeoutDecl: "POLICY_TEST_TIMEOUT = 99999999999999999999s\n"})
		require.ErrorIs(t, runShard([]string{"-shard", "1/1"}, &bytes.Buffer{}, root, ciEnv{}), regotest.ErrRead)
		assert.NoFileExists(t, log)
	})

	t.Run("テストが通っても job summary に書けなければ ErrRead（終了コード 2）", func(t *testing.T) {
		fakeTools(t, report(pass("test_violation_b")))
		err := runShard([]string{"-shard", "2/2"}, &bytes.Buffer{}, repo(t, nil), ciEnv{annotate: true, summary: t.TempDir()})
		require.ErrorIs(t, err, regotest.ErrRead)
		assert.Equal(t, 2, exitCode(err))
	})

	t.Run("落ちたテストを名指して ErrFailed（その shard の job を落とす）", func(t *testing.T) {
		fakeTools(t, `[{"package":"data.plan.p_test","name":"test_violation_b","error":{"code":"eval_cancel_error","message":"timeout"}}]`)
		var w bytes.Buffer
		require.ErrorIs(t, runShard([]string{"-shard", "2/2"}, &w, repo(t, nil), ciEnv{}), regotest.ErrFailed)
		assert.Contains(t, w.String(), "  plan.p_test.test_violation_b: eval_cancel_error: timeout\n")
	})

	t.Run("opa が何も報告しなければ ErrNoInput", func(t *testing.T) {
		fakeTools(t, "[]")
		require.ErrorIs(t, runShard([]string{"-shard", "1/1"}, &bytes.Buffer{}, repo(t, nil), ciEnv{}), regotest.ErrNoInput)
	})

	t.Run("opa が JSON でない出力（コンパイルの誤り）を返せば ErrRead", func(t *testing.T) {
		fakeTools(t, "1 error occurred: rego_parse_error")
		require.ErrorIs(t, runShard([]string{"-shard", "1/1"}, &bytes.Buffer{}, repo(t, nil), ciEnv{}), regotest.ErrRead)
	})

	t.Run("版が違えば、opa test を起動せずに ErrFailed", func(t *testing.T) {
		log := fakeTools(t, "[]")
		t.Setenv("FAKE_OPA_VERSION", "Version: 1.20.0\n")
		require.ErrorIs(t, runShard([]string{"-shard", "1/1"}, &bytes.Buffer{}, repo(t, nil), ciEnv{}), regotest.ErrFailed)
		assert.NoFileExists(t, log)
	})

	t.Run("Policy の形の違反は、opa test を起動せずに ErrFailed", func(t *testing.T) {
		log := fakeTools(t, "[]")
		var w bytes.Buffer
		root := repo(t, map[string]string{"conftest/plan/p.rego": policyOK + "\nwarn contains \"w\" if false\n"})
		require.ErrorIs(t, runShard([]string{"-shard", "1/1"}, &w, root, ciEnv{}), regotest.ErrFailed)
		assert.Contains(t, w.String(), "❌ deny contains 以外の形")
		assert.NoFileExists(t, log)
	})

	t.Run("上限の宣言が読めなければ、opa test を起動せずに ErrRead", func(t *testing.T) {
		log := fakeTools(t, "[]")
		require.ErrorIs(t, runShard([]string{"-shard", "1/1"}, &bytes.Buffer{}, repo(t, map[string]string{timeoutDecl: "X = 1\n"}), ciEnv{}), regotest.ErrRead)
		assert.NoFileExists(t, log)
	})

	t.Run("本数が宣言のテストより多ければ ErrNoInput", func(t *testing.T) {
		fakeTools(t, "[]")
		require.ErrorIs(t, runShard([]string{"-shard", "1/3"}, &bytes.Buffer{}, repo(t, nil), ciEnv{}), regotest.ErrNoInput)
	})

	t.Run("割り当てが空の shard は ErrNoInput", func(t *testing.T) {
		fakeTools(t, "[]")
		root := repo(t, map[string]string{"conftest/plan/p_test.rego": "package plan.p_test\n\ntest_pass_a if { \"[PLAN-IAM-01]\" }\n\ntest_violation_a if true\n"})
		require.ErrorIs(t, runShard([]string{"-shard", "2/2"}, &bytes.Buffer{}, root, ciEnv{}), regotest.ErrNoInput)
	})

	t.Run("道具が無ければ errTool", func(t *testing.T) {
		t.Setenv("PATH", t.TempDir())
		require.ErrorIs(t, runShard([]string{"-shard", "1/1"}, &bytes.Buffer{}, repo(t, nil), ciEnv{}), errTool)
	})

	t.Run("引数の誤りは ErrUsage", func(t *testing.T) {
		require.ErrorIs(t, runShard(nil, &bytes.Buffer{}, t.TempDir(), ciEnv{}), regotest.ErrUsage)
		require.ErrorIs(t, runShard([]string{"-shard", "3/2"}, &bytes.Buffer{}, t.TempDir(), ciEnv{}), regotest.ErrUsage)
	})
}

func Test_judge(t *testing.T) {
	t.Parallel()

	ids := []regotest.TestID{{Pkg: "plan.p_test", Name: "test_pass_a"}, {Pkg: "plan.p_test", Name: "test_violation_b"}}

	t.Run("報告が割り当てと一致し、落ちたテストが無ければ、件数と遅いケースを出す", func(t *testing.T) {
		t.Parallel()
		dir := tree(t, map[string]string{"verify-1-of-1.json": report(pass("test_pass_a"), pass("test_violation_b"))})
		var w bytes.Buffer
		require.NoError(t, judge(&w, dir, ids, 1, 0, nil))
		assert.Contains(t, w.String(), "✅ Rego のテスト 2 件\n  遅いケース: plan.p_test.test_pass_a 1ms\n")
	})

	t.Run("警告だけなら成功で返し、件数と警告を出す", func(t *testing.T) {
		t.Parallel()
		dir := tree(t, map[string]string{"verify-1-of-1.json": report(took("test_pass_a", 31_000_000_000), pass("test_violation_b"))})
		var w bytes.Buffer
		require.NoError(t, judge(&w, dir, ids, 1, 0, &margin{label: "shard 1/1", limit: 300 * time.Second}))
		assert.Contains(t, w.String(), "⚠️ plan.p_test.test_pass_a が 31s で")
		assert.Contains(t, w.String(), "✅ Rego のテスト 2 件\n")
	})

	t.Run("落ちたテストがあっても余裕を出し、落ちた理由を返す", func(t *testing.T) {
		t.Parallel()
		summary := filepath.Join(t.TempDir(), "summary.md")
		dir := tree(t, map[string]string{"verify-1-of-1.json": report(took("test_pass_a", 31_000_000_000), `{"package":"data.plan.p_test","name":"test_violation_b","fail":true}`)})
		err := judge(&bytes.Buffer{}, dir, ids, 1, 0, &margin{label: "shard 1/1", limit: 300 * time.Second, ci: ciEnv{summary: summary}})
		require.ErrorIs(t, err, regotest.ErrFailed)
		raw, rerr := os.ReadFile(filepath.Clean(summary))
		require.NoError(t, rerr)
		assert.Contains(t, string(raw), "| `plan.p_test.test_pass_a` | 31s |")
	})

	t.Run("落ちたうえに job summary にも書けなければ、両方の理由を返す（終了コードは落ちたほうの 1）", func(t *testing.T) {
		t.Parallel()
		dir := tree(t, map[string]string{"verify-1-of-1.json": report(took("test_pass_a", 31_000_000_000), `{"package":"data.plan.p_test","name":"test_violation_b","fail":true}`)})
		err := judge(&bytes.Buffer{}, dir, ids, 1, 0, &margin{label: "shard 1/1", limit: 300 * time.Second, ci: ciEnv{summary: t.TempDir()}})
		require.ErrorIs(t, err, regotest.ErrFailed)
		require.ErrorIs(t, err, regotest.ErrRead)
		assert.Equal(t, 1, exitCode(err))
	})

	t.Run("skip のケースは通った数に入れず ErrFailed", func(t *testing.T) {
		t.Parallel()
		dir := tree(t, map[string]string{"verify-1-of-1.json": report(pass("test_pass_a"), `{"package":"data.plan.p_test","name":"test_violation_b","skip":true}`)})
		require.ErrorIs(t, judge(&bytes.Buffer{}, dir, ids, 1, 0, nil), regotest.ErrFailed)
	})
}

func Test_margin_report(t *testing.T) {
	t.Parallel()

	parse := func(t *testing.T, raw string) []regotest.Entry {
		t.Helper()
		entries, err := regotest.ParseVerify([]byte(raw))
		require.NoError(t, err)
		return entries
	}

	t.Run("上限の 1/10 ちょうどは警告せず、その直上は警告する", func(t *testing.T) {
		t.Parallel()
		var w bytes.Buffer
		m := &margin{label: "shard 1/2", limit: 300 * time.Second}
		require.NoError(t, m.report(&w, parse(t, report(took("test_eq", 30_000_000_000), took("test_over", 30_001_000_000)))))
		assert.Contains(t, w.String(), "⚠️ plan.p_test.test_over が 30.001s で、上限 5m0s の 1/10（30s）を超えました")
		assert.NotContains(t, w.String(), "test_eq")
		assert.Contains(t, w.String(), "上限 5m0s の 1/10（30s）を超えたケース: 1 件\n")
	})

	t.Run("丸めると閾値と同じに見える直上のケースは、丸めずに警告と表に出す", func(t *testing.T) {
		t.Parallel()
		summary := filepath.Join(t.TempDir(), "summary.md")
		var w bytes.Buffer
		m := &margin{label: "shard 1/2", limit: 300 * time.Second, ci: ciEnv{summary: summary}}
		require.NoError(t, m.report(&w, parse(t, report(took("test_ns", 30_000_000_001)))))
		assert.Contains(t, w.String(), "⚠️ plan.p_test.test_ns が 30.000000001s で")
		raw, err := os.ReadFile(filepath.Clean(summary))
		require.NoError(t, err)
		assert.Contains(t, string(raw), "| `plan.p_test.test_ns` | 30.000000001s |")
	})

	t.Run("CI では超えたケースを長い順に全件 ::warning:: にし、job summary に全件の表を追記する", func(t *testing.T) {
		t.Parallel()
		summary := filepath.Join(t.TempDir(), "summary.md")
		require.NoError(t, os.WriteFile(summary, []byte("前の step"), 0o600))
		var w bytes.Buffer
		m := &margin{label: "shard 2/2", limit: 300 * time.Second, ci: ciEnv{annotate: true, summary: summary}}
		entries := parse(t, report(took("test_c", 33_000_000_000), took("test_e", 35_000_000_000), took("test_short", 1_000_000),
			took("test_a", 31_000_000_000), took("test_d", 34_000_000_000), took("test_b", 32_000_000_000)))
		require.NoError(t, m.report(&w, entries))
		var warned []string
		for line := range strings.SplitSeq(w.String(), "\n") {
			if rest, ok := strings.CutPrefix(line, "::warning title=Rego のテストの所要::plan.p_test."); ok {
				warned = append(warned, strings.Fields(rest)[0])
			}
		}
		assert.Equal(t, []string{"test_e", "test_d", "test_c", "test_b", "test_a"}, warned)
		assert.NotContains(t, w.String(), "⚠️")
		raw, err := os.ReadFile(filepath.Clean(summary))
		require.NoError(t, err)
		assert.Equal(t, "前の step\n### Rego のテストの所要（shard 2/2）\n\n上限 5m0s の 1/10（30s）を超えたケース: 5 件\n\n"+
			"| ケース | 所要 |\n| --- | --- |\n"+
			"| `plan.p_test.test_e` | 35s |\n| `plan.p_test.test_d` | 34s |\n| `plan.p_test.test_c` | 33s |\n"+
			"| `plan.p_test.test_b` | 32s |\n| `plan.p_test.test_a` | 31s |\n\n", string(raw))
	})

	t.Run("超えたケースが無ければ、job summary に0件と書き、表を置かない", func(t *testing.T) {
		t.Parallel()
		summary := filepath.Join(t.TempDir(), "summary.md")
		var w bytes.Buffer
		m := &margin{label: "shard 1/2", limit: 300 * time.Second, ci: ciEnv{annotate: true, summary: summary}}
		require.NoError(t, m.report(&w, parse(t, report(took("test_a", 1_000_000)))))
		assert.Equal(t, "上限 5m0s の 1/10（30s）を超えたケース: 0 件\n", w.String())
		raw, err := os.ReadFile(filepath.Clean(summary))
		require.NoError(t, err)
		assert.Equal(t, "\n### Rego のテストの所要（shard 1/2）\n\n上限 5m0s の 1/10（30s）を超えたケース: 0 件\n\n", string(raw))
	})

	t.Run("通ったケースに所要を読めないものがあれば、読めた超過と件数を出したうえで ErrRead", func(t *testing.T) {
		t.Parallel()
		summary := filepath.Join(t.TempDir(), "summary.md")
		m := &margin{label: "shard 1/2", limit: 300 * time.Second, ci: ciEnv{summary: summary}}
		var w bytes.Buffer
		err := m.report(&w, parse(t, `[{"package":"data.plan.p_test","name":"test_a"},`+took("test_b", 45_000_000_000)+`]`))
		require.ErrorIs(t, err, regotest.ErrRead)
		assert.Contains(t, err.Error(), "plan.p_test.test_a")
		assert.Contains(t, w.String(), "⚠️ plan.p_test.test_b が 45s で", "読めたケースの超過は出す")
		raw, rerr := os.ReadFile(filepath.Clean(summary))
		require.NoError(t, rerr)
		assert.Contains(t, string(raw), "を超えたケース: 1 件（ほかに所要を読めないケース 1 件）\n")
		assert.Contains(t, string(raw), "| `plan.p_test.test_b` | 45s |")
	})

	t.Run("手元（summary なし）でも、所要を読めないケースがあれば読めた超過を出して ErrRead（終了コード 2）", func(t *testing.T) {
		t.Parallel()
		var w bytes.Buffer
		m := &margin{label: "shard 1/1", limit: 300 * time.Second}
		err := m.report(&w, parse(t, `[{"package":"data.plan.p_test","name":"test_a"},`+took("test_b", 45_000_000_000)+`]`))
		require.ErrorIs(t, err, regotest.ErrRead)
		assert.Equal(t, 2, exitCode(err))
		assert.Contains(t, w.String(), "⚠️ plan.p_test.test_b が 45s で")
	})

	t.Run("所要を読めないうえに job summary にも書けなければ、両方の理由を返す", func(t *testing.T) {
		t.Parallel()
		m := &margin{label: "shard 1/1", limit: 300 * time.Second, ci: ciEnv{summary: t.TempDir()}}
		err := m.report(&bytes.Buffer{}, parse(t, `[{"package":"data.plan.p_test","name":"test_a"}]`))
		require.ErrorIs(t, err, regotest.ErrRead)
		assert.Contains(t, err.Error(), "plan.p_test.test_a")
		assert.Contains(t, err.Error(), "job summary")
	})

	t.Run("job summary に書けなければ ErrRead", func(t *testing.T) {
		t.Parallel()
		m := &margin{label: "shard 1/2", limit: 300 * time.Second, ci: ciEnv{summary: t.TempDir()}}
		require.ErrorIs(t, m.report(&bytes.Buffer{}, nil), regotest.ErrRead)
	})
}

func Test_shown(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		ns   int64
		want time.Duration
	}{
		"丸めても閾値を超えるならミリ秒に丸める": {31_234_567_891, 31235 * time.Millisecond},
		"丸めると閾値と同じに見えるなら丸めない": {30_000_000_001, 30*time.Second + 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, shown(regotest.Entry{Duration: c.ns}, 30*time.Second))
		})
	}
}
