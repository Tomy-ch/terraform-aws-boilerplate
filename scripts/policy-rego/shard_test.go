package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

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
		require.NoError(t, runShard([]string{"-shard", "2/2"}, &w, root))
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

	t.Run("落ちたテストを名指して ErrFailed（その shard の job を落とす）", func(t *testing.T) {
		fakeTools(t, `[{"package":"data.plan.p_test","name":"test_violation_b","error":{"code":"eval_cancel_error","message":"timeout"}}]`)
		var w bytes.Buffer
		require.ErrorIs(t, runShard([]string{"-shard", "2/2"}, &w, repo(t, nil)), regotest.ErrFailed)
		assert.Contains(t, w.String(), "  plan.p_test.test_violation_b: eval_cancel_error: timeout\n")
	})

	t.Run("opa が何も報告しなければ ErrNoInput", func(t *testing.T) {
		fakeTools(t, "[]")
		require.ErrorIs(t, runShard([]string{"-shard", "1/1"}, &bytes.Buffer{}, repo(t, nil)), regotest.ErrNoInput)
	})

	t.Run("opa が JSON でない出力（コンパイルの誤り）を返せば ErrRead", func(t *testing.T) {
		fakeTools(t, "1 error occurred: rego_parse_error")
		require.ErrorIs(t, runShard([]string{"-shard", "1/1"}, &bytes.Buffer{}, repo(t, nil)), regotest.ErrRead)
	})

	t.Run("版が違えば、opa test を起動せずに ErrFailed", func(t *testing.T) {
		log := fakeTools(t, "[]")
		t.Setenv("FAKE_OPA_VERSION", "Version: 1.20.0\n")
		require.ErrorIs(t, runShard([]string{"-shard", "1/1"}, &bytes.Buffer{}, repo(t, nil)), regotest.ErrFailed)
		assert.NoFileExists(t, log)
	})

	t.Run("Policy の形の違反は、opa test を起動せずに ErrFailed", func(t *testing.T) {
		log := fakeTools(t, "[]")
		var w bytes.Buffer
		root := repo(t, map[string]string{"conftest/plan/p.rego": policyOK + "\nwarn contains \"w\" if false\n"})
		require.ErrorIs(t, runShard([]string{"-shard", "1/1"}, &w, root), regotest.ErrFailed)
		assert.Contains(t, w.String(), "❌ deny contains 以外の形")
		assert.NoFileExists(t, log)
	})

	t.Run("上限の宣言が読めなければ、opa test を起動せずに ErrRead", func(t *testing.T) {
		log := fakeTools(t, "[]")
		require.ErrorIs(t, runShard([]string{"-shard", "1/1"}, &bytes.Buffer{}, repo(t, map[string]string{timeoutDecl: "X = 1\n"})), regotest.ErrRead)
		assert.NoFileExists(t, log)
	})

	t.Run("本数が宣言のテストより多ければ ErrNoInput", func(t *testing.T) {
		fakeTools(t, "[]")
		require.ErrorIs(t, runShard([]string{"-shard", "1/3"}, &bytes.Buffer{}, repo(t, nil)), regotest.ErrNoInput)
	})

	t.Run("割り当てが空の shard は ErrNoInput", func(t *testing.T) {
		fakeTools(t, "[]")
		root := repo(t, map[string]string{"conftest/plan/p_test.rego": "package plan.p_test\n\ntest_pass_a if { \"[PLAN-IAM-01]\" }\n\ntest_violation_a if true\n"})
		require.ErrorIs(t, runShard([]string{"-shard", "2/2"}, &bytes.Buffer{}, root), regotest.ErrNoInput)
	})

	t.Run("道具が無ければ errTool", func(t *testing.T) {
		t.Setenv("PATH", t.TempDir())
		require.ErrorIs(t, runShard([]string{"-shard", "1/1"}, &bytes.Buffer{}, repo(t, nil)), errTool)
	})

	t.Run("引数の誤りは ErrUsage", func(t *testing.T) {
		require.ErrorIs(t, runShard(nil, &bytes.Buffer{}, t.TempDir()), regotest.ErrUsage)
		require.ErrorIs(t, runShard([]string{"-shard", "3/2"}, &bytes.Buffer{}, t.TempDir()), regotest.ErrUsage)
	})
}

func Test_judge(t *testing.T) {
	t.Parallel()

	ids := []regotest.TestID{{Pkg: "plan.p_test", Name: "test_pass_a"}, {Pkg: "plan.p_test", Name: "test_violation_b"}}

	t.Run("報告が割り当てと一致し、落ちたテストが無ければ、件数と遅いケースを出す", func(t *testing.T) {
		t.Parallel()
		dir := tree(t, map[string]string{"verify-1-of-1.json": report(pass("test_pass_a"), pass("test_violation_b"))})
		var w bytes.Buffer
		require.NoError(t, judge(&w, dir, ids, 1, 0))
		assert.Contains(t, w.String(), "✅ Rego のテスト 2 件\n  遅いケース: plan.p_test.test_pass_a 1ms\n")
	})

	t.Run("skip のケースは通った数に入れず ErrFailed", func(t *testing.T) {
		t.Parallel()
		dir := tree(t, map[string]string{"verify-1-of-1.json": report(pass("test_pass_a"), `{"package":"data.plan.p_test","name":"test_violation_b","skip":true}`)})
		require.ErrorIs(t, judge(&bytes.Buffer{}, dir, ids, 1, 0), regotest.ErrFailed)
	})
}
