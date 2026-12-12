package main

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"terraform-aws-boilerplate/scripts/lib/regotest"
)

func Test_runVerify(t *testing.T) {
	t.Parallel()

	ok := map[string]string{
		"tmp/tf-policy/reports/verify-1-of-2.json": report(pass("test_pass_a")),
		"tmp/tf-policy/reports/verify-2-of-2.json": report(pass("test_violation_b")),
	}
	args := func(shards string) []string {
		return []string{"-shards", shards, "-rego-result", "success", "-plan-result", "success"}
	}

	t.Run("前の job が成功し、本数の報告がそろって割り当てと一致すれば成功する", func(t *testing.T) {
		t.Parallel()
		var w bytes.Buffer
		require.NoError(t, runVerify(args("2"), &w, repo(t, ok)))
		assert.Contains(t, w.String(), "✅ shard 2 本の報告が、割り当てと名前で一致しました\n✅ Rego のテスト 2 件\n")
	})

	for name, results := range map[string][2]string{
		"shard の job が落ちた":   {"failure", "success"},
		"plan の job が落ちた":    {"success", "failure"},
		"shard の job が飛ばされた": {"skipped", "success"},
		"取り消された":             {"cancelled", "cancelled"},
	} {
		t.Run(name+"なら、報告を読まずに ErrFailed", func(t *testing.T) {
			t.Parallel()
			err := runVerify([]string{"-shards", "2", "-rego-result", results[0], "-plan-result", results[1]}, &bytes.Buffer{}, t.TempDir())
			require.ErrorIs(t, err, regotest.ErrFailed)
			assert.Contains(t, err.Error(), "前の job が成功していません")
		})
	}

	t.Run("全件を入れた1本の報告は、2本を求める集約を通さない", func(t *testing.T) {
		t.Parallel()
		root := repo(t, map[string]string{"tmp/tf-policy/reports/verify-1-of-1.json": report(pass("test_pass_a"), pass("test_violation_b"))})
		require.ErrorIs(t, runVerify(args("2"), &bytes.Buffer{}, root), regotest.ErrRead)
	})

	t.Run("欠けた shard は ErrRead", func(t *testing.T) {
		t.Parallel()
		root := repo(t, map[string]string{"tmp/tf-policy/reports/verify-1-of-2.json": report(pass("test_pass_a"))})
		require.ErrorIs(t, runVerify(args("2"), &bytes.Buffer{}, root), regotest.ErrRead)
	})

	t.Run("宣言のテストが0件なら ErrNoInput", func(t *testing.T) {
		t.Parallel()
		root := tree(t, map[string]string{"conftest/plan/p.rego": policyOK})
		require.ErrorIs(t, runVerify(args("1"), &bytes.Buffer{}, root), regotest.ErrNoInput)
	})

	t.Run("木が無ければ ErrRead", func(t *testing.T) {
		t.Parallel()
		require.ErrorIs(t, runVerify(args("1"), &bytes.Buffer{}, t.TempDir()), regotest.ErrRead)
	})

	t.Run("引数の誤りは ErrUsage", func(t *testing.T) {
		t.Parallel()
		for _, a := range [][]string{nil, {"-shards", "0", "-rego-result", "success", "-plan-result", "success"}, {"-shards", "2", "-rego-result", "success"}, append(args("2"), "x")} {
			require.ErrorIs(t, runVerify(a, &bytes.Buffer{}, t.TempDir()), regotest.ErrUsage, "%v", a)
		}
	})
}
