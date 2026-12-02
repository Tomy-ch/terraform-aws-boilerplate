package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/fakeexec"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	checksCall = "pr checks 12 --json name,link"
	logCall    = "run view --job 99 --log"
	prefix     = "plan-admin-identity\tPlan the identity root\t2026-12-01T19:22:44.8990017Z "
)

const checksJSON = `[{"name":"plan-admin-identity","link":"https://github.com/o/r/actions/runs/1/job/99"},{"name":"plan-admin-workload","link":"https://github.com/o/r/actions/runs/1/job/98"}]`

func changedLog() string {
	return prefix + "✅ init が終わりました\n" +
		prefix + "変わる resource（2 件）:\n" +
		prefix + "  create module.a.aws_iam_policy.x\n" +
		prefix + "  update module.a.aws_iam_role_policy.y\n" +
		prefix + "Plan: 0 to import, 1 to add, 1 to change, 0 to destroy.\n" +
		prefix + "✅ plan.stateful_protection: 規則 15 件を評価し、違反はありません\n"
}

// fakeGH は、引数を空白で繋いだもので応答を引く。引けない呼び出しはテストを落とす。
func fakeGH(t *testing.T, responses map[string]string) (ghFunc, *[]string) {
	t.Helper()

	var calls []string

	return func(args ...string) ([]byte, error) {
		key := strings.Join(args, " ")
		calls = append(calls, key)

		r, ok := responses[key]
		if !ok {
			t.Errorf("想定していない gh の呼び出し: %s", key)

			return nil, errGH
		}

		return []byte(r), nil
	}, &calls
}

func Test_hostGH(t *testing.T) {
	t.Parallel()

	t.Run("引数どおりに起動し、標準出力を返す", func(t *testing.T) {
		t.Parallel()

		bin := filepath.Join(t.TempDir(), "gh")
		fakeexec.Write(t, bin, "#!/bin/sh\necho \"out:$*\"\n", 0o700)

		got, err := hostGH(bin)("pr", "checks", "1")
		require.NoError(t, err)
		assert.Equal(t, "out:pr checks 1\n", string(got))
	})

	t.Run("非ゼロで終われば errGH", func(t *testing.T) {
		t.Parallel()

		bin := filepath.Join(t.TempDir(), "gh")
		fakeexec.Write(t, bin, "#!/bin/sh\nexit 1\n", 0o700)

		_, err := hostGH(bin)("x")
		require.ErrorIs(t, err, errGH)
	})

	t.Run("起動できなければ errGH", func(t *testing.T) {
		t.Parallel()

		_, err := hostGH(filepath.Join(t.TempDir(), "missing"))("x")
		require.ErrorIs(t, err, errGH)
	})
}

func Test_run(t *testing.T) {
	t.Parallel()

	t.Run("検査の job のログから、変わる resource から Plan: までを接頭辞なしで出す", func(t *testing.T) {
		t.Parallel()

		gh, calls := fakeGH(t, map[string]string{checksCall: checksJSON, logCall: changedLog()})

		var out bytes.Buffer
		require.NoError(t, run([]string{"-pr", "12", "-check", "plan-admin-identity"}, gh, &out))
		assert.Equal(t, "変わる resource（2 件）:\n  create module.a.aws_iam_policy.x\n  update module.a.aws_iam_role_policy.y\nPlan: 0 to import, 1 to add, 1 to change, 0 to destroy.\n", out.String())
		assert.Equal(t, []string{checksCall, logCall}, *calls)
	})

	t.Run("区間が無ければ、何も出さずに errNoPlanLines", func(t *testing.T) {
		t.Parallel()

		gh, _ := fakeGH(t, map[string]string{checksCall: checksJSON, logCall: prefix + "✅ init が終わりました\n"})

		var out bytes.Buffer
		require.ErrorIs(t, run([]string{"-pr", "12", "-check", "plan-admin-identity"}, gh, &out), errNoPlanLines)
		assert.Empty(t, out.String())
	})

	t.Run("ログの取得が失敗すれば、何も出さずに errGH", func(t *testing.T) {
		t.Parallel()

		gh := func(args ...string) ([]byte, error) {
			if strings.Join(args, " ") == checksCall {
				return []byte(checksJSON), nil
			}

			return nil, errGH
		}

		var out bytes.Buffer
		require.ErrorIs(t, run([]string{"-pr", "12", "-check", "plan-admin-identity"}, gh, &out), errGH)
		assert.Empty(t, out.String())
	})

	t.Run("区間が閉じなければ、何も出さずに errUnterminated", func(t *testing.T) {
		t.Parallel()

		gh, _ := fakeGH(t, map[string]string{checksCall: checksJSON, logCall: prefix + "変わる resource（1 件）:\n"})

		var out bytes.Buffer
		require.ErrorIs(t, run([]string{"-pr", "12", "-check", "plan-admin-identity"}, gh, &out), errUnterminated)
		assert.Empty(t, out.String())
	})

	t.Run("検査が無ければ、ログを読まずに errCheckMissing", func(t *testing.T) {
		t.Parallel()

		gh, calls := fakeGH(t, map[string]string{checksCall: checksJSON})
		require.ErrorIs(t, run([]string{"-pr", "12", "-check", "plan-security-identity"}, gh, &bytes.Buffer{}), errCheckMissing)
		assert.Equal(t, []string{checksCall}, *calls)
	})

	for name, args := range map[string][]string{
		"引数が無い":      nil,
		"-check が無い": {"-pr", "12"},
		"-pr が無い":    {"-check", "x"},
		"-pr が番号でない": {"-pr", "abc", "-check", "x"},
		"-pr が負の数":   {"-pr", "-1", "-check", "x"},
		"余分な引数がある":   {"-pr", "12", "-check", "x", "y"},
		"知らない旗":      {"-pr", "12", "-check", "x", "-z"},
	} {
		t.Run(name+"なら、gh を呼ばずに errUsage", func(t *testing.T) {
			t.Parallel()

			gh, calls := fakeGH(t, map[string]string{})
			require.ErrorIs(t, run(args, gh, &bytes.Buffer{}), errUsage)
			assert.Empty(t, *calls)
		})
	}
}

func Test_findJob(t *testing.T) {
	t.Parallel()

	t.Run("名前の合う検査の link の末尾の job の ID を返す", func(t *testing.T) {
		t.Parallel()

		gh, _ := fakeGH(t, map[string]string{checksCall: checksJSON})
		job, err := findJob(gh, "12", "plan-admin-workload")
		require.NoError(t, err)
		assert.Equal(t, "98", job)
	})

	for name, tc := range map[string]struct {
		checks string
		want   error
	}{
		"名前の合う検査が無い":        {`[{"name":"x","link":"https://github.com/o/r/actions/runs/1/job/1"}]`, errCheckMissing},
		"検査が0件":             {`[]`, errCheckMissing},
		"名前の合う検査が2つ":        {`[{"name":"c","link":"https://x/job/1"},{"name":"c","link":"https://x/job/2"}]`, errCheckTwice},
		"link の末尾が job でない": {`[{"name":"c","link":"https://github.com/o/r/pull/12"}]`, errJobLink},
		"link が空":           {`[{"name":"c","link":""}]`, errJobLink},
		"応答が JSON でない":      {`not json`, errGHResponse},
	} {
		t.Run(name+"なら失敗する", func(t *testing.T) {
			t.Parallel()

			gh, _ := fakeGH(t, map[string]string{checksCall: tc.checks})
			_, err := findJob(gh, "12", "c")
			require.ErrorIs(t, err, tc.want)
		})
	}

	t.Run("gh が失敗すれば、そのまま返す", func(t *testing.T) {
		t.Parallel()

		failing := func(...string) ([]byte, error) { return nil, errGH }
		_, err := findJob(failing, "13", "c")
		require.ErrorIs(t, err, errGH)
	})
}

func Test_planLines(t *testing.T) {
	t.Parallel()

	t.Run("変更が無ければ、2行を出す", func(t *testing.T) {
		t.Parallel()

		got, err := planLines([]byte(prefix + "変わる resource はありません\n" + prefix + "No changes.\n" + prefix + "✅ x\n"))
		require.NoError(t, err)
		assert.Equal(t, []string{"変わる resource はありません", "No changes."}, got)
	})

	t.Run("接頭辞の無い行も読む", func(t *testing.T) {
		t.Parallel()

		got, err := planLines([]byte("変わる resource（1 件）:\n  create a.b\nPlan: 0 to import, 1 to add, 0 to change, 0 to destroy.\n"))
		require.NoError(t, err)
		assert.Len(t, got, 3)
	})

	t.Run("最初の区間だけを出す", func(t *testing.T) {
		t.Parallel()

		got, err := planLines([]byte(changedLog() + prefix + "変わる resource はありません\n" + prefix + "No changes.\n"))
		require.NoError(t, err)
		assert.Equal(t, "Plan: 0 to import, 1 to add, 1 to change, 0 to destroy.", got[len(got)-1])
		assert.Len(t, got, 4)
	})

	t.Run("区間の始まりが無ければ errNoPlanLines", func(t *testing.T) {
		t.Parallel()

		_, err := planLines([]byte(prefix + "Plan: 0 to import, 1 to add, 0 to change, 0 to destroy.\n"))
		require.ErrorIs(t, err, errNoPlanLines)
	})

	t.Run("空のログなら errNoPlanLines", func(t *testing.T) {
		t.Parallel()

		_, err := planLines(nil)
		require.ErrorIs(t, err, errNoPlanLines)
	})

	t.Run("区間が閉じなければ errUnterminated", func(t *testing.T) {
		t.Parallel()

		_, err := planLines([]byte(prefix + "変わる resource（1 件）:\n" + prefix + "  create a.b\n"))
		require.ErrorIs(t, err, errUnterminated)
	})

	t.Run("行の途中の Plan: では閉じない", func(t *testing.T) {
		t.Parallel()

		_, err := planLines([]byte(prefix + "変わる resource（1 件）:\n" + prefix + "  create module.Plan: x\n"))
		require.ErrorIs(t, err, errUnterminated)
	})

	t.Run("行の途中の変わる resource では始まらない", func(t *testing.T) {
		t.Parallel()

		_, err := planLines([]byte(prefix + "前置き 変わる resource（1 件）:\n" + prefix + "No changes.\n"))
		require.ErrorIs(t, err, errNoPlanLines)
	})
}
