package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_total(t *testing.T) {
	t.Parallel()

	t.Run("型ごとの数の和", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, 3, total(map[string]int{"S3Bucket": 2, "IAMRole": 1}))
		assert.Zero(t, total(nil))
	})
}

func Test_nukeOutput_removal(t *testing.T) {
	t.Parallel()

	t.Run("すべて消えれば、型ごとに消えた数だけを数える", func(t *testing.T) {
		t.Parallel()

		r := parseRemove(removedRun()).removal(validSet())
		assert.Equal(t, map[string]int{"S3Bucket": 2, "IAMRole": 1, "KMSAlias": 1}, r.removed)
		assert.Empty(t, r.failed)
		assert.Empty(t, r.gone)
		assert.Empty(t, r.outside)
		assert.Empty(t, r.stalled)
	})

	t.Run("消せなかった識別子を数える", func(t *testing.T) {
		t.Parallel()

		r := parseRemove(failedRun("x")).removal(validSet())
		assert.Equal(t, map[string]int{"IAMRole": 1}, r.failed)
		assert.Equal(t, map[string]int{"S3Bucket": 2, "KMSAlias": 1}, r.removed)
	})

	t.Run("余剰の外の識別子を消すとした行と、消すとしていない識別子の削除の段の行を、余剰の外と数える", func(t *testing.T) {
		t.Parallel()

		out := parseRemove(removedRun())
		out.remove["IAMRole"] = append(out.remove["IAMRole"], "itsb1a2b3c4d1-sandbox-ci-apply")
		out.states["KMSAlias"][resAlias] = "finished"

		r := out.removal(validSet())
		assert.Equal(t, map[string]int{"IAMRole": 1, "KMSAlias": 1}, r.outside)
	})

	t.Run("列挙で消すとされなかった余剰を gone に、消えも失敗もしないまま終わった識別子を stalled に数える", func(t *testing.T) {
		t.Parallel()

		out := parseRemove(removedRun())
		out.remove["S3Bucket"] = []string{bucket}
		out.states["KMSAlias"][aliasName] = "waiting"

		r := out.removal(validSet())
		assert.Equal(t, map[string]int{"S3Bucket": 1}, r.gone)
		assert.Equal(t, map[string]int{"KMSAlias": 1}, r.stalled)
	})

	t.Run("余剰が0件で何も列挙されなければ、どれも0", func(t *testing.T) {
		t.Parallel()

		r := parseRemove(removeRun(residents(), nil, nil)).removal(emptySet())
		assert.Zero(t, total(r.removed)+total(r.failed)+total(r.gone)+total(r.outside)+total(r.stalled))
	})
}

func Test_nukeOutput_end(t *testing.T) {
	t.Parallel()

	end := func(text string) int {
		out := parseRemove(text)

		return out.end(out.removal(validSet()))
	}

	t.Run("すべて消えた形", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, endDone, end(removedRun()))
	})

	t.Run("消せないものが残った形", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, endFailed, end(failedRun("x")))
	})

	t.Run("列挙に消すものが無かった形", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, endNone, end(removeRun(residents(), nil, nil)))
	})

	complete := completeLine(0, 4, 4)

	for name, text := range map[string]string{
		"空の出力":                           "",
		"終わりの行が無い":                       strings.Replace(removedRun(), complete+"\n", "", 1),
		"Nuke complete が2行":              strings.Replace(removedRun(), complete, complete+"\n"+complete, 1),
		"Nuke complete の failed が0でない":   strings.Replace(removedRun(), complete, completeLine(1, 4, 4), 1),
		"Nuke complete の finished が合わない": strings.Replace(removedRun(), complete, completeLine(0, 4, 3), 1),
		"Nuke complete の skipped が合わない":  strings.Replace(removedRun(), complete, completeLine(0, 3, 4), 1),
		"Removal requested が無い": removeRun(append(residents(), removals()...),
			[]string{stateItem("S3Bucket", region, bucket, "finished"), stateItem("S3Bucket", region, bucket2, "finished"), stateItem("IAMRole", globalRegion, role, "finished"), stateItem("KMSAlias", region, aliasName, "finished")},
			[]string{complete}),
		"消えないまま Nuke complete":            removeRun(append(residents(), removals()...), removalPhase("pending", "waiting"), []string{complete}),
		"失敗の形で fatal が無い":                 strings.Replace(failedRun("x"), logLine("fatal", "failed", nil)+"\n", "", 1),
		"失敗の形で理由の行が欠ける":                   strings.Replace(failedRun("x"), logLine("error", "x", nil)+"\n", "", 1),
		"No resource to delete の後に削除の段の行": removeRun(residents(), nil, nil) + stateItem("S3Bucket", region, bucket, "finished") + "\n",
	} {
		t.Run(name+"なら endUnknown", func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, endUnknown, end(text))
		})
	}
}

func Test_job_judgeRemoval(t *testing.T) {
	t.Parallel()

	judge := func(t *testing.T, text string, code int) (string, bool, error) {
		t.Helper()

		var buf bytes.Buffer

		j := &job{r: &report{out: &buf}}
		err := j.judgeRemoval(parseRemove(text), validSet(), code)
		assertPublic(t, buf.String())

		return buf.String(), j.r.ng, err
	}

	t.Run("すべて消えて終了 0 なら nil で、NG を出さない", func(t *testing.T) {
		t.Parallel()

		out, ng, err := judge(t, removedRun(), 0)
		require.NoError(t, err)
		assert.False(t, ng, out)
	})

	t.Run("消せないものが残って終了 1 なら NG（errNukeOutput でない）", func(t *testing.T) {
		t.Parallel()

		out, ng, err := judge(t, failedRun("AccessDenied: User: arn:aws:sts::"+sandbox+":assumed-role/x/y is not authorized to perform: iam:DeleteRole on resource: role "+role+" with an explicit deny in an identity-based policy"), 1)
		require.NoError(t, err)
		assert.True(t, ng)
		assert.Contains(t, out, "⚠️ 消せなかった理由（1 件）\n診断: kind=iam-deny; code=AccessDenied; action=iam:DeleteRole; reason=explicit:identity-based\n")
	})

	t.Run("同じ理由は1行にまとめて数える", func(t *testing.T) {
		t.Parallel()

		out := parseRemove(failedRun("x"))
		out.reasons = append(out.reasons, out.reasons[0])

		var buf bytes.Buffer

		j := &job{r: &report{out: &buf}}
		_ = j.judgeRemoval(out, validSet(), 1)
		assert.Contains(t, buf.String(), "⚠️ 消せなかった理由（2 件）")
	})

	t.Run("列挙に消すものが無く終了 0 なら nil", func(t *testing.T) {
		t.Parallel()

		out, ng, err := judge(t, removeRun(residents(), nil, nil), 0)
		require.NoError(t, err)
		assert.False(t, ng)
		assert.Contains(t, out, "✅ 削除の起動の列挙に、消す余剰が残っていなかった")
		assert.Contains(t, out, "⚠️ s3-bucket: 余剰のうち、削除の起動の列挙で消すとされなかったもの")
	})

	for name, c := range map[string]struct {
		text string
		code int
	}{
		"すべて消えたが終了 1":               {removedRun(), 1},
		"すべて消えたが終了 2":               {removedRun(), 2},
		"消せないものが残ったが終了 0":           {failedRun("x"), 0},
		"列挙に消すものが無かったが終了 1":         {removeRun(residents(), nil, nil), 1},
		"終わりの形が読めない":                {strings.Replace(removedRun(), completeLine(0, 4, 4)+"\n", "", 1), 0},
		"読めない行が在る":                  {removedRun() + "x\n", 0},
		"失敗の形の後に Nuke complete も在る": {failedRun("x") + completeLine(0, 4, 4) + "\n", 1},
		"余剰の外の識別子を消した": {removeRun(append(append(residents(), removals()...), item("S3Bucket", region, resBucket, "new")),
			removalPhase("pending", "finished"), []string{completeLine(0, 4, 5)}), 0},
	} {
		t.Run(name+"なら errNukeOutput", func(t *testing.T) {
			t.Parallel()

			_, _, err := judge(t, c.text, c.code)
			require.ErrorIs(t, err, errNukeOutput)
		})
	}
}
