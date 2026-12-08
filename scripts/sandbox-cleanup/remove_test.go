package main

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/leftover"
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

		r := parseRemove(removeRun(residentScan(), nil, nil)).removal(emptySet())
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

		assert.Equal(t, endNone, end(removeRun(residentScan(), nil, nil)))
	})

	complete := completeLine(0, residentCount(), 4)

	for name, text := range map[string]string{
		"空の出力":                           "",
		"終わりの行が無い":                       strings.Replace(removedRun(), complete+"\n", "", 1),
		"Nuke complete が2行":              strings.Replace(removedRun(), complete, complete+"\n"+complete, 1),
		"Nuke complete の failed が0でない":   strings.Replace(removedRun(), complete, completeLine(1, residentCount(), 4), 1),
		"Nuke complete の finished が合わない": strings.Replace(removedRun(), complete, completeLine(0, residentCount(), 3), 1),
		"Nuke complete の skipped が合わない":  strings.Replace(removedRun(), complete, completeLine(0, residentCount()-1, 4), 1),
		"Removal requested が無い": removeRun(append(residentScan(), removals()...),
			[]string{stateItem("S3Bucket", region, bucket, "finished"), stateItem("S3Bucket", region, bucket2, "finished"), stateItem("IAMRole", globalRegion, role, "finished"), stateItem("KMSAlias", region, aliasName, "finished")},
			[]string{complete}),
		"消えないまま Nuke complete":            removeRun(append(residentScan(), removals()...), removalPhase("pending", "waiting"), []string{complete}),
		"失敗の形で fatal が無い":                 strings.Replace(failedRun("x"), logLine("fatal", "failed", nil)+"\n", "", 1),
		"失敗の形で理由の行が欠ける":                   strings.Replace(failedRun("x"), logLine("error", "x", nil)+"\n", "", 1),
		"No resource to delete の後に削除の段の行": removeRun(residentScan(), nil, nil) + stateItem("S3Bucket", region, bucket, "finished") + "\n",
	} {
		t.Run(name+"なら endUnknown", func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, endUnknown, end(text))
		})
	}

	lastDone := requestedLine(0, 0, 4)

	t.Run("すべて消えた形の最後の Removal requested は、待つ資源0・失敗0・Nuke complete と同じ数", func(t *testing.T) {
		t.Parallel()

		require.Contains(t, removedRun(), lastDone)
		assert.Equal(t, endDone, end(removedRun()))
	})

	for name, line := range map[string]string{
		"待つ資源が1":    requestedLine(1, 0, 4),
		"failed が1": requestedLine(0, 1, 4),
		"finished が Nuke complete より1少ない": requestedLine(0, 0, 3),
		"finished が Nuke complete より1多い":  requestedLine(0, 0, 5),
		"skipped が残した数と違う":                info("Removal requested: x\n\n", map[string]any{"waiting": 0, "failed": 0, "skipped": residentCount() + 1, "finished": 4}),
	} {
		t.Run("すべて消えた形でも、最後の Removal requested の"+name+"なら endUnknown", func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, endUnknown, end(strings.Replace(removedRun(), lastDone, line, 1)))
		})
	}

	none := removeRun(residentScan(), nil, nil)

	for name, text := range map[string]string{
		"Removal requested が在る":     none + requestedLine(0, 0, 0) + "\n",
		"Nuke complete が在る":         none + completeLine(0, residentCount(), 0) + "\n",
		"失敗の印と fatal が在る":           none + logLine("error", msgFailedMarker, nil) + "\n" + logLine("fatal", "failed", nil) + "\n",
		"No resource to delete が2行": none + info(msgNone, nil) + "\n",
		"終わりが dry-run の行だけ":         strings.Replace(none, info(msgNone, nil), info(msgDryRun, nil), 1),
		"消すとした行が在る":                 removeRun(append(residentScan(), removals()...), nil, []string{info(msgNone, nil)}),
	} {
		t.Run("列挙に消すものが無かった形でも、"+name+"なら endUnknown", func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, endUnknown, end(text))
		})
	}

	marker := logLine("error", msgFailedMarker, nil)
	tailRow := stateItem("IAMRole", globalRegion, role, "failed")
	reason := logLine("error", "x", nil)
	fatal := logLine("fatal", "failed", nil)

	for name, text := range map[string]string{
		"理由の行が失敗の数より多い":  strings.Replace(failedRun("x"), reason, reason+"\n"+logLine("error", "y", nil), 1),
		"末尾の失敗した資源の行が無い": strings.Replace(failedRun("x"), marker+"\n"+tailRow+"\n", marker+"\n", 1),
		"末尾の失敗した資源の行が多い": strings.Replace(failedRun("x"), marker+"\n"+tailRow, marker+"\n"+tailRow+"\n"+tailRow, 1),
		"失敗の印が2行":        strings.Replace(failedRun("x"), marker, marker+"\n"+marker, 1),
		"fatal が2行":      failedRun("x") + fatal + "\n",
		"ほかの資源が待ちのまま": strings.Replace(strings.Replace(failedRun("x"), stateItem("KMSAlias", region, aliasName, "finished"), stateItem("KMSAlias", region, aliasName, "waiting"), 1),
			requestedLine(0, 1, 3), requestedLine(1, 1, 2), 1),
		"最後の Removal requested に待つ資源が残る":       strings.Replace(failedRun("x"), requestedLine(0, 1, 3), requestedLine(1, 1, 3), 1),
		"最後の Removal requested の failed が違う":   strings.Replace(failedRun("x"), requestedLine(0, 1, 3), requestedLine(0, 2, 3), 1),
		"最後の Removal requested の finished が違う": strings.Replace(failedRun("x"), requestedLine(0, 1, 3), requestedLine(0, 1, 2), 1),
	} {
		t.Run("消せないものが残った形でも、"+name+"なら endUnknown", func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, endUnknown, end(text))
		})
	}

	for reasons, want := range map[[2]int]int{{1, 1}: endFailed, {1, 0}: endUnknown, {1, 2}: endUnknown, {0, 0}: endUnknown, {2, 2}: endUnknown, {2, 0}: endUnknown, {0, 2}: endUnknown} {
		t.Run(fmt.Sprintf("2つが消せず、理由の行が %d と %d なら %d", reasons[0], reasons[1], want), func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, want, end(failedTwo(reasons[0], reasons[1])))
		})
	}
}

func Test_nukeOutput_end_failedOrder(t *testing.T) {
	t.Parallel()

	marker := logLine("error", msgFailedMarker, nil)
	roleRow := stateItem("IAMRole", globalRegion, role, "failed")
	aliasRow := stateItem("KMSAlias", region, aliasName, "failed")
	x, y := logLine("error", "x", nil), logLine("error", "y", nil)
	fatal := logLine("fatal", "failed", nil)

	parse := func(tail ...string) (nukeOutput, removal) {
		text := strings.Replace(failedTwo(1, 1), strings.Join([]string{marker, roleRow, x, aliasRow, y, fatal}, "\n"), strings.Join(tail, "\n"), 1)
		out := parseRemove(text)

		return out, out.removal(validSet())
	}

	t.Run("失敗の印の後に資源と理由の組が交互に並び、最後に fatal なら endFailed", func(t *testing.T) {
		t.Parallel()

		out, r := parse(marker, roleRow, x, aliasRow, y, fatal)
		assert.Equal(t, endFailed, out.end(r))
	})

	for name, tail := range map[string][]string{
		"資源の行が2つ続き、理由の行が2つ続く":   {marker, roleRow, aliasRow, x, y, fatal},
		"理由の行が資源の行の前":           {marker, x, roleRow, aliasRow, y, fatal},
		"fatal が最後の組の前":         {marker, roleRow, x, fatal, aliasRow, y},
		"fatal の後に理由の行":         {marker, roleRow, x, aliasRow, fatal, y},
		"同じ資源の組が2つ":             {marker, roleRow, x, roleRow, y, fatal},
		"1つ目の組に理由の行が2つ、2つ目の組に0": {marker, roleRow, x, y, aliasRow, fatal},
	} {
		t.Run(name+"なら、件数が合っても順序で endUnknown", func(t *testing.T) {
			t.Parallel()

			out, r := parse(tail...)
			require.Equal(t, [4]int{2, 2, 1, 1}, [4]int{out.tail, len(out.reasons), out.markers, out.fatal}, "件数の検査では落ちない形")
			require.Equal(t, 2, total(r.failed))
			assert.True(t, out.tailBroken)
			assert.Equal(t, endUnknown, out.end(r))
		})
	}
}

// failedTwo は、role と alias が消せず Bucket は消えた、削除の mode の出力の全体。失敗した資源の行の後に、それぞれ
// roleReasons・aliasReasons 行の理由を置く。
func failedTwo(roleReasons, aliasReasons int) string {
	phase := []string{
		stateItem("S3Bucket", region, bucket, "pending"), stateItem("S3Bucket", region, bucket2, "pending"),
		stateItem("IAMRole", globalRegion, role, "failed"), stateItem("KMSAlias", region, aliasName, "failed"),
		requestedLine(2, 2, 0),
		stateItem("S3Bucket", region, bucket, "finished"), stateItem("S3Bucket", region, bucket2, "finished"),
		stateItem("IAMRole", globalRegion, role, "failed"), stateItem("KMSAlias", region, aliasName, "failed"),
		requestedLine(0, 2, 2),
	}
	end := []string{logLine("error", msgFailedMarker, nil), stateItem("IAMRole", globalRegion, role, "failed")}

	for range roleReasons {
		end = append(end, logLine("error", "x", nil))
	}

	end = append(end, stateItem("KMSAlias", region, aliasName, "failed"))

	for range aliasReasons {
		end = append(end, logLine("error", "y", nil))
	}

	end = append(end, logLine("fatal", "failed", nil))

	return removeRun(append(residentScan(), removals()...), phase, end)
}

func Test_nukeOutput_lastRound(t *testing.T) {
	t.Parallel()

	round := func(line string) bool {
		return parseRemove(removeRun(append(residentScan(), removals()...), []string{requestedLine(4, 0, 0), line}, nil)).lastRound(1, 3)
	}

	t.Run("最後の行だけを、待つ資源0・失敗・消えた・残した数と照らす", func(t *testing.T) {
		t.Parallel()

		assert.True(t, round(requestedLine(0, 1, 3)))
	})

	for name, line := range map[string]string{
		"待つ資源が1":    requestedLine(1, 1, 3),
		"失敗が1少ない":   requestedLine(0, 0, 3),
		"失敗が1多い":    requestedLine(0, 2, 3),
		"消えた数が1少ない": requestedLine(0, 1, 2),
		"消えた数が1多い":  requestedLine(0, 1, 4),
		"残した数が1多い":  info("Removal requested: x\n\n", map[string]any{"waiting": 0, "failed": 1, "skipped": residentCount() + 1, "finished": 3}),
	} {
		t.Run(name+"なら false", func(t *testing.T) {
			t.Parallel()

			assert.False(t, round(line))
		})
	}
}

func Test_job_judgeRemoval(t *testing.T) {
	t.Parallel()

	judgeSet := func(t *testing.T, text string, s leftover.Set, code int) (string, bool, error) {
		t.Helper()

		var buf bytes.Buffer

		j := &job{r: &report{out: &buf}}
		err := j.judgeRemoval(parseRemove(text), s, code)
		assertPublic(t, buf.String())

		return buf.String(), j.r.ng, err
	}

	judge := func(t *testing.T, text string, code int) (string, bool, error) {
		t.Helper()

		return judgeSet(t, text, validSet(), code)
	}

	// noBuckets は、余剰に Bucket が無い集合。常駐の Bucket は列挙の行に出ないので、S3 の行が0件の列挙を受けるのは
	// 余剰に Bucket が無いときだけである。
	noBuckets := func() leftover.Set {
		s := validSet()
		s.Deletable["s3-bucket"] = []string{}

		return s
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

		out, ng, err := judgeSet(t, removeRun(residentScan(), nil, nil), emptySet(), 0)
		require.NoError(t, err)
		assert.False(t, ng)
		assert.Contains(t, out, "✅ 削除の起動の列挙に、消す余剰が残っていなかった")
	})

	t.Run("列挙に消すものが無く終了 0 でも、dry-run の集合に在った余剰が列挙に現れなければ errNukeOutput", func(t *testing.T) {
		t.Parallel()

		out, _, err := judgeSet(t, removeRun(residentScan(), nil, nil), noBuckets(), 0)
		require.ErrorIs(t, err, errNukeOutput)
		assert.Contains(t, out, "❌ iam-role: 余剰のうち、削除の起動の列挙に現れなかったものが在る（消えたのか、列挙から黙って落ちたのか区別できない）\n診断: kind=residue; resource=iam-role; count=1\n")
	})

	t.Run("列挙に消すものが無く終了 0 でも、余剰に Bucket が在れば S3 の0件を列挙の退化と読み errNukeOutput", func(t *testing.T) {
		t.Parallel()

		out, _, err := judge(t, removeRun(residentScan(), nil, nil), 0)
		require.ErrorIs(t, err, errNukeOutput)
		assert.Contains(t, out, "❌ 列挙された資源が0件の型がある（列挙の退化）\n診断: resource=s3-bucket\n")
	})

	for name, c := range map[string]struct {
		text string
		code int
		set  func() leftover.Set
	}{
		"すべて消えたが終了 1":               {removedRun(), 1, validSet},
		"すべて消えたが終了 2":               {removedRun(), 2, validSet},
		"消せないものが残ったが終了 0":           {failedRun("x"), 0, validSet},
		"列挙に消すものが無かったが終了 1":         {removeRun(residentScan(), nil, nil), 1, noBuckets},
		"列挙に消すものが無かったが終了 2":         {removeRun(residentScan(), nil, nil), 2, noBuckets},
		"消せないものが残ったが終了 2":           {failedRun("x"), 2, validSet},
		"終わりの形が読めない":                {strings.Replace(removedRun(), completeLine(0, residentCount(), 4)+"\n", "", 1), 0, validSet},
		"読めない行が在る":                  {removedRun() + "x\n", 0, validSet},
		"失敗の形の後に Nuke complete も在る": {failedRun("x") + completeLine(0, residentCount(), 4) + "\n", 1, validSet},
		"余剰の外の識別子を消した": {removeRun(append(append(residentScan(), removals()...), item("S3Bucket", region, resBucket, "new")),
			removalPhase("pending", "finished"), []string{completeLine(0, residentCount(), 5)}), 0, validSet},
	} {
		t.Run(name+"なら errNukeOutput", func(t *testing.T) {
			t.Parallel()

			_, _, err := judgeSet(t, c.text, c.set(), c.code)
			require.ErrorIs(t, err, errNukeOutput)
		})
	}
}
