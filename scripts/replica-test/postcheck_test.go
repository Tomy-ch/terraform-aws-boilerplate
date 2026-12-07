package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica/replicatest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/leftover"
)

// preSet は、照合が余剰とした、過去の run の Bucket と role と、削除待ちでない鍵 otherKey。
func preSet() leftover.Set {
	return newSet([]string{pastRun + "-sandbox-tfstate-111111111111-ap-northeast-1-an"}, []string{pastRun + "-sandbox-ci-plan"}, nil, []string{otherKey})
}

// cleaned は、掃除の後の宣言どおりの応答: destroyed に、照合が余剰とした鍵 otherKey が30日後の予定日の削除待ちで加わる。
func cleaned(t *testing.T) map[string]replicatest.Result {
	t.Helper()

	r := destroyed(t)
	r["kms list-keys"] = listKeys(t, ownKey, outputKey, pastKey, otherKey, residentKey, awsKey)
	key(t, r, pastKey, "CUSTOMER", "PendingDeletion", now.Add(29*24*time.Hour), replicaTags("itsb1a2b3c4b1"))
	key(t, r, otherKey, "CUSTOMER", "PendingDeletion", now.Add(30*24*time.Hour), replicaTags(pastRun))
	r["kms list-aliases "+otherKey] = replicatest.Result{Out: `{"Aliases":[],"Truncated":false}`}

	return r
}

// withPre は、照合が書き終えた作業ファイルと結果を置く。
func withPre(t *testing.T, h *harness, s leftover.Set) {
	t.Helper()

	raw, err := leftover.Marshal(s)
	require.NoError(t, err)

	h.fs.Files[filepath.Join(work, leftover.File)] = raw
	h.fs.Files[filepath.Join(work, replica.ResultsDir, leftover.Step)] = []byte("1\n")
}

func postcheckArgs() []string {
	return []string{"postcheck", "-decl", "decl.json", "-region", region, "-work", work}
}

func Test_job_postcheck(t *testing.T) {
	t.Parallel()

	opts := options{mode: "postcheck", decl: "decl.json", region: region, work: work}

	t.Run("消してよい余剰が残らず、照合の鍵が削除待ちなら1回で通り、結果を results/postcheck に置く", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, cleaned(t))
		withPre(t, h, preSet())

		var out bytes.Buffer
		code := execute(postcheckArgs(), &out, h.d)
		assert.Equal(t, 0, code, out.String())
		assertPublic(t, out.String())
		assert.Equal(t, "0\n", string(h.fs.Files[filepath.Join(work, replica.ResultsDir, leftover.PostcheckStep)]))
		assert.Contains(t, out.String(), "⚠️ 削除の後の列挙を 1 回読んだ（上限 6 回）")
		assert.Contains(t, out.String(), "✅ 照合が余剰とした鍵は、どれも削除待ちで、予定日が宣言の日数の窓の内側\n診断: kind=residue; resource=kms-key; state=PendingDeletion; count=1\n")

		for _, c := range h.aws.Calls {
			assert.Regexp(t, `^(s3api list-buckets|kms list-aliases|iam list-roles|kms list-keys|kms describe-key|kms list-resource-tags) `, c, "読み取りだけ")
		}
	})

	t.Run("消した直後の一覧に残っていれば読み直し、消えれば通る", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, cleaned(t))
		withPre(t, h, preSet())
		h.aws.Queue["s3api list-buckets"] = []replicatest.Result{
			names(t, "Buckets", "Name", "tabp-sandbox-tfstate-111111111111-ap-northeast-1-an", pastRun+"-sandbox-tfstate-111111111111-ap-northeast-1-an"),
		}

		var slept []time.Duration
		h.d.sleep = func(d time.Duration) { slept = append(slept, d) }

		var out bytes.Buffer
		require.NoError(t, h.job(t, opts, &out).postcheck())
		assert.Equal(t, []time.Duration{postcheckInterval}, slept)
		assert.Contains(t, out.String(), "削除の後の列挙を 2 回読んだ")
		assert.NotContains(t, out.String(), "❌")
	})

	t.Run("読み直しの上限まで残れば NG で、最後の回の行だけを出す", func(t *testing.T) {
		t.Parallel()

		r := cleaned(t)
		r["s3api list-buckets"] = names(t, "Buckets", "Name", "tabp-sandbox-tfstate-111111111111-ap-northeast-1-an", pastRun+"-sandbox-tfstate-111111111111-ap-northeast-1-an")
		h := newHarness(t, r)
		withPre(t, h, preSet())

		var slept []time.Duration
		h.d.sleep = func(d time.Duration) { slept = append(slept, d) }

		var out bytes.Buffer
		j := h.job(t, opts, &out)
		require.NoError(t, j.postcheck())
		assert.ErrorIs(t, j.r.Result(), replica.ErrNG)
		assert.Len(t, slept, postcheckAttempts-1)
		assert.Contains(t, out.String(), "削除の後の列挙を 6 回読んだ")
		assert.Contains(t, out.String(), "❌ 削除の後も、消してよい余剰が残っている\n診断: kind=residue; resource=s3-bucket; count=1\n")
		assertPublic(t, out.String())
	})

	t.Run("予約されなかった（削除待ちでない）鍵は、alias を読まずに削除待ちでないことだけで NG", func(t *testing.T) {
		t.Parallel()

		r := cleaned(t)
		key(t, r, otherKey, "CUSTOMER", "Enabled", time.Time{}, replicaTags(pastRun))
		r["kms list-aliases "+otherKey] = aliases(t, [2]string{"alias/other-team-key", otherKey})

		h := newHarness(t, r)
		withPre(t, h, preSet())
		h.d.sleep = func(time.Duration) {}

		var out bytes.Buffer
		j := h.job(t, opts, &out)
		require.NoError(t, j.postcheck())
		assert.ErrorIs(t, j.r.Result(), replica.ErrNG)
		assert.Contains(t, out.String(), "照合が余剰とした鍵が、削除待ちになっていない")
		assert.NotContains(t, out.String(), "予約した鍵を参照する alias が在る")
		for _, c := range h.aws.Calls {
			assert.NotContains(t, c, "list-aliases --region "+region+" --key-id "+otherKey)
		}
	})

	t.Run("照合の鍵がまだ削除待ちでなければ読み直し、2回目で削除待ちなら通る", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, cleaned(t))
		withPre(t, h, preSet())
		h.aws.Queue["kms describe-key "+otherKey] = []replicatest.Result{{Out: toJSON(t, map[string]any{"KeyMetadata": map[string]any{
			"KeyId": otherKey, "KeyManager": "CUSTOMER", "KeyState": "Enabled", "MultiRegion": false,
		}})}}

		var slept []time.Duration
		h.d.sleep = func(d time.Duration) { slept = append(slept, d) }

		var out bytes.Buffer
		j := h.job(t, opts, &out)
		require.NoError(t, j.postcheck())
		assert.NoError(t, j.r.Result(), out.String())
		assert.Equal(t, []time.Duration{postcheckInterval}, slept)
		assert.Contains(t, out.String(), "削除の後の列挙を 2 回読んだ")
	})

	t.Run("上限ちょうど（6回目）に消えれば、5回眠って通る", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, cleaned(t))
		withPre(t, h, preSet())

		stale := names(t, "Buckets", "Name", "tabp-sandbox-tfstate-111111111111-ap-northeast-1-an", pastRun+"-sandbox-tfstate-111111111111-ap-northeast-1-an")
		h.aws.Queue["s3api list-buckets"] = []replicatest.Result{stale, stale, stale, stale, stale}

		var slept []time.Duration
		h.d.sleep = func(d time.Duration) { slept = append(slept, d) }

		var out bytes.Buffer
		j := h.job(t, opts, &out)
		require.NoError(t, j.postcheck())
		assert.NoError(t, j.r.Result(), out.String())
		assert.Len(t, slept, postcheckAttempts-1)
		assert.Contains(t, out.String(), "削除の後の列挙を 6 回読んだ")
	})

	t.Run("読み直しの上限まで残れば、execute は1で results/postcheck に1を置き、最後の回の行だけを出す", func(t *testing.T) {
		t.Parallel()

		r := cleaned(t)
		r["s3api list-buckets"] = names(t, "Buckets", "Name", "tabp-sandbox-tfstate-111111111111-ap-northeast-1-an", pastRun+"-sandbox-tfstate-111111111111-ap-northeast-1-an")
		h := newHarness(t, r)
		withPre(t, h, preSet())

		slept := 0
		h.d.sleep = func(time.Duration) { slept++ }

		var out bytes.Buffer
		assert.Equal(t, 1, execute(postcheckArgs(), &out, h.d), out.String())
		assert.Equal(t, "1\n", string(h.fs.Files[filepath.Join(work, replica.ResultsDir, leftover.PostcheckStep)]))
		assert.Equal(t, postcheckAttempts-1, slept)
		assert.Equal(t, 1, strings.Count(out.String(), "削除の後の列挙を"))
		assert.Equal(t, 1, strings.Count(out.String(), "❌ 削除の後も、消してよい余剰が残っている\n診断: kind=residue; resource=s3-bucket; count=1\n"))
		assert.Equal(t, 1, strings.Count(out.String(), "✅ 削除の後に、消してよい余剰が残っていない\n診断: kind=residue; resource=iam-role; count=0\n"))
	})

	t.Run("照合の鍵の予定日が窓の外なら、読み直さずに NG", func(t *testing.T) {
		t.Parallel()

		r := cleaned(t)
		key(t, r, otherKey, "CUSTOMER", "PendingDeletion", now.Add(7*24*time.Hour), replicaTags(pastRun))
		h := newHarness(t, r)
		withPre(t, h, preSet())

		var out bytes.Buffer
		j := h.job(t, opts, &out)
		require.NoError(t, j.postcheck())
		assert.ErrorIs(t, j.r.Result(), replica.ErrNG)
		assert.Contains(t, out.String(), "削除の後の列挙を 1 回読んだ")
		assert.Contains(t, out.String(), "❌ 照合が余剰とした鍵の削除の予定日が、宣言の日数の窓の外")
	})

	t.Run("予約した鍵を参照する alias が在れば、読み直さずに NG で、execute は1で results/postcheck に1を置き、名前を出さない", func(t *testing.T) {
		t.Parallel()

		r := cleaned(t)
		r["kms list-aliases "+otherKey] = aliases(t, [2]string{"alias/other-team-key", otherKey})
		h := newHarness(t, r)
		withPre(t, h, preSet())

		var out bytes.Buffer
		assert.Equal(t, 1, execute(postcheckArgs(), &out, h.d), out.String())
		assert.Equal(t, "1\n", string(h.fs.Files[filepath.Join(work, replica.ResultsDir, leftover.PostcheckStep)]))
		assert.Contains(t, out.String(), "❌ 予約した鍵を参照する alias が在る（待機の内に所有者が削除を取り消す）\n診断: kind=residue; resource=kms-key; count=1\n")
		assert.Contains(t, out.String(), "削除の後の列挙を 1 回読んだ")
		assert.Equal(t, 1, strings.Count(strings.Join(h.aws.Calls, "\n"), "kms list-aliases --region "+region+" --key-id "+otherKey), "alias は1回だけ読む")
		assert.NotContains(t, out.String(), "other-team")
		assertPublic(t, out.String())
	})

	t.Run("予約した鍵を参照する alias が無ければ ✅ で通り、鍵ごとに region つきで読む", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, cleaned(t))
		withPre(t, h, preSet())

		var out bytes.Buffer
		assert.Equal(t, 0, execute(postcheckArgs(), &out, h.d), out.String())
		assert.Contains(t, out.String(), "✅ 予約した鍵を参照する alias が無い\n診断: kind=residue; resource=kms-key; count=1\n")
		assert.Contains(t, h.aws.Calls, "kms list-aliases --region "+region+" --key-id "+otherKey+" --output json")
	})

	for name, bad := range map[string]replicatest.Result{
		"要求が拒まれた":             {Err: replica.ErrAWS},
		"Aliases の欄が無い":       {Out: `{}`},
		"Aliases が null":      {Out: `{"Aliases":null}`},
		"続きの頁が在る（Truncated）":  {Out: `{"Aliases":[],"Truncated":true}`},
		"続きの頁が在る（NextMarker）": {Out: `{"Aliases":[],"NextMarker":"m"}`},
		"JSON でない":            {Out: `x`},
	} {
		t.Run("予約した鍵の alias の一覧で"+name+"なら2", func(t *testing.T) {
			t.Parallel()

			r := cleaned(t)
			r["kms list-aliases "+otherKey] = bad
			h := newHarness(t, r)
			withPre(t, h, preSet())

			var out bytes.Buffer
			assert.Equal(t, 2, execute(postcheckArgs(), &out, h.d), out.String())
			assert.Equal(t, "2\n", string(h.fs.Files[filepath.Join(work, replica.ResultsDir, leftover.PostcheckStep)]))
		})
	}

	t.Run("消さない余剰だけなら読み直さずに NG", func(t *testing.T) {
		t.Parallel()

		r := cleaned(t)
		r["iam list-roles"] = names(t, "Roles", "RoleName", "tabp-sandbox-ci-apply", "itsb-hand-made")
		h := newHarness(t, r)
		withPre(t, h, preSet())

		var out bytes.Buffer
		j := h.job(t, opts, &out)
		require.NoError(t, j.postcheck())
		assert.ErrorIs(t, j.r.Result(), replica.ErrNG)
		assert.Contains(t, out.String(), "削除の後の列挙を 1 回読んだ")
	})

	for name, setup := range map[string]func(h *harness){
		"照合の作業ファイルが無い": func(h *harness) { delete(h.fs.Files, filepath.Join(work, leftover.File)) },
		"照合の結果が2":      func(h *harness) { h.fs.Files[filepath.Join(work, replica.ResultsDir, leftover.Step)] = []byte("2\n") },
		"照合の結果が無い":     func(h *harness) { delete(h.fs.Files, filepath.Join(work, replica.ResultsDir, leftover.Step)) },
	} {
		t.Run(name+"なら2で、aws を起動しない", func(t *testing.T) {
			t.Parallel()

			h := newHarness(t, nil)
			withPre(t, h, preSet())
			setup(h)

			var out bytes.Buffer
			assert.Equal(t, 2, execute(postcheckArgs(), &out, h.d))
			assert.Empty(t, h.aws.Calls)
			assert.Equal(t, "2\n", string(h.fs.Files[filepath.Join(work, replica.ResultsDir, leftover.PostcheckStep)]))
		})
	}

	t.Run("照合の作業ファイルが TTL より古ければ2で、aws を起動しない", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)
		s := preSet()
		s.GeneratedAt = now.Add(-leftover.TTL - time.Second)
		withPre(t, h, s)

		var out bytes.Buffer
		assert.Equal(t, 2, execute(postcheckArgs(), &out, h.d))
		assert.Empty(t, h.aws.Calls)
	})

	t.Run("照合の region が -region と違えば2で、aws を起動しない", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)
		s := preSet()
		s.Region = "us-east-1"
		withPre(t, h, s)

		var out bytes.Buffer
		assert.Equal(t, 2, execute(postcheckArgs(), &out, h.d))
		assert.Empty(t, h.aws.Calls)
	})

	t.Run("列挙の失敗は読み直さずに返す", func(t *testing.T) {
		t.Parallel()

		r := cleaned(t)
		r["iam list-roles"] = replicatest.Result{Err: replica.ErrAWS}
		h := newHarness(t, r)
		withPre(t, h, preSet())

		var out bytes.Buffer
		require.ErrorIs(t, h.job(t, opts, &out).postcheck(), replica.ErrAWS)
	})

	t.Run("鍵の tag の続きの頁が在れば、読み直さずに replica.ErrResponse", func(t *testing.T) {
		t.Parallel()

		r := cleaned(t)
		r["kms list-resource-tags "+otherKey] = replicatest.Result{Out: `{"Tags":[{"TagKey":"tabp:run","TagValue":"` + pastRun + `"},{"TagKey":"tabp:usecase","TagValue":"state-backend"}],"Truncated":true}`}
		h := newHarness(t, r)
		withPre(t, h, preSet())

		var out bytes.Buffer
		require.ErrorIs(t, h.job(t, opts, &out).postcheck(), replica.ErrResponse)
	})

	t.Run("alias の列挙の失敗も、読み直さずに返す", func(t *testing.T) {
		t.Parallel()

		r := cleaned(t)
		h := newHarness(t, r)
		withPre(t, h, preSet())
		h.aws.Queue["kms list-aliases"] = []replicatest.Result{{Out: `{}`}}

		var out bytes.Buffer
		require.ErrorIs(t, h.job(t, opts, &out).postcheck(), replica.ErrResponse)
	})

	t.Run("alias の名前と参照先は、1回の読みごとに同じ1つの応答から取る", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, cleaned(t))
		withPre(t, h, preSet())

		alias := "alias/" + pastRun + "-sandbox-tfstate"
		h.aws.Queue["kms list-aliases"] = []replicatest.Result{
			aliases(t, [2]string{"alias/tabp-sandbox-tfstate", residentKey}, [2]string{alias, otherKey}),
			aliases(t, [2]string{"alias/tabp-sandbox-tfstate", residentKey}),
		}

		var slept []time.Duration
		h.d.sleep = func(d time.Duration) { slept = append(slept, d) }

		var out bytes.Buffer
		j := h.job(t, opts, &out)
		require.NoError(t, j.postcheck())
		assert.NoError(t, j.r.Result(), out.String())
		assert.Len(t, slept, 1, "1回目の応答の alias は残る余剰として読み直し、2回目の応答で消えたと読む")
		assert.Equal(t, 2, strings.Count(strings.Join(h.aws.Calls, "\n"), "kms list-aliases --region "+region+" --output json"), "読みごとに list-aliases は1回")
	})
}

func Test_checkPostcheck(t *testing.T) {
	t.Parallel()

	d := testDecl(t)

	check := func(inv inventory, targets map[string]string, pre leftover.Set) (string, bool, bool) {
		var out bytes.Buffer

		r := replica.NewReport(&out)
		settled, _ := checkPostcheck(r, d, pre, inv, targets, region, now)

		return out.String(), settled, r.Result() != nil
	}

	t.Run("削除待ちと確かめた鍵だけを返す（予約されなかった鍵と列挙に見えない鍵は外す）", func(t *testing.T) {
		t.Parallel()

		pre := newSet(nil, nil, nil, []string{ownKey, otherKey, pastKey})
		inv := inventory{keys: []replicaKey{
			{id: ownKey, run: pastRun, state: "PendingDeletion", deletion: now.Add(30 * 24 * time.Hour)},
			{id: otherKey, run: pastRun, state: "Enabled"},
		}}

		var out bytes.Buffer

		_, got := checkPostcheck(replica.NewReport(&out), d, pre, inv, map[string]string{}, region, now)
		assert.Equal(t, []string{ownKey}, got)
	})

	pending := func(id string, deletion time.Time) replicaKey {
		return replicaKey{id: id, run: pastRun, state: "PendingDeletion", deletion: deletion}
	}

	t.Run("何も残らず照合の鍵が窓の内側の削除待ちなら、落ち着いていて NG でない", func(t *testing.T) {
		t.Parallel()

		out, settled, ng := check(inventory{keys: []replicaKey{pending(otherKey, now.Add(30*24*time.Hour))}}, map[string]string{}, preSet())
		assert.True(t, settled)
		assert.False(t, ng, out)
	})

	t.Run("照合の鍵が無くても通る（0件）", func(t *testing.T) {
		t.Parallel()

		s := preSet()
		s.Deletable["kms-key"] = []string{}
		out, settled, ng := check(inventory{}, map[string]string{}, s)
		assert.True(t, settled)
		assert.False(t, ng)
		assert.Contains(t, out, "count=0")
	})

	t.Run("照合の鍵が削除待ちでなければ、落ち着いておらず NG", func(t *testing.T) {
		t.Parallel()

		out, settled, ng := check(inventory{keys: []replicaKey{{id: otherKey, run: pastRun, state: "Enabled"}}}, map[string]string{}, preSet())
		assert.False(t, settled)
		assert.True(t, ng)
		assert.Contains(t, out, "❌ 照合が余剰とした鍵が、削除待ちになっていない\n診断: kind=residue; resource=kms-key; state=Enabled; count=1\n")
	})

	t.Run("照合の鍵が見えなければ NG（読み直しで変わらない）", func(t *testing.T) {
		t.Parallel()

		out, settled, ng := check(inventory{}, map[string]string{}, preSet())
		assert.True(t, settled)
		assert.True(t, ng)
		assert.Contains(t, out, "❌ 照合が余剰とした鍵が、削除の後の列挙に見えない")
	})

	for name, c := range map[string]struct {
		deletion time.Time
		ok       bool
	}{
		"ちょうど窓の前の端":  {now.Add(29 * 24 * time.Hour), true},
		"窓の前の端の1秒前":  {now.Add(29*24*time.Hour - time.Second), false},
		"ちょうど窓の後の端":  {now.Add(31 * 24 * time.Hour), true},
		"窓の後の端の1秒後":  {now.Add(31*24*time.Hour + time.Second), false},
		"7日後（既定の待機）": {now.Add(7 * 24 * time.Hour), false},
	} {
		t.Run("照合の鍵の予定日が"+name, func(t *testing.T) {
			t.Parallel()

			out, settled, ng := check(inventory{keys: []replicaKey{pending(otherKey, c.deletion)}}, map[string]string{}, preSet())
			assert.True(t, settled)
			assert.Equal(t, !c.ok, ng, out)
		})
	}

	t.Run("消してよい余剰が残れば、落ち着いておらず NG", func(t *testing.T) {
		t.Parallel()

		out, settled, ng := check(inventory{roles: []string{pastRun + "-sandbox-ci-plan"}, keys: []replicaKey{pending(otherKey, now.Add(30*24*time.Hour))}}, map[string]string{}, preSet())
		assert.False(t, settled)
		assert.True(t, ng)
		assert.Contains(t, out, "❌ 削除の後も、消してよい余剰が残っている\n診断: kind=residue; resource=iam-role; count=1\n")
	})

	t.Run("消さない余剰が残れば、落ち着いていても NG", func(t *testing.T) {
		t.Parallel()

		out, settled, ng := check(inventory{buckets: []string{"itsb-hand-made"}}, map[string]string{}, newSet(nil, nil, nil, nil))
		assert.True(t, settled)
		assert.True(t, ng)
		assert.Contains(t, out, "❌ 余剰: 所有の根拠を確かめられないか")
	})
}

func Test_job_checkKeyAliases(t *testing.T) {
	t.Parallel()

	check := func(t *testing.T, r map[string]replicatest.Result, keys ...string) (string, bool, error) {
		t.Helper()

		h := newHarness(t, r)

		var out bytes.Buffer

		j := h.job(t, options{mode: "postcheck", decl: "decl.json", region: region, work: work}, &out)
		err := j.checkKeyAliases(keys)
		assertPublic(t, out.String())

		return out.String(), j.r.Result() != nil, err
	}

	empty := replicatest.Result{Out: `{"Aliases":[]}`}

	t.Run("どの鍵も alias に参照されていなければ ✅ で、鍵の数を出す", func(t *testing.T) {
		t.Parallel()

		out, ng, err := check(t, map[string]replicatest.Result{"kms list-aliases " + ownKey: empty, "kms list-aliases " + otherKey: empty}, ownKey, otherKey)
		require.NoError(t, err)
		assert.False(t, ng)
		assert.Contains(t, out, "✅ 予約した鍵を参照する alias が無い\n診断: kind=residue; resource=kms-key; count=2\n")
	})

	t.Run("alias に参照される鍵の数を NG で数える", func(t *testing.T) {
		t.Parallel()

		out, ng, err := check(t, map[string]replicatest.Result{
			"kms list-aliases " + ownKey:   aliases(t, [2]string{"alias/a", ownKey}, [2]string{"alias/b", ownKey}),
			"kms list-aliases " + otherKey: empty,
		}, ownKey, otherKey)
		require.NoError(t, err)
		assert.True(t, ng)
		assert.Contains(t, out, "❌ 予約した鍵を参照する alias が在る（待機の内に所有者が削除を取り消す）\n診断: kind=residue; resource=kms-key; count=1\n")
	})

	t.Run("鍵が0本なら aws を起動せずに ✅", func(t *testing.T) {
		t.Parallel()

		out, ng, err := check(t, nil)
		require.NoError(t, err)
		assert.False(t, ng)
		assert.Contains(t, out, "count=0")
	})

	t.Run("読めない応答では、残りの鍵を読まずに replica.ErrResponse", func(t *testing.T) {
		t.Parallel()

		_, _, err := check(t, map[string]replicatest.Result{"kms list-aliases " + ownKey: {Out: `{"Aliases":null}`}}, ownKey, otherKey)
		require.ErrorIs(t, err, replica.ErrResponse)
	})
}
