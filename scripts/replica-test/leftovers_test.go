package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica/replicatest"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/leftover"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func aliases(t *testing.T, pairs ...[2]string) replicatest.Result {
	t.Helper()

	items := []map[string]string{}
	for _, p := range pairs {
		items = append(items, map[string]string{"AliasName": p[0], "TargetKeyId": p[1]})
	}

	return replicatest.Result{Out: toJSON(t, map[string]any{"Aliases": items})}
}

// stranded は、打ち切られた過去の run の複製が丸ごと残った応答: Bucket・role・alias と、削除待ちでない鍵。
func stranded(t *testing.T) map[string]replicatest.Result {
	t.Helper()

	r := destroyed(t)
	r["s3api list-buckets"] = names(t, "Buckets", "Name", "tabp-sandbox-tfstate-111111111111-ap-northeast-1-an", pastRun+"-sandbox-tfstate-111111111111-ap-northeast-1-an")
	r["iam list-roles"] = names(t, "Roles", "RoleName", "tabp-sandbox-ci-apply", pastRun+"-sandbox-ci-plan")
	r["kms list-aliases"] = aliases(t, [2]string{"alias/tabp-sandbox-tfstate", residentKey}, [2]string{"alias/" + pastRun + "-sandbox-tfstate", otherKey}, [2]string{"alias/aws/s3", awsKey})
	r["kms list-keys"] = listKeys(t, ownKey, pastKey, otherKey, residentKey, awsKey)
	key(t, r, otherKey, "CUSTOMER", "Enabled", time.Time{}, replicaTags(pastRun))

	return r
}

// 名前の形は宣言から組む（replica.Declaration の Form）。ここでは、実物と同じ宣言の形が、fixture の名前だけを受けることを見る。
func Test_declarationForms(t *testing.T) {
	t.Parallel()

	d := testDecl(t)
	bucket, role, alias := d.Form("s3-bucket", region), d.Form("iam-role", region), d.Form("kms-alias", region)

	assert.True(t, bucket.MatchString(pastRun+"-sandbox-tfapply-111111111111-ap-northeast-1-an"))
	assert.False(t, bucket.MatchString(pastRun+"-sandbox-tfapply-111111111111-us-east-1-an"), "別の region の Bucket")
	assert.False(t, bucket.MatchString(pastRun+"-dev-tfapply-111111111111-ap-northeast-1-an"), "sandbox の外の env")
	assert.False(t, bucket.MatchString(pastRun+"-sandbox-other-111111111111-ap-northeast-1-an"))
	assert.False(t, bucket.MatchString("itsb1234567890abc-sandbox-tfstate-111111111111-ap-northeast-1-an"), "project が16文字を超える")

	for _, r := range []string{"plan", "apply-identity", "unlock-identity", "unlock"} {
		assert.True(t, role.MatchString(pastRun+"-sandbox-ci-"+r), "fixture の role: "+r)
	}

	for _, r := range []string{"audit", "integration", "cleanup", "plan-x", "unlock-", "apply"} {
		assert.False(t, role.MatchString(pastRun+"-sandbox-ci-"+r), "fixture が作らない role: "+r)
	}

	assert.False(t, role.MatchString(pastRun+"-sandbox-ops-x"))
	assert.True(t, alias.MatchString("alias/"+pastRun+"-sandbox-tfstate"))
	assert.True(t, alias.MatchString("alias/"+pastRun+"-sandbox-tfoutput"))
	assert.False(t, alias.MatchString("alias/"+pastRun+"-sandbox-tfstate-x"))
}

func Test_listAliases(t *testing.T) {
	t.Parallel()

	call := func(t *testing.T, r replicatest.Result) ([]string, map[string]string, error) {
		t.Helper()

		return listAliases(replicatest.NewFakeAWS(t, map[string]replicatest.Result{"kms list-aliases": r}).Run, "alias/"+testDecl(t).NamePrefix, region)
	}

	t.Run("接頭辞の alias の名前と参照先を、同じ応答から返す", func(t *testing.T) {
		t.Parallel()
		names, got, err := call(t, aliases(t, [2]string{"alias/" + pastRun + "-sandbox-tfstate", otherKey}, [2]string{"alias/aws/s3", awsKey}, [2]string{"alias/itsbx", ""}))
		require.NoError(t, err)
		assert.Equal(t, []string{"alias/" + pastRun + "-sandbox-tfstate", "alias/itsbx"}, names)
		assert.Equal(t, map[string]string{"alias/" + pastRun + "-sandbox-tfstate": otherKey, "alias/itsbx": ""}, got)
	})

	for name, r := range map[string]replicatest.Result{
		"空の一覧":                {Out: `{"Aliases":[]}`},
		"一覧の欄が無い":             {Out: `{}`},
		"一覧が null":            {Out: `{"Aliases":null}`},
		"JSON でない":            {Out: `x`},
		"AliasName が無い要素":     {Out: `{"Aliases":[{"TargetKeyId":"x"}]}`},
		"AliasName が空の要素":     {Out: `{"Aliases":[{"AliasName":"","TargetKeyId":"x"},{"AliasName":"alias/aws/s3"}]}`},
		"AliasName が空白の要素":    {Out: `{"Aliases":[{"AliasName":" "},{"AliasName":"alias/aws/s3"}]}`},
		"続きの頁が在る（Truncated）":  {Out: `{"Aliases":[{"AliasName":"alias/aws/s3"}],"Truncated":true}`},
		"続きの頁が在る（NextMarker）": {Out: `{"Aliases":[{"AliasName":"alias/aws/s3"}],"NextMarker":"m"}`},
	} {
		t.Run(name+"なら、0件と読まずに replica.ErrResponse", func(t *testing.T) {
			t.Parallel()
			_, _, err := call(t, r)
			require.ErrorIs(t, err, replica.ErrResponse)
		})
	}

	t.Run("aws の失敗を返す", func(t *testing.T) {
		t.Parallel()
		_, _, err := call(t, replicatest.Result{Err: replica.ErrAWS})
		require.ErrorIs(t, err, replica.ErrAWS)
	})
}

func Test_classify(t *testing.T) {
	t.Parallel()

	d := testDecl(t)

	t.Run("複製の形の資源を消してよい余剰に、形に当たらないものと予約し直せない鍵を消さない余剰に分ける", func(t *testing.T) {
		t.Parallel()

		inv := inventory{
			buckets: []string{pastRun + "-sandbox-tfstate-111111111111-ap-northeast-1-an", "itsb-hand-made"},
			roles:   []string{pastRun + "-sandbox-ci-plan", "itsbx"},
			keys: []replicaKey{
				{id: otherKey, run: pastRun, state: "Enabled"},
				{id: ownKey, run: thisRun, state: "PendingDeletion", deletion: now.Add(time.Hour)},
				{id: pastKey, run: thisRun, state: "PendingDeletion", deletion: now.Add(time.Hour)},
				{id: "66666666-6666-4666-8666-666666666666", run: thisRun, state: "PendingDeletion", deletion: now.Add(time.Hour)},
				{id: residentKey, run: pastRun, state: "PendingDeletion", deletion: now},
				{id: awsKey, run: "", state: "Enabled"},
			},
		}
		targets := map[string]string{
			"alias/" + pastRun + "-sandbox-tfstate":  otherKey,
			"alias/" + pastRun + "-sandbox-tfoutput": otherKey,
			"alias/" + thisRun + "-sandbox-tfstate":  "99999999-9999-4999-8999-999999999999",
		}

		got, kept := classify(d, inv, targets, region, now)
		want := newSet(
			[]string{pastRun + "-sandbox-tfstate-111111111111-ap-northeast-1-an"}, []string{pastRun + "-sandbox-ci-plan"},
			map[string]string{"alias/" + pastRun + "-sandbox-tfoutput": otherKey, "alias/" + pastRun + "-sandbox-tfstate": otherKey},
			[]string{otherKey},
		)
		want.Undeletable = map[string]int{"s3-bucket": 1, "iam-role": 1, "kms-key": 3, "kms-alias": 1}
		assert.Equal(t, want, got)
		assert.ElementsMatch(t, []held{
			{Resource: "s3-bucket", ID: "itsb-hand-made", Reason: heldNameForm},
			{Resource: "iam-role", ID: "itsbx", Reason: heldNameForm},
			{Resource: "kms-key", ID: "66666666-6666-4666-8666-666666666666", State: "PendingDeletion", Reason: heldOverCount},
			{Resource: "kms-key", ID: residentKey, State: "PendingDeletion", Reason: heldExpired},
			{Resource: "kms-key", ID: awsKey, State: "Enabled", Reason: heldRunTag},
			{Resource: "kms-alias", ID: "alias/" + thisRun + "-sandbox-tfstate", Reason: heldTarget},
		}, kept)
	})

	t.Run("multi-Region の鍵（MultiRegion か mrk- の ID）は状態を問わず消さない余剰で、ほかの消してよい余剰は作業ファイルの形に収まる", func(t *testing.T) {
		t.Parallel()

		inv := inventory{
			roles: []string{pastRun + "-sandbox-ci-plan"},
			keys: []replicaKey{
				{id: otherKey, run: pastRun, state: "Enabled"},
				{id: mrkKey, run: pastRun, state: "Enabled", multi: true},
				{id: "mrk-77777777777777777777777777777777", run: pastRun, state: "PendingDeletion", deletion: now.Add(time.Hour)},
				{id: pastKey, run: pastRun, state: "Disabled", multi: true},
			},
		}
		targets := map[string]string{"alias/" + pastRun + "-sandbox-tfstate": otherKey, "alias/" + pastRun + "-sandbox-tfoutput": mrkKey}

		got, kept := classify(d, inv, targets, region, now)
		assert.Equal(t, []string{otherKey}, got.IDs("kms-key"))
		assert.Equal(t, []string{"alias/" + pastRun + "-sandbox-tfstate"}, got.IDs("kms-alias"))
		assert.Equal(t, map[string]string{"alias/" + pastRun + "-sandbox-tfstate": otherKey}, got.AliasTargets)
		assert.Equal(t, []string{pastRun + "-sandbox-ci-plan"}, got.IDs("iam-role"))
		assert.Equal(t, map[string]int{"kms-key": 3, "kms-alias": 1}, got.Undeletable)
		assert.ElementsMatch(t, []held{
			{Resource: "kms-key", ID: mrkKey, State: "Enabled", Reason: heldMulti},
			{Resource: "kms-key", ID: "mrk-77777777777777777777777777777777", State: "PendingDeletion", Reason: heldMulti},
			{Resource: "kms-key", ID: pastKey, State: "Disabled", Reason: heldMulti},
			{Resource: "kms-alias", ID: "alias/" + pastRun + "-sandbox-tfoutput", Reason: heldTarget},
		}, kept)

		_, err := leftover.Marshal(got)
		require.NoError(t, err)
	})

	t.Run("run の tag が形に当たらない multi-Region の鍵は、run の tag の理由で消さない", func(t *testing.T) {
		t.Parallel()

		_, kept := classify(d, inventory{keys: []replicaKey{{id: mrkKey, run: "", state: "Enabled", multi: true}}}, map[string]string{}, region, now)
		assert.Equal(t, []held{{Resource: "kms-key", ID: mrkKey, State: "Enabled", Reason: heldRunTag}}, kept)
	})

	t.Run("消さない alias の理由は、名前の形が先で、参照先が後", func(t *testing.T) {
		t.Parallel()

		_, kept := classify(d, inventory{keys: []replicaKey{{id: otherKey, run: pastRun, state: "Enabled"}}}, map[string]string{
			"alias/itsbx":                           otherKey,
			"alias/" + pastRun + "-sandbox-tfstate": residentKey,
		}, region, now)
		assert.ElementsMatch(t, []held{
			{Resource: "kms-alias", ID: "alias/itsbx", Reason: heldNameForm},
			{Resource: "kms-alias", ID: "alias/" + pastRun + "-sandbox-tfstate", Reason: heldTarget},
		}, kept)
	})

	t.Run("fixture が作らない後ろの role は、複製の形の接頭辞でも消さない余剰", func(t *testing.T) {
		t.Parallel()

		got, _ := classify(d, inventory{roles: []string{pastRun + "-sandbox-ci-audit", pastRun + "-sandbox-ci-unlock"}}, map[string]string{}, region, now)
		assert.Equal(t, []string{pastRun + "-sandbox-ci-unlock"}, got.IDs("iam-role"))
		assert.Equal(t, map[string]int{"iam-role": 1}, got.Undeletable)
	})

	t.Run("余剰が無ければ、すべての欄が空で消さない余剰も無い", func(t *testing.T) {
		t.Parallel()

		got, kept := classify(d, inventory{keys: []replicaKey{{id: ownKey, run: thisRun, state: "PendingDeletion", deletion: now.Add(time.Hour)}}}, map[string]string{}, region, now)
		assert.Equal(t, 0, got.Count())
		assert.Empty(t, got.Undeletable)
		assert.Empty(t, kept)
		_, err := leftover.Marshal(got)
		require.NoError(t, err)
	})

	t.Run("分けた時刻は now の UTC", func(t *testing.T) {
		t.Parallel()

		got, _ := classify(d, inventory{}, map[string]string{}, region, now.In(time.FixedZone("JST", 9*60*60)))
		assert.Equal(t, time.UTC, got.GeneratedAt.Location())
		assert.True(t, got.GeneratedAt.Equal(now))
	})

	t.Run("run ごとの削除待ちの境界: 宣言の kms-key の本数（2）までは消さない余剰に数えず、3本目から数える", func(t *testing.T) {
		t.Parallel()

		pending := func(id string) replicaKey {
			return replicaKey{id: id, run: thisRun, state: "PendingDeletion", deletion: now.Add(time.Hour)}
		}
		two, _ := classify(d, inventory{keys: []replicaKey{pending(ownKey), pending(pastKey)}}, map[string]string{}, region, now)
		assert.Empty(t, two.Undeletable)
		three, _ := classify(d, inventory{keys: []replicaKey{pending(ownKey), pending(pastKey), pending(otherKey)}}, map[string]string{}, region, now)
		assert.Equal(t, map[string]int{"kms-key": 1}, three.Undeletable)
	})

	t.Run("予定日の境界: now ちょうどは過ぎたと数え、1秒後は削除待ちの1本", func(t *testing.T) {
		t.Parallel()

		at, _ := classify(d, inventory{keys: []replicaKey{{id: ownKey, run: thisRun, state: "PendingDeletion", deletion: now}}}, map[string]string{}, region, now)
		assert.Equal(t, map[string]int{"kms-key": 1}, at.Undeletable)
		after, _ := classify(d, inventory{keys: []replicaKey{{id: ownKey, run: thisRun, state: "PendingDeletion", deletion: now.Add(time.Second)}}}, map[string]string{}, region, now)
		assert.Empty(t, after.Undeletable)
	})
}

func Test_job_leftovers(t *testing.T) {
	t.Parallel()

	opts := options{mode: "leftovers", decl: "decl.json", region: region, work: work}

	t.Run("打ち切られた run の複製を作業ファイルへ書き、公開の面には件数だけを出す", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, stranded(t))
		var out bytes.Buffer
		err := h.job(t, opts, &out).leftovers()
		require.NoError(t, err)
		assertPublic(t, out.String())

		raw := h.fs.Files[filepath.Join(work, leftover.File)]
		require.NotEmpty(t, raw)
		set, perr := leftover.Parse(raw)
		require.NoError(t, perr)
		assert.Equal(t, []string{pastRun + "-sandbox-tfstate-111111111111-ap-northeast-1-an"}, set.IDs("s3-bucket"))
		assert.Equal(t, []string{pastRun + "-sandbox-ci-plan"}, set.IDs("iam-role"))
		assert.Equal(t, []string{"alias/" + pastRun + "-sandbox-tfstate"}, set.IDs("kms-alias"))
		assert.Equal(t, map[string]string{"alias/" + pastRun + "-sandbox-tfstate": otherKey}, set.AliasTargets)
		assert.Equal(t, []string{otherKey}, set.IDs("kms-key"))
		assert.Equal(t, now, set.GeneratedAt)
		assert.Equal(t, 0o600, int(h.fs.Perms[filepath.Join(work, leftover.File)]))
		assert.Equal(t, 1, strings.Count(strings.Join(h.aws.Calls, "\n"), "kms list-aliases"), "alias の名前と参照先は1つの応答から取る")
	})

	t.Run("multi-Region の鍵が在っても、ほかの消してよい余剰を作業ファイルへ書き、その鍵を消さない余剰に数えて NG", func(t *testing.T) {
		t.Parallel()

		r := stranded(t)
		r["kms list-keys"] = listKeys(t, ownKey, pastKey, otherKey, residentKey, awsKey, mrkKey)
		key(t, r, mrkKey, "CUSTOMER", "Enabled", time.Time{}, replicaTags(pastRun))
		r["kms describe-key "+mrkKey] = replicatest.Result{Out: toJSON(t, map[string]any{"KeyMetadata": map[string]any{"KeyId": mrkKey, "KeyManager": "CUSTOMER", "KeyState": "Enabled", "MultiRegion": true}})}
		h := newHarness(t, r)

		var out bytes.Buffer
		require.ErrorIs(t, h.job(t, opts, &out).leftovers(), replica.ErrNG)
		assertPublic(t, out.String())

		set, err := leftover.Parse(h.fs.Files[filepath.Join(work, leftover.File)])
		require.NoError(t, err)
		assert.Equal(t, []string{otherKey}, set.IDs("kms-key"))
		assert.Equal(t, map[string]int{"kms-key": 1}, set.Undeletable)
	})

	t.Run("消さない余剰があれば NG にするが、消してよい余剰は作業ファイルへ書く", func(t *testing.T) {
		t.Parallel()

		r := stranded(t)
		r["iam list-roles"] = names(t, "Roles", "RoleName", pastRun+"-sandbox-ci-plan", "itsb-hand-made")
		h := newHarness(t, r)
		var out bytes.Buffer
		require.ErrorIs(t, h.job(t, opts, &out).leftovers(), replica.ErrNG)
		assert.Contains(t, out.String(), "❌ 余剰: 所有の根拠を確かめられないか")
		assertPublic(t, out.String())
		set, err := leftover.Parse(h.fs.Files[filepath.Join(work, leftover.File)])
		require.NoError(t, err)
		assert.Equal(t, []string{pastRun + "-sandbox-ci-plan"}, set.IDs("iam-role"))
		assert.Equal(t, map[string]int{"iam-role": 1}, set.Undeletable)
	})

	t.Run("余剰が無ければ空の作業ファイルを書き、通る", func(t *testing.T) {
		t.Parallel()

		r := destroyed(t)
		r["kms list-aliases"] = aliases(t, [2]string{"alias/tabp-sandbox-tfstate", residentKey})
		h := newHarness(t, r)
		var out bytes.Buffer
		require.NoError(t, h.job(t, opts, &out).leftovers())
		set, err := leftover.Parse(h.fs.Files[filepath.Join(work, leftover.File)])
		require.NoError(t, err)
		assert.Equal(t, 0, set.Count())
		assert.Contains(t, out.String(), "✅ 消してよい余剰")
	})

	t.Run("列挙の失敗では作業ファイルを書かない", func(t *testing.T) {
		t.Parallel()

		r := stranded(t)
		r["iam list-roles"] = replicatest.Result{Err: replica.ErrAWS}
		h := newHarness(t, r)
		var out bytes.Buffer
		require.ErrorIs(t, h.job(t, opts, &out).leftovers(), replica.ErrAWS)
		assert.NotContains(t, h.fs.Files, filepath.Join(work, leftover.File))
	})

	t.Run("鍵の tag の値が欠けた応答では、作業ファイルを書かずに replica.ErrResponse", func(t *testing.T) {
		t.Parallel()

		r := stranded(t)
		r["kms list-resource-tags "+otherKey] = replicatest.Result{Out: `{"Tags":[{"TagKey":"tabp:run","TagValue":"` + pastRun + `"},{"TagKey":"tabp:usecase"}]}`}
		h := newHarness(t, r)
		var out bytes.Buffer
		require.ErrorIs(t, h.job(t, opts, &out).leftovers(), replica.ErrResponse)
		assert.NotContains(t, h.fs.Files, filepath.Join(work, leftover.File))
	})

	t.Run("作業ファイルを書けなければ replica.ErrPrecondition", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, stranded(t))
		h.fs.FailWrite[filepath.Join(work, leftover.File)] = true
		var out bytes.Buffer
		require.ErrorIs(t, h.job(t, opts, &out).leftovers(), replica.ErrPrecondition)
	})

	t.Run("宣言を読めずに落ちた起動は、前の作業ファイルを残さず結果を2にする", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)
		h.fs.Files[filepath.Join(work, leftover.File)] = []byte("{}")
		h.fs.Files[filepath.Join(work, replica.ResultsDir, leftover.Step)] = []byte("0\n")
		delete(h.fs.Files, "decl.json")

		var out bytes.Buffer
		code := execute([]string{"leftovers", "-decl", "decl.json", "-region", region, "-work", work}, &out, h.d)
		assert.Equal(t, 2, code)
		assert.NotContains(t, h.fs.Files, filepath.Join(work, leftover.File))
		assert.Equal(t, "2\n", string(h.fs.Files[filepath.Join(work, replica.ResultsDir, leftover.Step)]))
	})

	t.Run("前の作業ファイルを消せなければ、宣言も aws も読まずに2", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)
		h.fs.Files[filepath.Join(work, leftover.File)] = []byte("{}")
		h.fs.FailRemove = true

		var out bytes.Buffer
		code := execute([]string{"leftovers", "-decl", "decl.json", "-region", region, "-work", work}, &out, h.d)
		assert.Equal(t, 2, code)
		assert.Empty(t, h.aws.Calls)
	})

	t.Run("入口は -run を要らず、結果を results/leftovers に置く", func(t *testing.T) {
		t.Parallel()

		o, err := parseArgs([]string{"leftovers", "-decl", "decl.json", "-region", region, "-work", work}, func(string) string { return "" })
		require.NoError(t, err)
		assert.Equal(t, leftover.Step, o.step())
		_, err = parseArgs([]string{"leftovers", "-decl", "decl.json", "-region", region, "-work", work, "-run", thisRun}, func(string) string { return "" })
		require.ErrorIs(t, err, errUsage)
	})
}

func Test_resetLeftovers(t *testing.T) {
	t.Parallel()

	file := filepath.Join(work, leftover.File)
	result := filepath.Join(work, replica.ResultsDir, leftover.Step)
	postcheckResult := filepath.Join(work, replica.ResultsDir, leftover.PostcheckStep)

	t.Run("前の作業ファイルを消し、照合と削除の後の照合の結果を2で置き直す", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)
		h.fs.Files[file] = []byte("{}")
		h.fs.Files[result] = []byte("0\n")
		h.fs.Files[postcheckResult] = []byte("0\n")
		require.NoError(t, resetLeftovers(h.d, work))
		assert.NotContains(t, h.fs.Files, file)
		assert.Equal(t, "2\n", string(h.fs.Files[result]))
		assert.Equal(t, "2\n", string(h.fs.Files[postcheckResult]))
	})

	t.Run("削除の後の照合の結果を書けなければ replica.ErrPrecondition", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)
		h.fs.FailWrite[postcheckResult] = true
		require.ErrorIs(t, resetLeftovers(h.d, work), replica.ErrPrecondition)
	})

	t.Run("作業ファイルが無くても結果を2で置く", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)
		require.NoError(t, resetLeftovers(h.d, work))
		assert.Equal(t, "2\n", string(h.fs.Files[result]))
	})

	t.Run("消せなければ replica.ErrPrecondition で、結果を書かない", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)
		h.fs.Files[file] = []byte("{}")
		h.fs.FailRemove = true
		require.ErrorIs(t, resetLeftovers(h.d, work), replica.ErrPrecondition)
		assert.NotContains(t, h.fs.Files, result)
	})

	t.Run("結果を書けなければ replica.ErrPrecondition", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)
		h.fs.FailWrite[result] = true
		require.ErrorIs(t, resetLeftovers(h.d, work), replica.ErrPrecondition)
	})
}

func Test_run_cleanupWithoutDeletes(t *testing.T) {
	t.Parallel()

	for _, mode := range []string{"leftovers", "postcheck"} {
		t.Run(mode+" は、消す種類を宣言しない usecase では、aws を起動せず replica.ErrPrecondition", func(t *testing.T) {
			t.Parallel()

			h := newHarness(t, nil)
			h.d.readFile = func(path string) ([]byte, error) {
				if path != "decl.json" {
					t.Errorf("宣言のほかを読んだ: %s", path)
				}

				return []byte(noDeleteJSON), nil
			}

			var out bytes.Buffer

			_, err := run([]string{mode, "-decl", "decl.json", "-region", region, "-work", work}, &out, h.d)
			require.ErrorIs(t, err, replica.ErrPrecondition)
			assert.Empty(t, h.aws.Calls)
		})
	}
}
