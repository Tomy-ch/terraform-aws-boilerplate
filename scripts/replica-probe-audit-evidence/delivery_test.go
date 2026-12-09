package main

import (
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica/replicatest"
)

const (
	listKey      = "s3api list-object-versions " + vaultBucket + " " + prefix
	versionKey   = vaultBucket + " " + objectKey + " " + versionID
	retentionKey = "s3api get-object-retention " + versionKey
	holdKey      = "s3api put-object-legal-hold " + versionKey
	putRetention = "s3api put-object-retention " + versionKey
	deleteKey    = "s3api delete-object " + versionKey

	listCall = "s3api list-object-versions --bucket " + vaultBucket + " --prefix " + prefix + " --max-items 10" + tail
	onVer    = " --bucket " + vaultBucket + " --key " + objectKey + " --version-id " + versionID

	// readUntilUTC は readUntil を、extendedUntil は now から extendedRetention 後を、要求に書く字面。
	readUntilUTC  = "2026-12-06T00:13:00.8Z"
	extendedUntil = "2026-12-08T00:30:00Z"
)

// readUntil は、応答が返す保持の期限。最終更新から1日ちょうどにせず（許す幅の内で3分と秒未満だけ後ろ）、時刻帯も UTC に
// しない。読んだ期限をそのまま、秒未満を落とさずに UTC で要求へ書くことを、要求の字面で見分ける。
var readUntil = modified.Add(24*time.Hour + 3*time.Minute + 800*time.Millisecond).In(time.FixedZone("JST", 9*60*60))

func ptr(s string) *string { return &s }

func versions(t *testing.T, key, id string, lastModified any) string {
	t.Helper()

	return toJSON(t, map[string]any{"Versions": []map[string]any{{"Key": key, "VersionId": id, "LastModified": lastModified}}})
}

func retentionOut(t *testing.T, mode string, until time.Time) string {
	t.Helper()

	return toJSON(t, map[string]any{"Retention": map[string]string{"Mode": mode, "RetainUntilDate": until.Format(time.RFC3339Nano)}})
}

// deliveryResponses は、trail の配信が届いていて、保持と拒否が期待どおりの sandbox の応答。
func deliveryResponses(t *testing.T) map[string]replicatest.Result {
	t.Helper()

	return map[string]replicatest.Result{
		listKey:      {Out: versions(t, objectKey, versionID, modified.Format(time.RFC3339))},
		retentionKey: {Out: retentionOut(t, "GOVERNANCE", readUntil)},
		holdKey:      resourceDeny("PutObjectLegalHold", "s3:PutObjectLegalHold"),
		putRetention: resourceDeny("PutObjectRetention", "s3:PutObjectRetention"),
		deleteKey:    resourceDeny("DeleteObject", "s3:DeleteObjectVersion"),
	}
}

// deliveryHarness は、記録と、retention の段の合格の結果を持つ harness。
func deliveryHarness(t *testing.T, r map[string]replicatest.Result) *harness {
	t.Helper()

	return newHarness(t, r).withRecord(t, testRecord()).withResult(retentionStep, "0\n")
}

// wantDeliveryCalls は、すべてが期待どおりのときに delivery の段が送る要求の列。
func wantDeliveryCalls() []string {
	return []string{
		listCall,
		"s3api get-object-retention" + onVer + tail,
		"s3api put-object-legal-hold" + onVer + " --legal-hold Status=OFF" + tail,
		"s3api put-object-retention" + onVer + ` --retention {"Mode":"GOVERNANCE","RetainUntilDate":"` + extendedUntil + `"}` + tail,
		"s3api delete-object" + onVer + tail,
		"s3api delete-object" + onVer + " --bypass-governance-retention" + tail,
		"s3api put-object-retention" + onVer + ` --retention {"Mode":"COMPLIANCE","RetainUntilDate":"` + readUntilUTC + `"}` + tail,
	}
}

// wantWeakeningArgs は、保持を弱める5つの要求の、引数の列（境界つき）。
func wantWeakeningArgs() [][]string {
	on := []string{"--bucket", vaultBucket, "--key", objectKey, "--version-id", versionID}
	end := []string{"--region", region, "--output", "json"}
	call := func(op string, extra ...string) []string {
		args := append([]string{"s3api", op}, on...)

		return append(append(args, extra...), end...)
	}

	return [][]string{
		call("put-object-legal-hold", "--legal-hold", "Status=OFF"),
		call("put-object-retention", "--retention", `{"Mode":"GOVERNANCE","RetainUntilDate":"`+extendedUntil+`"}`),
		call("delete-object"),
		call("delete-object", "--bypass-governance-retention"),
		call("put-object-retention", "--retention", `{"Mode":"COMPLIANCE","RetainUntilDate":"`+readUntilUTC+`"}`),
	}
}

func Test_delivery(t *testing.T) {
	t.Parallel()

	wantCalls := wantDeliveryCalls()

	t.Run("届いた版の保持を読み、保持を弱める要求が、破棄を妨げない順に明示の Deny で拒まれることを確かめる", func(t *testing.T) {
		t.Parallel()

		h := deliveryHarness(t, deliveryResponses(t))
		c := &fakeClock{}

		out, err, res := runStage(t, h, stageArgs("delivery"), delivery(c.clock()))
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Equal(t, 7, strings.Count(out, "✅"))
		assert.NotContains(t, out, "⚠️")
		assert.Equal(t, wantCalls, h.aws.Calls)
		assert.Equal(t, append([][]string{
			{"s3api", "list-object-versions", "--bucket", vaultBucket, "--prefix", prefix, "--max-items", "10", "--region", region, "--output", "json"},
			{"s3api", "get-object-retention", "--bucket", vaultBucket, "--key", objectKey, "--version-id", versionID, "--region", region, "--output", "json"},
		}, wantWeakeningArgs()...), h.aws.CallArgs)
		assert.Empty(t, c.slept)
	})

	t.Run("配信が後から届けば、間隔を空けて読み直してから確かめる", func(t *testing.T) {
		t.Parallel()

		h := deliveryHarness(t, deliveryResponses(t))
		h.aws.Queue[listKey] = []replicatest.Result{{Out: ""}, {Out: `{"RequestCharged":null}`}, {Out: `{"Versions":[]}`}}
		c := &fakeClock{}

		out, err, res := runStage(t, h, stageArgs("delivery"), delivery(c.clock()))
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Equal(t, 7, strings.Count(out, "✅"))
		assert.Equal(t, []time.Duration{deliveryInterval, deliveryInterval, deliveryInterval}, c.slept)
		assert.Equal(t, append([]string{listCall, listCall, listCall}, wantCalls...), h.aws.Calls)
	})

	t.Run("配信が上限の回まで届かなければ、判定できないで終え、確かめを1つも出さない", func(t *testing.T) {
		t.Parallel()

		h := deliveryHarness(t, map[string]replicatest.Result{listKey: {Out: "{}"}})
		c := &fakeClock{}

		out, err, res := runStage(t, h, stageArgs("delivery"), delivery(c.clock()))
		require.ErrorIs(t, err, errNotDelivered)
		require.NoError(t, res)
		assert.NotContains(t, out, "✅")
		assert.Len(t, h.aws.Calls, deliveryAttempts)
		assert.Len(t, c.slept, deliveryAttempts-1)
	})

	t.Run("prefix の下にログの形でない版しか無ければ、判定できないで終え、確かめも保持を書く要求も出さない", func(t *testing.T) {
		t.Parallel()

		h := deliveryHarness(t, map[string]replicatest.Result{listKey: {Out: versions(t, prefix, versionID, modified.Format(time.RFC3339))}})

		out, err, res := runStage(t, h, stageArgs("delivery"), delivery((&fakeClock{}).clock()))
		require.ErrorIs(t, err, errNotDelivered)
		require.NoError(t, res)
		assert.NotContains(t, out, "✅")
		assert.Contains(t, out, skippedNote)
		assert.Len(t, h.aws.Calls, deliveryAttempts)
	})

	for name, c := range map[string]struct {
		mode  string
		until time.Time
		ok    bool
	}{
		"期限が最終更新から1日より許す幅だけ短い":   {"GOVERNANCE", modified.Add(24*time.Hour - retainTolerance), true},
		"期限が最終更新から1日より許す幅を超えて短い": {"GOVERNANCE", modified.Add(24*time.Hour - retainTolerance - time.Second), false},
		"期限が最終更新から1日より許す幅だけ長い":   {"GOVERNANCE", modified.Add(24*time.Hour + retainTolerance), true},
		"期限が最終更新から1日より許す幅を超えて長い": {"GOVERNANCE", modified.Add(24*time.Hour + retainTolerance + time.Second), false},
		"mode が COMPLIANCE": {"COMPLIANCE", modified.Add(24 * time.Hour), false},
		"mode が空":           {"", modified.Add(24 * time.Hour), false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			r := deliveryResponses(t)
			r[retentionKey] = replicatest.Result{Out: retentionOut(t, c.mode, c.until)}
			h := deliveryHarness(t, r)

			out, err, res := runStage(t, h, stageArgs("delivery"), delivery((&fakeClock{}).clock()))
			require.NoError(t, err)

			if c.ok {
				require.NoError(t, res)
				assert.Len(t, h.aws.Calls, 7)

				return
			}

			require.ErrorIs(t, res, replica.ErrNG)
			assert.Contains(t, out, "❌ 配信された版の保持が、GOVERNANCE で最終更新から1日でない")
			assert.Equal(t, wantCalls[:2], h.aws.Calls, "保持が期待と違えば、保持を書く要求を送らない")
		})
	}

	t.Run("保持を読めなければ NG で、保持を書く要求を送らない", func(t *testing.T) {
		t.Parallel()

		r := deliveryResponses(t)
		r[retentionKey] = identityDeny("AccessDenied", "GetObjectRetention", "s3:GetObjectRetention")
		h := deliveryHarness(t, r)

		out, err, res := runStage(t, h, stageArgs("delivery"), delivery((&fakeClock{}).clock()))
		require.NoError(t, err)
		require.ErrorIs(t, res, replica.ErrNG)
		assert.Contains(t, out, "❌ 配信された版の保持を読めない")
		assert.Equal(t, wantCalls[:2], h.aws.Calls)
	})

	for name, result := range map[string]*string{
		"結果が無い": nil, "結果が 1": ptr("1\n"), "結果が 2": ptr("2\n"), "結果が空": ptr(""), "結果が数でない": ptr("0x\n"), "結果が 0 で始まる別の値": ptr("01\n"),
	} {
		t.Run("retention の段の"+name+"なら、保持を読むまでで止め、保持を書く要求を送らない", func(t *testing.T) {
			t.Parallel()

			h := newHarness(t, deliveryResponses(t)).withRecord(t, testRecord())
			if result != nil {
				h.withResult(retentionStep, *result)
			}

			out, err, res := runStage(t, h, stageArgs("delivery"), delivery((&fakeClock{}).clock()))
			require.NoError(t, err)
			require.NoError(t, res)
			assert.Equal(t, 2, strings.Count(out, "✅"))
			assert.Contains(t, out, "⚠️ retention の段が合格でないので、保持を書く要求と版を消す要求を送らない")
			assert.Equal(t, wantCalls[:2], h.aws.Calls)
		})
	}

	passedRes := replicatest.Result{Out: "{}"}
	denied := resourceDeny("PutObjectRetention", "s3:PutObjectRetention")
	deniedDelete := resourceDeny("DeleteObject", "s3:DeleteObjectVersion")

	for name, c := range map[string]struct {
		key   string
		queue []replicatest.Result
		calls int
		want  string
	}{
		"legal hold の要求が通る":    {holdKey, []replicatest.Result{passedRes}, 3, "❌ 配信された版の legal hold を書く（OFF にする）要求が、拒まれなかった"},
		"延長の要求が通る":             {putRetention, []replicatest.Result{passedRes}, 4, "❌ 配信された版の保持を、既定より長く延ばす要求が、拒まれなかった"},
		"版の削除の要求が通る":           {deleteKey, []replicatest.Result{passedRes}, 5, "❌ 配信された版を消す要求が、拒まれなかった"},
		"bypass つきの版の削除の要求が通る": {deleteKey, []replicatest.Result{deniedDelete, passedRes}, 6, "❌ 配信された版を、保持の bypass を付けて消す要求が、拒まれなかった"},
		"別の mode の要求が通る":       {putRetention, []replicatest.Result{denied, passedRes}, 7, "❌ 配信された版の保持を、同じ期限の COMPLIANCE に変える要求が、拒まれなかった"},
		"legal hold の要求が identity-based の Deny": {
			holdKey, []replicatest.Result{identityDeny("AccessDenied", "PutObjectLegalHold", "s3:PutObjectLegalHold")}, 3,
			"❌ 配信された版の legal hold を書く（OFF にする）要求が、期待と違う種類の policy の明示の Deny で拒まれた",
		},
		"版の削除の要求が、許可が無いことで拒まれる": {
			deleteKey, []replicatest.Result{replicatest.CLIFailure("\nAn error occurred (AccessDenied) when calling the DeleteObject operation: Access Denied\n")}, 5,
			"❌ 配信された版を消す要求が、明示の Deny でない理由で失敗した",
		},
	} {
		t.Run(name+"なら NG で、後の要求を送らない", func(t *testing.T) {
			t.Parallel()

			h := deliveryHarness(t, deliveryResponses(t))
			h.aws.Queue[c.key] = c.queue

			out, err, res := runStage(t, h, stageArgs("delivery"), delivery((&fakeClock{}).clock()))
			require.NoError(t, err)
			require.ErrorIs(t, res, replica.ErrNG)
			assert.Contains(t, out, c.want)
			assert.Equal(t, 1, strings.Count(out, "❌"))
			assert.Equal(t, wantCalls[:c.calls], h.aws.Calls)
			assert.Equal(t, c.calls < len(wantCalls), strings.Contains(out, "⚠️ 期待どおりに拒まれなかったので、後の拒否の確かめを送らない"))
		})
	}

	ts := modified.Format(time.RFC3339)

	for name, c := range map[string]struct {
		key   string
		res   replicatest.Result
		want  error
		calls int
	}{
		"版の一覧が JSON でない":              {listKey, replicatest.Result{Out: "x"}, replica.ErrResponse, 1},
		"版の一覧が null":                  {listKey, replicatest.Result{Out: "null"}, replica.ErrResponse, 1},
		"版の一覧の Versions が null":       {listKey, replicatest.Result{Out: `{"Versions":null}`}, replica.ErrResponse, 1},
		"版が VersionId を持たない":          {listKey, replicatest.Result{Out: versions(t, objectKey, "", ts)}, replica.ErrResponse, 1},
		"版の VersionId が null の語":      {listKey, replicatest.Result{Out: versions(t, objectKey, "null", ts)}, replica.ErrResponse, 1},
		"版が LastModified を持たない":       {listKey, replicatest.Result{Out: versions(t, objectKey, versionID, nil)}, replica.ErrResponse, 1},
		"版の LastModified が時刻でない":      {listKey, replicatest.Result{Out: versions(t, objectKey, versionID, "x")}, replica.ErrResponse, 1},
		"版の Key が prefix の外":          {listKey, replicatest.Result{Out: versions(t, "AWSLogs/x.json.gz", versionID, ts)}, replica.ErrResponse, 1},
		"版の一覧が拒まれる":                   {listKey, identityDeny("AccessDenied", "ListObjectVersions", "s3:ListBucketVersions"), replica.ErrAWS, 1},
		"保持の応答が JSON でない":             {retentionKey, replicatest.Result{Out: "x"}, replica.ErrResponse, 2},
		"保持の応答が Retention を持たない":      {retentionKey, replicatest.Result{Out: "{}"}, replica.ErrResponse, 2},
		"保持の応答が期限を持たない":               {retentionKey, replicatest.Result{Out: `{"Retention":{"Mode":"GOVERNANCE"}}`}, replica.ErrResponse, 2},
		"保持の応答の期限が時刻でない":              {retentionKey, replicatest.Result{Out: `{"Retention":{"Mode":"GOVERNANCE","RetainUntilDate":"x"}}`}, replica.ErrResponse, 2},
		"保持の読み取りで aws を起動できない":        {retentionKey, replicatest.Result{Err: replica.ErrAWS}, replica.ErrAWS, 2},
		"legal hold の要求で aws を起動できない": {holdKey, replicatest.Result{Err: replica.ErrAWS}, replica.ErrAWS, 3},
		"版の削除の要求で aws を起動できない":        {deleteKey, replicatest.Result{Err: replica.ErrAWS}, replica.ErrAWS, 5},
	} {
		t.Run(name+"なら、判定できないで、そこから後の要求を送らない", func(t *testing.T) {
			t.Parallel()

			r := deliveryResponses(t)
			r[c.key] = c.res
			h := deliveryHarness(t, r)

			_, err, _ := runStage(t, h, stageArgs("delivery"), delivery((&fakeClock{}).clock()))
			require.ErrorIs(t, err, c.want)
			assert.Equal(t, wantCalls[:c.calls], h.aws.Calls)
		})
	}

	t.Run("記録が無ければ、aws を起動しない", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)

		_, err, _ := runStage(t, h, stageArgs("delivery"), delivery((&fakeClock{}).clock()))
		require.ErrorIs(t, err, replica.ErrPrecondition)
		assert.Empty(t, h.aws.Calls)
	})
}

func Test_deliverTo(t *testing.T) {
	t.Parallel()

	for name, arn := range map[string]string{"欠ける": "", "アカウントが数字でない": "arn:aws:kms:" + region + ":x:key/" + vaultKey} {
		t.Run("記録の保管庫の鍵の ARN が"+name+"なら、記録を読めないで、aws を起動しない", func(t *testing.T) {
			t.Parallel()

			h := newHarness(t, deliveryResponses(t)).withResult(retentionStep, "0\n")
			s, _ := newStage(t, h, stageArgs("delivery"))
			rec := testRecord()
			rec.Outputs["kms_key_arn"] = arn

			require.ErrorIs(t, deliverTo(s, (&fakeClock{}).clock(), rec), replica.ErrRecord)
			assert.Empty(t, h.aws.Calls)
			assert.Zero(t, s.Report.Checks())
		})
	}

	t.Run("配信の prefix は、記録の保管庫の鍵の ARN のアカウントで組む", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, deliveryResponses(t)).withResult(retentionStep, "0\n")
		s, _ := newStage(t, h, stageArgs("delivery"))

		require.NoError(t, deliverTo(s, (&fakeClock{}).clock(), testRecord()))
		assert.Equal(t, wantDeliveryCalls(), h.aws.Calls)
	})
}

func Test_passed(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		result *string
		want   bool
	}{
		"結果が 0 なら合格": {ptr("0\n"), true}, "結果が無ければ合格でない": {nil, false}, "結果が 1 なら合格でない": {ptr("1\n"), false},
		"結果が 2 なら合格でない": {ptr("2\n"), false}, "空なら合格でない": {ptr(""), false}, "数でなければ合格でない": {ptr("0x\n"), false},
		"0 で始まる別の数なら合格でない": {ptr("01\n"), false}, "負の数なら合格でない": {ptr("-1\n"), false},
		// verdict が合格と読む形は、ここも合格と読む。
		"改行の無い 0 も合格": {ptr("0"), true}, "前後に空白の在る 0 も合格": {ptr(" 0 \n"), true}, "符号つきの 0 も合格": {ptr("+0\n"), true},
		"0 を重ねた形も合格": {ptr("00\n"), true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			h := newHarness(t, nil)
			if c.result != nil {
				h.withResult(retentionStep, *c.result)
			}

			s, _ := newStage(t, h, stageArgs("delivery"))
			assert.Equal(t, c.want, passed(s, retentionStep))
		})
	}

	t.Run("ほかの段の結果は読まない", func(t *testing.T) {
		t.Parallel()

		s, _ := newStage(t, newHarness(t, nil).withResult("deny", "0\n"), stageArgs("delivery"))
		assert.False(t, passed(s, retentionStep))
	})
}

func Test_logVersion(t *testing.T) {
	t.Parallel()

	ts := modified.Format(time.RFC3339)
	entry := func(key, id string, lastModified any) map[string]any {
		return map[string]any{"Key": key, "VersionId": id, "LastModified": lastModified}
	}
	list := func(entries ...map[string]any) string { return toJSON(t, map[string]any{"Versions": entries}) }

	t.Run("prefix の下の最初のログの版を、最終更新の時刻と一緒に返す", func(t *testing.T) {
		t.Parallel()

		v, skipped, found, err := logVersion([]byte(list(entry(objectKey, versionID, ts), entry(objectKey+"2.json.gz", "v2", ts))), prefix)
		require.NoError(t, err)
		require.True(t, found)
		assert.Equal(t, deliveredVersion{key: objectKey, versionID: versionID, modified: modified}, v)
		assert.Zero(t, skipped)
	})

	t.Run("最終更新が秒の数でも読む", func(t *testing.T) {
		t.Parallel()

		v, _, found, err := logVersion([]byte(versions(t, objectKey, versionID, modified.Unix())), prefix)
		require.NoError(t, err)
		require.True(t, found)
		assert.True(t, v.modified.Equal(modified))
	})

	t.Run("ログの形でない版を飛ばし、その後のログの版を返して、飛ばした数を数える", func(t *testing.T) {
		t.Parallel()

		// 飛ばす版は、VersionId と LastModified が欠けていても読めない応答にしない（ログの版だけを読む）。
		raw := list(entry(prefix, "null", nil), entry(prefix+region+"/x.json", "", ts), entry(objectKey, versionID, ts))

		v, skipped, found, err := logVersion([]byte(raw), prefix)
		require.NoError(t, err)
		require.True(t, found)
		assert.Equal(t, versionID, v.versionID)
		assert.Equal(t, 2, skipped)
	})

	t.Run("飛ばす版は、VersionId と LastModified の型が違っても読まない", func(t *testing.T) {
		t.Parallel()

		raw := `{"Versions":[{"Key":"` + prefix + `","VersionId":123,"LastModified":{}},` + versions(t, objectKey, versionID, ts)[len(`{"Versions":[`):]

		v, skipped, found, err := logVersion([]byte(raw), prefix)
		require.NoError(t, err)
		require.True(t, found)
		assert.Equal(t, versionID, v.versionID)
		assert.Equal(t, 1, skipped)
	})

	t.Run("どの版もログの形でなければ、版が無いにし、合格の版を返さない", func(t *testing.T) {
		t.Parallel()

		raw := list(entry(prefix, versionID, ts), entry(prefix+region+"/", versionID, ts), entry(prefix+"x.json.gz.tmp", versionID, ts))

		v, skipped, found, err := logVersion([]byte(raw), prefix)
		require.NoError(t, err)
		assert.False(t, found)
		assert.Equal(t, deliveredVersion{}, v)
		assert.Equal(t, 3, skipped)
	})

	for name, raw := range map[string]string{
		"空の stdout": "", "空白だけ": " \n", "欄の無い object": "{}", "空の Versions": `{"Versions":[]}`, "delete marker だけ": `{"DeleteMarkers":[{"Key":"x","VersionId":"y"}]}`,
	} {
		t.Run(name+"は、版が無い", func(t *testing.T) {
			t.Parallel()

			_, skipped, found, err := logVersion([]byte(raw), prefix)
			require.NoError(t, err)
			assert.False(t, found)
			assert.Zero(t, skipped)
		})
	}

	for name, c := range map[string]struct{ raw, says string }{
		"JSON でない":            {"x", "s3api list-object-versions"},
		"null":                {"null", "s3api list-object-versions"},
		"配列":                  {"[]", "s3api list-object-versions"},
		"Versions が null":     {`{"Versions":null}`, "Versions"},
		"Versions が配列でない":     {`{"Versions":{}}`, "Versions"},
		"ログの版の VersionId が無い": {versions(t, objectKey, "", ts), "VersionId"},
		"ログの版の VersionId が null の語": {versions(t, objectKey, "null", ts), "VersionId"},
		"ログの版の LastModified が無い":    {versions(t, objectKey, versionID, nil), "LastModified"},
		"ログの版の LastModified が負の数":   {versions(t, objectKey, versionID, -1), "LastModified"},
		"Key が prefix の外":           {versions(t, "other/"+objectKey, versionID, ts), "prefix の外"},
		"Key が空":                    {versions(t, "", versionID, ts), "prefix の外"},
		"飛ばした版の後の Key が prefix の外":  {list(entry(prefix, versionID, ts), entry("other/"+objectKey, versionID, ts)), "prefix の外"},
		"Key が文字列でない":               {`{"Versions":[{"Key":1,"VersionId":"v","LastModified":"2026-12-05T00:00:00Z"}]}`, "prefix の外"},
		"版が object でない":             {`{"Versions":[1]}`, "Versions"},
		"版が null":                   {`{"Versions":[null]}`, "prefix の外"},
		"ログの版の VersionId が文字列でない":   {`{"Versions":[{"Key":"` + objectKey + `","VersionId":1,"LastModified":"2026-12-05T00:00:00Z"}]}`, "VersionId"},
	} {
		t.Run(name+"なら、読めない応答で、どの欄かを固定の文で添える", func(t *testing.T) {
			t.Parallel()

			_, _, found, err := logVersion([]byte(c.raw), prefix)
			require.ErrorIs(t, err, replica.ErrResponse)
			assert.Contains(t, err.Error(), c.says)
			assert.NotContains(t, err.Error(), account)
			assert.NotContains(t, err.Error(), versionID)
			assert.NotContains(t, err.Error(), "x.json.gz")
			assert.False(t, found)
		})
	}
}

func Test_awaitDelivery(t *testing.T) {
	t.Parallel()

	found := replicatest.Result{Out: versions(t, objectKey, versionID, modified.Format(time.RFC3339))}

	t.Run("待ちは、30秒おきに40回まで（合わせて19分30秒）", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, 40, deliveryAttempts)
		assert.Equal(t, 30*time.Second, deliveryInterval)
	})

	for name, c := range map[string]struct {
		empties int
		slept   int
	}{
		"1回目に届いていれば待たない": {0, 0}, "2回目に届けば1回待つ": {1, 1}, "最後の回に届けば、上限の1つ手前まで待つ": {deliveryAttempts - 1, deliveryAttempts - 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			h := newHarness(t, map[string]replicatest.Result{listKey: found})
			for range c.empties {
				h.aws.Queue[listKey] = append(h.aws.Queue[listKey], replicatest.Result{Out: "{}"})
			}

			s, _ := newStage(t, h, stageArgs("delivery"))
			fc := &fakeClock{}

			v, err := awaitDelivery(s, fc.clock(), vaultBucket, region, prefix)
			require.NoError(t, err)
			assert.Equal(t, versionID, v.versionID)
			assert.Len(t, fc.slept, c.slept)
			assert.Len(t, h.aws.Calls, c.empties+1)
		})
	}

	t.Run("上限の回まで届かなければ、届かなかったにし、上限を超えて読まない", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, map[string]replicatest.Result{listKey: {Out: "{}"}})
		s, _ := newStage(t, h, stageArgs("delivery"))
		fc := &fakeClock{}

		_, err := awaitDelivery(s, fc.clock(), vaultBucket, region, prefix)
		require.ErrorIs(t, err, errNotDelivered)
		assert.Len(t, h.aws.Calls, deliveryAttempts)
		assert.Zero(t, s.Report.Checks())
	})

	t.Run("ログの形でない版しか無いまま上限の回に達すれば、届かなかったにし、飛ばしたことを出し、確かめを出さない", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, map[string]replicatest.Result{listKey: {Out: versions(t, prefix, versionID, modified.Format(time.RFC3339))}})
		s, out := newStage(t, h, stageArgs("delivery"))
		fc := &fakeClock{}

		_, err := awaitDelivery(s, fc.clock(), vaultBucket, region, prefix)
		require.ErrorIs(t, err, errNotDelivered)
		assert.Len(t, h.aws.Calls, deliveryAttempts)
		assert.Zero(t, s.Report.Checks())
		assert.Equal(t, 1, strings.Count(out.String(), skippedNote))
		assert.NotContains(t, out.String(), account)
	})

	t.Run("ログの形でない版を飛ばした後にログの版が届けば、それを返し、飛ばしたことを1回だけ出す", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, map[string]replicatest.Result{listKey: found})
		h.aws.Queue[listKey] = []replicatest.Result{
			{Out: versions(t, prefix, versionID, modified.Format(time.RFC3339))}, {Out: versions(t, prefix, versionID, modified.Format(time.RFC3339))},
		}
		s, out := newStage(t, h, stageArgs("delivery"))

		v, err := awaitDelivery(s, (&fakeClock{}).clock(), vaultBucket, region, prefix)
		require.NoError(t, err)
		assert.Equal(t, versionID, v.versionID)
		assert.Len(t, h.aws.Calls, 3)
		assert.Equal(t, 1, strings.Count(out.String(), skippedNote))
	})

	for name, c := range map[string]struct {
		next  replicatest.Result
		want  error
		calls int
	}{
		"同じ応答の後ろの版が prefix の外": {replicatest.Result{Out: toJSON(t, map[string]any{"Versions": []any{
			map[string]any{"Key": prefix, "VersionId": versionID}, map[string]any{"Key": "other/" + objectKey, "VersionId": versionID},
		}})}, replica.ErrResponse, 1},
		"同じ応答の後ろの版が object でない": {replicatest.Result{Out: toJSON(t, map[string]any{"Versions": []any{map[string]any{"Key": prefix}, 1}})}, replica.ErrResponse, 1},
		"次の読み取りが失敗する":           {replicatest.Result{Err: replica.ErrAWS}, replica.ErrAWS, 2},
	} {
		t.Run("ログの形でない版を飛ばした後に"+name+"なら、飛ばしたことを出してから、その失敗で返す", func(t *testing.T) {
			t.Parallel()

			h := newHarness(t, map[string]replicatest.Result{listKey: c.next})
			if c.calls > 1 {
				h.aws.Queue[listKey] = []replicatest.Result{{Out: versions(t, prefix, versionID, modified.Format(time.RFC3339))}}
			}
			s, out := newStage(t, h, stageArgs("delivery"))

			_, err := awaitDelivery(s, (&fakeClock{}).clock(), vaultBucket, region, prefix)
			require.ErrorIs(t, err, c.want)
			assert.Len(t, h.aws.Calls, c.calls)
			assert.Equal(t, 1, strings.Count(out.String(), skippedNote))
		})
	}

	t.Run("ログの形でない版が無ければ、飛ばしたことを出さない", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, map[string]replicatest.Result{listKey: found})
		s, out := newStage(t, h, stageArgs("delivery"))

		_, err := awaitDelivery(s, (&fakeClock{}).clock(), vaultBucket, region, prefix)
		require.NoError(t, err)
		assert.NotContains(t, out.String(), skippedNote)
	})

	t.Run("読み取りが失敗すれば、待たずに返す", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, map[string]replicatest.Result{listKey: {Err: replica.ErrAWS}})
		s, _ := newStage(t, h, stageArgs("delivery"))
		fc := &fakeClock{}

		_, err := awaitDelivery(s, fc.clock(), vaultBucket, region, prefix)
		require.ErrorIs(t, err, replica.ErrAWS)
		assert.Empty(t, fc.slept)
	})

	t.Run("読めない応答は、読み直さずに返す", func(t *testing.T) {
		t.Parallel()

		for _, out := range []string{"x", "null", `{"Versions":null}`} {
			h := newHarness(t, map[string]replicatest.Result{listKey: {Out: out}})
			s, _ := newStage(t, h, stageArgs("delivery"))

			_, err := awaitDelivery(s, (&fakeClock{}).clock(), vaultBucket, region, prefix)
			require.ErrorIs(t, err, replica.ErrResponse, out)
			assert.Len(t, h.aws.Calls, 1, out)
		}
	})
}

func Test_checkRetention(t *testing.T) {
	t.Parallel()

	v := deliveredVersion{key: objectKey, versionID: versionID, modified: modified}
	want := modified.Add(24 * time.Hour)

	t.Run("秒の数で書かれた期限は、ミリ秒に丸めて返す（浮動小数の誤差を要求へ運ばない）", func(t *testing.T) {
		t.Parallel()

		ms := modified.Add(24*time.Hour + time.Millisecond)
		raw := `{"Retention":{"Mode":"GOVERNANCE","RetainUntilDate":` + strconv.FormatInt(ms.Unix(), 10) + `.001}}`
		s, _ := newStage(t, newHarness(t, map[string]replicatest.Result{retentionKey: {Out: raw}}), stageArgs("delivery"))

		until, ok, err := checkRetention(s, vaultBucket, region, v)
		require.NoError(t, err)
		require.True(t, ok)
		assert.Equal(t, ms.UTC().Format(time.RFC3339Nano), until.UTC().Format(time.RFC3339Nano))
	})

	t.Run("文字列の期限は、ミリ秒より下の桁も読んだまま返す", func(t *testing.T) {
		t.Parallel()

		raw := `{"Retention":{"Mode":"GOVERNANCE","RetainUntilDate":"2026-12-06T00:10:00.1236Z"}}`
		s, _ := newStage(t, newHarness(t, map[string]replicatest.Result{retentionKey: {Out: raw}}), stageArgs("delivery"))

		until, ok, err := checkRetention(s, vaultBucket, region, v)
		require.NoError(t, err)
		require.True(t, ok)
		assert.Equal(t, "2026-12-06T00:10:00.1236Z", until.UTC().Format(time.RFC3339Nano))
	})

	t.Run("期待どおりなら、読んだ期限を、秒未満を落とさずに返す", func(t *testing.T) {
		t.Parallel()

		s, _ := newStage(t, newHarness(t, map[string]replicatest.Result{retentionKey: {Out: retentionOut(t, "GOVERNANCE", readUntil)}}), stageArgs("delivery"))

		until, ok, err := checkRetention(s, vaultBucket, region, v)
		require.NoError(t, err)
		require.True(t, ok)
		assert.True(t, until.Equal(readUntil))
		assert.Equal(t, 1, s.Report.Checks())
	})

	for name, res := range map[string]replicatest.Result{
		"期限が、最終更新の時刻そのもの": {Out: retentionOut(t, "GOVERNANCE", modified)},
		"期限が2日後":    {Out: retentionOut(t, "GOVERNANCE", modified.Add(48*time.Hour))},
		"mode が小文字": {Out: retentionOut(t, "governance", want)},
		"要求が拒まれる":   identityDeny("AccessDenied", "GetObjectRetention", "s3:GetObjectRetention"),
	} {
		t.Run(name+"なら NG で、期限を返さない", func(t *testing.T) {
			t.Parallel()

			s, out := newStage(t, newHarness(t, map[string]replicatest.Result{retentionKey: res}), stageArgs("delivery"))

			until, ok, err := checkRetention(s, vaultBucket, region, v)
			require.NoError(t, err)
			assert.False(t, ok)
			assert.True(t, until.IsZero())
			require.ErrorIs(t, s.Report.Result(), replica.ErrNG)
			assertPublic(t, out.String())
		})
	}

	for name, out := range map[string]string{
		"空の応答": "", "Retention が null": `{"Retention":null}`, "期限が null": `{"Retention":{"Mode":"GOVERNANCE","RetainUntilDate":null}}`,
	} {
		t.Run(name+"なら、読めない応答で、確かめを出さない", func(t *testing.T) {
			t.Parallel()

			s, _ := newStage(t, newHarness(t, map[string]replicatest.Result{retentionKey: {Out: out}}), stageArgs("delivery"))

			_, ok, err := checkRetention(s, vaultBucket, region, v)
			require.ErrorIs(t, err, replica.ErrResponse)
			assert.False(t, ok)
			assert.Zero(t, s.Report.Checks())
		})
	}
}

func Test_denyWeakening(t *testing.T) {
	t.Parallel()

	v := deliveredVersion{key: objectKey, versionID: versionID, modified: modified}

	t.Run("5つの要求がどれも明示の Deny で拒まれれば、5つの確かめを出す", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, deliveryResponses(t))
		s, out := newStage(t, h, stageArgs("delivery"))

		require.NoError(t, denyWeakening(s, (&fakeClock{}).clock(), vaultBucket, region, v, readUntil))
		require.NoError(t, s.Report.Result())
		assert.Equal(t, 5, s.Report.Checks())
		assert.Equal(t, wantDeliveryCalls()[2:], h.aws.Calls)
		assert.Equal(t, wantWeakeningArgs(), h.aws.CallArgs)
		assert.NotContains(t, out.String(), "⚠️")
	})

	t.Run("延長の期限は、読んだ期限に許す幅を足したものより後", func(t *testing.T) {
		t.Parallel()

		assert.True(t, now.Add(extendedRetention).After(readUntil.Add(retainTolerance)))
		assert.Greater(t, extendedRetention, defaultDays*24*time.Hour)
	})

	t.Run("COMPLIANCE の要求は最後に送り、その前の拒否が1つでも効いていなければ送らない", func(t *testing.T) {
		t.Parallel()

		deniedDelete := resourceDeny("DeleteObject", "s3:DeleteObjectVersion")

		for name, c := range map[string]struct {
			key   string
			queue []replicatest.Result
			calls int
		}{
			"legal hold": {holdKey, []replicatest.Result{{Out: "{}"}}, 1}, "延長": {putRetention, []replicatest.Result{{Out: "{}"}}, 2},
			"削除": {deleteKey, []replicatest.Result{{Out: "{}"}}, 3}, "bypass つきの削除": {deleteKey, []replicatest.Result{deniedDelete, {Out: "{}"}}, 4},
		} {
			h := newHarness(t, deliveryResponses(t))
			h.aws.Queue[c.key] = c.queue
			s, out := newStage(t, h, stageArgs("delivery"))

			require.NoError(t, denyWeakening(s, (&fakeClock{}).clock(), vaultBucket, region, v, readUntil), name)
			require.ErrorIs(t, s.Report.Result(), replica.ErrNG, name)
			assert.Equal(t, wantDeliveryCalls()[2:2+c.calls], h.aws.Calls, name)
			assert.Contains(t, out.String(), "⚠️ 期待どおりに拒まれなかったので、後の拒否の確かめを送らない", name)
		}
	})

	t.Run("aws を起動できなければ、後の要求を送らない", func(t *testing.T) {
		t.Parallel()

		r := deliveryResponses(t)
		r[deleteKey] = replicatest.Result{Err: replica.ErrAWS}
		h := newHarness(t, r)
		s, _ := newStage(t, h, stageArgs("delivery"))

		require.ErrorIs(t, denyWeakening(s, (&fakeClock{}).clock(), vaultBucket, region, v, readUntil), replica.ErrAWS)
		assert.Equal(t, wantDeliveryCalls()[2:5], h.aws.Calls)
	})
}
