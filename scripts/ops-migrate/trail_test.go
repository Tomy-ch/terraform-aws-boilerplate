package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudtrail"
	cttypes "github.com/aws/aws-sdk-go-v2/service/cloudtrail/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"terraform-aws-boilerplate/scripts/lib/branchdecl"
)

const (
	planKey  = "AK-proj-stg-ci-ops-plan"
	applyKey = "AK-proj-stg-ci-ops-apply"
)

const ledgerKey = "arn:aws:kms:" + testRegion + ":111111111111:key/abcd"

func ctEvent(id, key string, at time.Time, source, name, reqID string, params map[string]any) cttypes.Event {
	body, _ := json.Marshal(map[string]any{
		"eventID": id, "eventSource": source, "eventName": name, "requestID": reqID,
		"userIdentity": map[string]any{"accessKeyId": key}, "requestParameters": params,
	})

	return cttypes.Event{EventId: aws.String(id), EventTime: aws.Time(at), AccessKeyId: aws.String(key), CloudTrailEvent: aws.String(string(body))}
}

// s3KMSEvent は、S3 が証跡の記録の Put に伴って呼んだ、証跡の鍵の KMS の event です。
func s3KMSEvent(id, key, name, invokedBy, keyID, object string) cttypes.Event {
	body, _ := json.Marshal(map[string]any{
		"eventID": id, "eventSource": "kms.amazonaws.com", "eventName": name, "requestID": "r-" + id,
		"userIdentity":      map[string]any{"accessKeyId": key, "invokedBy": invokedBy},
		"requestParameters": map[string]any{"keyId": keyID, "encryptionContext": map[string]any{"aws:s3:arn": object}},
	})

	return cttypes.Event{EventId: aws.String(id), EventTime: aws.Time(testNow), AccessKeyId: aws.String(key), CloudTrailEvent: aws.String(string(body))}
}

// applied は、plan と apply を走らせ、2行を送った後の場です。plan と apply の要求と、記録の書き込みに伴う KMS の event を
// CloudTrail の偽物に置く。
func applied(t *testing.T) *world {
	t.Helper()

	return appliedIn(t, "")
}

func appliedIn(t *testing.T, regions string) *world {
	t.Helper()

	return appliedEnv(t, "stg", regions)
}

// appliedEnv は、env の場で plan と apply を走らせた後の場です（applied と同じ event を置く）。
func appliedEnv(t *testing.T, env, regions string) *world {
	t.Helper()

	w := newWorldIn(t, env)
	w.regions = regions
	d, v := w.plan(t)
	require.NoError(t, runApply(context.Background(), w.applyFlags(d, v), w.dir, &bytes.Buffer{}, w.deps()))
	planKey, applyKey := "AK-proj-"+env+"-ci-ops-plan", "AK-proj-"+env+"-ci-ops-apply"
	w.trail.pages[planKey] = [][]cttypes.Event{{
		ctEvent("p1", planKey, testNow, "kms.amazonaws.com", "DescribeKey", "rp1", map[string]any{"keyId": "k1"}),
		ctEvent("p2", planKey, testNow, "sns.amazonaws.com", "GetTopicAttributes", "rp2", map[string]any{"topicArn": testTopic}),
	}}
	w.trail.pages[applyKey] = [][]cttypes.Event{
		{
			s3KMSEvent("own", applyKey, "GenerateDataKey", "s3.amazonaws.com", ledgerKey, "arn:aws:s3:::"+testBucket+"/"+env+"/e-1/attempt-1/start.json"),
			ctEvent("a1", applyKey, testNow, "kms.amazonaws.com", "DescribeKey", "req-describe", map[string]any{"keyId": "k1"}),
			ctEvent("a2", applyKey, testNow, "kms.amazonaws.com", "ScheduleKeyDeletion", "req-kms", map[string]any{"keyId": "k1", "pendingWindowInDays": 7}),
		},
		{
			ctEvent("a3", applyKey, testNow, "sns.amazonaws.com", "GetTopicAttributes", "req-get", map[string]any{"topicArn": testTopic}),
			ctEvent("a4", applyKey, testNow, "sns.amazonaws.com", "DeleteTopic", "req-sns", map[string]any{"topicArn": testTopic}),
		},
	}
	w.advance(2 * time.Hour)

	return w
}

func verifyFlagsOf(w *world) verifyFlags {
	return verifyFlags{commonFlags: w.common(w.role("verify")), ManifestKey: w.manifestKey(), Lag: 15 * time.Minute, LedgerKeyARN: ledgerKey}
}

func Test_runVerify(t *testing.T) {
	t.Parallel()

	run := func(w *world, f verifyFlags) (string, error) {
		var out bytes.Buffer
		err := runVerify(context.Background(), f, w.dir, &out, w.deps())

		return out.String(), err
	}

	t.Run("plan と各試行の session の窓の event を引き、承認の記録を照らしてから、照合の状態の数だけを出す", func(t *testing.T) {
		t.Parallel()

		w := applied(t)
		slept := 0
		d := w.deps()
		d.sleep = func(context.Context, time.Duration) error { slept++; return nil }
		var out bytes.Buffer
		require.NoError(t, runVerify(context.Background(), verifyFlagsOf(w), w.dir, &out, d))
		assert.Equal(t, "診断: service=kms; operation=ScheduleKeyDeletion\n診断: service=sns; operation=DeleteTopic\n"+
			"照合: 一致=2; 要求IDの欠け=0; 照合待ち=0; 候補が複数=0; 承認行の無い要求=0\n", out.String())
		assert.Equal(t, []string{planKey + "@", applyKey + "@", applyKey + "@1"}, w.trail.calls)
		assert.Equal(t, 2, slept, "session と頁をまたいで、2回目からの呼び出しの前に待つ")
	})

	t.Run("デプロイブランチの merge を承認とする env の、デプロイブランチの形の承認の記録の試行を照らす", func(t *testing.T) {
		t.Parallel()

		w := appliedEnv(t, "dev", "")
		out, err := run(w, verifyFlagsOf(w))
		require.NoError(t, err)
		assert.Contains(t, out, "照合: 一致=2; 要求IDの欠け=0; 照合待ち=0; 候補が複数=0; 承認行の無い要求=0\n")
	})

	t.Run("dev の試行の承認の記録の ref が宣言と別のデプロイブランチなら、照らし合わせずに errNotApproved", func(t *testing.T) {
		t.Parallel()

		w := newWorldIn(t, "dev")
		digest, version := w.plan(t)
		w.putDeployBranchAttemptOn(t, digest, version, "refs/heads/staging")
		w.advance(2 * time.Hour)
		_, err := run(w, verifyFlagsOf(w))
		require.ErrorIs(t, err, errNotApproved)
		assert.Empty(t, w.trail.calls)
	})

	t.Run("dev で分岐のパターンの宣言を読めなければ、role を引き受けずに errRead", func(t *testing.T) {
		t.Parallel()

		w := appliedEnv(t, "dev", "")
		require.NoError(t, os.Remove(filepath.Join(w.dir, branchdecl.File)))
		calls := len(w.sts.calls)
		_, err := run(w, verifyFlagsOf(w))
		require.ErrorIs(t, err, errRead)
		assert.Len(t, w.sts.calls, calls)
		assert.Empty(t, w.trail.calls)
	})

	t.Run("dev の試行の承認の記録が environment の形なら、照らし合わせずに errNotApproved", func(t *testing.T) {
		t.Parallel()

		w := newWorldIn(t, "dev")
		digest, version := w.plan(t)
		w.putEnvironmentAttempt(t, digest, version)
		w.advance(2 * time.Hour)
		_, err := run(w, verifyFlagsOf(w))
		require.ErrorIs(t, err, errNotApproved)
		assert.Empty(t, w.trail.calls)
	})

	t.Run("manifest のリージョンの集合のすべてで引き、別のリージョンの要求も照らす", func(t *testing.T) {
		t.Parallel()

		w := appliedIn(t, testRegion+",us-east-1")
		other := &fakeTrail{pages: map[string][][]cttypes.Event{applyKey: {{
			ctEvent("x", applyKey, testNow, "kms.amazonaws.com", "DeleteAlias", "rx", map[string]any{"aliasName": "alias/a"}),
		}}}}
		w.trails = map[string]*fakeTrail{"us-east-1": other}
		out, err := run(w, verifyFlagsOf(w))
		require.ErrorIs(t, err, errVerifyFindings)
		assert.Contains(t, out, "承認行の無い要求=1")
		assert.Len(t, other.calls, 2, "plan と試行 1 の session を、このリージョンでも引く")
	})

	t.Run("manifest のリージョンの集合の外は引かない", func(t *testing.T) {
		t.Parallel()

		w := applied(t)
		other := &fakeTrail{pages: map[string][][]cttypes.Event{}}
		w.trails = map[string]*fakeTrail{"us-east-1": other}
		require.NoError(t, func() error { _, err := run(w, verifyFlagsOf(w)); return err }())
		assert.Empty(t, other.calls)
	})

	t.Run("別のリージョンの、前提と同じ argv の読み取りは許さない", func(t *testing.T) {
		t.Parallel()

		w := appliedIn(t, testRegion+",us-east-1")
		w.trails = map[string]*fakeTrail{"us-east-1": {pages: map[string][][]cttypes.Event{planKey: {{
			ctEvent("pe", planKey, testNow, "kms.amazonaws.com", "DescribeKey", "rpe", map[string]any{"keyId": "k1"}),
		}}}}}
		out, err := run(w, verifyFlagsOf(w))
		require.ErrorIs(t, err, errVerifyFindings)
		assert.Contains(t, out, "承認行の無い要求=1")
	})

	t.Run("応答を得た読み取りの要求 ID の event が届かなければ、配信を待ち終えて要求IDの欠け", func(t *testing.T) {
		t.Parallel()

		w := applied(t)
		w.trail.pages[applyKey][0] = w.trail.pages[applyKey][0][:2]
		w.trail.pages[applyKey][0] = append(w.trail.pages[applyKey][0],
			ctEvent("a2", applyKey, testNow, "kms.amazonaws.com", "ScheduleKeyDeletion", "req-kms", map[string]any{"keyId": "k1", "pendingWindowInDays": 7}))
		w.trail.pages[applyKey][0][1] = ctEvent("a1", applyKey, testNow, "kms.amazonaws.com", "DescribeKey", "other", map[string]any{"keyId": "k1"})
		out, err := run(w, verifyFlagsOf(w))
		require.ErrorIs(t, err, errVerifyFindings)
		assert.Contains(t, out, "要求IDの欠け=1")
		assert.Contains(t, out, "承認行の無い要求=1", "要求 ID の違う読み取りは許しに当たらない")
	})

	t.Run("前提が変わって意図を置かずに止まった試行の読み取りも、配信を待つ間は照合待ち", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		d, v := w.plan(t)
		w.kms.states["k1"] = "Disabled"
		require.ErrorIs(t, runApply(context.Background(), w.applyFlags(d, v), w.dir, &bytes.Buffer{}, w.deps()), errPrecondition)
		w.trail.pages[planKey] = [][]cttypes.Event{{
			ctEvent("p1", planKey, testNow, "kms.amazonaws.com", "DescribeKey", "rp1", map[string]any{"keyId": "k1"}),
		}}
		w.advance(time.Minute)
		out, err := run(w, verifyFlagsOf(w))
		require.ErrorIs(t, err, errVerifyPending)
		assert.Contains(t, out, "照合待ち=1")
	})

	t.Run("開始の記録だけで承認の記録の無い試行は、引かずに errNotApproved", func(t *testing.T) {
		t.Parallel()

		w := applied(t)
		w.ledger.objects = slices.DeleteFunc(w.ledger.objects, func(o fakeObject) bool {
			return strings.HasPrefix(o.key, "stg/e-1/attempt-1/") && o.key != "stg/e-1/attempt-1/start.json"
		})
		_, err := run(w, verifyFlagsOf(w))
		require.ErrorIs(t, err, errNotApproved)
		assert.Empty(t, w.trail.calls)
	})

	t.Run("-ledger-key-arn の partition が manifest と違えば errUsage", func(t *testing.T) {
		t.Parallel()

		w := applied(t)
		f := verifyFlagsOf(w)
		f.LedgerKeyARN = "arn:aws-cn:kms:cn-north-1:111111111111:key/abcd"
		_, err := run(w, f)
		require.ErrorIs(t, err, errUsage)
	})

	t.Run("-ledger-key-arn が KMS の鍵の ARN でなければ errUsage", func(t *testing.T) {
		t.Parallel()

		w := applied(t)
		f := verifyFlagsOf(w)
		f.LedgerKeyARN = "alias/x"
		_, err := run(w, f)
		require.ErrorIs(t, err, errUsage)
	})

	t.Run("機構を通らない要求は承認行の無い要求として挙げ、errVerifyFindings", func(t *testing.T) {
		t.Parallel()

		w := applied(t)
		w.trail.pages[applyKey][1] = append(w.trail.pages[applyKey][1],
			ctEvent("x", applyKey, testNow, "kms.amazonaws.com", "DeleteAlias", "rx", map[string]any{"aliasName": "alias/a"}))
		out, err := run(w, verifyFlagsOf(w))
		require.ErrorIs(t, err, errVerifyFindings)
		assert.Contains(t, out, "承認行の無い要求=1")
	})

	t.Run("S3 を経ない、証跡の Bucket の暗号化コンテキストの KMS の要求は除かない", func(t *testing.T) {
		t.Parallel()

		w := applied(t)
		w.trail.pages[applyKey][1] = append(w.trail.pages[applyKey][1],
			s3KMSEvent("direct", applyKey, "Decrypt", "", ledgerKey, "arn:aws:s3:::"+testBucket+"/"+testManifestKey))
		out, err := run(w, verifyFlagsOf(w))
		require.ErrorIs(t, err, errVerifyFindings)
		assert.Contains(t, out, "承認行の無い要求=1")
	})

	t.Run("plan の session の、plan の段で許さない要求を挙げる", func(t *testing.T) {
		t.Parallel()

		w := applied(t)
		w.trail.pages[planKey][0] = append(w.trail.pages[planKey][0],
			ctEvent("px", planKey, testNow, "sns.amazonaws.com", "DeleteTopic", "rpx", map[string]any{"topicArn": testTopic}))
		_, err := run(w, verifyFlagsOf(w))
		require.ErrorIs(t, err, errVerifyFindings)
	})

	t.Run("前提の読み取りが、記録した回数を超えれば承認行の無い要求とする", func(t *testing.T) {
		t.Parallel()

		w := applied(t)
		w.trail.pages[applyKey][0] = append(w.trail.pages[applyKey][0],
			ctEvent("a1b", applyKey, testNow, "kms.amazonaws.com", "DescribeKey", "ra1b", map[string]any{"keyId": "k1"}))
		out, err := run(w, verifyFlagsOf(w))
		require.ErrorIs(t, err, errVerifyFindings)
		assert.Contains(t, out, "承認行の無い要求=1")
	})

	t.Run("試行の承認の記録が無ければ、引かずに errNotApproved", func(t *testing.T) {
		t.Parallel()

		w := applied(t)
		w.ledger.objects = slices.DeleteFunc(w.ledger.objects, func(o fakeObject) bool { return o.key == "stg/e-1/attempt-1/approval.json" })
		_, err := run(w, verifyFlagsOf(w))
		require.ErrorIs(t, err, errNotApproved)
		assert.Empty(t, w.trail.calls)
	})

	t.Run("制御ファイルが manifest の制御ファイルと違えば、引かずに errMismatch", func(t *testing.T) {
		t.Parallel()

		w := applied(t)
		w.write(t, "control.json", testControl+"\n")
		_, err := run(w, verifyFlagsOf(w))
		require.ErrorIs(t, err, errMismatch)
		assert.Empty(t, w.trail.calls)
	})

	t.Run("当時の制御ファイルのルールがいま期限を過ぎていても、event の時刻で照らす", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		w.write(t, "control.json", strings.Replace(testControl, `"reason":"topic を読む"}`, `"reason":"topic を読む","expires":"2026-12-15T01:00:00Z"}`, 1))
		d, v := w.plan(t)
		require.NoError(t, runApply(context.Background(), w.applyFlags(d, v), w.dir, &bytes.Buffer{}, w.deps()))
		w.trail.pages[planKey] = [][]cttypes.Event{{
			ctEvent("p1", planKey, testNow, "kms.amazonaws.com", "DescribeKey", "rp1", map[string]any{"keyId": "k1"}),
			ctEvent("p2", planKey, testNow, "sns.amazonaws.com", "GetTopicAttributes", "rp2", map[string]any{"topicArn": testTopic}),
		}}
		w.trail.pages[applyKey] = applied(t).trail.pages[applyKey]
		w.advance(48 * time.Hour)
		_, err := run(w, verifyFlagsOf(w))
		require.NoError(t, err)
	})

	t.Run("配信を待つ間の行は照合待ちとして出し、errVerifyPending", func(t *testing.T) {
		t.Parallel()

		w := applied(t)
		w.trail.pages[applyKey] = nil
		w.advance(-2*time.Hour + time.Minute)
		out, err := run(w, verifyFlagsOf(w))
		require.ErrorIs(t, err, errVerifyPending)
		assert.Contains(t, out, "照合待ち=4", "2行と、応答を得た2つの読み取り")
	})

	t.Run("配信を待ち終えても plan の session の要求が0件なら errTrail（何も見なかったのを一致にしない）", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		w.plan(t)
		w.advance(2 * time.Hour)
		_, err := run(w, verifyFlagsOf(w))
		require.ErrorIs(t, err, errTrail)
	})

	t.Run("plan の session の窓の外の event だけなら、0件として数える", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		w.plan(t)
		w.trail.pages[planKey] = [][]cttypes.Event{{
			ctEvent("late", planKey, testNow.Add(2*time.Hour), "kms.amazonaws.com", "DescribeKey", "r", map[string]any{"keyId": "k1"}),
		}}
		w.advance(3 * time.Hour)
		_, err := run(w, verifyFlagsOf(w))
		require.ErrorIs(t, err, errTrail)
	})

	t.Run("plan の直後で plan の session の要求がまだ無ければ、照合待ちとして errVerifyPending", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		w.plan(t)
		w.advance(14 * time.Minute)
		_, err := run(w, verifyFlagsOf(w))
		require.ErrorIs(t, err, errVerifyPending)
	})

	t.Run("同じ EventID で中身の違う event は errTrail", func(t *testing.T) {
		t.Parallel()

		w := applied(t)
		w.trail.pages[applyKey][1] = append(w.trail.pages[applyKey][1],
			ctEvent("a4", applyKey, testNow, "sns.amazonaws.com", "DeleteTopic", "other", map[string]any{"topicArn": testTopic}))
		_, err := run(w, verifyFlagsOf(w))
		require.ErrorIs(t, err, errTrail)
	})

	t.Run("出力を書けなければ errOutput", func(t *testing.T) {
		t.Parallel()

		w := applied(t)
		err := runVerify(context.Background(), verifyFlagsOf(w), w.dir, failWriter{}, w.deps())
		require.ErrorIs(t, err, errOutput)
	})

	t.Run("行の無い manifest は、許された plan の読み取りがあっても errManifest", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		w.plan(t)
		m := w.manifest(t)
		m.Lines = nil
		body, err := encodeManifest(m)
		require.NoError(t, err)
		w.ledger.objects = []fakeObject{{key: testManifestKey, version: "v1", body: body}}
		w.trail.pages[planKey] = [][]cttypes.Event{{
			ctEvent("p1", planKey, testNow, "kms.amazonaws.com", "DescribeKey", "rp1", map[string]any{"keyId": "k1"}),
		}}
		w.advance(2 * time.Hour)
		_, err = run(w, verifyFlagsOf(w))
		require.ErrorIs(t, err, errManifest)
		assert.Empty(t, w.trail.calls)
	})

	t.Run("access key の ID が外側にも本体にも無い event が混ざれば errTrail", func(t *testing.T) {
		t.Parallel()

		w := applied(t)
		e := ctEvent("nokey", "", testNow, "sns.amazonaws.com", "DeleteTopic", "r", map[string]any{"topicArn": testTopic})
		e.AccessKeyId = nil
		w.trail.pages[applyKey][1] = append(w.trail.pages[applyKey][1], e)
		_, err := run(w, verifyFlagsOf(w))
		require.ErrorIs(t, err, errTrail)
	})

	t.Run("各試行の session を access key の属性で、開始を秒へ切り下げ終わりを秒へ切り上げた窓で引く", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		d, v := w.plan(t)
		w.sts.keys = []string{"AK-A1", "AK-A2"}
		w.advance(250 * time.Millisecond)
		w.sns.sendErr = errNoResponse
		require.ErrorIs(t, runApply(context.Background(), w.applyFlags(d, v), w.dir, &bytes.Buffer{}, w.deps()), errResultUnknown)
		w.sns.sendErr = nil
		w.advance(2*time.Second + 500*time.Millisecond)
		require.ErrorIs(t, runApply(context.Background(), w.applyFlags(d, v), w.dir, &bytes.Buffer{}, w.deps()), errReplan)
		w.trail.pages[planKey] = [][]cttypes.Event{{
			ctEvent("p1", planKey, testNow, "kms.amazonaws.com", "DescribeKey", "rp1", map[string]any{"keyId": "k1"}),
		}}
		w.advance(2 * time.Hour)
		_, _ = run(w, verifyFlagsOf(w))
		assert.Equal(t, []trailQuery{
			{Key: "AccessKeyId", Value: planKey, Start: testNow, End: testNow.Add(time.Hour)},
			{Key: "AccessKeyId", Value: "AK-A1", Start: testNow, End: testNow.Add(time.Second)},
			{Key: "AccessKeyId", Value: "AK-A2", Start: testNow.Add(2 * time.Second), End: testNow.Add(3 * time.Second)},
		}, w.trail.inputs)
	})

	t.Run("manifest のリージョンの集合が manifest の region を欠けば、引かずに errManifest", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		w.plan(t)
		m := w.manifest(t)
		m.Regions = []string{"us-east-1"}
		body, err := encodeManifest(m)
		require.NoError(t, err)
		w.ledger.objects[0].body = body
		w.advance(2 * time.Hour)
		_, err = run(w, verifyFlagsOf(w))
		require.ErrorIs(t, err, errManifest)
		assert.Empty(t, w.trail.calls)
	})

	t.Run("CloudTrail を引けなければ errTrail", func(t *testing.T) {
		t.Parallel()

		w := applied(t)
		w.trail.err = apiErr{code: "ThrottlingException", status: 400}
		_, err := run(w, verifyFlagsOf(w))
		require.ErrorIs(t, err, errTrail)
	})

	t.Run("manifest が無ければ errRecordMissing", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		_, err := run(w, verifyFlagsOf(w))
		require.ErrorIs(t, err, errRecordMissing)
	})

	t.Run("負の猶予は errUsage", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		f := verifyFlagsOf(w)
		f.Lag = -time.Second
		_, err := run(w, f)
		require.ErrorIs(t, err, errUsage)
	})
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errNoResponse }

func Test_parseRegions(t *testing.T) {
	t.Parallel()

	t.Run("manifest の region を含む並び", func(t *testing.T) {
		t.Parallel()

		got, err := parseRegions("us-east-1,"+testRegion, testRegion)
		require.NoError(t, err)
		assert.Equal(t, []string{"us-east-1", testRegion}, got)
	})

	for name, s := range map[string]string{"空": "", "空の要素": testRegion + ",", "重複": testRegion + "," + testRegion, "形の誤り": "Tokyo", "manifest の region が無い": "us-east-1"} {
		t.Run(name+"は errUsage", func(t *testing.T) {
			t.Parallel()

			_, err := parseRegions(s, testRegion)
			require.ErrorIs(t, err, errUsage)
		})
	}
}

func Test_checkRegionList(t *testing.T) {
	t.Parallel()

	t.Run("manifest の region を含む、重複の無いリージョンの並びは通す", func(t *testing.T) {
		t.Parallel()

		require.NoError(t, checkRegionList([]string{"us-east-1", testRegion}, testRegion))
	})

	for name, regions := range map[string][]string{
		"空":                     {},
		"カンマで2つを1要素に持つ":         {testRegion + ",us-east-1"},
		"region とカンマの要素を持つ":     {testRegion, "us-east-1,eu-west-1"},
		"空の要素":                  {testRegion, ""},
		"重複":                    {testRegion, testRegion},
		"manifest の region が無い": {"us-east-1"},
	} {
		t.Run(name+"は errUsage", func(t *testing.T) {
			t.Parallel()

			require.ErrorIs(t, checkRegionList(regions, testRegion), errUsage)
		})
	}
}

func Test_verifyInputOf(t *testing.T) {
	t.Parallel()

	read := func(k string) []string { return []string{"kms", "describe-key", "--key-id", k} }
	m := manifest{
		PlanSession: planSessionRecord{AccessKeyID: "AKP", Started: "2026-12-15T00:00:00Z", CredentialExpiry: "2026-12-15T01:00:00Z"},
		Lines: []manifestLine{
			{N: 1, Argv: []string{"x", "a"}, Preconditions: []precondition{{Argv: read("a")}}},
			{N: 2, Argv: []string{"x", "b"}, Preconditions: []precondition{{Argv: read("b")}}},
		},
	}
	attempt := func(k int, key string) attemptLog {
		a := *newAttemptLog()
		a.Start = attemptStartRecord{Attempt: k, AccessKeyID: key, Started: "2026-12-15T02:00:00Z", CredentialExpiry: "2026-12-15T03:00:00Z"}

		return a
	}
	at := func(s string) time.Time { v, _ := time.Parse(time.RFC3339, s); return v }

	t.Run("plan と試行の session、送った行、記録した読み取りの数の許しを組む", func(t *testing.T) {
		t.Parallel()

		a1 := attempt(1, "AK1")
		a1.Reads[1] = []readRecord{{Index: 1, Argv: read("a"), Written: "2026-12-15T02:01:00Z"}}
		a1.ReadResults[1] = readResultRecord{Index: 1, RequestID: "rr1"}
		a1.Intents[1] = intentRecord{Argv: m.Lines[0].Argv}
		a1.Results[1] = resultRecord{RequestIDs: []string{"r"}, Requests: 1}
		a1.Reads[2] = []readRecord{{Index: 1, Argv: read("b"), Written: "2026-12-15T02:02:00Z"}}
		a1.Intents[2] = intentRecord{Argv: m.Lines[1].Argv}
		a2 := attempt(2, "AK2")
		a2.End = &attemptEndRecord{Ended: "2026-12-15T02:30:00Z"}
		a2.Reads[2] = []readRecord{{Index: 1, Argv: read("b"), Written: "2026-12-15T02:03:00Z"}}
		a2.ReadResults[2] = readResultRecord{Index: 1, NotSent: "expired"}
		a2.Resolutions[2] = resolutionRecord{IntentAttempt: 1}
		got, err := verifyInputOf(m, []attemptLog{a1, a2})
		require.NoError(t, err)
		assert.Equal(t, []trailSession{
			{Phase: phasePlan, AccessKeyID: "AKP", Start: at("2026-12-15T00:00:00Z"), CredentialExpiry: at("2026-12-15T01:00:00Z")},
			{Phase: phaseApply, Attempt: 1, AccessKeyID: "AK1", Start: at("2026-12-15T02:00:00Z"), CredentialExpiry: at("2026-12-15T03:00:00Z")},
			{Phase: phaseApply, Attempt: 2, AccessKeyID: "AK2", Start: at("2026-12-15T02:00:00Z"), End: at("2026-12-15T02:30:00Z"), CredentialExpiry: at("2026-12-15T03:00:00Z")},
		}, got.Sessions)
		assert.Equal(t, []sentLine{
			{Attempt: 1, Line: 1, Argv: m.Lines[0].Argv, RequestIDs: []string{"r"}, Requests: 1},
			{Attempt: 1, Line: 2, Argv: m.Lines[1].Argv},
		}, got.Lines, "解決は送った行にしない")
		assert.Equal(t, []allowedRead{
			{Attempt: 1, Argv: read("a"), RequestID: "rr1"},
			{Attempt: 1, Argv: read("b")},
		}, got.Reads, "応答を得た読み取りは要求 ID を持ち、意図だけの読み取りは要求 ID を持たず、送らなかった読み取りは許さない")
	})

	t.Run("AWS のエラーで止まった試行は、記録の無い後の行の読み取りを許さない", func(t *testing.T) {
		t.Parallel()

		a1 := attempt(1, "AK1")
		a1.Reads[1] = []readRecord{{Index: 1, Argv: read("a"), Written: "2026-12-15T02:01:00Z"}}
		a1.Intents[1] = intentRecord{Argv: m.Lines[0].Argv}
		a1.Results[1] = resultRecord{ErrorCode: "X", Requests: 1}
		got, err := verifyInputOf(m, []attemptLog{a1})
		require.NoError(t, err)
		assert.Equal(t, []allowedRead{{Attempt: 1, Argv: read("a")}}, got.Reads)
	})

	t.Run("送らなかったと記録した行は送った行にしない", func(t *testing.T) {
		t.Parallel()

		a1 := attempt(1, "AK1")
		a1.Intents[1] = intentRecord{Argv: m.Lines[0].Argv}
		a1.Results[1] = resultRecord{NotSent: "expired"}
		got, err := verifyInputOf(m, []attemptLog{a1})
		require.NoError(t, err)
		assert.Empty(t, got.Lines)
	})

	t.Run("plan の session の記録を読めなければ errManifest", func(t *testing.T) {
		t.Parallel()

		bad := m
		bad.PlanSession.Started = "x"
		_, err := verifyInputOf(bad, nil)
		require.ErrorIs(t, err, errManifest)
	})

	for name, mutate := range map[string]func(*attemptLog){
		"開始の時刻":      func(a *attemptLog) { a.Start.Started = "x" },
		"失効の時刻":      func(a *attemptLog) { a.Start.CredentialExpiry = "x" },
		"終了の時刻":      func(a *attemptLog) { a.End = &attemptEndRecord{Ended: "x"} },
		"access key": func(a *attemptLog) { a.Start.AccessKeyID = "" },
	} {
		t.Run("試行の"+name+"を読めなければ errRecord", func(t *testing.T) {
			t.Parallel()

			a := attempt(1, "AK1")
			mutate(&a)
			_, err := verifyInputOf(m, []attemptLog{a})
			require.ErrorIs(t, err, errRecord)
		})
	}
}

func Test_pacer_wait(t *testing.T) {
	t.Parallel()

	t.Run("初めは待たず、前の呼び出しからの経過を引いた残りだけ待つ", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		var waits []time.Duration
		d := w.deps()
		d.sleep = func(_ context.Context, wait time.Duration) error { waits = append(waits, wait); return nil }
		p := &pacer{}
		require.NoError(t, p.wait(context.Background(), d))
		w.advance(200 * time.Millisecond)
		require.NoError(t, p.wait(context.Background(), d))
		w.advance(lookupInterval)
		require.NoError(t, p.wait(context.Background(), d))
		assert.Equal(t, []time.Duration{300 * time.Millisecond}, waits)
	})

	t.Run("待てなければ errTrail", func(t *testing.T) {
		t.Parallel()

		d := newWorld(t).deps()
		d.sleep = func(context.Context, time.Duration) error { return context.Canceled }
		p := &pacer{last: testNow}
		require.ErrorIs(t, p.wait(context.Background(), d), errTrail)
	})
}

func Test_checkEventIDs(t *testing.T) {
	t.Parallel()

	e := trailEvent{EventID: "e", RequestID: "r", Argv: []string{"a"}}
	t.Run("同じ中身の同じ EventID は通る", func(t *testing.T) {
		t.Parallel()

		require.NoError(t, checkEventIDs([]trailEvent{e, e}))
	})

	t.Run("中身の違う同じ EventID は errTrail", func(t *testing.T) {
		t.Parallel()

		other := e
		other.Argv = []string{"b"}
		require.ErrorIs(t, checkEventIDs([]trailEvent{e, other}), errTrail)
	})
}

func Test_ceilSecond(t *testing.T) {
	t.Parallel()

	t.Run("秒の境はそのまま、端数は次の秒へ切り上げる", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, testNow, ceilSecond(testNow))
		assert.Equal(t, testNow.Add(time.Second), ceilSecond(testNow.Add(time.Nanosecond)))
		assert.Equal(t, testNow.Add(time.Second), ceilSecond(testNow.Add(time.Second-time.Nanosecond)))
	})
}

func Test_lookupEvents(t *testing.T) {
	t.Parallel()

	ev := func(id string) cttypes.Event { return cttypes.Event{EventId: aws.String(id)} }

	t.Run("access key と窓で引き、続きの token が尽きるまで頁を読む", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		w.trail.pages["AK"] = [][]cttypes.Event{{ev("1")}, {ev("2")}, {ev("3")}}
		got, err := lookupEvents(context.Background(), w.deps(), w.trail, &pacer{}, "AK", testNow, testNow.Add(time.Hour))
		require.NoError(t, err)
		assert.Equal(t, []cttypes.Event{ev("1"), ev("2"), ev("3")}, got)
		assert.Equal(t, []string{"AK@", "AK@1", "AK@2"}, w.trail.calls)
	})

	t.Run("event が無くても1回引く", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		got, err := lookupEvents(context.Background(), w.deps(), w.trail, &pacer{}, "AK", testNow, testNow)
		require.NoError(t, err)
		assert.Empty(t, got)
		assert.Len(t, w.trail.calls, 1)
	})

	t.Run("続きの token が繰り返されれば errTrail", func(t *testing.T) {
		t.Parallel()

		_, err := lookupEvents(context.Background(), newWorld(t).deps(), repeatTrail{}, &pacer{}, "AK", testNow, testNow)
		require.ErrorIs(t, err, errTrail)
	})

	t.Run("待てなければ、引かずに errTrail", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		d := w.deps()
		d.sleep = func(context.Context, time.Duration) error { return context.Canceled }
		_, err := lookupEvents(context.Background(), d, w.trail, &pacer{last: testNow}, "AK", testNow, testNow)
		require.ErrorIs(t, err, errTrail)
		assert.Empty(t, w.trail.calls)
	})
}

type repeatTrail struct{}

func (repeatTrail) LookupEvents(context.Context, *cloudtrail.LookupEventsInput, ...func(*cloudtrail.Options)) (*cloudtrail.LookupEventsOutput, error) {
	return &cloudtrail.LookupEventsOutput{NextToken: aws.String("same")}, nil
}

func Test_trailEventOf(t *testing.T) {
	t.Parallel()

	scope := ledgerScope{Prefix: "arn:aws:s3:::" + testBucket + "/stg/e-1/", KeyARN: ledgerKey}
	of := func(e cttypes.Event) (trailEvent, bool, error) {
		return trailEventOf(e, testRegion, scope, ledgerBudget{})
	}
	object := "arn:aws:s3:::" + testBucket + "/stg/e-1/x.json"

	t.Run("requestParameters から argv を組み、ID・時刻・要求 ID・access key を持つ", func(t *testing.T) {
		t.Parallel()

		got, keep, err := of(ctEvent("e", "AK", testNow, "kms.amazonaws.com", "ScheduleKeyDeletion", "r", map[string]any{"keyId": "k", "pendingWindowInDays": 7}))
		require.NoError(t, err)
		assert.True(t, keep)
		assert.Equal(t, trailEvent{EventID: "e", Time: testNow, AccessKeyID: "AK", RequestID: "r", Region: testRegion,
			Argv: []string{"kms", "schedule-key-deletion", "--key-id", "k", "--pending-window-in-days", "7"}}, got)
	})

	for _, name := range []string{"GenerateDataKey", "Decrypt"} {
		t.Run("S3 が呼んだ、証跡の鍵と証跡の Bucket の object の "+name+" だけを除く", func(t *testing.T) {
			t.Parallel()

			_, keep, err := of(s3KMSEvent("e", "AK", name, "s3.amazonaws.com", ledgerKey, object))
			require.NoError(t, err)
			assert.False(t, keep)
		})
	}

	t.Run("同じ session・操作・object の event は1件だけを除き、2件目からは照らす", func(t *testing.T) {
		t.Parallel()

		b := ledgerBudget{}
		_, keep1, err := trailEventOf(s3KMSEvent("e1", "AK", "Decrypt", "s3.amazonaws.com", ledgerKey, object), testRegion, scope, b)
		require.NoError(t, err)
		_, keepAgain, err := trailEventOf(s3KMSEvent("e1", "AK", "Decrypt", "s3.amazonaws.com", ledgerKey, object), testRegion, scope, b)
		require.NoError(t, err)
		_, keep2, err := trailEventOf(s3KMSEvent("e2", "AK", "Decrypt", "s3.amazonaws.com", ledgerKey, object), testRegion, scope, b)
		require.NoError(t, err)
		_, keepWrite, err := trailEventOf(s3KMSEvent("e3", "AK", "GenerateDataKey", "s3.amazonaws.com", ledgerKey, object), testRegion, scope, b)
		require.NoError(t, err)
		_, keepOther, err := trailEventOf(s3KMSEvent("e4", "AK2", "Decrypt", "s3.amazonaws.com", ledgerKey, object), testRegion, scope, b)
		require.NoError(t, err)
		assert.Equal(t, []bool{false, false, true, false, false}, []bool{keep1, keepAgain, keep2, keepWrite, keepOther},
			"同じ EventID は同じ1件、別の操作と別の session は別に数える")
	})

	t.Run("鍵を resources で名指す event も除く", func(t *testing.T) {
		t.Parallel()

		body, _ := json.Marshal(map[string]any{
			"eventID": "e", "eventSource": "kms.amazonaws.com", "eventName": "Decrypt",
			"userIdentity": map[string]any{"accessKeyId": "AK", "invokedBy": "s3.amazonaws.com"}, "resources": []any{map[string]any{"ARN": ledgerKey}},
			"requestParameters": map[string]any{"encryptionContext": map[string]any{"aws:s3:arn": object}},
		})
		_, keep, err := of(cttypes.Event{EventId: aws.String("e"), EventTime: aws.Time(testNow), AccessKeyId: aws.String("AK"), CloudTrailEvent: aws.String(string(body))})
		require.NoError(t, err)
		assert.False(t, keep)
	})

	for name, e := range map[string]cttypes.Event{
		"S3 を経ない":              s3KMSEvent("e", "AK", "Decrypt", "", ledgerKey, object),
		"ほかのサービスが呼んだ":          s3KMSEvent("e", "AK", "Decrypt", "lambda.amazonaws.com", ledgerKey, object),
		"ほかの鍵":                 s3KMSEvent("e", "AK", "Decrypt", "s3.amazonaws.com", "arn:aws:kms:"+testRegion+":111111111111:key/other", object),
		"ほかの Bucket":           s3KMSEvent("e", "AK", "Decrypt", "s3.amazonaws.com", ledgerKey, "arn:aws:s3:::other/x"),
		"名前が前方で一致するだけの Bucket": s3KMSEvent("e", "AK", "Decrypt", "s3.amazonaws.com", ledgerKey, "arn:aws:s3:::"+testBucket+"-2/x"),
		"ほかの partition":        s3KMSEvent("e", "AK", "Decrypt", "s3.amazonaws.com", ledgerKey, "arn:aws-cn:s3:::"+testBucket+"/stg/e-1/x"),
		"ほかの実行の記録":             s3KMSEvent("e", "AK", "Decrypt", "s3.amazonaws.com", ledgerKey, "arn:aws:s3:::"+testBucket+"/stg/e-10/x"),
		"ほかの env の記録":          s3KMSEvent("e", "AK", "Decrypt", "s3.amazonaws.com", ledgerKey, "arn:aws:s3:::"+testBucket+"/prd/e-1/x"),
		"ほかの操作":                s3KMSEvent("e", "AK", "ScheduleKeyDeletion", "s3.amazonaws.com", ledgerKey, object),
	} {
		t.Run(name+"の KMS の event は除かない", func(t *testing.T) {
			t.Parallel()

			_, keep, err := of(e)
			require.NoError(t, err)
			assert.True(t, keep)
		})
	}

	good := ctEvent("e", "AK", testNow, "sns.amazonaws.com", "DeleteTopic", "r", map[string]any{"topicArn": "t"})
	for name, mutate := range map[string]func(*cttypes.Event){
		"EventID が無い":             func(e *cttypes.Event) { e.EventId = nil },
		"時刻が無い":                   func(e *cttypes.Event) { e.EventTime = nil },
		"本体を読めない":                 func(e *cttypes.Event) { e.CloudTrailEvent = aws.String("x") },
		"本体の eventID が食い違う":       func(e *cttypes.Event) { e.EventId = aws.String("other") },
		"本体の access key が外側と食い違う": func(e *cttypes.Event) { e.AccessKeyId = aws.String("AKOTHER") },
		"access key の ID が外側にも本体にも無い": func(e *cttypes.Event) {
			e.AccessKeyId = nil
			e.CloudTrailEvent = aws.String(strings.Replace(aws.ToString(e.CloudTrailEvent), `"accessKeyId":"AK"`, `"accessKeyId":""`, 1))
		},
		"本体のリージョンが引いたリージョンと食い違う": func(e *cttypes.Event) {
			body := strings.Replace(aws.ToString(e.CloudTrailEvent), `"eventID"`, `"awsRegion":"us-east-1","eventID"`, 1)
			e.CloudTrailEvent = aws.String(body)
		},
	} {
		t.Run(name+"なら errTrail", func(t *testing.T) {
			t.Parallel()

			e := good
			mutate(&e)
			_, _, err := of(e)
			require.ErrorIs(t, err, errTrail)
		})
	}

	t.Run("外側の access key が無ければ本体の値を使う", func(t *testing.T) {
		t.Parallel()

		e := good
		e.AccessKeyId = nil
		got, _, err := of(e)
		require.NoError(t, err)
		assert.Equal(t, "AK", got.AccessKeyID)
	})
}

func Test_argvOfEvent(t *testing.T) {
	t.Parallel()

	t.Run("型付きの操作を経て、機構が生成する字面の argv にする", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, []string{"sns", "delete-topic", "--topic-arn", "t"}, argvOfEvent("sns.amazonaws.com", "DeleteTopic", map[string]any{"topicArn": "t"}))
		assert.Equal(t, []string{"kms", "list-aliases"}, argvOfEvent("kms.amazonaws.com", "ListAliases", nil))
	})

	for name, c := range map[string]struct {
		source, name string
		params       map[string]any
	}{
		"知らない出どころ": {"ec2.amazonaws.com", "RunInstances", nil},
		"一覧に無い操作":  {"kms", "CreateKey", nil},
		"名前が空":     {"kms.amazonaws.com", "", nil},
		"宣言に無い引数":  {"sns.amazonaws.com", "DeleteTopic", map[string]any{"topicArn": "t", "force": "y"}},
		"文字列の欄に数":  {"sns.amazonaws.com", "DeleteTopic", map[string]any{"topicArn": 1.0}},
		"整数の欄に文字列": {"kms.amazonaws.com", "ScheduleKeyDeletion", map[string]any{"keyId": "k", "pendingWindowInDays": "7"}},
		"整数の欄に小数":  {"kms.amazonaws.com", "ScheduleKeyDeletion", map[string]any{"keyId": "k", "pendingWindowInDays": 7.5}},
		"構造の値":     {"sns.amazonaws.com", "DeleteTopic", map[string]any{"topicArn": map[string]any{}}},
		"必須の引数の欠け": {"sns.amazonaws.com", "DeleteTopic", map[string]any{}},
	} {
		t.Run(name+"は組めず空", func(t *testing.T) {
			t.Parallel()

			assert.Nil(t, argvOfEvent(c.source, c.name, c.params))
		})
	}
}

func Test_lowerCamel(t *testing.T) {
	t.Parallel()

	for in, want := range map[string]string{"pending-window-in-days": "pendingWindowInDays", "key-id": "keyId", "bucket": "bucket", "": ""} {
		t.Run(in+"は "+want, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, want, lowerCamel(in))
		})
	}
}

func Test_verifyFlags_validate(t *testing.T) {
	t.Parallel()

	ok := verifyFlags{commonFlags: commonFlags{Env: "stg", ExecutionID: testExecution}, ManifestKey: testManifestKey, Lag: time.Minute, LedgerKeyARN: ledgerKey}
	t.Run("形の合う値は通る", func(t *testing.T) {
		t.Parallel()

		require.NoError(t, ok.validate())
	})

	for name, mutate := range map[string]func(*verifyFlags){
		"負の猶予":                      func(f *verifyFlags) { f.Lag = -time.Nanosecond },
		"鍵の ARN でない":                func(f *verifyFlags) { f.LedgerKeyARN = "alias/x" },
		"manifest の key が無い":        func(f *verifyFlags) { f.ManifestKey = "" },
		"manifest の key が別の実行 ID":   func(f *verifyFlags) { f.ManifestKey = "stg/AROAX:e-2/manifest.json" },
		"manifest の key が別の env":    func(f *verifyFlags) { f.ManifestKey = "prd/AROAX:" + testExecution + "/manifest.json" },
		"manifest の key が実行 ID の直下": func(f *verifyFlags) { f.ManifestKey = "stg/" + testExecution + "/manifest.json" },
	} {
		t.Run(name+"なら errUsage", func(t *testing.T) {
			t.Parallel()

			f := ok
			mutate(&f)
			require.ErrorIs(t, f.validate(), errUsage)
		})
	}
}

func Test_openAudit(t *testing.T) {
	t.Parallel()

	t.Run("manifest・試行の記録・リージョン・除く範囲を揃える", func(t *testing.T) {
		t.Parallel()

		w := applied(t)
		a, err := openAudit(context.Background(), verifyFlagsOf(w), w.dir, w.deps())
		require.NoError(t, err)
		assert.Len(t, a.hist, 1)
		assert.Equal(t, []string{testRegion}, a.regions)
		assert.Equal(t, ledgerScope{Prefix: "arn:aws:s3:::" + testBucket + "/stg/e-1/", Manifest: "arn:aws:s3:::" + testBucket + "/" + testManifestKey, KeyARN: ledgerKey}, a.scope)
	})

	t.Run("制御ファイルが manifest と違えば errMismatch", func(t *testing.T) {
		t.Parallel()

		w := applied(t)
		w.write(t, "control.json", testControl+"\n")
		_, err := openAudit(context.Background(), verifyFlagsOf(w), w.dir, w.deps())
		require.ErrorIs(t, err, errMismatch)
	})

	t.Run("dev の、根拠の種類の無い旧い形の記録（approve の行の再確認つき）を、当時の制御ファイルで照らして通す", func(t *testing.T) {
		t.Parallel()

		// 根拠の種類を足す前の dev の受け入れの形：approve の行を持つ manifest と、当時の制御ファイル（env を限らない approve）。
		w := newWorldIn(t, "dev")
		_, version := w.plan(t)
		w.write(t, "control.json", testControl)
		m := w.manifest(t)
		m.Lines[1].Action, m.Lines[1].Rule = actionApprove, "del-topic"
		m.ControlDigest = digestOf([]byte(testControl))
		body, err := encodeManifest(m)
		require.NoError(t, err)
		w.ledger.objects[0].body = body
		digest := digestOf(body)
		ld, err := lineDigest(m.Lines[1])
		require.NoError(t, err)
		legacy := `{"manifest_digest":"` + digest + `","version_id":"` + version + `","environment":"dev-ops-apply","run_id":"` + applyRun +
			`","approver":"owner","reconfirmations":[{"line":2,"line_digest":"` + ld + `","run_id":"` + approveRun + `","approver":"owner"}]}`
		w.putAttemptBody(t, []byte(legacy), digest, applyRun)

		a, err := openAudit(context.Background(), verifyFlagsOf(w), w.dir, w.deps())
		require.NoError(t, err)
		require.Len(t, a.hist, 1)
		assert.Empty(t, a.hist[0].Approval.Basis)
		assert.Equal(t, digestOf([]byte(legacy)), a.hist[0].ApprovalDigest)
	})
}

func Test_readAuditManifest(t *testing.T) {
	t.Parallel()

	t.Run("唯一の版の manifest と本体と版 ID を返す", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		w.plan(t)
		m, body, version, err := readAuditManifest(context.Background(), ledger{api: w.ledger, bucket: testBucket}, verifyFlagsOf(w))
		require.NoError(t, err)
		assert.Len(t, m.Lines, 2)
		assert.Equal(t, w.ledger.body(t, testManifestKey), body)
		assert.Equal(t, "v1", version)
	})

	t.Run("-manifest-key の key に manifest が無ければ、ほかの key を読まずに errRecordMissing", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		w.plan(t)
		f := verifyFlagsOf(w)
		f.ManifestKey = "stg/AROAOTHER:" + testExecution + "/manifest.json"
		_, _, _, err := readAuditManifest(context.Background(), ledger{api: w.ledger, bucket: testBucket}, f)
		require.ErrorIs(t, err, errRecordMissing)
	})

	t.Run("別の実行 ID の manifest は errMismatch", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		w.plan(t)
		m := w.manifest(t)
		m.ExecutionID = "e-9"
		body, err := encodeManifest(m)
		require.NoError(t, err)
		w.ledger.objects[0].body = body
		_, _, _, err = readAuditManifest(context.Background(), ledger{api: w.ledger, bucket: testBucket}, verifyFlagsOf(w))
		require.ErrorIs(t, err, errMismatch)
	})

	t.Run("manifest の plan の session の role の ID が key と違えば errMismatch", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		w.plan(t)
		m := w.manifest(t)
		m.PlanSession.AssumedRoleID = "AROAOTHER:" + testExecution
		body, err := encodeManifest(m)
		require.NoError(t, err)
		w.ledger.objects[0].body = body
		_, _, _, err = readAuditManifest(context.Background(), ledger{api: w.ledger, bucket: testBucket}, verifyFlagsOf(w))
		require.ErrorIs(t, err, errMismatch)
	})
}

func Test_collectEvents(t *testing.T) {
	t.Parallel()

	t.Run("各リージョンで各 session を引く", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		other := &fakeTrail{pages: map[string][][]cttypes.Event{"AK": {{ctEvent("x", "AK", testNow, "sns.amazonaws.com", "DeleteTopic", "r", map[string]any{"topicArn": "t"})}}}}
		w.trails = map[string]*fakeTrail{"us-east-1": other}
		a := audit{regions: []string{testRegion, "us-east-1"}, scope: ledgerScope{Prefix: "p/", KeyARN: ledgerKey}}
		got, err := collectEvents(context.Background(), w.deps(), a, []trailSession{{AccessKeyID: "AK", Start: testNow, End: testNow}})
		require.NoError(t, err)
		require.Len(t, got, 1)
		assert.Equal(t, "us-east-1", got[0].Region)
		assert.Len(t, w.trail.calls, 1)
	})

	t.Run("リージョンをまたいでも、同じ session・操作・object の event は1件だけを除く", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		object := "arn:aws:s3:::" + testBucket + "/stg/e-1/x"
		w.trail.pages["AK"] = [][]cttypes.Event{{s3KMSEvent("own", "AK", "Decrypt", "s3.amazonaws.com", ledgerKey, object)}}
		other := &fakeTrail{pages: map[string][][]cttypes.Event{"AK": {{s3KMSEvent("extra", "AK", "Decrypt", "s3.amazonaws.com", ledgerKey, object)}}}}
		w.trails = map[string]*fakeTrail{"us-east-1": other}
		a := audit{regions: []string{testRegion, "us-east-1"}, scope: ledgerScope{Prefix: "arn:aws:s3:::" + testBucket + "/stg/e-1/", KeyARN: ledgerKey}}
		got, err := collectEvents(context.Background(), w.deps(), a, []trailSession{{AccessKeyID: "AK", Start: testNow, End: testNow}})
		require.NoError(t, err)
		require.Len(t, got, 1)
		assert.Equal(t, "extra", got[0].EventID)
	})
}

func Test_lookupSession(t *testing.T) {
	t.Parallel()

	t.Run("機構の記録の KMS の event を除き、ほかを照合の形にする", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		w.trail.pages["AK"] = [][]cttypes.Event{{
			s3KMSEvent("own", "AK", "Decrypt", "s3.amazonaws.com", ledgerKey, "arn:aws:s3:::"+testBucket+"/stg/e-1/x"),
			ctEvent("x", "AK", testNow, "sns.amazonaws.com", "DeleteTopic", "r", map[string]any{"topicArn": "t"}),
		}}
		got, err := lookupSession(context.Background(), w.deps(), w.trail, &pacer{}, trailSession{AccessKeyID: "AK", Start: testNow, End: testNow},
			testRegion, ledgerScope{Prefix: "arn:aws:s3:::" + testBucket + "/stg/e-1/", KeyARN: ledgerKey}, ledgerBudget{})
		require.NoError(t, err)
		require.Len(t, got, 1)
		assert.Equal(t, "x", got[0].EventID)
	})

	t.Run("同じ object の2件目の Decrypt は除かずに照らす", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		object := "arn:aws:s3:::" + testBucket + "/stg/e-1/x"
		w.trail.pages["AK"] = [][]cttypes.Event{{
			s3KMSEvent("own", "AK", "Decrypt", "s3.amazonaws.com", ledgerKey, object),
			s3KMSEvent("extra", "AK", "Decrypt", "s3.amazonaws.com", ledgerKey, object),
		}}
		got, err := lookupSession(context.Background(), w.deps(), w.trail, &pacer{}, trailSession{AccessKeyID: "AK", Start: testNow, End: testNow},
			testRegion, ledgerScope{Prefix: "arn:aws:s3:::" + testBucket + "/stg/e-1/", KeyARN: ledgerKey}, ledgerBudget{})
		require.NoError(t, err)
		require.Len(t, got, 1)
		assert.Equal(t, "extra", got[0].EventID)
		assert.Empty(t, got[0].Argv, "argv を組めないので、承認行の無い要求になる")
	})

	for name, outFirst := range map[string]bool{"窓の外の event が先": true, "窓の内の event が先": false} {
		t.Run("問い合わせの切り上げで入った窓の外の event は除く枠を使わない（"+name+"）", func(t *testing.T) {
			t.Parallel()

			w := newWorld(t)
			object := "arn:aws:s3:::" + testBucket + "/stg/e-1/x"
			in := s3KMSEvent("in", "AK", "Decrypt", "s3.amazonaws.com", ledgerKey, object)
			out := s3KMSEvent("out", "AK", "Decrypt", "s3.amazonaws.com", ledgerKey, object)
			out.EventTime = aws.Time(testNow.Add(time.Second))
			page := []cttypes.Event{in, out}
			if outFirst {
				page = []cttypes.Event{out, in}
			}
			w.trail.pages["AK"] = [][]cttypes.Event{page}
			got, err := lookupSession(context.Background(), w.deps(), w.trail, &pacer{}, trailSession{AccessKeyID: "AK", Start: testNow, End: testNow.Add(500 * time.Millisecond)},
				testRegion, ledgerScope{Prefix: "arn:aws:s3:::" + testBucket + "/stg/e-1/", KeyARN: ledgerKey}, ledgerBudget{})
			require.NoError(t, err)
			require.Len(t, got, 1)
			assert.Equal(t, "out", got[0].EventID)
		})
	}

	t.Run("壊れた event は errTrail", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		w.trail.pages["AK"] = [][]cttypes.Event{{{EventId: aws.String("x")}}}
		_, err := lookupSession(context.Background(), w.deps(), w.trail, &pacer{}, trailSession{AccessKeyID: "AK"}, testRegion, ledgerScope{}, ledgerBudget{})
		require.ErrorIs(t, err, errTrail)
	})
}

func Test_planPendingOf(t *testing.T) {
	t.Parallel()

	plan := trailSession{Phase: phasePlan, AccessKeyID: "AKP", Start: testNow, End: testNow.Add(time.Minute)}
	in := verifyInput{Sessions: []trailSession{plan}, Lag: 15 * time.Minute}
	for name, c := range map[string]struct {
		events  []trailEvent
		now     time.Time
		pending bool
		err     error
	}{
		"plan の event が在れば待たない":   {[]trailEvent{{EventID: "p", AccessKeyID: "AKP", Time: testNow}}, testNow.Add(time.Hour), false, nil},
		"0件で、猶予の1ナノ秒前は待つ":         {nil, testNow.Add(15*time.Minute - time.Nanosecond), true, nil},
		"0件で、猶予の瞬間は errTrail":     {nil, testNow.Add(15 * time.Minute), false, errTrail},
		"窓の外の event だけなら0件として数える": {[]trailEvent{{EventID: "p", AccessKeyID: "AKP", Time: testNow.Add(time.Hour)}}, testNow.Add(time.Hour), false, errTrail},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			in := in
			in.Events, in.Now = c.events, c.now
			got, err := planPendingOf(in)
			if c.err != nil {
				require.ErrorIs(t, err, c.err)

				return
			}
			require.NoError(t, err)
			assert.Equal(t, c.pending, got)
		})
	}
}

func Test_verdictOf(t *testing.T) {
	t.Parallel()

	counts := func(s verifyState) verifyResult { return verifyResult{Counts: map[verifyState]int{s: 1}} }
	for name, c := range map[string]struct {
		res         verifyResult
		planPending bool
		want        error
	}{
		"要求IDの欠けは所見":    {counts(stateMissingID), false, errVerifyFindings},
		"候補が複数は所見":      {counts(stateMultiple), false, errVerifyFindings},
		"承認行の無い要求は所見":   {counts(stateUnapproved), true, errVerifyFindings},
		"照合待ちは照合待ち":     {counts(statePending), false, errVerifyPending},
		"plan の待ちは照合待ち": {counts(stateMatched), true, errVerifyPending},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			require.ErrorIs(t, verdictOf(c.res, c.planPending), c.want)
		})
	}

	t.Run("一致だけなら通る", func(t *testing.T) {
		t.Parallel()

		require.NoError(t, verdictOf(counts(stateMatched), false))
	})
}

func Test_attemptSession(t *testing.T) {
	t.Parallel()

	t.Run("開始と終了の記録から session を組み、読めなければ errRecord", func(t *testing.T) {
		t.Parallel()

		a := newAttemptLog()
		a.Start = attemptStartRecord{Attempt: 1, AccessKeyID: "AK", Started: "2026-12-15T00:00:00Z", CredentialExpiry: "2026-12-15T01:00:00Z"}
		a.End = &attemptEndRecord{Ended: "2026-12-15T00:10:00Z"}
		got, err := attemptSession(a)
		require.NoError(t, err)
		assert.Equal(t, trailSession{Phase: phaseApply, Attempt: 1, AccessKeyID: "AK", Start: testNow, End: testNow.Add(10 * time.Minute), CredentialExpiry: testNow.Add(time.Hour)}, got)
		a.End.Ended = "x"
		_, err = attemptSession(a)
		require.ErrorIs(t, err, errRecord)
	})
}

func Test_lineReads(t *testing.T) {
	t.Parallel()

	t.Run("読み取りごとに許しを置き、送らなかった読み取りには置かない", func(t *testing.T) {
		t.Parallel()

		a := newAttemptLog()
		a.Start.Attempt = 2
		a.Reads[1] = []readRecord{{Index: 1, Argv: []string{"x"}, Written: "2026-12-15T00:00:00Z"}}
		a.ReadResults[1] = readResultRecord{RequestID: "r"}
		assert.Equal(t, []allowedRead{{Attempt: 2, Argv: []string{"x"}, RequestID: "r"}}, lineReads(a, 1))
		a.ReadResults[1] = readResultRecord{RequestID: "rD", ErrorCode: "AccessDeniedException"}
		assert.Equal(t, []allowedRead{{Attempt: 2, Argv: []string{"x"}, RequestID: "rD"}}, lineReads(a, 1), "エラー応答の読み取りも要求 ID で許す")
		a.ReadResults[1] = readResultRecord{NotSent: "denied"}
		assert.Empty(t, lineReads(a, 1))
	})
}

func Test_lineSent(t *testing.T) {
	t.Parallel()

	t.Run("意図の在る行を送った行にし、送らなかった行と意図の無い行は偽", func(t *testing.T) {
		t.Parallel()

		a := newAttemptLog()
		a.Start.Attempt = 1
		a.Intents[1] = intentRecord{Argv: []string{"x"}}
		a.Results[1] = resultRecord{RequestIDs: []string{"r"}, Requests: 1}
		got, ok := lineSent(a, 1)
		assert.True(t, ok)
		assert.Equal(t, sentLine{Attempt: 1, Line: 1, Argv: []string{"x"}, RequestIDs: []string{"r"}, Requests: 1}, got)
		_, ok = lineSent(a, 2)
		assert.False(t, ok)
		a.Results[1] = resultRecord{NotSent: "expired"}
		_, ok = lineSent(a, 1)
		assert.False(t, ok)
	})
}

func Test_ledgerOwn(t *testing.T) {
	t.Parallel()

	scope := ledgerScope{Prefix: "arn:aws:s3:::b/stg/e-1/", Manifest: "arn:aws:s3:::b/stg/AROAX:e-1/manifest.json", KeyARN: ledgerKey}
	rec := func(name, invokedBy, keyID, object string) cloudTrailRecord {
		var r cloudTrailRecord
		r.EventSource, r.EventName, r.UserIdentity.InvokedBy = "kms.amazonaws.com", name, invokedBy
		r.RequestParameters = map[string]any{"keyId": keyID, "encryptionContext": map[string]any{"aws:s3:arn": object}}

		return r
	}
	for name, c := range map[string]struct {
		r    cloudTrailRecord
		want bool
	}{
		"S3 が呼んだ証跡の鍵の Decrypt":             {rec("Decrypt", "s3.amazonaws.com", ledgerKey, "arn:aws:s3:::b/stg/e-1/x"), true},
		"S3 を経ない":                          {rec("Decrypt", "", ledgerKey, "arn:aws:s3:::b/stg/e-1/x"), false},
		"ほかの鍵":                             {rec("Decrypt", "s3.amazonaws.com", "other", "arn:aws:s3:::b/stg/e-1/x"), false},
		"ほかの実行の object":                    {rec("Decrypt", "s3.amazonaws.com", ledgerKey, "arn:aws:s3:::b/stg/e-2/x"), false},
		"ほかの操作":                            {rec("Encrypt", "s3.amazonaws.com", ledgerKey, "arn:aws:s3:::b/stg/e-1/x"), false},
		"この実行の manifest の GenerateDataKey": {rec("GenerateDataKey", "s3.amazonaws.com", ledgerKey, "arn:aws:s3:::b/stg/AROAX:e-1/manifest.json"), true},
		"ほかの role の ID の manifest":         {rec("GenerateDataKey", "s3.amazonaws.com", ledgerKey, "arn:aws:s3:::b/stg/AROAY:e-1/manifest.json"), false},
		"manifest の key の下の object":        {rec("Decrypt", "s3.amazonaws.com", ledgerKey, "arn:aws:s3:::b/stg/AROAX:e-1/manifest.json/x"), false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			object, got := ledgerOwn(c.r, scope)
			assert.Equal(t, c.want, got)
			if got {
				assert.Equal(t, c.r.RequestParameters["encryptionContext"].(map[string]any)["aws:s3:arn"], object)
			}
		})
	}
}

func Test_ledgerBudget_take(t *testing.T) {
	t.Parallel()

	t.Run("単位ごとに最初の EventID だけを除き、同じ EventID は同じ1件とする", func(t *testing.T) {
		t.Parallel()

		b := ledgerBudget{}
		u := ledgerUse{AccessKeyID: "AK", EventName: "Decrypt", Object: "o"}
		assert.True(t, b.take(u, "e1"))
		assert.True(t, b.take(u, "e1"))
		assert.False(t, b.take(u, "e2"))
		assert.True(t, b.take(ledgerUse{AccessKeyID: "AK", EventName: "GenerateDataKey", Object: "o"}, "e3"))
		assert.True(t, b.take(ledgerUse{AccessKeyID: "AK", EventName: "Decrypt", Object: "p"}, "e4"))
		assert.True(t, b.take(ledgerUse{AccessKeyID: "AK2", EventName: "Decrypt", Object: "o"}, "e5"))
	})

	t.Run("nil の budget は何も除かない", func(t *testing.T) {
		t.Parallel()

		var b ledgerBudget
		assert.False(t, b.take(ledgerUse{AccessKeyID: "AK", EventName: "Decrypt", Object: "o"}, "e1"))
	})
}

func Test_kebabName(t *testing.T) {
	t.Parallel()

	for in, want := range map[string]string{"ScheduleKeyDeletion": "schedule-key-deletion", "DeleteTopic": "delete-topic", "": ""} {
		t.Run(in+" は "+want, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, want, kebabName(in))
		})
	}
}

func Test_argsOfParams(t *testing.T) {
	t.Parallel()

	spec := opCatalog[[2]string{"kms", "schedule-key-deletion"}]
	t.Run("宣言の引数の名前と型に読む", func(t *testing.T) {
		t.Parallel()

		got, ok := argsOfParams(spec, map[string]any{"keyId": "k", "pendingWindowInDays": 7.0})
		assert.True(t, ok)
		assert.Equal(t, map[string]any{paramKeyID: "k", "pending-window-in-days": int64(7)}, got)
	})

	for name, params := range map[string]map[string]any{
		"宣言に無い引数":  {"force": "y"},
		"整数の欄に文字列": {"pendingWindowInDays": "7"},
		"文字列の欄に数":  {"keyId": 1.0},
		"整数の欄に小数":  {"pendingWindowInDays": 7.5},
		"構造の値":     {"keyId": map[string]any{}},
	} {
		t.Run(name+"は偽", func(t *testing.T) {
			t.Parallel()

			_, ok := argsOfParams(spec, params)
			assert.False(t, ok)
		})
	}
}
