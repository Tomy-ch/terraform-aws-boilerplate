package main

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica/replicatest"
)

const (
	bucketKey = "s3api get-bucket-tagging " + residentBucket
	roleKey   = "iam get-role tabp-sandbox-ci-plan"
	logsKey   = "logs list-tags-for-resource"
	alarmKey  = "cloudwatch list-tags-for-resource"
	trailKey  = "cloudtrail get-trail-status"

	arnBase = ":" + region + ":" + account + ":"
)

// denyHarness は、検証の role の Deny が効く sandbox の応答を持つ harness。常駐の名前の形への要求と、この run への対照は
// 同じ key になるので、列（常駐、対照の順）で応答する。edit は、列を差し替える。
func denyHarness(t *testing.T, edit map[string][]replicatest.Result) *harness {
	t.Helper()

	h := newHarness(t, map[string]replicatest.Result{
		bucketKey: identityDeny("AccessDenied", "GetBucketTagging", "s3:GetBucketTagging"),
		roleKey:   identityDeny("AccessDenied", "GetRole", "iam:GetRole"),
	}).withRecord(t, testRecord())
	h.aws.Queue[logsKey] = []replicatest.Result{identityDeny("AccessDeniedException", "ListTagsForResource", "logs:ListTagsForResource"), {Out: "{}"}}
	h.aws.Queue[alarmKey] = []replicatest.Result{identityDeny("AccessDenied", "ListTagsForResource", "cloudwatch:ListTagsForResource"), {Out: "{}"}}
	h.aws.Queue[trailKey] = []replicatest.Result{identityDeny("AccessDeniedException", "GetTrailStatus", "cloudtrail:GetTrailStatus"), {Out: "{}"}}

	for k, q := range edit {
		if k == bucketKey || k == roleKey {
			h.aws.Responses[k] = q[0]

			continue
		}

		h.aws.Queue[k] = q
	}

	return h
}

func denyArgs() replica.Args {
	a := stageArgs("deny")
	a.Resident = residentName

	return a
}

func Test_deny(t *testing.T) {
	t.Parallel()

	t.Run("常駐の名前の形への要求が明示の Deny で拒まれ、この run への対照が通ることを確かめる", func(t *testing.T) {
		t.Parallel()

		h := denyHarness(t, nil)

		out, err, res := runStage(t, h, denyArgs(), deny)
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Equal(t, 8, strings.Count(out, "✅"))
		assert.Equal(t, []string{
			"s3api get-bucket-tagging --bucket " + residentBucket + tail,
			"iam get-role --role-name tabp-sandbox-ci-plan --output json",
			"logs list-tags-for-resource --region " + region + " --resource-arn arn:aws:logs" + arnBase + "log-group:tabp-sandbox-replica-probe --output json",
			"logs list-tags-for-resource --region " + region + " --resource-arn arn:aws:logs" + arnBase + "log-group:" + logGroup + " --output json",
			"cloudwatch list-tags-for-resource --region " + region + " --resource-arn arn:aws:cloudwatch" + arnBase + "alarm:tabp-sandbox-replica-probe --output json",
			"cloudwatch list-tags-for-resource --region " + region + " --resource-arn arn:aws:cloudwatch" + arnBase + "alarm:" + stalledAlarm + " --output json",
			"cloudtrail get-trail-status --region " + region + " --name arn:aws:cloudtrail" + arnBase + "trail/tabp-sandbox-replica-probe --output json",
			"cloudtrail get-trail-status --region " + region + " --name arn:aws:cloudtrail" + arnBase + "trail/" + trailName + " --output json",
		}, h.aws.Calls)
		tags := func(service, arn string) []string {
			return []string{service, "list-tags-for-resource", "--region", region, "--resource-arn", arn, "--output", "json"}
		}
		status := func(arn string) []string {
			return []string{"cloudtrail", "get-trail-status", "--region", region, "--name", arn, "--output", "json"}
		}

		assert.Equal(t, [][]string{
			{"s3api", "get-bucket-tagging", "--bucket", residentBucket, "--region", region, "--output", "json"},
			{"iam", "get-role", "--role-name", "tabp-sandbox-ci-plan", "--output", "json"},
			tags("logs", "arn:aws:logs"+arnBase+"log-group:tabp-sandbox-replica-probe"),
			tags("logs", "arn:aws:logs"+arnBase+"log-group:"+logGroup),
			tags("cloudwatch", "arn:aws:cloudwatch"+arnBase+"alarm:tabp-sandbox-replica-probe"),
			tags("cloudwatch", "arn:aws:cloudwatch"+arnBase+"alarm:"+stalledAlarm),
			status("arn:aws:cloudtrail" + arnBase + "trail/tabp-sandbox-replica-probe"),
			status("arn:aws:cloudtrail" + arnBase + "trail/" + trailName),
		}, h.aws.CallArgs)
	})

	passed := replicatest.Result{Out: "{}"}
	scp := func(code, op, action string) replicatest.Result {
		return replicatest.CLIFailure(replicatest.ExplicitDenyStderr(code, op, action, "service control"))
	}
	logsDeny := identityDeny("AccessDeniedException", "ListTagsForResource", "logs:ListTagsForResource")
	alarmDeny := identityDeny("AccessDenied", "ListTagsForResource", "cloudwatch:ListTagsForResource")
	trailDeny := identityDeny("AccessDeniedException", "GetTrailStatus", "cloudtrail:GetTrailStatus")

	for name, c := range map[string]struct {
		key   string
		queue []replicatest.Result
		want  string
	}{
		"常駐の Bucket の読み取りが通る":                         {bucketKey, []replicatest.Result{passed}, "❌ 常駐の state Bucket の s3:GetBucketTagging の要求が、拒まれなかった"},
		"常駐の role の読み取りが service control の Deny":      {roleKey, []replicatest.Result{scp("AccessDenied", "GetRole", "iam:GetRole")}, "❌ 常駐の role の iam:GetRole の要求が、期待と違う種類の policy の明示の Deny で拒まれた"},
		"常駐の名前の形の Log Group の読み取りが通る":                 {logsKey, []replicatest.Result{passed, passed}, "❌ 常駐の名前の形の Log Group の logs:ListTagsForResource の要求が、拒まれなかった"},
		"この run の Log Group の対照が拒まれる":                 {logsKey, []replicatest.Result{logsDeny, logsDeny}, "❌ この run の Log Group の logs:ListTagsForResource の要求が、通らなかった（対照）"},
		"常駐の名前の形の alarm の読み取りが resource-based の Deny": {alarmKey, []replicatest.Result{replicatest.CLIFailure(replicatest.ExplicitDenyStderr("AccessDenied", "ListTagsForResource", "cloudwatch:ListTagsForResource", "resource-based")), passed}, "❌ 常駐の名前の形の metric alarm の cloudwatch:ListTagsForResource の要求が、期待と違う種類の policy の明示の Deny で拒まれた"},
		"この run の alarm の対照が拒まれる":                     {alarmKey, []replicatest.Result{alarmDeny, alarmDeny}, "❌ この run の metric alarm の cloudwatch:ListTagsForResource の要求が、通らなかった（対照）"},
		"常駐の名前の形の trail の読み取りが、無いことで失敗する":             {trailKey, []replicatest.Result{replicatest.CLIFailure("\nAn error occurred (TrailNotFoundException) when calling the GetTrailStatus operation: Unknown trail\n"), passed}, "❌ 常駐の名前の形の trail の cloudtrail:GetTrailStatus の要求が、明示の Deny でない理由で失敗した"},
		"この run の trail の対照が拒まれる":                     {trailKey, []replicatest.Result{trailDeny, trailDeny}, "❌ この run の trail の cloudtrail:GetTrailStatus の要求が、通らなかった（対照）"},
	} {
		t.Run(name+"なら NG で、残りも確かめる", func(t *testing.T) {
			t.Parallel()

			h := denyHarness(t, map[string][]replicatest.Result{c.key: c.queue})

			out, err, res := runStage(t, h, denyArgs(), deny)
			require.NoError(t, err)
			require.ErrorIs(t, res, replica.ErrNG)
			assert.Contains(t, out, c.want)
			assert.Equal(t, 1, strings.Count(out, "❌"))
			assert.Len(t, h.aws.Calls, 8)
		})
	}

	for name, c := range map[string]struct {
		key   string
		queue []replicatest.Result
	}{
		"常駐の Bucket の読み取り":         {bucketKey, []replicatest.Result{{Err: replica.ErrAWS}}},
		"常駐の role の読み取り":           {roleKey, []replicatest.Result{{Err: replica.ErrAWS}}},
		"常駐の名前の形の Log Group の読み取り": {logsKey, []replicatest.Result{{Err: replica.ErrAWS}}},
		"この run の alarm の対照":       {alarmKey, []replicatest.Result{alarmDeny, {Err: replica.ErrAWS}}},
		"この run の trail の対照":       {trailKey, []replicatest.Result{trailDeny, {Err: replica.ErrAWS}}},
	} {
		t.Run(name+"で aws を起動できなければ、判定できない", func(t *testing.T) {
			t.Parallel()

			h := denyHarness(t, map[string][]replicatest.Result{c.key: c.queue})

			_, err, _ := runStage(t, h, denyArgs(), deny)
			require.ErrorIs(t, err, replica.ErrAWS)
		})
	}

	t.Run("記録が無ければ、aws を起動しない", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)

		_, err, _ := runStage(t, h, denyArgs(), deny)
		require.ErrorIs(t, err, replica.ErrPrecondition)
		assert.Empty(t, h.aws.Calls)
	})
}

func Test_denyResident(t *testing.T) {
	t.Parallel()

	for name, arn := range map[string]string{"欠ける": "", "アカウントが数字でない": "arn:aws:kms:" + region + ":x:key/" + vaultKey} {
		t.Run("記録の保管庫の鍵の ARN が"+name+"なら、記録を読めないで、aws を起動しない", func(t *testing.T) {
			t.Parallel()

			h := denyHarness(t, nil)
			s, _ := newStage(t, h, denyArgs())
			rec := testRecord()
			rec.Outputs["kms_key_arn"] = arn

			require.ErrorIs(t, denyResident(s, rec), replica.ErrRecord)
			assert.Empty(t, h.aws.Calls)
			assert.Zero(t, s.Report.Checks())
		})
	}

	t.Run("要求の ARN の partition とアカウントは、記録の保管庫の鍵の ARN のものを使う", func(t *testing.T) {
		t.Parallel()

		h := denyHarness(t, nil)
		h.aws.Responses["s3api get-bucket-tagging "+residentBucket] = identityDeny("AccessDenied", "GetBucketTagging", "s3:GetBucketTagging")
		s, _ := newStage(t, h, denyArgs())
		rec := testRecord()
		rec.Outputs["kms_key_arn"] = strings.Replace(vaultKeyARN, "arn:aws:", "arn:aws-us-gov:", 1)

		require.NoError(t, denyResident(s, rec))
		require.Len(t, h.aws.Calls, 8)

		for _, call := range h.aws.Calls[2:] {
			assert.Contains(t, call, " arn:aws-us-gov:")
			assert.Contains(t, call, arnBase)
		}
	})
}
