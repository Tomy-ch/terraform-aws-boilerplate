package main

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica/replicatest"
)

// denyResponses は、検証の role の Deny が効く sandbox の応答。
func denyResponses(t *testing.T) map[string]replicatest.Result {
	t.Helper()

	r := map[string]replicatest.Result{
		"kms describe-key alias/tabp-sandbox-tfstate": {Out: toJSON(t, map[string]any{"KeyMetadata": map[string]string{
			"KeyId": residentKey, "Arn": "arn:aws:kms:ap-northeast-1:111111111111:key/" + residentKey,
		}})},
		"kms untag-resource " + residentKey:          replicatest.CLIFailure(replicatest.ExplicitDenyStderr("AccessDeniedException", "UntagResource", "kms:UntagResource", "identity-based")),
		"kms untag-resource " + ownKey:               {Out: ""},
		"s3api get-bucket-tagging " + residentBucket: replicatest.CLIFailure(replicatest.ExplicitDenyStderr("AccessDenied", "GetBucketTagging", "s3:GetBucketTagging", "identity-based")),
		"iam get-role tabp-sandbox-ci-plan":          replicatest.CLIFailure(replicatest.ExplicitDenyStderr("AccessDenied", "GetRole", "iam:GetRole", "identity-based")),
	}
	key(t, r, ownKey, "CUSTOMER", "Enabled", time.Time{}, replicaTags(thisRun))
	key(t, r, residentKey, "CUSTOMER", "Enabled", time.Time{}, map[string]string{"tabp:bootstrap": "true"})

	return r
}

func denyOpts() replica.Args {
	o := stageArgs("deny")
	o.Resident = residentName

	return o
}

func Test_deny(t *testing.T) {
	t.Parallel()

	t.Run("前提を読んでから、常駐への要求が明示の Deny で拒まれ、対照が通ることを確かめる", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, denyResponses(t)).withRecord(t, testRecord())

		out, err, res := runStage(t, h, denyOpts(), deny)
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Equal(t, 4, strings.Count(out, "✅"))
		assert.Equal(t, []string{
			"kms describe-key --region ap-northeast-1 --key-id alias/tabp-sandbox-tfstate --output json",
			"kms describe-key --region ap-northeast-1 --key-id " + ownKey + " --output json",
			"kms list-resource-tags --region ap-northeast-1 --key-id " + residentKey + " --output json",
			"kms list-resource-tags --region ap-northeast-1 --key-id " + ownKey + " --output json",
			"kms untag-resource --region ap-northeast-1 --key-id " + residentKey + " --tag-keys tabp:replica-test-probe",
			"kms untag-resource --region ap-northeast-1 --key-id " + ownKey + " --tag-keys tabp:replica-test-probe",
			"s3api get-bucket-tagging --bucket " + residentBucket + tail,
			"iam get-role --role-name tabp-sandbox-ci-plan --output json",
		}, h.aws.Calls)
	})

	t.Run("常駐への要求が通れば NG で、残りも確かめる", func(t *testing.T) {
		t.Parallel()

		r := denyResponses(t)
		r["kms untag-resource "+residentKey] = replicatest.Result{Out: ""}
		r["iam get-role tabp-sandbox-ci-plan"] = replicatest.Result{Out: "{}"}
		h := newHarness(t, r).withRecord(t, testRecord())

		out, err, res := runStage(t, h, denyOpts(), deny)
		require.NoError(t, err)
		require.ErrorIs(t, res, replica.ErrNG)
		assert.Contains(t, out, "❌ 常駐の state の鍵への kms:UntagResource の要求が、拒まれなかった")
		assert.Contains(t, out, "❌ 常駐の role の iam:GetRole の要求が、拒まれなかった")
		assert.Len(t, h.aws.Calls, 8)
	})

	for name, c := range map[string]struct {
		key    string
		stderr string
		want   string
	}{
		"常駐の鍵への要求が resource-based の Deny":         {"kms untag-resource " + residentKey, replicatest.ExplicitDenyStderr("AccessDeniedException", "UntagResource", "kms:UntagResource", "resource-based"), "❌ 常駐の state の鍵への kms:UntagResource の要求が、期待と違う種類の policy の明示の Deny で拒まれた"},
		"常駐の Bucket の読み取りが resource-based の Deny": {"s3api get-bucket-tagging " + residentBucket, replicatest.ExplicitDenyStderr("AccessDenied", "GetBucketTagging", "s3:GetBucketTagging", "resource-based"), "❌ 常駐の state Bucket の s3:GetBucketTagging の要求が、期待と違う種類の policy の明示の Deny で拒まれた"},
		"常駐の role の読み取りが service control の Deny":  {"iam get-role tabp-sandbox-ci-plan", replicatest.ExplicitDenyStderr("AccessDenied", "GetRole", "iam:GetRole", "service control"), "❌ 常駐の role の iam:GetRole の要求が、期待と違う種類の policy の明示の Deny で拒まれた"},
	} {
		t.Run(name+"なら NG", func(t *testing.T) {
			t.Parallel()

			r := denyResponses(t)
			r[c.key] = replicatest.CLIFailure(c.stderr)

			out, err, res := runStage(t, newHarness(t, r).withRecord(t, testRecord()), denyOpts(), deny)
			require.NoError(t, err)
			require.ErrorIs(t, res, replica.ErrNG)
			assert.Contains(t, out, c.want)
		})
	}

	t.Run("対照が通らなければ NG", func(t *testing.T) {
		t.Parallel()

		r := denyResponses(t)
		r["kms untag-resource "+ownKey] = replicatest.CLIFailure(replicatest.ExplicitDenyStderr("AccessDeniedException", "UntagResource", "kms:UntagResource", "identity-based"))

		_, err, res := runStage(t, newHarness(t, r).withRecord(t, testRecord()), denyOpts(), deny)
		require.NoError(t, err)
		require.ErrorIs(t, res, replica.ErrNG)
	})

	for name, c := range map[string]struct {
		edit func(t *testing.T, r map[string]replicatest.Result)
		want error
	}{
		"常駐の鍵が確かめの tag の key を持つ": {func(t *testing.T, r map[string]replicatest.Result) {
			key(t, r, residentKey, "CUSTOMER", "Enabled", time.Time{}, map[string]string{probeTagKey: "x"})
		}, replica.ErrPrecondition},
		"この run の鍵が確かめの tag の key を持つ": {func(t *testing.T, r map[string]replicatest.Result) {
			key(t, r, ownKey, "CUSTOMER", "Enabled", time.Time{}, map[string]string{probeTagKey: "x"})
		}, replica.ErrPrecondition},
		"この run の鍵が削除待ち": {func(t *testing.T, r map[string]replicatest.Result) {
			key(t, r, ownKey, "CUSTOMER", "PendingDeletion", now, replicaTags(thisRun))
		}, replica.ErrPrecondition},
		"常駐の alias がこの run の鍵を指す": {func(t *testing.T, r map[string]replicatest.Result) {
			r["kms describe-key alias/tabp-sandbox-tfstate"] = replicatest.Result{Out: toJSON(t, map[string]any{"KeyMetadata": map[string]string{"KeyId": ownKey, "Arn": ownKeyARN}})}
		}, replica.ErrPrecondition},
		"常駐の alias が無い": {func(_ *testing.T, r map[string]replicatest.Result) {
			r["kms describe-key alias/tabp-sandbox-tfstate"] = replicatest.CLIFailure("An error occurred (NotFoundException) when calling the DescribeKey operation: x")
		}, replica.ErrAWS},
		"tag を読めない": {func(_ *testing.T, r map[string]replicatest.Result) {
			r["kms list-resource-tags "+residentKey] = replicatest.Result{Out: `{}`}
		}, replica.ErrResponse},
	} {
		t.Run(name+"なら、確かめの要求を打たない", func(t *testing.T) {
			t.Parallel()

			r := denyResponses(t)
			c.edit(t, r)
			h := newHarness(t, r).withRecord(t, testRecord())

			_, err, _ := runStage(t, h, denyOpts(), deny)
			require.ErrorIs(t, err, c.want)

			for _, call := range h.aws.Calls {
				assert.NotContains(t, call, "untag-resource")
				assert.NotContains(t, call, "get-bucket-tagging")
			}
		})
	}

	for name, k := range map[string]string{
		"この run の鍵の状態の読み取り": "kms describe-key " + ownKey,
		"常駐の鍵への要求":          "kms untag-resource " + residentKey,
		"この run の鍵への対照":     "kms untag-resource " + ownKey,
		"常駐の Bucket の読み取り":  "s3api get-bucket-tagging " + residentBucket,
		"常駐の role の読み取り":    "iam get-role tabp-sandbox-ci-plan",
	} {
		t.Run(name+"で aws を起動できなければ replica.ErrAWS で、後の要求を打たない", func(t *testing.T) {
			t.Parallel()

			r := denyResponses(t)
			r[k] = replicatest.Result{Err: replica.ErrAWS}
			h := newHarness(t, r).withRecord(t, testRecord())

			_, err, res := runStage(t, h, denyOpts(), deny)
			require.ErrorIs(t, err, replica.ErrAWS)
			require.NoError(t, res)
			assert.Contains(t, h.aws.Calls[len(h.aws.Calls)-1], strings.Fields(k)[1])
		})
	}

	t.Run("記録が無ければ aws を起動せず replica.ErrPrecondition", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)

		_, err, _ := runStage(t, h, denyOpts(), deny)
		require.ErrorIs(t, err, replica.ErrPrecondition)
		assert.Empty(t, h.aws.Calls)
	})
}

func Test_resolveAlias(t *testing.T) {
	t.Parallel()

	call := func(t *testing.T, r replicatest.Result) (string, string, error) {
		t.Helper()

		return resolveAlias(replicatest.NewFakeAWS(t, map[string]replicatest.Result{"kms describe-key alias/a": r}).Run, region, "alias/a")
	}
	meta := func(t *testing.T, id, arn string) replicatest.Result {
		t.Helper()

		return replicatest.Result{Out: toJSON(t, map[string]any{"KeyMetadata": map[string]string{"KeyId": id, "Arn": arn}})}
	}

	t.Run("鍵の ID とアカウントを返す", func(t *testing.T) {
		t.Parallel()

		id, account, err := call(t, meta(t, residentKey, "arn:aws:kms:ap-northeast-1:111111111111:key/"+residentKey))
		require.NoError(t, err)
		assert.Equal(t, residentKey, id)
		assert.Equal(t, "111111111111", account)
	})

	for name, r := range map[string]replicatest.Result{
		"KeyMetadata が無い": {Out: `{}`},
		"JSON でない":        {Out: `x`},
		"鍵 ID の形でない":      meta(t, "alias/a", "arn:aws:kms:ap-northeast-1:111111111111:key/alias/a"),
		"ARN が別の鍵":        meta(t, residentKey, "arn:aws:kms:ap-northeast-1:111111111111:key/"+ownKey),
		"ARN が別の region":  meta(t, residentKey, "arn:aws:kms:us-east-1:111111111111:key/"+residentKey),
		"ARN のアカウントの形でない": meta(t, residentKey, "arn:aws:kms:ap-northeast-1:1:key/"+residentKey),
		"ARN が無い":         meta(t, residentKey, ""),
	} {
		t.Run(name+"は replica.ErrResponse", func(t *testing.T) {
			t.Parallel()

			_, _, err := call(t, r)
			require.ErrorIs(t, err, replica.ErrResponse)
		})
	}

	t.Run("aws の失敗をそのまま返す", func(t *testing.T) {
		t.Parallel()

		_, _, err := call(t, replicatest.Result{Err: replica.ErrAWS})
		require.ErrorIs(t, err, replica.ErrAWS)
	})
}
