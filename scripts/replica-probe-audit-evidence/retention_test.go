package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica/replicatest"
)

const (
	httpEndpoint = "http://s3." + region + ".amazonaws.com"
	lockOK       = `{"ObjectLockConfiguration":{"ObjectLockEnabled":"Enabled","Rule":{"DefaultRetention":{"Mode":"GOVERNANCE","Days":1}}}}`
	noLockStderr = "\nAn error occurred (ObjectLockConfigurationNotFoundError) when calling the GetObjectLockConfiguration operation: Object Lock configuration does not exist for this bucket\n"
)

// retentionResponses は、保管の設定と拒否が期待どおりの sandbox の応答。
func retentionResponses() map[string]replicatest.Result {
	r := map[string]replicatest.Result{
		"s3api get-object-lock-configuration " + vaultBucket:   {Out: lockOK},
		"s3api get-object-lock-configuration " + landingBucket: replicatest.CLIFailure(noLockStderr),
	}

	for _, b := range []string{vaultBucket, landingBucket} {
		r["s3api list-objects-v2 "+b+" "+httpEndpoint] = resourceDeny("ListObjectsV2", "s3:ListBucket")
		r["s3api list-objects-v2 "+b] = replicatest.Result{Out: "{}"}
		r["s3api put-object "+b+" "+probeKey] = resourceDeny("PutObject", "s3:PutObject")
	}

	return r
}

func Test_retention(t *testing.T) {
	t.Parallel()

	t.Run("保管庫の既定の保持と、受けの Bucket の Object Lock の不在と、2つの Bucket の拒否を確かめる", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, retentionResponses()).withRecord(t, testRecord())

		out, err, res := runStage(t, h, stageArgs("retention"), retention)
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Equal(t, 8, strings.Count(out, "✅"))
		assert.Equal(t, []string{
			"s3api get-object-lock-configuration --bucket " + vaultBucket + tail,
			"s3api get-object-lock-configuration --bucket " + landingBucket + tail,
			"s3api list-objects-v2 --bucket " + vaultBucket + " --max-keys 1 --endpoint-url " + httpEndpoint + tail,
			"s3api list-objects-v2 --bucket " + vaultBucket + " --max-keys 1" + tail,
			"s3api list-objects-v2 --bucket " + landingBucket + " --max-keys 1 --endpoint-url " + httpEndpoint + tail,
			"s3api list-objects-v2 --bucket " + landingBucket + " --max-keys 1" + tail,
			"s3api put-object --bucket " + vaultBucket + " --key " + probeKey + " --body " + filepath.Join(work, probeFile) + tail,
			"s3api put-object --bucket " + landingBucket + " --key " + probeKey + " --body " + filepath.Join(work, probeFile) + tail,
		}, h.aws.Calls)
		assert.Equal(t, "replica-test probe\n", string(h.fs.Files[filepath.Join(work, probeFile)]))
		end := []string{"--region", region, "--output", "json"}
		want := [][]string{
			{"s3api", "get-object-lock-configuration", "--bucket", vaultBucket},
			{"s3api", "get-object-lock-configuration", "--bucket", landingBucket},
			{"s3api", "list-objects-v2", "--bucket", vaultBucket, "--max-keys", "1", "--endpoint-url", httpEndpoint},
			{"s3api", "list-objects-v2", "--bucket", vaultBucket, "--max-keys", "1"},
			{"s3api", "list-objects-v2", "--bucket", landingBucket, "--max-keys", "1", "--endpoint-url", httpEndpoint},
			{"s3api", "list-objects-v2", "--bucket", landingBucket, "--max-keys", "1"},
			{"s3api", "put-object", "--bucket", vaultBucket, "--key", probeKey, "--body", filepath.Join(work, probeFile)},
			{"s3api", "put-object", "--bucket", landingBucket, "--key", probeKey, "--body", filepath.Join(work, probeFile)},
		}
		for i := range want {
			want[i] = append(want[i], end...)
		}

		assert.Equal(t, want, h.aws.CallArgs)
	})

	for name, c := range map[string]struct {
		key  string
		res  replicatest.Result
		want string
	}{
		"保管庫の既定の保持が COMPLIANCE":                         {"s3api get-object-lock-configuration " + vaultBucket, replicatest.Result{Out: strings.Replace(lockOK, "GOVERNANCE", "COMPLIANCE", 1)}, "❌ 保管庫の Object Lock の既定の保持が、GOVERNANCE・1日でない"},
		"保管庫の既定の保持が2日":                                  {"s3api get-object-lock-configuration " + vaultBucket, replicatest.Result{Out: strings.Replace(lockOK, `"Days":1`, `"Days":2`, 1)}, "❌ 保管庫の Object Lock の既定の保持が、GOVERNANCE・1日でない"},
		"保管庫の既定の保持が日数と年数の両方を持つ":                         {"s3api get-object-lock-configuration " + vaultBucket, replicatest.Result{Out: strings.Replace(lockOK, `"Days":1`, `"Days":1,"Years":1`, 1)}, "❌ 保管庫の Object Lock の既定の保持が、GOVERNANCE・1日でない"},
		"保管庫の Object Lock が既定の保持を持たない":                  {"s3api get-object-lock-configuration " + vaultBucket, replicatest.Result{Out: `{"ObjectLockConfiguration":{"ObjectLockEnabled":"Enabled"}}`}, "❌ 保管庫の Object Lock の既定の保持が、GOVERNANCE・1日でない"},
		"保管庫の Object Lock の設定が無い":                       {"s3api get-object-lock-configuration " + vaultBucket, replicatest.CLIFailure(noLockStderr), "❌ 保管庫の Object Lock の設定を読めない"},
		"受けの Bucket が Object Lock の設定を持つ":               {"s3api get-object-lock-configuration " + landingBucket, replicatest.Result{Out: lockOK}, "❌ 受けの Bucket が、Object Lock の設定を持つ"},
		"受けの Bucket の設定の読み取りが拒まれる":                      {"s3api get-object-lock-configuration " + landingBucket, identityDeny("AccessDenied", "GetObjectLockConfiguration", "s3:GetBucketObjectLockConfiguration"), "❌ 受けの Bucket の Object Lock の設定の読み取りが、設定が無いことでない理由で失敗した"},
		"保管庫への http の要求が通る":                             {"s3api list-objects-v2 " + vaultBucket + " " + httpEndpoint, replicatest.Result{Out: "{}"}, "❌ 保管庫への TLS でない（http の endpoint の）list-objects-v2 の要求が、拒まれなかった"},
		"受けの Bucket への http の要求が identity-based の Deny": {"s3api list-objects-v2 " + landingBucket + " " + httpEndpoint, identityDeny("AccessDenied", "ListObjectsV2", "s3:ListBucket"), "❌ 受けの Bucket への TLS でない（http の endpoint の）list-objects-v2 の要求が、期待と違う種類の policy の明示の Deny で拒まれた"},
		"保管庫への https の対照が通らない":                          {"s3api list-objects-v2 " + vaultBucket, identityDeny("AccessDenied", "ListObjectsV2", "s3:ListBucket"), "❌ 保管庫への https の list-objects-v2 の要求が、通らなかった（対照）"},
		"保管庫への書き込みが通る":                                  {"s3api put-object " + vaultBucket + " " + probeKey, replicatest.Result{Out: "{}"}, "❌ 保管庫への、サービスでない主体の put-object の要求が、拒まれなかった"},
		"受けの Bucket への http の要求が通る":                     {"s3api list-objects-v2 " + landingBucket + " " + httpEndpoint, replicatest.Result{Out: "{}"}, "❌ 受けの Bucket への TLS でない（http の endpoint の）list-objects-v2 の要求が、拒まれなかった"},
		"受けの Bucket への https の対照が通らない":                  {"s3api list-objects-v2 " + landingBucket, identityDeny("AccessDenied", "ListObjectsV2", "s3:ListBucket"), "❌ 受けの Bucket への https の list-objects-v2 の要求が、通らなかった（対照）"},
		"受けの Bucket への書き込みが、許可が無いことで拒まれる":               {"s3api put-object " + landingBucket + " " + probeKey, replicatest.CLIFailure("\nAn error occurred (AccessDenied) when calling the PutObject operation: Access Denied\n"), "❌ 受けの Bucket への、サービスでない主体の put-object の要求が、明示の Deny でない理由で失敗した"},
	} {
		t.Run(name+"なら NG で、残りも確かめる", func(t *testing.T) {
			t.Parallel()

			r := retentionResponses()
			r[c.key] = c.res
			h := newHarness(t, r).withRecord(t, testRecord())

			out, err, res := runStage(t, h, stageArgs("retention"), retention)
			require.NoError(t, err)
			require.ErrorIs(t, res, replica.ErrNG)
			assert.Contains(t, out, c.want)
			assert.Equal(t, 1, strings.Count(out, "❌"))
			assert.Len(t, h.aws.Calls, 8)
		})
	}

	for name, c := range map[string]struct {
		key  string
		res  replicatest.Result
		want error
	}{
		"保管庫の Object Lock の応答が JSON でない":      {"s3api get-object-lock-configuration " + vaultBucket, replicatest.Result{Out: "x"}, replica.ErrResponse},
		"保管庫の Object Lock の応答が設定の欄を持たない":      {"s3api get-object-lock-configuration " + vaultBucket, replicatest.Result{Out: "{}"}, replica.ErrResponse},
		"保管庫の Object Lock の読み取りで aws を起動できない": {"s3api get-object-lock-configuration " + vaultBucket, replicatest.Result{Err: replica.ErrAWS}, replica.ErrAWS},
		"受けの Bucket の読み取りで aws を起動できない":       {"s3api get-object-lock-configuration " + landingBucket, replicatest.Result{Err: replica.ErrAWS}, replica.ErrAWS},
		"http の要求で aws を起動できない":               {"s3api list-objects-v2 " + vaultBucket + " " + httpEndpoint, replicatest.Result{Err: replica.ErrAWS}, replica.ErrAWS},
		"https の対照で aws を起動できない":              {"s3api list-objects-v2 " + landingBucket, replicatest.Result{Err: replica.ErrAWS}, replica.ErrAWS},
		"書き込みの要求で aws を起動できない":                {"s3api put-object " + vaultBucket + " " + probeKey, replicatest.Result{Err: replica.ErrAWS}, replica.ErrAWS},
	} {
		t.Run(name+"なら、判定できない", func(t *testing.T) {
			t.Parallel()

			r := retentionResponses()
			r[c.key] = c.res

			_, err, _ := runStage(t, newHarness(t, r).withRecord(t, testRecord()), stageArgs("retention"), retention)
			require.ErrorIs(t, err, c.want)
		})
	}

	t.Run("記録が無ければ、aws を起動しない", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)

		_, err, _ := runStage(t, h, stageArgs("retention"), retention)
		require.ErrorIs(t, err, replica.ErrPrecondition)
		assert.Empty(t, h.aws.Calls)
	})

	t.Run("要求の本文を書けなければ、aws を起動しない", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, retentionResponses()).withRecord(t, testRecord())
		h.env.WriteFile = func(string, []byte, os.FileMode) error { return os.ErrPermission }

		_, err, _ := runStage(t, h, stageArgs("retention"), retention)
		require.ErrorIs(t, err, replica.ErrPrecondition)
		assert.Empty(t, h.aws.Calls)
	})
}

func Test_checkDefaultRetention(t *testing.T) {
	t.Parallel()

	key := "s3api get-object-lock-configuration " + vaultBucket

	for name, c := range map[string]struct {
		res    replicatest.Result
		ok     bool
		checks int
		err    error
	}{
		"有効で GOVERNANCE・1日なら OK":  {replicatest.Result{Out: lockOK}, true, 1, nil},
		"Object Lock が有効でなければ NG": {replicatest.Result{Out: strings.Replace(lockOK, `"Enabled"`, `"Disabled"`, 1)}, false, 1, nil},
		"既定の保持が0日なら NG":           {replicatest.Result{Out: strings.Replace(lockOK, `"Days":1`, `"Days":0`, 1)}, false, 1, nil},
		"既定の保持が年数だけなら NG":         {replicatest.Result{Out: strings.Replace(lockOK, `"Days":1`, `"Years":1`, 1)}, false, 1, nil},
		"Rule が無ければ NG":           {replicatest.Result{Out: `{"ObjectLockConfiguration":{"ObjectLockEnabled":"Enabled"}}`}, false, 1, nil},
		"Rule は在るが既定の保持が無ければ NG":  {replicatest.Result{Out: `{"ObjectLockConfiguration":{"ObjectLockEnabled":"Enabled","Rule":{}}}`}, false, 1, nil},
		"要求が失敗すれば NG":             {replicatest.CLIFailure(noLockStderr), false, 1, nil},
		"空の応答は、読めない応答":            {replicatest.Result{Out: ""}, true, 0, replica.ErrResponse},
		"設定の欄が null の応答は、読めない応答":  {replicatest.Result{Out: `{"ObjectLockConfiguration":null}`}, true, 0, replica.ErrResponse},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			s, out := newStage(t, newHarness(t, map[string]replicatest.Result{key: c.res}), stageArgs("retention"))

			err := checkDefaultRetention(s, vaultBucket, region)
			if c.err != nil {
				require.ErrorIs(t, err, c.err)
			} else {
				require.NoError(t, err)
			}

			assert.Equal(t, c.checks, s.Report.Checks())
			assert.Equal(t, c.ok, s.Report.Result() == nil)
			assertPublic(t, out.String())
		})
	}
}

func Test_checkNoObjectLock(t *testing.T) {
	t.Parallel()

	key := "s3api get-object-lock-configuration " + landingBucket

	for name, c := range map[string]struct {
		res replicatest.Result
		ok  bool
	}{
		"設定が無いという失敗なら OK":      {replicatest.CLIFailure(noLockStderr), true},
		"設定を返せば NG":            {replicatest.Result{Out: lockOK}, false},
		"空の応答で成功しても NG":        {replicatest.Result{Out: ""}, false},
		"Bucket が無いという失敗なら NG": {replicatest.CLIFailure("\nAn error occurred (NoSuchBucket) when calling the GetObjectLockConfiguration operation: x\n"), false},
		"code を読めない失敗なら NG":    {replicatest.CLIFailure("x"), false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			s, out := newStage(t, newHarness(t, map[string]replicatest.Result{key: c.res}), stageArgs("retention"))

			require.NoError(t, checkNoObjectLock(s, landingBucket, region))
			assert.Equal(t, 1, s.Report.Checks())
			assert.Equal(t, c.ok, s.Report.Result() == nil)
			assertPublic(t, out.String())
		})
	}

	t.Run("aws を起動できなければ、確かめを出さない", func(t *testing.T) {
		t.Parallel()

		s, _ := newStage(t, newHarness(t, map[string]replicatest.Result{key: {Err: replica.ErrAWS}}), stageArgs("retention"))

		require.ErrorIs(t, checkNoObjectLock(s, landingBucket, region), replica.ErrAWS)
		assert.Zero(t, s.Report.Checks())
	})
}
