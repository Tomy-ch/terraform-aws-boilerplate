package main

import (
	"bytes"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica/replicatest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	probePath      = work + "/probe.txt"
	partPath       = work + "/part.bin"
	residentBucket = "tabp-sandbox-tfstate-111111111111-ap-northeast-1-an"
	httpEndpoint   = "http://s3.ap-northeast-1.amazonaws.com"
	tail           = " --region ap-northeast-1 --output json"
)

func awsOpts(mode string) options {
	return options{mode: mode, decl: "decl.json", region: region, run: thisRun, work: work}
}

func sse(t *testing.T, keyARN string) replicatest.Result {
	t.Helper()

	return replicatest.Result{Out: toJSON(t, map[string]string{"ServerSideEncryption": "aws:kms", "SSEKMSKeyId": keyARN})}
}

func s3Denied(op, action string) replicatest.Result {
	return replicatest.CLIFailure(replicatest.ExplicitDenyStderr("AccessDenied", op, action, "resource-based"))
}

func versionList(t *testing.T, versions, markers []replica.ObjectVersion) replicatest.Result {
	t.Helper()

	return replicatest.Result{Out: toJSON(t, map[string]any{"Versions": versions, "DeleteMarkers": markers})}
}

// e2eResponses は、backend-write の後の、Bucket Policy が宣言どおりに効く複製の応答。
func e2eResponses(t *testing.T) map[string]replicatest.Result {
	t.Helper()

	k := func(op, rest string) string { return "s3api " + op + " " + stateBucket + " " + rest }

	return map[string]replicatest.Result{
		k("head-object", workloadStateKey):                          sse(t, ownKeyARN),
		k("list-object-versions", workloadLockKey):                  versionList(t, []replica.ObjectVersion{{Key: workloadLockKey, VersionID: "v1"}}, []replica.ObjectVersion{{Key: workloadLockKey, VersionID: "v2"}}),
		k("head-object", workloadLockKey+" v1"):                     sse(t, ownKeyARN),
		k("put-object", identityStateKey):                           s3Denied("PutObject", "s3:PutObject"),
		k("put-object", workloadStateKey):                           {Out: `{"ETag":"\"e\""}`},
		"s3api list-objects-v2 " + stateBucket + " " + httpEndpoint: s3Denied("ListObjectsV2", "s3:ListBucket"),
		"s3api list-objects-v2 " + stateBucket:                      {Out: `{"KeyCount":1}`},
		k("create-multipart-upload", workloadStateKey):              {Out: `{"UploadId":"u1"}`},
		k("upload-part", workloadStateKey):                          {Out: `{"ETag":"\"p1\""}`},
		k("complete-multipart-upload", workloadStateKey):            {Out: `{"ETag":"\"m\""}`},
		k("abort-multipart-upload", workloadStateKey):               {Out: ``},
	}
}

func runJob(t *testing.T, h *harness, o options, step func(j *job) error) (string, error, error) {
	t.Helper()

	var out bytes.Buffer

	j := h.job(t, o, &out)
	err := step(j)
	assertPublic(t, out.String())

	return out.String(), err, j.r.Result()
}

func Test_job_e2e(t *testing.T) {
	t.Parallel()

	t.Run("暗号化・拒否と対照・multipart を確かめ、引数列を固定する", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, e2eResponses(t)).withRecord(t, testRecord())

		out, err, res := runJob(t, h, awsOpts("e2e"), (*job).e2e)
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Equal(t, 9, strings.Count(out, "✅"))
		assert.Len(t, h.fs.Files[partPath], 5*1024*1024)
		assert.Equal(t, "replica-test probe\n", string(h.fs.Files[probePath]))

		b := "--bucket " + stateBucket
		sseFlags := " --server-side-encryption aws:kms --ssekms-key-id " + ownKeyARN
		assert.Equal(t, []string{
			"s3api head-object " + b + " --key workload/terraform.tfstate" + tail,
			"s3api list-object-versions " + b + " --prefix workload/terraform.tfstate.tflock" + tail,
			"s3api head-object " + b + " --key workload/terraform.tfstate.tflock --version-id v1" + tail,
			"s3api put-object " + b + " --key identity/terraform.tfstate --body " + probePath + sseFlags + tail,
			"s3api put-object " + b + " --key workload/terraform.tfstate --body " + probePath + sseFlags + tail,
			"s3api list-objects-v2 " + b + " --max-keys 1 --endpoint-url " + httpEndpoint + tail,
			"s3api list-objects-v2 " + b + " --max-keys 1" + tail,
			"s3api create-multipart-upload " + b + " --key workload/terraform.tfstate" + sseFlags + tail,
			"s3api upload-part " + b + " --key workload/terraform.tfstate --upload-id u1 --part-number 1 --body " + partPath + tail,
			"s3api complete-multipart-upload " + b + ` --key workload/terraform.tfstate --upload-id u1 --multipart-upload {"Parts":[{"ETag":"\"p1\"","PartNumber":1}]}` + tail,
		}, h.aws.Calls)
	})

	t.Run("拒まれるべき要求が通れば、後の確かめも続けて NG", func(t *testing.T) {
		t.Parallel()

		r := e2eResponses(t)
		r["s3api put-object "+stateBucket+" "+identityStateKey] = replicatest.Result{Out: "{}"}
		r["s3api list-objects-v2 "+stateBucket+" "+httpEndpoint] = replicatest.Result{Out: "{}"}
		h := newHarness(t, r).withRecord(t, testRecord())

		out, err, res := runJob(t, h, awsOpts("e2e"), (*job).e2e)
		require.NoError(t, err)
		require.ErrorIs(t, res, replica.ErrNG)
		assert.Contains(t, out, "❌ 席の外の key（identity）への put-object の要求が、拒まれなかった")
		assert.Contains(t, out, "❌ TLS でない（http の endpoint の）list-objects-v2 の要求が、拒まれなかった")
		assert.Contains(t, out, "✅ multipart の upload の完了が、通った（対照）")
	})

	for name, c := range map[string]struct {
		key    string
		op     string
		action string
		want   string
	}{
		"席の外の key への要求": {"s3api put-object " + stateBucket + " " + identityStateKey, "PutObject", "s3:PutObject", "❌ 席の外の key（identity）への put-object の要求が、期待と違う種類の policy の明示の Deny で拒まれた"},
		"TLS でない要求":     {"s3api list-objects-v2 " + stateBucket + " " + httpEndpoint, "ListObjectsV2", "s3:ListBucket", "❌ TLS でない（http の endpoint の）list-objects-v2 の要求が、期待と違う種類の policy の明示の Deny で拒まれた"},
	} {
		t.Run(name+"が identity-based の Deny で拒まれれば NG", func(t *testing.T) {
			t.Parallel()

			r := e2eResponses(t)
			r[c.key] = replicatest.CLIFailure(replicatest.ExplicitDenyStderr("AccessDenied", c.op, c.action, "identity-based"))

			out, err, res := runJob(t, newHarness(t, r).withRecord(t, testRecord()), awsOpts("e2e"), (*job).e2e)
			require.NoError(t, err)
			require.ErrorIs(t, res, replica.ErrNG)
			assert.Contains(t, out, c.want)
		})
	}

	t.Run("TLS でない要求が Deny でなく InvalidArgument で拒まれれば NG", func(t *testing.T) {
		t.Parallel()

		r := e2eResponses(t)
		r["s3api list-objects-v2 "+stateBucket+" "+httpEndpoint] = replicatest.CLIFailure(
			"\nAn error occurred (InvalidArgument) when calling the ListObjectsV2 operation: Requests specifying Server Side Encryption with AWS KMS managed keys must be made over a secure connection.\n")

		out, err, res := runJob(t, newHarness(t, r).withRecord(t, testRecord()), awsOpts("e2e"), (*job).e2e)
		require.NoError(t, err)
		require.ErrorIs(t, res, replica.ErrNG)
		assert.Contains(t, out, "❌ TLS でない（http の endpoint の）list-objects-v2 の要求が、明示の Deny でない理由で失敗した")
		assert.Contains(t, out, "code=InvalidArgument")
		assert.Contains(t, out, "✅ https の list-objects-v2 の要求が、通った（対照）")
	})

	t.Run("https の対照が通らなければ、後の確かめも続けて NG", func(t *testing.T) {
		t.Parallel()

		r := e2eResponses(t)
		r["s3api list-objects-v2 "+stateBucket] = s3Denied("ListObjectsV2", "s3:ListBucket")

		out, err, res := runJob(t, newHarness(t, r).withRecord(t, testRecord()), awsOpts("e2e"), (*job).e2e)
		require.NoError(t, err)
		require.ErrorIs(t, res, replica.ErrNG)
		assert.Contains(t, out, "❌ https の list-objects-v2 の要求が、通らなかった（対照）")
		assert.Contains(t, out, "✅ TLS でない（http の endpoint の）list-objects-v2 の要求が、明示の Deny で拒まれた")
		assert.Contains(t, out, "✅ multipart の upload の完了が、通った（対照）")
	})

	t.Run("記録が無ければ aws を起動せず、何も書かず replica.ErrPrecondition", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)

		_, err, _ := runJob(t, h, awsOpts("e2e"), (*job).e2e)
		require.ErrorIs(t, err, replica.ErrPrecondition)
		assert.Empty(t, h.aws.Calls)
		assert.NotContains(t, h.fs.Files, probePath)
	})

	for name, path := range map[string]string{"本文": probePath, "part": partPath} {
		t.Run(name+"を書けなければ aws を起動せず replica.ErrPrecondition", func(t *testing.T) {
			t.Parallel()

			h := newHarness(t, nil).withRecord(t, testRecord())
			h.fs.FailWrite[path] = true

			_, err, _ := runJob(t, h, awsOpts("e2e"), (*job).e2e)
			require.ErrorIs(t, err, replica.ErrPrecondition)
			assert.Empty(t, h.aws.Calls)
		})
	}

	t.Run("aws の起動の失敗で止まる", func(t *testing.T) {
		t.Parallel()

		r := e2eResponses(t)
		r["s3api head-object "+stateBucket+" "+workloadStateKey] = replicatest.Result{Err: replica.ErrAWS}
		h := newHarness(t, r).withRecord(t, testRecord())

		_, err, _ := runJob(t, h, awsOpts("e2e"), (*job).e2e)
		require.ErrorIs(t, err, replica.ErrAWS)
		assert.Len(t, h.aws.Calls, 1)
	})
}

func Test_job_checkSSE(t *testing.T) {
	t.Parallel()

	check := func(t *testing.T, r replicatest.Result, versionID string) (string, []string, error, error) {
		t.Helper()

		key := "s3api head-object " + stateBucket + " " + workloadStateKey
		if versionID != "" {
			key += " " + versionID
		}

		h := newHarness(t, map[string]replicatest.Result{key: r})
		out, err, res := runJob(t, h, awsOpts("e2e"), func(j *job) error {
			return j.checkSSE(testRecord(), "state の現在の版", workloadStateKey, versionID)
		})

		return out, h.aws.Calls, err, res
	}

	t.Run("複製の鍵の SSE-KMS を通す", func(t *testing.T) {
		t.Parallel()

		out, _, err, res := check(t, sse(t, ownKeyARN), "")
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Equal(t, "✅ state の現在の版は、複製の state の鍵の SSE-KMS で暗号化されている\n", out)
	})

	t.Run("版を指せば --version-id を渡す", func(t *testing.T) {
		t.Parallel()

		_, calls, err, _ := check(t, sse(t, ownKeyARN), "v1")
		require.NoError(t, err)
		assert.Equal(t, []string{"s3api head-object --bucket " + stateBucket + " --key workload/terraform.tfstate --version-id v1" + tail}, calls)
	})

	for name, r := range map[string]replicatest.Result{
		"別の鍵":      sse(t, "arn:aws:kms:ap-northeast-1:111111111111:key/"+otherKey),
		"SSE-S3":   {Out: `{"ServerSideEncryption":"AES256"}`},
		"暗号化の欄が無い": {Out: `{}`},
	} {
		t.Run(name+"は NG", func(t *testing.T) {
			t.Parallel()

			out, _, err, res := check(t, r, "")
			require.NoError(t, err)
			require.ErrorIs(t, res, replica.ErrNG)
			assert.Contains(t, out, "❌ state の現在の版が、複製の state の鍵の SSE-KMS で暗号化されていない")
		})
	}

	t.Run("読めなければ NG で、数字の code は欄に取れないので文だけを出す", func(t *testing.T) {
		t.Parallel()

		out, _, err, res := check(t, replicatest.CLIFailure("An error occurred (404) when calling the HeadObject operation: Not Found"), "")
		require.NoError(t, err)
		require.ErrorIs(t, res, replica.ErrNG)
		assert.Equal(t, "❌ state の現在の版を、head-object で読めない\n", out)
	})

	t.Run("JSON でない応答は replica.ErrResponse", func(t *testing.T) {
		t.Parallel()

		_, _, err, _ := check(t, replicatest.Result{Out: "x"}, "")
		require.ErrorIs(t, err, replica.ErrResponse)
	})
}

func Test_job_checkLockVersions(t *testing.T) {
	t.Parallel()

	listKey := "s3api list-object-versions " + stateBucket + " " + workloadLockKey

	check := func(t *testing.T, r map[string]replicatest.Result) (string, error, error) {
		t.Helper()

		return runJob(t, newHarness(t, r), awsOpts("e2e"), func(j *job) error { return j.checkLockVersions(testRecord()) })
	}

	t.Run("lock file の版をすべて読み、別の名前の版と delete marker を読まない", func(t *testing.T) {
		t.Parallel()

		r := map[string]replicatest.Result{
			listKey: versionList(t, []replica.ObjectVersion{{Key: workloadLockKey, VersionID: "v1"}, {Key: workloadLockKey + ".x", VersionID: "v9"}, {Key: workloadLockKey, VersionID: "v3"}}, []replica.ObjectVersion{{Key: workloadLockKey, VersionID: "v2"}}),
			"s3api head-object " + stateBucket + " " + workloadLockKey + " v1": sse(t, ownKeyARN),
			"s3api head-object " + stateBucket + " " + workloadLockKey + " v3": sse(t, ownKeyARN),
		}

		out, err, res := check(t, r)
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Equal(t, 2, strings.Count(out, "✅"))
	})

	t.Run("版が無ければ NG", func(t *testing.T) {
		t.Parallel()

		out, err, res := check(t, map[string]replicatest.Result{listKey: {Out: `{}`}})
		require.NoError(t, err)
		require.ErrorIs(t, res, replica.ErrNG)
		assert.Contains(t, out, "❌ lock file の版が無い")
	})

	t.Run("1つの版でも別の鍵なら NG", func(t *testing.T) {
		t.Parallel()

		r := map[string]replicatest.Result{
			listKey: versionList(t, []replica.ObjectVersion{{Key: workloadLockKey, VersionID: "v1"}}, nil),
			"s3api head-object " + stateBucket + " " + workloadLockKey + " v1": {Out: `{"ServerSideEncryption":"AES256"}`},
		}

		_, err, res := check(t, r)
		require.NoError(t, err)
		require.ErrorIs(t, res, replica.ErrNG)
	})

	t.Run("列挙できなければ NG", func(t *testing.T) {
		t.Parallel()

		_, err, res := check(t, map[string]replicatest.Result{listKey: s3Denied("ListObjectVersions", "s3:ListBucketVersions")})
		require.NoError(t, err)
		require.ErrorIs(t, res, replica.ErrNG)
	})

	for name, raw := range map[string]string{"Key の無い版": `{"Versions":[{"Key":""}]}`, "空の stdout（在るはずの版を空と読まない）": ""} {
		t.Run(name+"は replica.ErrResponse", func(t *testing.T) {
			t.Parallel()

			_, err, _ := check(t, map[string]replicatest.Result{listKey: {Out: raw}})
			require.ErrorIs(t, err, replica.ErrResponse)
		})
	}

	t.Run("aws を起動できなければ replica.ErrAWS で、NG にしない", func(t *testing.T) {
		t.Parallel()

		_, err, res := check(t, map[string]replicatest.Result{listKey: {Err: replica.ErrAWS}})
		require.ErrorIs(t, err, replica.ErrAWS)
		require.NoError(t, res)
	})
}

func Test_job_multipart(t *testing.T) {
	t.Parallel()

	k := func(op string) string { return "s3api " + op + " " + stateBucket + " " + workloadStateKey }

	check := func(t *testing.T, edit func(r map[string]replicatest.Result)) (*harness, string, error, error) {
		t.Helper()

		r := e2eResponses(t)
		edit(r)
		h := newHarness(t, r)
		out, err, res := runJob(t, h, awsOpts("e2e"), func(j *job) error { return j.multipart(testRecord(), partPath) })

		return h, out, err, res
	}

	ops := func(calls []string) []string {
		var got []string
		for _, c := range calls {
			got = append(got, strings.Fields(c)[1])
		}

		return got
	}

	t.Run("作成・part の upload・完了が通れば中断しない", func(t *testing.T) {
		t.Parallel()

		h, _, err, res := check(t, func(map[string]replicatest.Result) {})
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Equal(t, []string{"create-multipart-upload", "upload-part", "complete-multipart-upload"}, ops(h.aws.Calls))
	})

	t.Run("作成の失敗は NG で、中断しない", func(t *testing.T) {
		t.Parallel()

		h, _, err, res := check(t, func(r map[string]replicatest.Result) {
			r[k("create-multipart-upload")] = s3Denied("CreateMultipartUpload", "s3:PutObject")
		})
		require.NoError(t, err)
		require.ErrorIs(t, res, replica.ErrNG)
		assert.Equal(t, []string{"create-multipart-upload"}, ops(h.aws.Calls))
	})

	t.Run("part の upload の失敗は NG で、完了せずに中断する", func(t *testing.T) {
		t.Parallel()

		h, _, err, res := check(t, func(r map[string]replicatest.Result) { r[k("upload-part")] = s3Denied("UploadPart", "s3:PutObject") })
		require.NoError(t, err)
		require.ErrorIs(t, res, replica.ErrNG)
		assert.Equal(t, []string{"create-multipart-upload", "upload-part", "abort-multipart-upload"}, ops(h.aws.Calls))
		assert.Contains(t, h.aws.Calls[2], "--upload-id u1")
	})

	t.Run("完了の失敗は NG で、中断する", func(t *testing.T) {
		t.Parallel()

		h, _, err, res := check(t, func(r map[string]replicatest.Result) {
			r[k("complete-multipart-upload")] = s3Denied("CompleteMultipartUpload", "s3:PutObject")
		})
		require.NoError(t, err)
		require.ErrorIs(t, res, replica.ErrNG)
		assert.Equal(t, []string{"create-multipart-upload", "upload-part", "complete-multipart-upload", "abort-multipart-upload"}, ops(h.aws.Calls))
	})

	t.Run("中断できなければ、そのことも NG の行で出す", func(t *testing.T) {
		t.Parallel()

		_, out, err, _ := check(t, func(r map[string]replicatest.Result) {
			r[k("upload-part")] = s3Denied("UploadPart", "s3:PutObject")
			r[k("abort-multipart-upload")] = s3Denied("AbortMultipartUpload", "s3:AbortMultipartUpload")
		})
		require.NoError(t, err)
		assert.Contains(t, out, "❌ 途中で失敗した multipart の upload を中断できない")
	})

	for name, edit := range map[string]func(r map[string]replicatest.Result){
		"作成": func(r map[string]replicatest.Result) {
			r[k("create-multipart-upload")] = replicatest.Result{Err: replica.ErrAWS}
		},
		"part の送信": func(r map[string]replicatest.Result) { r[k("upload-part")] = replicatest.Result{Err: replica.ErrAWS} },
		"完了": func(r map[string]replicatest.Result) {
			r[k("complete-multipart-upload")] = replicatest.Result{Err: replica.ErrAWS}
		},
		"中断": func(r map[string]replicatest.Result) {
			r[k("upload-part")] = s3Denied("UploadPart", "s3:PutObject")
			r[k("abort-multipart-upload")] = replicatest.Result{Err: replica.ErrAWS}
		},
	} {
		t.Run(name+"で aws を起動できなければ replica.ErrAWS", func(t *testing.T) {
			t.Parallel()

			_, _, err, _ := check(t, edit)
			require.ErrorIs(t, err, replica.ErrAWS)
		})
	}

	for name, edit := range map[string]func(r map[string]replicatest.Result){
		"UploadId の無い作成の応答":   func(r map[string]replicatest.Result) { r[k("create-multipart-upload")] = replicatest.Result{Out: `{}`} },
		"ETag の無い upload の応答": func(r map[string]replicatest.Result) { r[k("upload-part")] = replicatest.Result{Out: `{}`} },
	} {
		t.Run(name+"は replica.ErrResponse", func(t *testing.T) {
			t.Parallel()

			_, _, err, _ := check(t, edit)
			require.ErrorIs(t, err, replica.ErrResponse)
		})
	}
}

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

func denyOpts() options {
	o := awsOpts("deny")
	o.resident = residentName

	return o
}

func Test_job_deny(t *testing.T) {
	t.Parallel()

	t.Run("前提を読んでから、常駐への要求が明示の Deny で拒まれ、対照が通ることを確かめる", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, denyResponses(t)).withRecord(t, testRecord())

		out, err, res := runJob(t, h, denyOpts(), (*job).deny)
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

		out, err, res := runJob(t, h, denyOpts(), (*job).deny)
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

			out, err, res := runJob(t, newHarness(t, r).withRecord(t, testRecord()), denyOpts(), (*job).deny)
			require.NoError(t, err)
			require.ErrorIs(t, res, replica.ErrNG)
			assert.Contains(t, out, c.want)
		})
	}

	t.Run("対照が通らなければ NG", func(t *testing.T) {
		t.Parallel()

		r := denyResponses(t)
		r["kms untag-resource "+ownKey] = replicatest.CLIFailure(replicatest.ExplicitDenyStderr("AccessDeniedException", "UntagResource", "kms:UntagResource", "identity-based"))

		_, err, res := runJob(t, newHarness(t, r).withRecord(t, testRecord()), denyOpts(), (*job).deny)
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

			_, err, _ := runJob(t, h, denyOpts(), (*job).deny)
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

			_, err, res := runJob(t, h, denyOpts(), (*job).deny)
			require.ErrorIs(t, err, replica.ErrAWS)
			require.NoError(t, res)
			assert.Contains(t, h.aws.Calls[len(h.aws.Calls)-1], strings.Fields(k)[1])
		})
	}

	t.Run("記録が無ければ aws を起動せず replica.ErrPrecondition", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)

		_, err, _ := runJob(t, h, denyOpts(), (*job).deny)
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

// emptied は、1つの Bucket の、消す前と消した後の版の列挙と、途中の upload の無い応答を r と queue へ足す。
func emptied(t *testing.T, h *harness, bucket string, before, after replicatest.Result) {
	t.Helper()

	h.aws.Queue["s3api list-object-versions "+bucket] = []replicatest.Result{before, after}
	h.aws.Responses["s3api list-multipart-uploads "+bucket] = replicatest.Result{Out: `{}`}
}

func Test_job_emptyVersions(t *testing.T) {
	t.Parallel()

	t.Run("記録の3つの Bucket を順に空にする", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, map[string]replicatest.Result{"s3api delete-objects " + stateBucket: {Out: `{"Deleted":[{},{}]}`}}).withRecord(t, testRecord())
		emptied(t, h, stateBucket, versionList(t, []replica.ObjectVersion{{Key: "a", VersionID: "1"}}, []replica.ObjectVersion{{Key: "a", VersionID: "2"}}), replicatest.Result{Out: `{}`})
		emptied(t, h, planBucket, replicatest.Result{Out: `{}`}, replicatest.Result{Out: `{}`})
		emptied(t, h, applyBucket, replicatest.Result{Out: `{}`}, replicatest.Result{Out: `{}`})

		out, err, res := runJob(t, h, awsOpts("empty-versions"), (*job).emptyVersions)
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Equal(t, 3, strings.Count(out, "✅ Bucket の版と delete marker を消し"))
		assert.Contains(t, out, "診断: kind=residue; resource=s3-bucket; count=2\n")
	})

	t.Run("記録が無ければ、-run の接頭辞の Bucket を列挙して空にする", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, map[string]replicatest.Result{
			"s3api list-buckets": names(t, "Buckets", "Name", "tabp-sandbox-tfstate-x", stateBucket, pastRun+"-sandbox-tfstate-x", thisRun+"0-sandbox-tfstate-x"),
		})
		emptied(t, h, stateBucket, replicatest.Result{Out: `{}`}, replicatest.Result{Out: `{}`})

		out, err, res := runJob(t, h, awsOpts("empty-versions"), (*job).emptyVersions)
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Contains(t, out, "⚠️ apply の記録が無いので")
		assert.Equal(t, 1, strings.Count(out, "✅"))
		assert.Equal(t, "s3api list-buckets --output json", h.aws.Calls[0])
	})

	t.Run("記録が無く、-run の接頭辞の Bucket も無ければ、そのことを出して通す", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, map[string]replicatest.Result{"s3api list-buckets": names(t, "Buckets", "Name", "tabp-sandbox-tfstate-x")})

		out, err, res := runJob(t, h, awsOpts("empty-versions"), (*job).emptyVersions)
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Contains(t, out, "✅ 消す Bucket が無い\n診断: kind=residue; resource=s3-bucket; count=0\n")
	})

	t.Run("Bucket の列挙が空なら replica.ErrResponse（0件と読まない）", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, map[string]replicatest.Result{"s3api list-buckets": {Out: `{"Buckets":[]}`}})

		_, err, _ := runJob(t, h, awsOpts("empty-versions"), (*job).emptyVersions)
		require.ErrorIs(t, err, replica.ErrResponse)
	})

	t.Run("読めない記録は replica.ErrRecord で、aws を起動しない", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)
		h.fs.Files[work+"/record.json"] = []byte("x")

		_, err, _ := runJob(t, h, awsOpts("empty-versions"), (*job).emptyVersions)
		require.ErrorIs(t, err, replica.ErrRecord)
		assert.Empty(t, h.aws.Calls)
	})

	t.Run("宣言の接頭辞で始まらない run の Bucket は消さない", func(t *testing.T) {
		t.Parallel()

		d := testDecl(t)
		d.NamePrefix = "xx"

		h := newHarness(t, nil).withRecord(t, testRecord())

		var out bytes.Buffer

		j := h.job(t, awsOpts("empty-versions"), &out)
		j.decl = d

		require.ErrorIs(t, j.emptyVersions(), replica.ErrRecord)
		assert.Empty(t, h.aws.Calls)
	})

	t.Run("aws の起動の失敗で止まる", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, map[string]replicatest.Result{"s3api list-object-versions " + stateBucket: {Err: replica.ErrAWS}}).withRecord(t, testRecord())

		_, err, _ := runJob(t, h, awsOpts("empty-versions"), (*job).emptyVersions)
		require.ErrorIs(t, err, replica.ErrAWS)
		assert.Len(t, h.aws.Calls, 1)
	})
}

func Test_job_emptyBucket(t *testing.T) {
	t.Parallel()

	empty := func(t *testing.T, h *harness) (string, error, error) {
		t.Helper()

		return runJob(t, h, awsOpts("empty-versions"), func(j *job) error { return j.emptyBucket(stateBucket) })
	}

	t.Run("upload を中断し、版と delete marker を消し、読み直す", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, map[string]replicatest.Result{
			"s3api delete-objects " + stateBucket:                                  {Out: `{"Deleted":[{},{}]}`},
			"s3api abort-multipart-upload " + stateBucket + " " + workloadStateKey: {Out: ``},
		})
		emptied(t, h, stateBucket, versionList(t, []replica.ObjectVersion{{Key: "a", VersionID: "1"}}, []replica.ObjectVersion{{Key: "a", VersionID: "2"}}), replicatest.Result{Out: `{}`})
		h.aws.Responses["s3api list-multipart-uploads "+stateBucket] = replicatest.Result{Out: `{"Uploads":[{"Key":"` + workloadStateKey + `","UploadId":"u9"}]}`}

		_, err, res := empty(t, h)
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Equal(t, []string{
			"s3api list-object-versions --bucket " + stateBucket + tail,
			"s3api list-multipart-uploads --bucket " + stateBucket + tail,
			"s3api abort-multipart-upload --bucket " + stateBucket + " --key workload/terraform.tfstate --upload-id u9" + tail,
			"s3api delete-objects --bucket " + stateBucket + ` --delete {"Objects":[{"Key":"a","VersionId":"1"},{"Key":"a","VersionId":"2"}],"Quiet":false}` + tail,
			"s3api list-object-versions --bucket " + stateBucket + tail,
		}, h.aws.Calls)
	})

	deleted := func(n int) replicatest.Result {
		return replicatest.Result{Out: `{"Deleted":[` + strings.TrimSuffix(strings.Repeat(`{},`, n), ",") + `]}`}
	}

	for name, c := range map[string]struct {
		n     int
		sizes []int
	}{
		"ちょうど1000件は1回の delete-objects": {1000, []int{1000}},
		"1001件は1000件と1件の2回に分ける":        {1001, []int{1000, 1}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var versions []replica.ObjectVersion
			for i := range c.n {
				versions = append(versions, replica.ObjectVersion{Key: "k", VersionID: "v" + strings.Repeat("1", i%3+1)})
			}

			h := newHarness(t, nil)
			emptied(t, h, stateBucket, versionList(t, versions, nil), replicatest.Result{Out: `{}`})

			for _, size := range c.sizes {
				h.aws.Queue["s3api delete-objects "+stateBucket] = append(h.aws.Queue["s3api delete-objects "+stateBucket], deleted(size))
			}

			out, err, res := empty(t, h)
			require.NoError(t, err)
			require.NoError(t, res)
			assert.Contains(t, out, "count="+strconv.Itoa(c.n))

			var got []int
			for _, call := range h.aws.Calls {
				if strings.Contains(call, "delete-objects") {
					got = append(got, strings.Count(call, `"VersionId"`))
				}
			}

			assert.Equal(t, c.sizes, got)
		})
	}

	t.Run("Bucket が既に無ければ、何も消さずに通す", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, map[string]replicatest.Result{
			"s3api list-object-versions " + stateBucket: replicatest.CLIFailure("An error occurred (NoSuchBucket) when calling the ListObjectVersions operation: x"),
		})

		out, err, res := empty(t, h)
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Contains(t, out, "✅ Bucket は既に無い")
		assert.Len(t, h.aws.Calls, 1)
	})

	t.Run("消した後も残っていれば NG", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, map[string]replicatest.Result{"s3api delete-objects " + stateBucket: {Out: `{"Deleted":[{}]}`}})
		emptied(t, h, stateBucket, versionList(t, []replica.ObjectVersion{{Key: "a", VersionID: "1"}}, nil), versionList(t, nil, []replica.ObjectVersion{{Key: "a", VersionID: "3"}}))

		out, err, res := empty(t, h)
		require.NoError(t, err)
		require.ErrorIs(t, res, replica.ErrNG)
		assert.Contains(t, out, "❌ 消した後も、Bucket に版か delete marker が残っている\n診断: kind=residue; resource=s3-bucket; count=1\n")
	})

	t.Run("列挙が拒まれれば NG で、消さない", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, map[string]replicatest.Result{"s3api list-object-versions " + stateBucket: s3Denied("ListObjectVersions", "s3:ListBucketVersions")})

		_, err, res := empty(t, h)
		require.NoError(t, err)
		require.ErrorIs(t, res, replica.ErrNG)
		assert.Len(t, h.aws.Calls, 1)
	})

	t.Run("読み直しが拒まれれば NG", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)
		emptied(t, h, stateBucket, replicatest.Result{Out: `{}`}, s3Denied("ListObjectVersions", "s3:ListBucketVersions"))

		_, err, res := empty(t, h)
		require.NoError(t, err)
		require.ErrorIs(t, res, replica.ErrNG)
	})

	t.Run("読めない列挙は replica.ErrResponse", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, map[string]replicatest.Result{"s3api list-object-versions " + stateBucket: {Out: `x`}})

		_, err, _ := empty(t, h)
		require.ErrorIs(t, err, replica.ErrResponse)
	})

	t.Run("列挙で aws を起動できなければ replica.ErrAWS で、消さない", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, map[string]replicatest.Result{"s3api list-object-versions " + stateBucket: {Err: replica.ErrAWS}})

		_, err, res := empty(t, h)
		require.ErrorIs(t, err, replica.ErrAWS)
		require.NoError(t, res)
		assert.Len(t, h.aws.Calls, 1)
	})

	t.Run("読み直しで aws を起動できなければ replica.ErrAWS", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)
		emptied(t, h, stateBucket, replicatest.Result{Out: `{}`}, replicatest.Result{Err: replica.ErrAWS})

		_, err, res := empty(t, h)
		require.ErrorIs(t, err, replica.ErrAWS)
		require.NoError(t, res)
	})
}

func Test_job_deleteVersions(t *testing.T) {
	t.Parallel()

	batch := []replica.ObjectVersion{{Key: "a", VersionID: "1"}, {Key: "b", VersionID: "2"}}

	del := func(t *testing.T, r replicatest.Result) (string, error, error) {
		t.Helper()

		h := newHarness(t, map[string]replicatest.Result{"s3api delete-objects " + stateBucket: r})

		return runJob(t, h, awsOpts("empty-versions"), func(j *job) error { return j.deleteVersions(stateBucket, batch) })
	}

	t.Run("渡した数だけ消えれば行を出さない", func(t *testing.T) {
		t.Parallel()

		out, err, res := del(t, replicatest.Result{Out: `{"Deleted":[{},{}]}`})
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Empty(t, out)
	})

	for name, r := range map[string]replicatest.Result{
		"Errors がある": {Out: `{"Deleted":[{},{}],"Errors":[{"Code":"AccessDenied"}]}`},
		"消えた数が足りない":  {Out: `{"Deleted":[{}]}`},
		"空の応答の JSON": {Out: `{}`},
		"要求が拒まれる":    s3Denied("DeleteObjects", "s3:DeleteObjectVersion"),
	} {
		t.Run(name+"なら NG", func(t *testing.T) {
			t.Parallel()

			_, err, res := del(t, r)
			require.NoError(t, err)
			require.ErrorIs(t, res, replica.ErrNG)
		})
	}

	t.Run("JSON でない応答は replica.ErrResponse", func(t *testing.T) {
		t.Parallel()

		_, err, _ := del(t, replicatest.Result{Out: ``})
		require.ErrorIs(t, err, replica.ErrResponse)
	})

	t.Run("起動の失敗は error", func(t *testing.T) {
		t.Parallel()

		_, err, _ := del(t, replicatest.Result{Err: replica.ErrAWS})
		require.ErrorIs(t, err, replica.ErrAWS)
	})
}

func Test_job_abortUploads(t *testing.T) {
	t.Parallel()

	abort := func(t *testing.T, r map[string]replicatest.Result) (*harness, string, error, error) {
		t.Helper()

		h := newHarness(t, r)
		out, err, res := runJob(t, h, awsOpts("empty-versions"), func(j *job) error { return j.abortUploads(stateBucket) })

		return h, out, err, res
	}
	listKey := "s3api list-multipart-uploads " + stateBucket

	t.Run("途中の upload が無ければ中断しない", func(t *testing.T) {
		t.Parallel()

		h, _, err, res := abort(t, map[string]replicatest.Result{listKey: {Out: `{}`}})
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Len(t, h.aws.Calls, 1)
	})

	t.Run("列挙の空の stdout は upload が無いと読み、中断しない", func(t *testing.T) {
		t.Parallel()

		h, _, err, res := abort(t, map[string]replicatest.Result{listKey: {Out: "\n"}})
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Len(t, h.aws.Calls, 1)
	})

	t.Run("中断できなければ NG", func(t *testing.T) {
		t.Parallel()

		_, _, err, res := abort(t, map[string]replicatest.Result{
			listKey: {Out: `{"Uploads":[{"Key":"k","UploadId":"u"}]}`},
			"s3api abort-multipart-upload " + stateBucket + " k": s3Denied("AbortMultipartUpload", "s3:AbortMultipartUpload"),
		})
		require.NoError(t, err)
		require.ErrorIs(t, res, replica.ErrNG)
	})

	t.Run("1つ目の中断が拒まれても、2つ目の中断を打ち、NG", func(t *testing.T) {
		t.Parallel()

		h, _, err, res := abort(t, map[string]replicatest.Result{
			listKey: {Out: `{"Uploads":[{"Key":"k1","UploadId":"u1"},{"Key":"k2","UploadId":"u2"}]}`},
			"s3api abort-multipart-upload " + stateBucket + " k1": s3Denied("AbortMultipartUpload", "s3:AbortMultipartUpload"),
			"s3api abort-multipart-upload " + stateBucket + " k2": {Out: ``},
		})
		require.NoError(t, err)
		require.ErrorIs(t, res, replica.ErrNG)
		assert.Len(t, h.aws.Calls, 3)
		assert.Contains(t, h.aws.Calls[2], "--key k2 --upload-id u2")
	})

	t.Run("列挙で aws を起動できなければ replica.ErrAWS で、NG にしない", func(t *testing.T) {
		t.Parallel()

		_, _, err, res := abort(t, map[string]replicatest.Result{listKey: {Err: replica.ErrAWS}})
		require.ErrorIs(t, err, replica.ErrAWS)
		require.NoError(t, res)
	})

	t.Run("中断で aws を起動できなければ replica.ErrAWS", func(t *testing.T) {
		t.Parallel()

		_, _, err, _ := abort(t, map[string]replicatest.Result{
			listKey: {Out: `{"Uploads":[{"Key":"k","UploadId":"u"}]}`},
			"s3api abort-multipart-upload " + stateBucket + " k": {Err: replica.ErrAWS},
		})
		require.ErrorIs(t, err, replica.ErrAWS)
	})

	t.Run("列挙が拒まれれば NG", func(t *testing.T) {
		t.Parallel()

		_, _, err, res := abort(t, map[string]replicatest.Result{listKey: s3Denied("ListMultipartUploads", "s3:ListBucketMultipartUploads")})
		require.NoError(t, err)
		require.ErrorIs(t, res, replica.ErrNG)
	})

	for name, raw := range map[string]string{"JSON でない応答": `x`, "UploadId の無い upload": `{"Uploads":[{"Key":"k"}]}`} {
		t.Run(name+"は replica.ErrResponse", func(t *testing.T) {
			t.Parallel()

			_, _, err, _ := abort(t, map[string]replicatest.Result{listKey: {Out: raw}})
			require.ErrorIs(t, err, replica.ErrResponse)
		})
	}
}
