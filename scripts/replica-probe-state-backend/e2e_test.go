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
	probePath      = work + "/probe.txt"
	partPath       = work + "/part.bin"
	residentBucket = "tabp-sandbox-tfstate-111111111111-ap-northeast-1-an"
	httpEndpoint   = "http://s3.ap-northeast-1.amazonaws.com"
	tail           = " --region ap-northeast-1 --output json"
)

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

func Test_e2e(t *testing.T) {
	t.Parallel()

	t.Run("暗号化・拒否と対照・multipart を確かめ、引数列を固定する", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, e2eResponses(t)).withRecord(t, testRecord())

		out, err, res := runStage(t, h, stageArgs("e2e"), e2e)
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

		out, err, res := runStage(t, h, stageArgs("e2e"), e2e)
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

			out, err, res := runStage(t, newHarness(t, r).withRecord(t, testRecord()), stageArgs("e2e"), e2e)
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

		out, err, res := runStage(t, newHarness(t, r).withRecord(t, testRecord()), stageArgs("e2e"), e2e)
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

		out, err, res := runStage(t, newHarness(t, r).withRecord(t, testRecord()), stageArgs("e2e"), e2e)
		require.NoError(t, err)
		require.ErrorIs(t, res, replica.ErrNG)
		assert.Contains(t, out, "❌ https の list-objects-v2 の要求が、通らなかった（対照）")
		assert.Contains(t, out, "✅ TLS でない（http の endpoint の）list-objects-v2 の要求が、明示の Deny で拒まれた")
		assert.Contains(t, out, "✅ multipart の upload の完了が、通った（対照）")
	})

	t.Run("記録が無ければ aws を起動せず、何も書かず replica.ErrPrecondition", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)

		_, err, _ := runStage(t, h, stageArgs("e2e"), e2e)
		require.ErrorIs(t, err, replica.ErrPrecondition)
		assert.Empty(t, h.aws.Calls)
		assert.NotContains(t, h.fs.Files, probePath)
	})

	for name, path := range map[string]string{"本文": probePath, "part": partPath} {
		t.Run(name+"を書けなければ aws を起動せず replica.ErrPrecondition", func(t *testing.T) {
			t.Parallel()

			h := newHarness(t, nil).withRecord(t, testRecord())
			h.fs.FailWrite[path] = true

			_, err, _ := runStage(t, h, stageArgs("e2e"), e2e)
			require.ErrorIs(t, err, replica.ErrPrecondition)
			assert.Empty(t, h.aws.Calls)
		})
	}

	t.Run("aws の起動の失敗で止まる", func(t *testing.T) {
		t.Parallel()

		r := e2eResponses(t)
		r["s3api head-object "+stateBucket+" "+workloadStateKey] = replicatest.Result{Err: replica.ErrAWS}
		h := newHarness(t, r).withRecord(t, testRecord())

		_, err, _ := runStage(t, h, stageArgs("e2e"), e2e)
		require.ErrorIs(t, err, replica.ErrAWS)
		assert.Len(t, h.aws.Calls, 1)
	})
}

func Test_checkSSE(t *testing.T) {
	t.Parallel()

	check := func(t *testing.T, r replicatest.Result, versionID string) (string, []string, error, error) {
		t.Helper()

		key := "s3api head-object " + stateBucket + " " + workloadStateKey
		if versionID != "" {
			key += " " + versionID
		}

		h := newHarness(t, map[string]replicatest.Result{key: r})
		out, err, res := runStage(t, h, stageArgs("e2e"), func(s *replica.Stage) error {
			return checkSSE(s, testRecord(), "state の現在の版", workloadStateKey, versionID)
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

func Test_checkLockVersions(t *testing.T) {
	t.Parallel()

	listKey := "s3api list-object-versions " + stateBucket + " " + workloadLockKey

	check := func(t *testing.T, r map[string]replicatest.Result) (string, error, error) {
		t.Helper()

		return runStage(t, newHarness(t, r), stageArgs("e2e"), func(s *replica.Stage) error { return checkLockVersions(s, testRecord()) })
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

func Test_multipart(t *testing.T) {
	t.Parallel()

	k := func(op string) string { return "s3api " + op + " " + stateBucket + " " + workloadStateKey }

	check := func(t *testing.T, edit func(r map[string]replicatest.Result)) (*harness, string, error, error) {
		t.Helper()

		r := e2eResponses(t)
		edit(r)
		h := newHarness(t, r)
		out, err, res := runStage(t, h, stageArgs("e2e"), func(s *replica.Stage) error { return multipart(s, testRecord(), partPath) })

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
