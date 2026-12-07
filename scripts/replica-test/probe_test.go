package main

import (
	"bytes"
	"strconv"
	"strings"
	"testing"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica/replicatest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const workloadKey = "workload/terraform.tfstate"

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

func s3Denied(op, action string) replicatest.Result {
	return replicatest.CLIFailure(replicatest.ExplicitDenyStderr("AccessDenied", op, action, "resource-based"))
}

func versionList(t *testing.T, versions, markers []replica.ObjectVersion) replicatest.Result {
	t.Helper()

	return replicatest.Result{Out: toJSON(t, map[string]any{"Versions": versions, "DeleteMarkers": markers})}
}

func runJob(t *testing.T, h *harness, o options, step func(j *job) error) (string, error, error) {
	t.Helper()

	var out bytes.Buffer

	j := h.job(t, o, &out)
	err := step(j)
	assertPublic(t, out.String())

	return out.String(), err, j.r.Result()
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
			"s3api delete-objects " + stateBucket:                             {Out: `{"Deleted":[{},{}]}`},
			"s3api abort-multipart-upload " + stateBucket + " " + workloadKey: {Out: ``},
		})
		emptied(t, h, stateBucket, versionList(t, []replica.ObjectVersion{{Key: "a", VersionID: "1"}}, []replica.ObjectVersion{{Key: "a", VersionID: "2"}}), replicatest.Result{Out: `{}`})
		h.aws.Responses["s3api list-multipart-uploads "+stateBucket] = replicatest.Result{Out: `{"Uploads":[{"Key":"` + workloadKey + `","UploadId":"u9"}]}`}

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
