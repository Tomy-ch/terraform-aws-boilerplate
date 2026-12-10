package main

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/publicdiag"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica/replicatest"
)

const (
	httpEndpoint = "http://s3." + home + ".amazonaws.com"
	s3Tail       = " --region " + home + tail

	httpKey   = "s3api list-objects-v2 " + bucket + " " + httpEndpoint
	httpsKey  = "s3api list-objects-v2 " + bucket
	listKey   = "s3api list-objects-v2 " + bucket + " " + objKey
	headKey   = "s3api head-object " + bucket + " " + objKey
	listed    = `{"Contents":[{"Key":"` + objKey + `"}]}`
	encrypted = `{"ServerSideEncryption":"aws:kms","SSEKMSKeyId":"` + keyARN + `"}`
)

// deliveryResponses は、TLS の拒否と配信と暗号化が期待どおりの応答。
func deliveryResponses() map[string]replicatest.Result {
	return map[string]replicatest.Result{
		httpKey:  resourceDeny("ListObjectsV2", "s3:ListBucket"),
		httpsKey: {Out: "{}"},
		listKey:  {Out: listed},
		headKey:  {Out: encrypted},
	}
}

func Test_delivery(t *testing.T) {
	t.Parallel()

	t.Run("記録の配信先の Bucket と鍵で、TLS の拒否・配信・暗号化を確かめる", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, deliveryResponses()).withRecord(t, testRecord())
		s, out := newStage(t, h)

		require.NoError(t, delivery((&fakeClock{}).clock())(s))
		require.NoError(t, s.Report.Result())
		assert.Equal(t, []string{"s3api list-objects-v2", "s3api list-objects-v2", "s3api list-objects-v2", "s3api head-object"}, firstWords(h.aws.CallArgs))
		assertPublic(t, out.String())
	})

	t.Run("記録は読めても宣言の置き場が us-east-1 を欠けば、何も起動せず読めない記録を返す", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)
		s, _ := newStage(t, h)
		homeOnly(t, s, h)

		require.ErrorIs(t, delivery((&fakeClock{}).clock())(s), replica.ErrRecord)
		assert.Empty(t, h.aws.Calls)
	})

	t.Run("記録が無ければ、何も起動せず前提が無いことを返す", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)
		s, _ := newStage(t, h)

		require.ErrorIs(t, delivery((&fakeClock{}).clock())(s), replica.ErrPrecondition)
		assert.Empty(t, h.aws.Calls)
	})
}

func Test_deliverTo(t *testing.T) {
	t.Parallel()

	t.Run("http の要求が Bucket Policy の明示の Deny で拒まれ、https の対照が通り、配信された object がこの run の鍵で暗号化されていれば合格", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, deliveryResponses())
		s, out := newStage(t, h)
		clk := &fakeClock{}

		require.NoError(t, deliverTo(s, clk.clock(), testTarget()))
		require.NoError(t, s.Report.Result())
		assert.Equal(t, 4, strings.Count(out.String(), "✅"))
		assert.Contains(t, out.String(), "✅ 配信先の Bucket への TLS でない（http の endpoint の）list-objects-v2 の要求が、明示の Deny で拒まれた")
		assert.Equal(t, []string{
			"s3api list-objects-v2 --bucket " + bucket + " --max-keys 1 --endpoint-url " + httpEndpoint + s3Tail,
			"s3api list-objects-v2 --bucket " + bucket + " --max-keys 1" + s3Tail,
			"s3api list-objects-v2 --bucket " + bucket + " --prefix " + objKey + " --max-keys 1 --no-paginate" + s3Tail,
			"s3api head-object --bucket " + bucket + " --key " + objKey + s3Tail,
		}, h.aws.Calls)

		end := []string{"--region", home, "--output", "json"}
		assert.Equal(t, [][]string{
			append([]string{"s3api", "list-objects-v2", "--bucket", bucket, "--max-keys", "1", "--endpoint-url", httpEndpoint}, end...),
			append([]string{"s3api", "list-objects-v2", "--bucket", bucket, "--max-keys", "1"}, end...),
			append([]string{"s3api", "list-objects-v2", "--bucket", bucket, "--prefix", objKey, "--max-keys", "1", "--no-paginate"}, end...),
			append([]string{"s3api", "head-object", "--bucket", bucket, "--key", objKey}, end...),
		}, h.aws.CallArgs)
		assert.Empty(t, clk.slept)
		assertPublic(t, out.String())
	})

	t.Run("http の要求が明示の Deny でない理由で拒まれても、配信と暗号化を判定する", func(t *testing.T) {
		t.Parallel()

		r := deliveryResponses()
		r[httpKey] = replicatest.CLIFailure("\nAn error occurred (AccessDenied) when calling the ListObjectsV2 operation: Access Denied\n")
		r[headKey] = replicatest.Result{Out: strings.Replace(encrypted, keyID, "22222222-2222-4222-8222-222222222222", 1)}

		h := newHarness(t, r)
		s, out := newStage(t, h)

		require.NoError(t, deliverTo(s, (&fakeClock{}).clock(), testTarget()))
		require.ErrorIs(t, s.Report.Result(), replica.ErrNG)
		assert.Contains(t, out.String(), "❌ 配信先の Bucket への TLS でない（http の endpoint の）list-objects-v2 の要求が、明示の Deny でない理由で失敗した")
		assert.Contains(t, out.String(), "❌ Config の書き込みの確かめの object が、この run の配信先の鍵で暗号化されていない")
		assert.Equal(t, []string{"s3api list-objects-v2", "s3api list-objects-v2", "s3api list-objects-v2", "s3api head-object"}, firstWords(h.aws.CallArgs))
		assertPublic(t, out.String())
	})

	for name, c := range map[string]struct {
		result replicatest.Result
		want   string
	}{
		"http の要求が通る": {replicatest.Result{Out: "{}"}, "❌ 配信先の Bucket への TLS でない（http の endpoint の）list-objects-v2 の要求が、拒まれなかった"},
		"http の要求が identity-based の Deny で拒まれる": {
			replicatest.CLIFailure(replicatest.ExplicitDenyStderr("AccessDenied", "ListObjectsV2", "s3:ListBucket", "identity-based")),
			"❌ 配信先の Bucket への TLS でない（http の endpoint の）list-objects-v2 の要求が、期待と違う種類の policy の明示の Deny で拒まれた",
		},
	} {
		t.Run(name+"なら、TLS の確かめを不合格にし、配信の確かめは続ける", func(t *testing.T) {
			t.Parallel()

			r := deliveryResponses()
			r[httpKey] = c.result

			h := newHarness(t, r)
			s, out := newStage(t, h)

			require.NoError(t, deliverTo(s, (&fakeClock{}).clock(), testTarget()))
			require.ErrorIs(t, s.Report.Result(), replica.ErrNG)
			assert.Contains(t, out.String(), c.want)
			assert.Len(t, h.aws.Calls, 4)
			assertPublic(t, out.String())
		})
	}

	t.Run("https の対照が通らなければ不合格", func(t *testing.T) {
		t.Parallel()

		r := deliveryResponses()
		r[httpsKey] = resourceDeny("ListObjectsV2", "s3:ListBucket")

		h := newHarness(t, r)
		s, out := newStage(t, h)

		require.NoError(t, deliverTo(s, (&fakeClock{}).clock(), testTarget()))
		require.ErrorIs(t, s.Report.Result(), replica.ErrNG)
		assert.Contains(t, out.String(), "❌ 配信先の Bucket への https の list-objects-v2 の要求が、通らなかった（対照）")
	})

	t.Run("http の要求で aws を起動できなければ、そのまま返して先へ進まない", func(t *testing.T) {
		t.Parallel()

		r := deliveryResponses()
		r[httpKey] = replicatest.Result{Err: replica.ErrPrecondition}

		h := newHarness(t, r)
		s, _ := newStage(t, h)

		require.ErrorIs(t, deliverTo(s, (&fakeClock{}).clock(), testTarget()), replica.ErrPrecondition)
		assert.Len(t, h.aws.Calls, 1)
	})

	t.Run("配信が届かなければ、判定できないことを返し、暗号化を読まない", func(t *testing.T) {
		t.Parallel()

		r := deliveryResponses()
		r[listKey] = replicatest.Result{Out: "{}"}

		h := newHarness(t, r)
		s, _ := newStage(t, h)

		require.ErrorIs(t, deliverTo(s, (&fakeClock{}).clock(), testTarget()), errNotDelivered)
		assert.NotContains(t, strings.Join(h.aws.Calls, "\n"), "head-object")
	})

	t.Run("head-object が失敗すれば、在ることの行を残し、暗号化を判定せずに、その失敗のまま返す", func(t *testing.T) {
		t.Parallel()

		failure := &replica.AWSError{Call: "s3api head-object", Fields: []publicdiag.Field{{Name: "code", Value: "InternalError"}}}
		r := deliveryResponses()
		r[headKey] = replicatest.Result{Err: failure}

		h := newHarness(t, r)
		s, out := newStage(t, h)

		err := deliverTo(s, (&fakeClock{}).clock(), testTarget())

		var got *replica.AWSError
		require.ErrorAs(t, err, &got)
		assert.Equal(t, failure, got)
		assert.Contains(t, out.String(), "✅ Config の書き込みの確かめの object が、配信先に在る")
		assert.NotContains(t, out.String(), "暗号化")
		assert.Len(t, h.aws.Calls, 4)
	})

	t.Run("配信が届かなくても、TLS の確かめの2行を残し、配信と暗号化の行を出さない", func(t *testing.T) {
		t.Parallel()

		r := deliveryResponses()
		r[listKey] = replicatest.Result{Out: "{}"}

		h := newHarness(t, r)
		s, out := newStage(t, h)

		require.ErrorIs(t, deliverTo(s, (&fakeClock{}).clock(), testTarget()), errNotDelivered)
		assert.Contains(t, out.String(), "✅ 配信先の Bucket への TLS でない（http の endpoint の）list-objects-v2 の要求が、明示の Deny で拒まれた")
		assert.Contains(t, out.String(), "✅ 配信先の Bucket への https の list-objects-v2 の要求が、通った（対照）")
		assert.Equal(t, 2, strings.Count(out.String(), "✅"))
		assert.NotContains(t, out.String(), "書き込みの確かめの object")
		assertPublic(t, out.String())
	})
}

// firstWords は、呼び出しの引数列ごとの最初の2語。
func firstWords(calls [][]string) []string {
	out := make([]string, 0, len(calls))
	for _, c := range calls {
		out = append(out, c[0]+" "+c[1])
	}

	return out
}

func Test_awaitCheckFile(t *testing.T) {
	t.Parallel()

	t.Run("届くまで間隔を空けて一覧を読み、見つけたら key を返し、head-object を呼ばない", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)
		h.aws.Queue[listKey] = []replicatest.Result{{Out: "{}"}, {Out: `{"Contents":[]}`}, {Out: listed}}
		s, _ := newStage(t, h)
		clk := &fakeClock{}

		key, err := awaitCheckFile(s, clk.clock(), testTarget())
		require.NoError(t, err)
		assert.Equal(t, objKey, key)
		assert.Equal(t, []time.Duration{deliveryInterval, deliveryInterval}, clk.slept)
		assert.Equal(t, slices.Repeat([]string{"s3api list-objects-v2"}, 3), firstWords(h.aws.CallArgs))
	})

	t.Run("prefix に当たるほかの key は、確かめの object として受けない", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, map[string]replicatest.Result{listKey: {Out: `{"Contents":[{"Key":"` + objKey + `-other"}]}`}})
		s, _ := newStage(t, h)

		_, err := awaitCheckFile(s, (&fakeClock{}).clock(), testTarget())
		require.ErrorIs(t, err, errNotDelivered)
	})

	t.Run("20回目に届けば、30秒を19回待って key を返す", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)
		for range 19 {
			h.aws.Queue[listKey] = append(h.aws.Queue[listKey], replicatest.Result{Out: "{}"})
		}

		h.aws.Queue[listKey] = append(h.aws.Queue[listKey], replicatest.Result{Out: listed})
		s, _ := newStage(t, h)
		clk := &fakeClock{}

		key, err := awaitCheckFile(s, clk.clock(), testTarget())
		require.NoError(t, err)
		assert.Equal(t, objKey, key)
		assert.Equal(t, slices.Repeat([]time.Duration{30 * time.Second}, 19), clk.slept)
		assert.Len(t, h.aws.Calls, 20)
	})

	t.Run("20回読んで届かなければ、30秒を19回待って判定できないことを返す", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, map[string]replicatest.Result{listKey: {Out: "{}"}})
		s, _ := newStage(t, h)
		clk := &fakeClock{}

		_, err := awaitCheckFile(s, clk.clock(), testTarget())
		require.ErrorIs(t, err, errNotDelivered)
		assert.Len(t, h.aws.Calls, 20)
		assert.Equal(t, slices.Repeat([]time.Duration{30 * time.Second}, 19), clk.slept)
	})

	for name, body := range map[string]string{
		"JSON でない一覧":      "x",
		"null の一覧":        "null",
		"Contents が null": `{"Contents":null}`,
		"Key の無い要素を持つ一覧":  `{"Contents":[{"Size":1}]}`,
		"2件を持つ一覧":         `{"Contents":[{"Key":"` + objKey + `"},{"Key":"` + objKey + `-other"}]}`,
	} {
		t.Run(name+"は、読み直さずに読めない応答にする", func(t *testing.T) {
			t.Parallel()

			h := newHarness(t, map[string]replicatest.Result{listKey: {Out: body}})
			s, _ := newStage(t, h)
			clk := &fakeClock{}

			_, err := awaitCheckFile(s, clk.clock(), testTarget())
			require.ErrorIs(t, err, replica.ErrResponse)
			assert.Len(t, h.aws.Calls, 1)
			assert.Empty(t, clk.slept)
		})
	}

	t.Run("一覧の aws の失敗は、その失敗のまま、読み直さずに返す", func(t *testing.T) {
		t.Parallel()

		failure := &replica.AWSError{Call: "s3api list-objects-v2", Fields: []publicdiag.Field{{Name: "code", Value: "InternalError"}}}
		h := newHarness(t, map[string]replicatest.Result{listKey: {Err: failure}})
		s, _ := newStage(t, h)
		clk := &fakeClock{}

		_, err := awaitCheckFile(s, clk.clock(), testTarget())

		var got *replica.AWSError
		require.ErrorAs(t, err, &got)
		assert.Equal(t, failure, got)
		assert.Len(t, h.aws.Calls, 1)
		assert.Empty(t, clk.slept)
	})
}

func Test_checkEncryption(t *testing.T) {
	t.Parallel()

	t.Run("この run の鍵の SSE-KMS なら合格", func(t *testing.T) {
		t.Parallel()

		s, out := newStage(t, newHarness(t, nil))

		require.NoError(t, checkEncryption(s, testTarget(), []byte(encrypted)))
		require.NoError(t, s.Report.Result())
		assert.Contains(t, out.String(), "✅ Config の書き込みの確かめの object は、この run の配信先の鍵で暗号化されている")
	})

	for name, body := range map[string]string{
		"SSE-S3": `{"ServerSideEncryption":"AES256"}`,
		"期待の鍵の ARN を持つが SSE-KMS でない": `{"ServerSideEncryption":"AES256","SSEKMSKeyId":"` + keyARN + `"}`,
		"ほかの鍵":     strings.Replace(encrypted, keyID, "22222222-2222-4222-8222-222222222222", 1),
		"暗号化の欄が無い": `{}`,
	} {
		t.Run(name+"なら不合格", func(t *testing.T) {
			t.Parallel()

			s, out := newStage(t, newHarness(t, nil))

			require.NoError(t, checkEncryption(s, testTarget(), []byte(body)))
			require.ErrorIs(t, s.Report.Result(), replica.ErrNG)
			assert.Contains(t, out.String(), "❌ Config の書き込みの確かめの object が、この run の配信先の鍵で暗号化されていない")
			assertPublic(t, out.String())
		})
	}

	t.Run("JSON でない応答は、読めない応答にする", func(t *testing.T) {
		t.Parallel()

		s, _ := newStage(t, newHarness(t, nil))

		require.ErrorIs(t, checkEncryption(s, testTarget(), []byte("x")), replica.ErrResponse)
	})
}
