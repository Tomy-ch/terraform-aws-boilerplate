package main

import (
	"bytes"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica/replicatest"
)

func Test_steps(t *testing.T) {
	t.Parallel()

	registered := steps((&fakeClock{}).clock())

	// 写しと正本のずれの検査なので、実物の宣言を読む（ADR-0702 決定17 の但し書き）。
	t.Run("段の集合は、実物の audit-evidence の宣言の probes と同じ", func(t *testing.T) {
		t.Parallel()

		decl, err := replica.ReadDeclaration(os.ReadFile, filepath.Join("..", "replica-test", "expected", "audit-evidence.json"))
		require.NoError(t, err)
		require.NotEmpty(t, decl.Probes)

		assert.ElementsMatch(t, decl.Probes, slices.Collect(maps.Keys(registered)))
	})

	t.Run("テストの宣言は、実物の宣言と同じ中身", func(t *testing.T) {
		t.Parallel()

		actual, err := replica.ReadDeclaration(os.ReadFile, filepath.Join("..", "replica-test", "expected", "audit-evidence.json"))
		require.NoError(t, err)

		copied, err := replica.ReadDeclaration(func(string) ([]byte, error) { return []byte(declJSON), nil }, "decl.json")
		require.NoError(t, err)

		assert.Equal(t, actual, copied)
	})

	t.Run("段ごとの flag の登録", func(t *testing.T) {
		t.Parallel()

		got := map[string][]string{}
		for name, s := range registered {
			got[name] = s.Flags
		}

		assert.Equal(t, map[string][]string{"retention": {"region"}, "delivery": {"region"}, "deny": {"region", "resident"}}, got)
	})

	t.Run("どの段も aws だけを起動する段として登録する", func(t *testing.T) {
		t.Parallel()

		got := map[string]replica.Tool{}
		for name, s := range registered {
			got[name] = s.Tool
		}

		assert.Equal(t, map[string]replica.Tool{"retention": replica.ToolAWS, "delivery": replica.ToolAWS, "deny": replica.ToolAWS}, got)
	})

	argv := map[string][]string{
		"retention": {"retention", "-decl", "decl.json", "-run", thisRun, "-work", work, "-region", region},
		"delivery":  {"delivery", "-decl", "decl.json", "-run", thisRun, "-work", work, "-region", region},
		"deny":      {"deny", "-decl", "decl.json", "-run", thisRun, "-work", work, "-region", region, "-resident", residentName},
	}

	for name, c := range map[string]struct{ key, call string }{
		"retention": {"s3api get-object-lock-configuration " + vaultBucket, "s3api get-object-lock-configuration --bucket " + vaultBucket + tail},
		"delivery":  {listKey, listCall},
		"deny":      {bucketKey, "s3api get-bucket-tagging --bucket " + residentBucket + tail},
	} {
		t.Run("枠を通して "+name+" を呼ぶと、最初の起動へ進み、失敗を結果の 2 にする", func(t *testing.T) {
			t.Parallel()

			h := newHarness(t, map[string]replicatest.Result{c.key: {Err: replica.ErrAWS}}).withRecord(t, testRecord())

			var out bytes.Buffer

			h.env.Stdout = &out

			assert.Equal(t, 2, replica.Main(tool, steps((&fakeClock{}).clock()), argv[name], h.env))
			assert.Contains(t, out.String(), replica.ErrAWS.Error())
			assert.Equal(t, "2\n", string(h.fs.Files[filepath.Join(work, replica.ResultsDir, name)]))
			assert.Equal(t, []string{c.call}, h.aws.Calls)
		})

		t.Run("枠を通して "+name+" を呼ぶと、記録が無ければ何も起動せず、結果に 2 を置く", func(t *testing.T) {
			t.Parallel()

			h := newHarness(t, nil)

			var out bytes.Buffer

			h.env.Stdout = &out

			assert.Equal(t, 2, replica.Main(tool, steps((&fakeClock{}).clock()), argv[name], h.env))
			assert.Contains(t, out.String(), replica.ErrPrecondition.Error())
			assert.Equal(t, "2\n", string(h.fs.Files[filepath.Join(work, replica.ResultsDir, name)]))
			assert.Empty(t, h.aws.Calls)
		})
	}

	t.Run("枠を通した delivery は、配信が届かなければ結果に 2 を置く", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, map[string]replicatest.Result{listKey: {Out: "{}"}}).withRecord(t, testRecord())

		var out bytes.Buffer

		h.env.Stdout = &out

		assert.Equal(t, 2, replica.Main(tool, steps((&fakeClock{}).clock()), argv["delivery"], h.env))
		assert.Contains(t, out.String(), errNotDelivered.Error())
		assert.Equal(t, "2\n", string(h.fs.Files[filepath.Join(work, replica.ResultsDir, "delivery")]))
	})

	for name, c := range map[string]struct {
		want int
		edit func(map[string]replicatest.Result)
	}{
		"拒否が効いていれば結果に 0 を置く": {0, func(map[string]replicatest.Result) {}},
		"拒否が効いていなければ結果に 1 を置く": {1, func(r map[string]replicatest.Result) {
			r["s3api put-object "+vaultBucket+" "+probeKey] = replicatest.Result{Out: "{}"}
		}},
	} {
		t.Run("枠を通した retention は、"+name, func(t *testing.T) {
			t.Parallel()

			r := retentionResponses()
			c.edit(r)
			h := newHarness(t, r).withRecord(t, testRecord())

			assert.Equal(t, c.want, replica.Main(tool, steps((&fakeClock{}).clock()), argv["retention"], h.env))
			assert.Equal(t, string(rune('0'+c.want))+"\n", string(h.fs.Files[filepath.Join(work, replica.ResultsDir, "retention")]))
		})
	}

	t.Run("枠を通した retention が置いた結果を、delivery が読んで、保持を書く要求へ進む", func(t *testing.T) {
		t.Parallel()

		r := retentionResponses()
		for k, v := range deliveryResponses(t) {
			r[k] = v
		}

		h := newHarness(t, r).withRecord(t, testRecord())

		require.Equal(t, 0, replica.Main(tool, steps((&fakeClock{}).clock()), argv["retention"], h.env))
		require.Equal(t, 0, replica.Main(tool, steps((&fakeClock{}).clock()), argv["delivery"], h.env))
		assert.Equal(t, wantDeliveryCalls(), h.aws.Calls[8:])
	})
}

func Test_arnPrefix(t *testing.T) {
	t.Parallel()

	t.Run("partition とアカウントを、記録の保管庫の鍵の ARN から読む", func(t *testing.T) {
		t.Parallel()

		rec := testRecord()

		p, a, err := arnPrefix(rec)
		require.NoError(t, err)
		assert.Equal(t, "aws", p)
		assert.Equal(t, account, a)

		rec.Outputs["kms_key_arn"] = strings.Replace(vaultKeyARN, "arn:aws:", "arn:aws-us-gov:", 1)

		p, _, err = arnPrefix(rec)
		require.NoError(t, err)
		assert.Equal(t, "aws-us-gov", p)
	})

	t.Run("ARN の形に当たらなければ、記録を読めないにする", func(t *testing.T) {
		t.Parallel()

		for _, arn := range []string{
			"", "arn:aws:kms:" + region + ":x:key/" + vaultKey, "x:aws:kms:" + region + ":" + account + ":key/" + vaultKey,
			"arn::kms:" + region + ":" + account + ":key/" + vaultKey, vaultKeyARN + ":x",
		} {
			_, _, err := arnPrefix(replica.Record{Outputs: map[string]string{"kms_key_arn": arn}})
			require.ErrorIs(t, err, replica.ErrRecord, arn)
		}
	})
}
