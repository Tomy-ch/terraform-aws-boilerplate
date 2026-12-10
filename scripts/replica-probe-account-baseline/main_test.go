package main

import (
	"bytes"
	"maps"
	"path/filepath"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica/replicatest"
)

func Test_steps(t *testing.T) {
	t.Parallel()

	registered := steps((&fakeClock{}).clock())

	t.Run("段は、テストの宣言の pre_probes・probes・post_probes と、名前と区分がちょうど同じ", func(t *testing.T) {
		t.Parallel()

		var specs []replica.StepSpec
		for name, s := range registered {
			specs = append(specs, replica.StepSpec{Name: name, When: s.When})
		}

		assert.True(t, testDecl(t).MatchesSteps(specs))
		assert.Equal(t, replica.WhenPre, registered["preflight"].When)
		assert.Equal(t, replica.WhenPost, registered["removed"].When)
	})

	t.Run("どの段も -region を取り、aws だけを起動する段として登録する", func(t *testing.T) {
		t.Parallel()

		for name, s := range registered {
			assert.Equal(t, []string{"region"}, s.Flags, name)
			assert.Equal(t, replica.ToolAWS, s.Tool, name)
		}
	})

	argv := func(name string) []string {
		return []string{name, "-decl", "decl.json", "-run", thisRun, "-work", work, "-region", home}
	}

	// preflight と removed は記録に依らない（Test_preflight・Test_removed）。
	for _, name := range []string{"recording", "delivery"} {
		t.Run("枠を通して "+name+" を呼ぶと、記録が無ければ何も起動せず、結果に 2 を置く", func(t *testing.T) {
			t.Parallel()

			h := newHarness(t, nil)

			var out bytes.Buffer

			h.env.Stdout = &out

			assert.Equal(t, 2, replica.Main(tool, registered, argv(name), h.env))
			assert.Contains(t, out.String(), replica.ErrPrecondition.Error())
			assert.Equal(t, "2\n", string(h.fs.Files[filepath.Join(work, replica.ResultsDir, name)]))
			assert.Empty(t, h.aws.Calls)
			assertPublic(t, out.String())
		})
	}

	// 成功の経路。枠が宣言と記録を読み、段が宣言の置き場（run の region と us-east-1）を回って、結果に 0 を置く。
	// 段の枠は、呼び出しが足りなくても、確かめの行が1つ在れば 0 にしうる。呼び出しの列まで見る（recording と removed は宣言の
	// 置き場の2つの region、delivery は home の配信先だけ）。
	success := map[string]struct {
		responses map[string]replicatest.Result
		calls     []string
		record    bool
	}{
		"recording": {
			responses: func() map[string]replicatest.Result {
				r := map[string]replicatest.Result{slrCall: {Out: slrTagged}}
				maps.Copy(r, regionResponses(home, true))
				maps.Copy(r, regionResponses(other, false))

				return r
			}(),
			calls:  slices.Concat([]string{slrCall}, regionCalls(home), regionCalls(other)),
			record: true,
		},
		"delivery":  {responses: deliveryResponses(), record: true},
		"preflight": {responses: preflightResponses(), calls: preflightCalls()},
		"removed": {
			responses: map[string]replicatest.Result{
				retentionCall(home): {Out: noRetention}, retentionCall(other): {Out: noRetention}, slrCall: cliError("NoSuchEntity", "GetRole"),
			},
			calls: []string{retentionCall(home), retentionCall(other), slrCall},
		},
	}

	for name, c := range success {
		t.Run("枠を通して "+name+" を呼ぶと、宣言どおりの応答なら、置き場を回って結果に 0 を置く", func(t *testing.T) {
			t.Parallel()

			h := newHarness(t, c.responses)
			if c.record {
				h.withRecord(t, testRecord())
			}

			var out bytes.Buffer

			h.env.Stdout = &out

			assert.Equal(t, 0, replica.Main(tool, registered, argv(name), h.env), out.String())
			assert.Equal(t, "0\n", string(h.fs.Files[filepath.Join(work, replica.ResultsDir, name)]))
			assert.NotContains(t, out.String(), "❌")
			assertPublic(t, out.String())

			if name == "delivery" {
				assert.Equal(t, []string{"s3api list-objects-v2", "s3api list-objects-v2", "s3api list-objects-v2", "s3api head-object"}, firstWords(h.aws.CallArgs))

				for _, args := range h.aws.CallArgs {
					assert.Contains(t, args, home, "home の配信先だけを読む")
				}

				return
			}

			assert.Equal(t, c.calls, h.aws.Calls)
		})
	}
}

func Test_readTarget(t *testing.T) {
	t.Parallel()

	t.Run("記録から partition・アカウント・home・名前・配信先を、宣言の置き場から region の集合を読む", func(t *testing.T) {
		t.Parallel()

		got, err := readTarget(testRecord(), testDecl(t))
		require.NoError(t, err)
		assert.Equal(t, testTarget(), got)
	})

	t.Run("run の region が us-east-1 なら、us-east-1 だけの集合を読む", func(t *testing.T) {
		t.Parallel()

		rec := testRecord()
		rec.Region = other
		rec.Outputs["kms_key_arn"] = "arn:aws:kms:" + other + ":" + account + ":key/" + keyID

		got, err := readTarget(rec, testDecl(t))
		require.NoError(t, err)
		assert.Equal(t, []string{other}, got.regions)
	})

	// 宣言の置き場が使うリージョン（run の region と us-east-1）と違えば、recorder を回る region が欠ける。
	for name, mutate := range map[string]func(*replica.Declaration){
		"us-east-1 の要素を持たない": func(d *replica.Declaration) {
			for _, kind := range []string{"config-recorder", "config-delivery-channel"} {
				kd := d.Kinds[kind]
				kd.Names = kd.Names[:1]
				d.Kinds[kind] = kd
			}
		},
		"Config の種類を持たない": func(d *replica.Declaration) {
			delete(d.Kinds, "config-recorder")
			delete(d.Kinds, "config-delivery-channel")
		},
	} {
		t.Run("宣言が"+name+"なら、読めない記録にする", func(t *testing.T) {
			t.Parallel()

			d := testDecl(t)
			mutate(&d)

			_, err := readTarget(testRecord(), d)
			require.ErrorIs(t, err, replica.ErrRecord)
		})
	}

	for name, mutate := range map[string]func(*replica.Record){
		"鍵の ARN が無い": func(r *replica.Record) { delete(r.Outputs, "kms_key_arn") },
		"鍵の ARN が home の外の鍵": func(r *replica.Record) {
			r.Outputs["kms_key_arn"] = "arn:aws:kms:" + other + ":" + account + ":key/" + keyID
		},
		"鍵の ARN のアカウントが12桁でない": func(r *replica.Record) { r.Outputs["kms_key_arn"] = "arn:aws:kms:" + home + ":1111:key/" + keyID },
		"鍵の ARN が kms でない": func(r *replica.Record) {
			r.Outputs["kms_key_arn"] = "arn:aws:s3:" + home + ":" + account + ":key/" + keyID
		},
		"鍵の ARN の partition が空": func(r *replica.Record) {
			r.Outputs["kms_key_arn"] = "arn::kms:" + home + ":" + account + ":key/" + keyID
		},
		"Bucket の名前が無い": func(r *replica.Record) { delete(r.Outputs, "bucket_name") },
	} {
		t.Run(name+"なら、読めない記録にする", func(t *testing.T) {
			t.Parallel()

			rec := testRecord()
			mutate(&rec)

			_, err := readTarget(rec, testDecl(t))
			require.ErrorIs(t, err, replica.ErrRecord)
		})
	}
}

func Test_recorderRegions(t *testing.T) {
	t.Parallel()

	t.Run("宣言の置き場を辞書順で返す", func(t *testing.T) {
		t.Parallel()

		got, err := recorderRegions(testDecl(t), home)
		require.NoError(t, err)
		assert.Equal(t, []string{home, other}, got)
	})

	t.Run("run の region が us-east-1 なら、置き場は us-east-1 の1つ", func(t *testing.T) {
		t.Parallel()

		got, err := recorderRegions(testDecl(t), other)
		require.NoError(t, err)
		assert.Equal(t, []string{other}, got)
	})

	t.Run("home が辞書順で us-east-1 より後でも、辞書順に並べる", func(t *testing.T) {
		t.Parallel()

		got, err := recorderRegions(testDecl(t), "us-west-2")
		require.NoError(t, err)
		assert.Equal(t, []string{other, "us-west-2"}, got)
	})

	t.Run("置き場が使うリージョンより少なければ、読めない記録にする", func(t *testing.T) {
		t.Parallel()

		d := testDecl(t)
		delete(d.Kinds, "config-recorder")
		delete(d.Kinds, "config-delivery-channel")

		_, err := recorderRegions(d, home)
		require.ErrorIs(t, err, replica.ErrRecord)
	})

	t.Run("置き場が使うリージョンより多ければ（置き場の決まった種類が3つ目を足す）、読めない記録にする", func(t *testing.T) {
		t.Parallel()

		d := testDecl(t)
		d.Kinds["chatbot-slack-channel"] = replica.KindDecl{Names: []replica.Name{{Name: "sandbox-chat", Output: "chat_name"}}, Delete: replica.DeleteNone}
		require.Len(t, d.Places(home), 3)

		_, err := recorderRegions(d, home)
		require.ErrorIs(t, err, replica.ErrRecord)
	})
}

func Test_usedRegions(t *testing.T) {
	t.Parallel()

	t.Run("home と us-east-1 を辞書順に、home が us-east-1 なら1つだけを返す", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, []string{home, other}, usedRegions(home))
		assert.Equal(t, []string{"eu-west-1", "us-east-1"}, usedRegions("eu-west-1"))
		assert.Equal(t, []string{"us-east-1", "us-west-2"}, usedRegions("us-west-2"))
		assert.Equal(t, []string{"us-east-1"}, usedRegions("us-east-1"))
	})
}

func Test_target_slrARN(t *testing.T) {
	t.Parallel()

	t.Run("partition とアカウントから、Config の service-linked role の ARN を組む", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, slrARN, testTarget().slrARN())

		cn := testTarget()
		cn.partition = "aws-cn"
		assert.Equal(t, "arn:aws-cn:iam::"+account+":role/aws-service-role/config.amazonaws.com/AWSServiceRoleForConfig", cn.slrARN())
	})
}
