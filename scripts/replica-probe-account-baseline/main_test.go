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

	t.Run("段の集合は、テストの宣言の probes と同じ", func(t *testing.T) {
		t.Parallel()

		decl, err := replica.ReadDeclaration(func(string) ([]byte, error) { return []byte(declJSON), nil }, "decl.json")
		require.NoError(t, err)

		assert.ElementsMatch(t, decl.Probes, slices.Collect(maps.Keys(registered)))
	})

	t.Run("どの段も -region を取り、aws だけを起動する段として登録する", func(t *testing.T) {
		t.Parallel()

		for name, s := range registered {
			assert.Equal(t, []string{"region"}, s.Flags, name)
			assert.Equal(t, replica.ToolAWS, s.Tool, name)
		}
	})

	for _, name := range []string{"recording", "delivery"} {
		t.Run("枠を通して "+name+" を呼ぶと、記録が無ければ何も起動せず、結果に 2 を置く", func(t *testing.T) {
			t.Parallel()

			h := newHarness(t, nil)

			var out bytes.Buffer

			h.env.Stdout = &out

			argv := []string{name, "-decl", "decl.json", "-run", thisRun, "-work", work, "-region", home}
			assert.Equal(t, 2, replica.Main(tool, registered, argv, h.env))
			assert.Contains(t, out.String(), replica.ErrPrecondition.Error())
			assert.Equal(t, "2\n", string(h.fs.Files[filepath.Join(work, replica.ResultsDir, name)]))
			assert.Empty(t, h.aws.Calls)
			assertPublic(t, out.String())
		})

		t.Run("枠を通して "+name+" を呼ぶと、記録が region の集合を持たなければ何も起動せず、結果に 2 を置く", func(t *testing.T) {
			t.Parallel()

			h := newHarness(t, map[string]replicatest.Result{}).withRecord(t, testRecord())

			var out bytes.Buffer

			h.env.Stdout = &out

			argv := []string{name, "-decl", "decl.json", "-run", thisRun, "-work", work, "-region", home}
			assert.Equal(t, 2, replica.Main(tool, registered, argv, h.env))
			assert.Contains(t, out.String(), replica.ErrRecord.Error())
			assert.Equal(t, "2\n", string(h.fs.Files[filepath.Join(work, replica.ResultsDir, name)]))
			assert.Empty(t, h.aws.Calls)
			assertPublic(t, out.String())
		})
	}
}

func Test_readTarget(t *testing.T) {
	t.Parallel()

	withRegions := func(v string) replica.Record {
		rec := testRecord()
		rec.Outputs["regions"] = v

		return rec
	}

	t.Run("記録から partition・アカウント・home・名前・配信先・region の集合を読む", func(t *testing.T) {
		t.Parallel()

		got, err := readTarget(withRegions(regions))
		require.NoError(t, err)
		assert.Equal(t, testTarget(), got)
	})

	t.Run("home が us-east-1 なら、us-east-1 だけの集合を読む", func(t *testing.T) {
		t.Parallel()

		rec := withRegions(other)
		rec.Region = other
		rec.Outputs["kms_key_arn"] = "arn:aws:kms:" + other + ":" + account + ":key/" + keyID

		got, err := readTarget(rec)
		require.NoError(t, err)
		assert.Equal(t, []string{other}, got.regions)
	})

	for name, v := range map[string]string{
		"region の集合が無い":            "",
		"home だけで us-east-1 を含まない": home,
		"使うリージョンの外を含む":             home + " " + other + " us-west-2",
		"辞書順でない":                   other + " " + home,
		"region が重なる":              home + " " + home,
		"home を含まない":               other,
		"region の形でない語を含む":         home + " nowhere",
		"空白だけ":                     "  ",
		"home の大文字の綴りを含む":          "AP-NORTHEAST-1 " + home,
	} {
		t.Run(name+"なら、読めない記録にする", func(t *testing.T) {
			t.Parallel()

			_, err := readTarget(withRegions(v))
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

			rec := withRegions(regions)
			mutate(&rec)

			_, err := readTarget(rec)
			require.ErrorIs(t, err, replica.ErrRecord)
		})
	}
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
