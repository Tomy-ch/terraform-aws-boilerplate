package replica_test

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
)

func TestRecord_Buckets(t *testing.T) {
	t.Parallel()

	t.Run("宣言の順（state・plan の出力・apply の出力）", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, []string{stateBucket, planBucket, applyBucket}, testRecord().Buckets())
	})

	t.Run("Bucket を持たない記録は空", func(t *testing.T) {
		t.Parallel()

		assert.Empty(t, replica.Record{}.Buckets())
	})
}

func TestRecord_KeyIDs(t *testing.T) {
	t.Parallel()

	t.Run("宣言の順（state の鍵・出力の鍵）の ID", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, []string{ownKey, outputKey}, testRecord().KeyIDs())
	})

	t.Run("鍵を持たない記録は空", func(t *testing.T) {
		t.Parallel()

		assert.Empty(t, replica.Record{}.KeyIDs())
	})
}

func TestRecord_Count(t *testing.T) {
	t.Parallel()

	assert.Equal(t, 11, testRecord().Count(), "Bucket 3・鍵 2・alias 2・role 4")
	assert.Zero(t, replica.Record{}.Count())
}

func TestRecord_keyARN(t *testing.T) {
	t.Parallel()

	t.Run("記録の region の、その ID の鍵の ARN を受ける", func(t *testing.T) {
		t.Parallel()

		assert.True(t, testRecord().KeyARN(outputKeyARN, outputKey))
	})

	for name, arn := range map[string]string{
		"別の鍵":       "arn:aws:kms:ap-northeast-1:111111111111:key/" + otherKey,
		"別の region": "arn:aws:kms:us-east-1:111111111111:key/" + outputKey,
		"アカウントの形":   "arn:aws:kms:ap-northeast-1:1111:key/" + outputKey,
		"kms でない":   "arn:aws:s3:ap-northeast-1:111111111111:key/" + outputKey,
		"ARN でない":   outputKey,
		"空":         "",
	} {
		t.Run(name+"の ARN を受けない", func(t *testing.T) {
			t.Parallel()

			assert.False(t, testRecord().KeyARN(arn, outputKey))
		})
	}
}

func TestRecord_invalid(t *testing.T) {
	t.Parallel()

	d := testDecl(t)

	t.Run("apply が書く形の記録を受ける", func(t *testing.T) {
		t.Parallel()

		assert.Empty(t, testRecord().Invalid(thisRun, d))
	})

	setBucket := func(r *replica.Record, i int, output, name string) {
		r.Resources["s3-bucket"][i], r.Outputs[output] = name, name
	}

	t.Run("アカウントが15桁の Bucket は、形の外なので受けない", func(t *testing.T) {
		t.Parallel()

		rec := testRecord()
		setBucket(&rec, 0, "state_bucket_name", thisRun+"-sandbox-tfstate-"+strings.Repeat("1", 15)+"-ap-northeast-1-an")
		assert.Equal(t, "s3-bucket の sandbox-tfstate", rec.Invalid(thisRun, d))
	})

	// S3 の Bucket の名前の上限。形に当たる名前でも、region が長ければ超える。
	inRegion := func(t *testing.T, r string) replica.Record {
		t.Helper()

		var rec replica.Record
		require.NoError(t, json.Unmarshal([]byte(strings.ReplaceAll(toJSON(t, testRecord()), region, r)), &rec))

		return rec
	}

	t.Run("ちょうど63文字の Bucket を受ける", func(t *testing.T) {
		t.Parallel()

		rec := inRegion(t, "us-isob-central-1")
		require.Len(t, rec.Resources["s3-bucket"][0], 63)
		assert.Empty(t, rec.Invalid(thisRun, d))
	})

	t.Run("64文字の Bucket を、その名前の理由で落とす", func(t *testing.T) {
		t.Parallel()

		rec := inRegion(t, "us-gov-northeast-1")
		require.Len(t, rec.Resources["s3-bucket"][0], 64)
		assert.Equal(t, "s3-bucket の sandbox-tfstate", rec.Invalid(thisRun, d))
	})

	otherARN := "arn:aws:kms:ap-northeast-1:111111111111:key/" + otherKey

	for name, c := range map[string]struct {
		edit func(r *replica.Record)
		want string
	}{
		"別の run の project":                {func(r *replica.Record) { r.Project = pastRun }, "project"},
		"region の形でない":                    {func(r *replica.Record) { r.Region = "tokyo" }, "region"},
		"Bucket の region が記録の region と違う": {func(r *replica.Record) { r.Region = "us-east-1" }, "s3-bucket の sandbox-tfstate"},
		"別の run の state Bucket": {func(r *replica.Record) {
			setBucket(r, 0, "state_bucket_name", pastRun+"-sandbox-tfstate-111111111111-ap-northeast-1-an")
		}, "s3-bucket の sandbox-tfstate"},
		"state の output が plan の Bucket を指す": {func(r *replica.Record) { setBucket(r, 0, "state_bucket_name", planBucket) }, "s3-bucket の sandbox-tfstate"},
		"plan の output が apply の Bucket を指す": {func(r *replica.Record) { setBucket(r, 1, "plan_output_bucket_name", applyBucket) }, "s3-bucket の sandbox-tfplan"},
		"apply の Bucket の region の違い": {func(r *replica.Record) {
			setBucket(r, 2, "apply_output_bucket_name", thisRun+"-sandbox-tfapply-111111111111-us-east-1-an")
		}, "s3-bucket の sandbox-tfapply"},
		"Bucket のアカウントが11桁": {func(r *replica.Record) {
			setBucket(r, 0, "state_bucket_name", thisRun+"-sandbox-tfstate-11111111111-ap-northeast-1-an")
		}, "s3-bucket の sandbox-tfstate"},
		"Bucket が2つ":             {func(r *replica.Record) { r.Resources["s3-bucket"] = r.Resources["s3-bucket"][:2] }, "s3-bucket"},
		"output の値が資源と違う":        {func(r *replica.Record) { r.Outputs["state_bucket_name"] = planBucket }, "state_bucket_name"},
		"鍵 ID の形でない":             {func(r *replica.Record) { r.Outputs["state_key_id"] = "alias/x" }, "state_key_id"},
		"鍵の ARN が別の鍵":            {func(r *replica.Record) { r.Resources["kms-key"][0], r.Outputs["state_key_arn"] = otherARN, otherARN }, "state_key_arn"},
		"鍵の ARN の output が資源と違う": {func(r *replica.Record) { r.Outputs["state_key_arn"] = otherARN }, "state_key_arn"},
		"鍵の ARN が別の region": {func(r *replica.Record) {
			arn := "arn:aws:kms:us-east-1:111111111111:key/" + ownKey
			r.Resources["kms-key"][0], r.Outputs["state_key_arn"] = arn, arn
		}, "state_key_arn"},
		"鍵の ARN のアカウントの形": {func(r *replica.Record) {
			arn := "arn:aws:kms:ap-northeast-1:1111:key/" + ownKey
			r.Resources["kms-key"][0], r.Outputs["state_key_arn"] = arn, arn
		}, "state_key_arn"},
		"鍵の ARN でない": {func(r *replica.Record) { r.Resources["kms-key"][0], r.Outputs["state_key_arn"] = ownKey, ownKey }, "state_key_arn"},
		"別の run の alias": {func(r *replica.Record) {
			r.Resources["kms-alias"][0], r.Outputs["state_key_alias_name"] = "alias/"+pastRun+"-sandbox-tfstate", "alias/"+pastRun+"-sandbox-tfstate"
		}, "kms-alias の sandbox-tfstate"},
		"出力の鍵 ID が無い": {func(r *replica.Record) { delete(r.Outputs, "output_key_id") }, "output_key_id"},
		"出力の鍵が state の鍵と同じ": {func(r *replica.Record) {
			r.Resources["kms-key"][1], r.Outputs["output_key_arn"], r.Outputs["output_key_id"] = ownKeyARN, ownKeyARN, ownKey
		}, "output_key_id"},
		"出力の鍵の ARN が別の鍵": {func(r *replica.Record) { r.Resources["kms-key"][1], r.Outputs["output_key_arn"] = ownKeyARN, ownKeyARN }, "output_key_arn"},
		"出力の鍵の alias が state の alias": {func(r *replica.Record) {
			r.Resources["kms-alias"][1], r.Outputs["output_key_alias_name"] = "alias/"+thisRun+"-sandbox-tfstate", "alias/"+thisRun+"-sandbox-tfstate"
		}, "kms-alias の sandbox-tfoutput"},
		"role が3つ": {func(r *replica.Record) { r.Resources["iam-role"] = r.Resources["iam-role"][:3] }, "iam-role"},
		"role が宣言の順でない": {func(r *replica.Record) {
			roles := r.Resources["iam-role"]
			roles[0], roles[1] = roles[1], roles[0]
		}, "iam-role の sandbox-ci-plan"},
		"role の重複":        {func(r *replica.Record) { r.Resources["iam-role"][1] = r.Resources["iam-role"][0] }, "iam-role の sandbox-ci-apply-identity"},
		"別の run の role":   {func(r *replica.Record) { r.Resources["iam-role"][0] = "a" + thisRun + "-sandbox-ci-plan" }, "iam-role の sandbox-ci-plan"},
		"宣言の4つの外の role":   {func(r *replica.Record) { r.Resources["iam-role"][3] = thisRun + "-sandbox-ci-audit" }, "iam-role の sandbox-ci-unlock"},
		"種類が欠ける":          {func(r *replica.Record) { delete(r.Resources, "iam-role") }, "resources"},
		"宣言に無い種類":         {func(r *replica.Record) { r.Resources["ecr-repository"] = []string{"x"} }, "resources"},
		"output の欄が無い":    {func(r *replica.Record) { r.Outputs = nil }, "resources"},
		"宣言が名指さない output": {func(r *replica.Record) { r.Outputs["extra"] = "x" }, "outputs"},
	} {
		t.Run(name+"を、その欄の理由で落とす", func(t *testing.T) {
			t.Parallel()

			rec := testRecord()
			c.edit(&rec)
			assert.Equal(t, c.want, rec.Invalid(thisRun, d))
		})
	}
}

func TestReadRecord(t *testing.T) {
	t.Parallel()

	read := func(t *testing.T, raw string, err error) (replica.Record, bool, error) {
		t.Helper()

		return replica.ReadRecord(func(path string) ([]byte, error) {
			assert.Equal(t, filepath.Join(work, "record.json"), path)

			return []byte(raw), err
		}, work, thisRun, testDecl(t))
	}

	t.Run("作業ディレクトリの記録を読む", func(t *testing.T) {
		t.Parallel()

		rec, found, err := read(t, toJSON(t, testRecord()), nil)
		require.NoError(t, err)
		assert.True(t, found)
		assert.Equal(t, testRecord(), rec)
	})

	t.Run("記録が無ければ false で、error にしない", func(t *testing.T) {
		t.Parallel()

		_, found, err := read(t, "", os.ErrNotExist)
		require.NoError(t, err)
		assert.False(t, found)
	})

	for name, c := range map[string]struct {
		raw string
		err error
	}{
		"読めない":        {"", os.ErrPermission},
		"JSON でない":    {"x", nil},
		"空":           {"", nil},
		"知らない欄":       {strings.Replace(toJSON(t, testRecord()), `{`, `{"extra":1,`, 1), nil},
		"同じ key の重なり": {strings.Replace(toJSON(t, testRecord()), `"region":"`+region+`"`, `"region":"`+region+`","region":"`+region+`"`, 1), nil},
		"2つ目の値":       {toJSON(t, testRecord()) + "{}", nil},
		"別の run":      {strings.ReplaceAll(toJSON(t, testRecord()), thisRun, pastRun), nil},
		"古い形（資源ごとの欄）": {`{"project":"` + thisRun + `","region":"` + region + `","state_bucket":"` + stateBucket + `","empty_role_names":[]}`, nil},
	} {
		t.Run(name+"の記録は replica.ErrRecord", func(t *testing.T) {
			t.Parallel()

			_, found, err := read(t, c.raw, c.err)
			require.ErrorIs(t, err, replica.ErrRecord)
			assert.False(t, found)
			assert.False(t, errors.Is(err, os.ErrNotExist))
		})
	}

	t.Run("出力の鍵を持たない記録は、鍵を1本と読まず replica.ErrRecord", func(t *testing.T) {
		t.Parallel()

		old := testRecord()
		old.Resources["kms-key"] = old.Resources["kms-key"][:1]
		delete(old.Outputs, "output_key_arn")
		delete(old.Outputs, "output_key_id")

		_, found, err := read(t, toJSON(t, old), nil)
		require.ErrorIs(t, err, replica.ErrRecord)
		assert.Contains(t, err.Error(), "kms-key")
		assert.False(t, found)
	})
}

func TestRecordFromOutputs(t *testing.T) {
	t.Parallel()

	d := testDecl(t)

	outputs := func(t *testing.T) map[string]any {
		t.Helper()

		var m map[string]any
		require.NoError(t, json.Unmarshal([]byte(outputsJSON(t)), &m))

		return m
	}

	t.Run("output から記録を組み、資源を宣言の順に並べる", func(t *testing.T) {
		t.Parallel()

		rec, err := replica.RecordFromOutputs([]byte(outputsJSON(t)), thisRun, d)
		require.NoError(t, err)
		assert.Equal(t, testRecord(), rec)
	})

	t.Run("Bucket だけを宣言する usecase は、その output だけから記録を組む", func(t *testing.T) {
		t.Parallel()

		other, err := replica.ReadDeclaration(func(string) ([]byte, error) { return []byte(otherDeclJSON), nil }, "other.json")
		require.NoError(t, err)

		const run, bucket = "itzz1a2b3c4d1", "itzz1a2b3c4d1-sandbox-other-111111111111-ap-northeast-1-an"

		raw := `{"region":{"value":"ap-northeast-1"},"bucket_name":{"value":"` + bucket + `"},"extra":{"value":"x"}}`

		rec, err := replica.RecordFromOutputs([]byte(raw), run, other)
		require.NoError(t, err)
		assert.Equal(t, replica.Record{
			Project: run, Region: region, Resources: map[string][]string{"s3-bucket": {bucket}}, Outputs: map[string]string{"bucket_name": bucket},
		}, rec)

		got, found, err := replica.ReadRecord(func(string) ([]byte, error) { return []byte(toJSON(t, rec)), nil }, work, run, other)
		require.NoError(t, err)
		assert.True(t, found)
		assert.Equal(t, rec, got)
	})

	t.Run("宣言が名指さない output は記録に入れない", func(t *testing.T) {
		t.Parallel()

		m := outputs(t)
		m["extra"] = map[string]any{"value": "x"}

		rec, err := replica.RecordFromOutputs([]byte(toJSON(t, m)), thisRun, d)
		require.NoError(t, err)
		assert.Equal(t, testRecord(), rec)
	})

	t.Run("別の run の output は replica.ErrOutputs", func(t *testing.T) {
		t.Parallel()

		_, err := replica.RecordFromOutputs([]byte(outputsJSON(t)), pastRun, d)
		require.ErrorIs(t, err, replica.ErrOutputs)
	})

	names := []string{
		"region", "state_bucket_name", "plan_output_bucket_name", "apply_output_bucket_name", "state_key_arn", "state_key_id",
		"state_key_alias_name", "output_key_arn", "output_key_id", "output_key_alias_name",
	}

	for _, name := range append([]string{"empty_role_names"}, names...) {
		t.Run(name+" の欠けは replica.ErrOutputs", func(t *testing.T) {
			t.Parallel()

			m := outputs(t)
			delete(m, name)

			_, err := replica.RecordFromOutputs([]byte(toJSON(t, m)), thisRun, d)
			require.ErrorIs(t, err, replica.ErrOutputs)
			assert.Contains(t, err.Error(), name)
		})
	}

	for name, raw := range map[string]string{"空の応答": "", "JSON でない応答": "x", "空の output": "{}"} {
		t.Run(name+"は replica.ErrOutputs", func(t *testing.T) {
			t.Parallel()

			_, err := replica.RecordFromOutputs([]byte(raw), thisRun, d)
			require.ErrorIs(t, err, replica.ErrOutputs)
		})
	}

	for _, name := range names {
		for kind, value := range map[string]any{"文字列でない": 1, "空の": ""} {
			t.Run(kind+" "+name+" は replica.ErrOutputs", func(t *testing.T) {
				t.Parallel()

				m := outputs(t)
				m[name] = map[string]any{"value": value}

				_, err := replica.RecordFromOutputs([]byte(toJSON(t, m)), thisRun, d)
				require.ErrorIs(t, err, replica.ErrOutputs)
				assert.Contains(t, err.Error(), name)
			})
		}
	}

	role := func(suffix string) string { return thisRun + "-sandbox-ci-" + suffix }

	for name, value := range map[string]any{
		"文字列の role": role("plan"),
		// fixture の output は属性の名前を key にした map。名前が揃っていても、list は型の違いとして受けない。
		"名前の揃った list": []string{role("plan"), role("apply-identity"), role("unlock-identity"), role("unlock")},
		"role が3つ":    map[string]string{"a": role("plan"), "b": role("unlock"), "c": role("unlock-identity")},
		"role が5つ":    map[string]string{"a": role("plan"), "b": role("apply-identity"), "c": role("unlock-identity"), "d": role("unlock"), "e": role("apply")},
		"宣言の外の role":  map[string]string{"a": role("plan"), "b": role("apply-identity"), "c": role("unlock-identity"), "d": role("audit")},
		"同じ role が2つ": map[string]string{"a": role("plan"), "b": role("plan"), "c": role("unlock-identity"), "d": role("unlock")},
		"空の名前の role":  map[string]string{"a": role("plan"), "b": "", "c": role("unlock-identity"), "d": role("unlock")},
		"値が文字列でない":    map[string]any{"a": 1},
		"null":        nil,
	} {
		t.Run(name+"は replica.ErrOutputs", func(t *testing.T) {
			t.Parallel()

			m := outputs(t)
			m["empty_role_names"] = map[string]any{"value": value}

			_, err := replica.RecordFromOutputs([]byte(toJSON(t, m)), thisRun, d)
			require.ErrorIs(t, err, replica.ErrOutputs)
			assert.Contains(t, err.Error(), "empty_role_names")
		})
	}

	t.Run("state の output が plan の Bucket を指せば replica.ErrOutputs", func(t *testing.T) {
		t.Parallel()

		m := outputs(t)
		m["state_bucket_name"] = map[string]any{"value": planBucket}

		_, err := replica.RecordFromOutputs([]byte(toJSON(t, m)), thisRun, d)
		require.ErrorIs(t, err, replica.ErrOutputs)
		assert.Contains(t, err.Error(), "s3-bucket の sandbox-tfstate")
	})
}

func Test_stringValues(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		raw  string
		want []string
	}{
		"値が文字列の map": {`{"x":"b","y":"a"}`, []string{"a", "b"}},
		"空の map":     {`{}`, []string{}},
	} {
		t.Run(name+"は、値を並べて返す", func(t *testing.T) {
			t.Parallel()

			got, ok := replica.StringValues(json.RawMessage(c.raw))
			require.True(t, ok)
			assert.Equal(t, c.want, got)
		})
	}

	for name, raw := range map[string]string{
		"文字列": `"a"`, "数": `1`, "null": `null`, "欠け": ``, "文字列の list": `["a"]`, "値が数の map": `{"x":1}`,
		"空の文字列を含む map": `{"x":""}`,
	} {
		t.Run(name+"は false", func(t *testing.T) {
			t.Parallel()

			_, ok := replica.StringValues(json.RawMessage(raw))
			assert.False(t, ok)
		})
	}
}
