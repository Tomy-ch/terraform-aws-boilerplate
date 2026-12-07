package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_projectName(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct{ id, attempt, want string }{
		"run の ID を36進にし、試行の1桁を続ける": {"12345678901", "1", "itsb5o6aqt11"},
		"試行の9": {"12345678901", "9", "itsb5o6aqt19"},
		"36進で11文字の上限（全体で16文字）": {"131621703842267135", "1", "itsbzzzzzzzzzzz1"},
		"36進で1文字（全体で6文字）":      {"1", "2", "itsb12"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got, err := projectName(testDecl(t), c.id, c.attempt)
			require.NoError(t, err)
			assert.Equal(t, c.want, got)
		})
	}

	for name, c := range map[string]struct{ id, attempt string }{
		"36進で12文字（全体で17文字）": {"131621703842267136", "1"},
		"試行の10":                  {"12345678901", "10"},
		"試行の0":                   {"12345678901", "0"},
		"試行が空":                   {"12345678901", ""},
		"試行が数でない":                {"12345678901", "a"},
		"run の ID の0":            {"0", "1"},
		"run の ID が負":            {"-1", "1"},
		"run の ID が数でない":         {"abc", "1"},
		"run の ID が空":            {"", "1"},
		"run の ID が uint64 を超える": {"18446744073709551616", "1"},
	} {
		t.Run(name+"は errUsage", func(t *testing.T) {
			t.Parallel()

			_, err := projectName(testDecl(t), c.id, c.attempt)
			require.ErrorIs(t, err, errUsage)
		})
	}
}

func Test_record_buckets(t *testing.T) {
	t.Parallel()

	t.Run("宣言の順（state・plan の出力・apply の出力）", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, []string{stateBucket, planBucket, applyBucket}, testRecord().buckets())
	})

	t.Run("Bucket を持たない記録は空", func(t *testing.T) {
		t.Parallel()

		assert.Empty(t, record{}.buckets())
	})
}

func Test_record_keyIDs(t *testing.T) {
	t.Parallel()

	t.Run("宣言の順（state の鍵・出力の鍵）の ID", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, []string{ownKey, outputKey}, testRecord().keyIDs())
	})

	t.Run("鍵を持たない記録は空", func(t *testing.T) {
		t.Parallel()

		assert.Empty(t, record{}.keyIDs())
	})
}

func Test_record_count(t *testing.T) {
	t.Parallel()

	assert.Equal(t, 11, testRecord().count(), "Bucket 3・鍵 2・alias 2・role 4")
	assert.Zero(t, record{}.count())
}

func Test_record_keyARN(t *testing.T) {
	t.Parallel()

	t.Run("記録の region の、その ID の鍵の ARN を受ける", func(t *testing.T) {
		t.Parallel()

		assert.True(t, testRecord().keyARN(outputKeyARN, outputKey))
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

			assert.False(t, testRecord().keyARN(arn, outputKey))
		})
	}
}

func Test_record_invalid(t *testing.T) {
	t.Parallel()

	d := testDecl(t)

	t.Run("apply が書く形の記録を受ける", func(t *testing.T) {
		t.Parallel()

		assert.Empty(t, testRecord().invalid(thisRun, d))
	})

	setBucket := func(r *record, i int, output, name string) {
		r.Resources["s3-bucket"][i], r.Outputs[output] = name, name
	}

	t.Run("アカウントが15桁の Bucket は、形の外なので受けない", func(t *testing.T) {
		t.Parallel()

		rec := testRecord()
		setBucket(&rec, 0, "state_bucket_name", thisRun+"-sandbox-tfstate-"+strings.Repeat("1", 15)+"-ap-northeast-1-an")
		assert.Equal(t, "s3-bucket の sandbox-tfstate", rec.invalid(thisRun, d))
	})

	// S3 の Bucket の名前の上限。形に当たる名前でも、region が長ければ超える。
	inRegion := func(t *testing.T, r string) record {
		t.Helper()

		var rec record
		require.NoError(t, json.Unmarshal([]byte(strings.ReplaceAll(toJSON(t, testRecord()), region, r)), &rec))

		return rec
	}

	t.Run("ちょうど63文字の Bucket を受ける", func(t *testing.T) {
		t.Parallel()

		rec := inRegion(t, "us-isob-central-1")
		require.Len(t, rec.Resources["s3-bucket"][0], 63)
		assert.Empty(t, rec.invalid(thisRun, d))
	})

	t.Run("64文字の Bucket を、その名前の理由で落とす", func(t *testing.T) {
		t.Parallel()

		rec := inRegion(t, "us-gov-northeast-1")
		require.Len(t, rec.Resources["s3-bucket"][0], 64)
		assert.Equal(t, "s3-bucket の sandbox-tfstate", rec.invalid(thisRun, d))
	})

	otherARN := "arn:aws:kms:ap-northeast-1:111111111111:key/" + otherKey

	for name, c := range map[string]struct {
		edit func(r *record)
		want string
	}{
		"別の run の project":                {func(r *record) { r.Project = pastRun }, "project"},
		"region の形でない":                    {func(r *record) { r.Region = "tokyo" }, "region"},
		"Bucket の region が記録の region と違う": {func(r *record) { r.Region = "us-east-1" }, "s3-bucket の sandbox-tfstate"},
		"別の run の state Bucket": {func(r *record) {
			setBucket(r, 0, "state_bucket_name", pastRun+"-sandbox-tfstate-111111111111-ap-northeast-1-an")
		}, "s3-bucket の sandbox-tfstate"},
		"state の output が plan の Bucket を指す": {func(r *record) { setBucket(r, 0, "state_bucket_name", planBucket) }, "s3-bucket の sandbox-tfstate"},
		"plan の output が apply の Bucket を指す": {func(r *record) { setBucket(r, 1, "plan_output_bucket_name", applyBucket) }, "s3-bucket の sandbox-tfplan"},
		"apply の Bucket の region の違い": {func(r *record) {
			setBucket(r, 2, "apply_output_bucket_name", thisRun+"-sandbox-tfapply-111111111111-us-east-1-an")
		}, "s3-bucket の sandbox-tfapply"},
		"Bucket のアカウントが11桁": {func(r *record) {
			setBucket(r, 0, "state_bucket_name", thisRun+"-sandbox-tfstate-11111111111-ap-northeast-1-an")
		}, "s3-bucket の sandbox-tfstate"},
		"Bucket が2つ":             {func(r *record) { r.Resources["s3-bucket"] = r.Resources["s3-bucket"][:2] }, "s3-bucket"},
		"output の値が資源と違う":        {func(r *record) { r.Outputs["state_bucket_name"] = planBucket }, "state_bucket_name"},
		"鍵 ID の形でない":             {func(r *record) { r.Outputs["state_key_id"] = "alias/x" }, "state_key_id"},
		"鍵の ARN が別の鍵":            {func(r *record) { r.Resources["kms-key"][0], r.Outputs["state_key_arn"] = otherARN, otherARN }, "state_key_arn"},
		"鍵の ARN の output が資源と違う": {func(r *record) { r.Outputs["state_key_arn"] = otherARN }, "state_key_arn"},
		"鍵の ARN が別の region": {func(r *record) {
			arn := "arn:aws:kms:us-east-1:111111111111:key/" + ownKey
			r.Resources["kms-key"][0], r.Outputs["state_key_arn"] = arn, arn
		}, "state_key_arn"},
		"鍵の ARN のアカウントの形": {func(r *record) {
			arn := "arn:aws:kms:ap-northeast-1:1111:key/" + ownKey
			r.Resources["kms-key"][0], r.Outputs["state_key_arn"] = arn, arn
		}, "state_key_arn"},
		"鍵の ARN でない": {func(r *record) { r.Resources["kms-key"][0], r.Outputs["state_key_arn"] = ownKey, ownKey }, "state_key_arn"},
		"別の run の alias": {func(r *record) {
			r.Resources["kms-alias"][0], r.Outputs["state_key_alias_name"] = "alias/"+pastRun+"-sandbox-tfstate", "alias/"+pastRun+"-sandbox-tfstate"
		}, "kms-alias の sandbox-tfstate"},
		"出力の鍵 ID が無い": {func(r *record) { delete(r.Outputs, "output_key_id") }, "output_key_id"},
		"出力の鍵が state の鍵と同じ": {func(r *record) {
			r.Resources["kms-key"][1], r.Outputs["output_key_arn"], r.Outputs["output_key_id"] = ownKeyARN, ownKeyARN, ownKey
		}, "output_key_id"},
		"出力の鍵の ARN が別の鍵": {func(r *record) { r.Resources["kms-key"][1], r.Outputs["output_key_arn"] = ownKeyARN, ownKeyARN }, "output_key_arn"},
		"出力の鍵の alias が state の alias": {func(r *record) {
			r.Resources["kms-alias"][1], r.Outputs["output_key_alias_name"] = "alias/"+thisRun+"-sandbox-tfstate", "alias/"+thisRun+"-sandbox-tfstate"
		}, "kms-alias の sandbox-tfoutput"},
		"role が3つ": {func(r *record) { r.Resources["iam-role"] = r.Resources["iam-role"][:3] }, "iam-role"},
		"role が宣言の順でない": {func(r *record) {
			roles := r.Resources["iam-role"]
			roles[0], roles[1] = roles[1], roles[0]
		}, "iam-role の sandbox-ci-plan"},
		"role の重複":        {func(r *record) { r.Resources["iam-role"][1] = r.Resources["iam-role"][0] }, "iam-role の sandbox-ci-apply-identity"},
		"別の run の role":   {func(r *record) { r.Resources["iam-role"][0] = "a" + thisRun + "-sandbox-ci-plan" }, "iam-role の sandbox-ci-plan"},
		"宣言の4つの外の role":   {func(r *record) { r.Resources["iam-role"][3] = thisRun + "-sandbox-ci-audit" }, "iam-role の sandbox-ci-unlock"},
		"種類が欠ける":          {func(r *record) { delete(r.Resources, "iam-role") }, "resources"},
		"宣言に無い種類":         {func(r *record) { r.Resources["ecr-repository"] = []string{"x"} }, "resources"},
		"output の欄が無い":    {func(r *record) { r.Outputs = nil }, "resources"},
		"宣言が名指さない output": {func(r *record) { r.Outputs["extra"] = "x" }, "outputs"},
	} {
		t.Run(name+"を、その欄の理由で落とす", func(t *testing.T) {
			t.Parallel()

			rec := testRecord()
			c.edit(&rec)
			assert.Equal(t, c.want, rec.invalid(thisRun, d))
		})
	}
}

func Test_readRecord(t *testing.T) {
	t.Parallel()

	read := func(t *testing.T, raw string, err error) (record, bool, error) {
		t.Helper()

		return readRecord(func(path string) ([]byte, error) {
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
		"読めない":     {"", os.ErrPermission},
		"JSON でない": {"x", nil},
		"空":        {"", nil},
		"知らない欄":    {strings.Replace(toJSON(t, testRecord()), `{`, `{"extra":1,`, 1), nil},
		"2つ目の値":    {toJSON(t, testRecord()) + "{}", nil},
		"別の run":   {strings.ReplaceAll(toJSON(t, testRecord()), thisRun, pastRun), nil},
		// 同じ job の apply が書いた記録だけを読むので、古い形は読み替えない。
		"古い形（資源ごとの欄）": {`{"project":"` + thisRun + `","region":"` + region + `","state_bucket":"` + stateBucket + `","empty_role_names":[]}`, nil},
	} {
		t.Run(name+"の記録は errRecord", func(t *testing.T) {
			t.Parallel()

			_, found, err := read(t, c.raw, c.err)
			require.ErrorIs(t, err, errRecord)
			assert.False(t, found)
			assert.False(t, errors.Is(err, os.ErrNotExist))
		})
	}

	t.Run("出力の鍵を持たない記録は、鍵を1本と読まず errRecord", func(t *testing.T) {
		t.Parallel()

		old := testRecord()
		old.Resources["kms-key"] = old.Resources["kms-key"][:1]
		delete(old.Outputs, "output_key_arn")
		delete(old.Outputs, "output_key_id")

		_, found, err := read(t, toJSON(t, old), nil)
		require.ErrorIs(t, err, errRecord)
		assert.Contains(t, err.Error(), "kms-key")
		assert.False(t, found)
	})
}

func Test_recordFromOutputs(t *testing.T) {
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

		rec, err := recordFromOutputs([]byte(outputsJSON(t)), thisRun, d)
		require.NoError(t, err)
		assert.Equal(t, testRecord(), rec)
	})

	t.Run("Bucket だけを宣言する usecase は、その output だけから記録を組む", func(t *testing.T) {
		t.Parallel()

		other, err := readDeclaration(func(string) ([]byte, error) { return []byte(otherDeclJSON), nil }, "other.json")
		require.NoError(t, err)

		const run, bucket = "itzz1a2b3c4d1", "itzz1a2b3c4d1-sandbox-other-111111111111-ap-northeast-1-an"

		raw := `{"region":{"value":"ap-northeast-1"},"bucket_name":{"value":"` + bucket + `"},"extra":{"value":"x"}}`

		rec, err := recordFromOutputs([]byte(raw), run, other)
		require.NoError(t, err)
		assert.Equal(t, record{
			Project: run, Region: region, Resources: map[string][]string{"s3-bucket": {bucket}}, Outputs: map[string]string{"bucket_name": bucket},
		}, rec)

		got, found, err := readRecord(func(string) ([]byte, error) { return []byte(toJSON(t, rec)), nil }, work, run, other)
		require.NoError(t, err)
		assert.True(t, found)
		assert.Equal(t, rec, got)
	})

	t.Run("宣言が名指さない output は記録に入れない", func(t *testing.T) {
		t.Parallel()

		m := outputs(t)
		m["extra"] = map[string]any{"value": "x"}

		rec, err := recordFromOutputs([]byte(toJSON(t, m)), thisRun, d)
		require.NoError(t, err)
		assert.Equal(t, testRecord(), rec)
	})

	t.Run("別の run の output は errOutputs", func(t *testing.T) {
		t.Parallel()

		_, err := recordFromOutputs([]byte(outputsJSON(t)), pastRun, d)
		require.ErrorIs(t, err, errOutputs)
	})

	names := []string{
		"region", "state_bucket_name", "plan_output_bucket_name", "apply_output_bucket_name", "state_key_arn", "state_key_id",
		"state_key_alias_name", "output_key_arn", "output_key_id", "output_key_alias_name",
	}

	for _, name := range append([]string{"empty_role_names"}, names...) {
		t.Run(name+" の欠けは errOutputs", func(t *testing.T) {
			t.Parallel()

			m := outputs(t)
			delete(m, name)

			_, err := recordFromOutputs([]byte(toJSON(t, m)), thisRun, d)
			require.ErrorIs(t, err, errOutputs)
			assert.Contains(t, err.Error(), name)
		})
	}

	for name, raw := range map[string]string{"空の応答": "", "JSON でない応答": "x", "空の output": "{}"} {
		t.Run(name+"は errOutputs", func(t *testing.T) {
			t.Parallel()

			_, err := recordFromOutputs([]byte(raw), thisRun, d)
			require.ErrorIs(t, err, errOutputs)
		})
	}

	for _, name := range names {
		for kind, value := range map[string]any{"文字列でない": 1, "空の": ""} {
			t.Run(kind+" "+name+" は errOutputs", func(t *testing.T) {
				t.Parallel()

				m := outputs(t)
				m[name] = map[string]any{"value": value}

				_, err := recordFromOutputs([]byte(toJSON(t, m)), thisRun, d)
				require.ErrorIs(t, err, errOutputs)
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
		t.Run(name+"は errOutputs", func(t *testing.T) {
			t.Parallel()

			m := outputs(t)
			m["empty_role_names"] = map[string]any{"value": value}

			_, err := recordFromOutputs([]byte(toJSON(t, m)), thisRun, d)
			require.ErrorIs(t, err, errOutputs)
			assert.Contains(t, err.Error(), "empty_role_names")
		})
	}

	t.Run("state の output が plan の Bucket を指せば errOutputs", func(t *testing.T) {
		t.Parallel()

		m := outputs(t)
		m["state_bucket_name"] = map[string]any{"value": planBucket}

		_, err := recordFromOutputs([]byte(toJSON(t, m)), thisRun, d)
		require.ErrorIs(t, err, errOutputs)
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

			got, ok := stringValues(json.RawMessage(c.raw))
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

			_, ok := stringValues(json.RawMessage(raw))
			assert.False(t, ok)
		})
	}
}
