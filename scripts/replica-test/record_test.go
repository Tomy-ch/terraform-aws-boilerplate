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

	t.Run("state・plan の出力・apply の出力の順", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, []string{stateBucket, planBucket, applyBucket}, testRecord().buckets())
	})
}

func Test_record_keyIDs(t *testing.T) {
	t.Parallel()

	t.Run("state の鍵・出力の鍵の順", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, []string{ownKey, outputKey}, testRecord().keyIDs())
	})
}

func Test_record_aliases(t *testing.T) {
	t.Parallel()

	t.Run("state の鍵・出力の鍵の alias の順", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, []string{"alias/" + thisRun + "-sandbox-tfstate", "alias/" + thisRun + "-sandbox-tfoutput"}, testRecord().aliases())
	})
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

	t.Run("apply が書く形の記録を受ける", func(t *testing.T) {
		t.Parallel()

		assert.Empty(t, testRecord().invalid(thisRun))
	})

	t.Run("ちょうど63文字の Bucket を受ける", func(t *testing.T) {
		t.Parallel()

		rec := testRecord()
		rec.StateBucket = thisRun + "-sandbox-tfstate-" + strings.Repeat("1", 15) + "-ap-northeast-1-an"
		require.Len(t, rec.StateBucket, 63)
		assert.Empty(t, rec.invalid(thisRun))
	})

	for name, c := range map[string]struct {
		edit func(r *record)
		want string
	}{
		"別の run の project": {func(r *record) { r.Project = pastRun }, "project"},
		"region の形でない": {func(r *record) {
			r.Region = "tokyo"
			r.StateBucket = thisRun + "-sandbox-tfstate-111111111111-tokyo-an"
			r.PlanOutputBucket = thisRun + "-sandbox-tfplan-111111111111-tokyo-an"
			r.ApplyOutputBucket = thisRun + "-sandbox-tfapply-111111111111-tokyo-an"
		}, "region"},
		"Bucket の region が記録の region と違う": {func(r *record) { r.Region = "us-east-1" }, "tfstate の Bucket"},
		"別の run の state Bucket":           {func(r *record) { r.StateBucket = pastRun + "-sandbox-tfstate-111111111111-ap-northeast-1-an" }, "tfstate の Bucket"},
		"plan の Bucket の種類の違い":            {func(r *record) { r.PlanOutputBucket = applyBucket }, "tfplan の Bucket"},
		"apply の Bucket の region の違い": {
			func(r *record) { r.ApplyOutputBucket = thisRun + "-sandbox-tfapply-111111111111-us-east-1-an" }, "tfapply の Bucket",
		},
		"64文字の Bucket": {func(r *record) {
			r.StateBucket = thisRun + "-sandbox-tfstate-" + strings.Repeat("1", 16) + "-ap-northeast-1-an"
		}, "tfstate の Bucket"},
		"鍵 ID の形でない":        {func(r *record) { r.StateKeyID = "alias/x" }, "state_key_id"},
		"鍵の ARN が別の鍵":       {func(r *record) { r.StateKeyARN = "arn:aws:kms:ap-northeast-1:111111111111:key/" + otherKey }, "state_key_arn"},
		"鍵の ARN が別の region": {func(r *record) { r.StateKeyARN = "arn:aws:kms:us-east-1:111111111111:key/" + ownKey }, "state_key_arn"},
		"鍵の ARN のアカウントの形":   {func(r *record) { r.StateKeyARN = "arn:aws:kms:ap-northeast-1:1111:key/" + ownKey }, "state_key_arn"},
		"鍵の ARN でない":        {func(r *record) { r.StateKeyARN = ownKey }, "state_key_arn"},
		"別の alias":          {func(r *record) { r.StateKeyAlias = "alias/" + pastRun + "-sandbox-tfstate" }, "state_key_alias"},
		"出力の鍵 ID が無い":       {func(r *record) { r.OutputKeyID = "" }, "output_key_id"},
		"出力の鍵が state の鍵と同じ": {func(r *record) { r.OutputKeyID, r.OutputKeyARN = ownKey, ownKeyARN }, "output_key_id"},
		"出力の鍵の ARN が別の鍵":    {func(r *record) { r.OutputKeyARN = ownKeyARN }, "output_key_arn"},
		"出力の鍵の alias が state の alias": {
			func(r *record) { r.OutputKeyAlias = "alias/" + thisRun + "-sandbox-tfstate" }, "output_key_alias",
		},
		"role が3つ": {func(r *record) { r.EmptyRoleNames = r.EmptyRoleNames[:3] }, "empty_role_names"},
		"role が並んでいない": {
			func(r *record) { r.EmptyRoleNames[0], r.EmptyRoleNames[1] = r.EmptyRoleNames[1], r.EmptyRoleNames[0] }, "empty_role_names",
		},
		"role の重複":      {func(r *record) { r.EmptyRoleNames[1] = r.EmptyRoleNames[0] }, "empty_role_names"},
		"別の run の role": {func(r *record) { r.EmptyRoleNames[0] = "a" + pastRun + "-sandbox-ci-plan" }, "empty_role_names"},
	} {
		t.Run(name+"を、その欄の理由で落とす", func(t *testing.T) {
			t.Parallel()

			rec := testRecord()
			c.edit(&rec)
			assert.Equal(t, c.want, rec.invalid(thisRun))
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
		}, work, thisRun)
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
	} {
		t.Run(name+"の記録は errRecord", func(t *testing.T) {
			t.Parallel()

			_, found, err := read(t, c.raw, c.err)
			require.ErrorIs(t, err, errRecord)
			assert.False(t, found)
			assert.False(t, errors.Is(err, os.ErrNotExist))
		})
	}

	t.Run("出力の鍵の欄を持たない記録は、鍵を1本と読まず errRecord", func(t *testing.T) {
		t.Parallel()

		old := testRecord()
		old.OutputKeyARN, old.OutputKeyID, old.OutputKeyAlias = "", "", ""

		var fields map[string]any
		require.NoError(t, json.Unmarshal([]byte(toJSON(t, old)), &fields))

		for _, name := range []string{"output_key_arn", "output_key_id", "output_key_alias"} {
			delete(fields, name)
		}

		_, found, err := read(t, toJSON(t, fields), nil)
		require.ErrorIs(t, err, errRecord)
		assert.Contains(t, err.Error(), "output_key_id")
		assert.False(t, found)
	})
}

func Test_recordFromOutputs(t *testing.T) {
	t.Parallel()

	t.Run("output から記録を組み、role を名前の順に並べる", func(t *testing.T) {
		t.Parallel()

		rec, err := recordFromOutputs([]byte(outputsJSON(t)), thisRun)
		require.NoError(t, err)
		assert.Equal(t, testRecord(), rec)
	})

	t.Run("別の run の output は errOutputs", func(t *testing.T) {
		t.Parallel()

		_, err := recordFromOutputs([]byte(outputsJSON(t)), pastRun)
		require.ErrorIs(t, err, errOutputs)
	})

	for _, name := range []string{
		"region", "state_bucket_name", "plan_output_bucket_name", "apply_output_bucket_name", "state_key_arn", "state_key_id",
		"state_key_alias_name", "output_key_arn", "output_key_id", "output_key_alias_name", "empty_role_names",
	} {
		t.Run(name+" の欠けは errOutputs", func(t *testing.T) {
			t.Parallel()

			var outputs map[string]any
			require.NoError(t, json.Unmarshal([]byte(outputsJSON(t)), &outputs))
			delete(outputs, name)

			_, err := recordFromOutputs([]byte(toJSON(t, outputs)), thisRun)
			require.ErrorIs(t, err, errOutputs)
			assert.Contains(t, err.Error(), name)
		})
	}

	for name, raw := range map[string]string{"空の応答": "", "JSON でない応答": "x", "空の output": "{}"} {
		t.Run(name+"は errOutputs", func(t *testing.T) {
			t.Parallel()

			_, err := recordFromOutputs([]byte(raw), thisRun)
			require.ErrorIs(t, err, errOutputs)
		})
	}

	for _, name := range []string{
		"region", "state_bucket_name", "plan_output_bucket_name", "apply_output_bucket_name", "state_key_arn", "state_key_id",
		"state_key_alias_name", "output_key_arn", "output_key_id", "output_key_alias_name",
	} {
		for kind, value := range map[string]any{"文字列でない": 1, "空の": ""} {
			t.Run(kind+" "+name+" は errOutputs", func(t *testing.T) {
				t.Parallel()

				var outputs map[string]any
				require.NoError(t, json.Unmarshal([]byte(outputsJSON(t)), &outputs))
				outputs[name] = map[string]any{"value": value}

				_, err := recordFromOutputs([]byte(toJSON(t, outputs)), thisRun)
				require.ErrorIs(t, err, errOutputs)
				assert.Contains(t, err.Error(), name)
			})
		}
	}

	for name, c := range map[string]struct {
		output string
		value  any
	}{
		"map でない role": {"empty_role_names", []string{thisRun + "-sandbox-ci-plan"}},
		"role が3つ":     {"empty_role_names", map[string]string{"a": thisRun + "-sandbox-ci-a", "b": thisRun + "-sandbox-ci-b", "c": thisRun + "-sandbox-ci-c"}},
	} {
		t.Run(name+"は errOutputs", func(t *testing.T) {
			t.Parallel()

			var outputs map[string]any
			require.NoError(t, json.Unmarshal([]byte(outputsJSON(t)), &outputs))
			outputs[c.output] = map[string]any{"value": c.value}

			_, err := recordFromOutputs([]byte(toJSON(t, outputs)), thisRun)
			require.ErrorIs(t, err, errOutputs)
		})
	}
}
