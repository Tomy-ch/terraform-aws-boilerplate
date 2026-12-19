package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_recordKey(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		kind          recordKind
		attempt, line int
		want          string
	}{
		"試行の承認":  {recordApproval, 1, 0, "dev/e-1/attempt-1/approval.json"},
		"試行の開始":  {recordAttemptStart, 1, 0, "dev/e-1/attempt-1/start.json"},
		"行の意図":   {recordIntent, 2, 3, "dev/e-1/attempt-2/line-3/intent.json"},
		"行の結果":   {recordResult, 2, 3, "dev/e-1/attempt-2/line-3/result.json"},
		"試行の終わり": {recordAttemptEnd, 10, 0, "dev/e-1/attempt-10/end.json"},
		"行の解決":   {recordResolution, 2, 3, "dev/e-1/attempt-2/line-3/resolution.json"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got, err := recordKey(c.kind, "dev", "e-1", c.attempt, c.line)
			require.NoError(t, err)
			assert.Equal(t, c.want, got)
		})
	}

	for name, c := range map[string]struct {
		kind          recordKind
		env, id       string
		attempt, line int
	}{
		"空の env":      {recordAttemptStart, "", "e-1", 1, 0},
		"区切りを含む env":  {recordAttemptStart, "a/b", "e-1", 1, 0},
		"空の実行 ID":     {recordAttemptStart, "stg", "", 1, 0},
		"試行の開始に試行が無い": {recordAttemptStart, "stg", "e-1", 0, 0},
		"試行の開始に行":     {recordAttemptStart, "stg", "e-1", 1, 1},
		"意図に行が無い":     {recordIntent, "stg", "e-1", 1, 0},
		"結果に試行が無い":    {recordResult, "stg", "e-1", 0, 1},
		"解決に行が無い":     {recordResolution, "stg", "e-1", 1, 0},
		"承認に試行が無い":    {recordApproval, "stg", "e-1", 0, 0},
		"負の試行":        {recordAttemptEnd, "stg", "e-1", -1, 0},
		"負の行":         {recordIntent, "stg", "e-1", 1, -1},
		"知らない種類":      {recordKind(99), "stg", "e-1", 1, 0},
	} {
		t.Run(name+"は errRecordKey", func(t *testing.T) {
			t.Parallel()

			_, err := recordKey(c.kind, c.env, c.id, c.attempt, c.line)
			require.ErrorIs(t, err, errRecordKey)
		})
	}

	for name, c := range map[string]struct {
		want string
		v    any
	}{
		"旧い形の承認の記録": {
			`{"manifest_digest":"d","version_id":"v","environment":"dev-ops","run_id":"1","approver":"a","reconfirmations":[{"line":2,"line_digest":"ld","run_id":"2","approver":"a"}]}`,
			approvalRecord{
				ManifestDigest: "d", VersionID: "v", Environment: "dev-ops", RunID: "1", Approver: "a",
				Reconfirmations: []reconfirmation{{Line: 2, LineDigest: "ld", RunID: "2", Approver: "a"}},
			},
		},
		"試行の開始の記録": {
			`{"attempt":1,"manifest_digest":"d","run_id":"","approval_digest":"","session_arn":"s","access_key_id":"k","started":"t0","credential_expiry":"t1"}`,
			attemptStartRecord{Attempt: 1, ManifestDigest: "d", SessionARN: "s", AccessKeyID: "k", Started: "t0", CredentialExpiry: "t1"},
		},
		"試行の終わりの記録": {`{"attempt":1,"ended":"t2"}`, attemptEndRecord{Attempt: 1, Ended: "t2"}},
		"行の意図の記録（token を省く）": {
			`{"attempt":1,"line":2,"argv":["sns","delete-topic"],"written":"t3"}`,
			intentRecord{Attempt: 1, Line: 2, Argv: []string{"sns", "delete-topic"}, Written: "t3"},
		},
		"行の結果の記録": {
			`{"attempt":1,"line":2,"requests":3,"request_ids":["r1"],"error_code":"NotFound","written":"t4"}`,
			resultRecord{Attempt: 1, Line: 2, Requests: 3, RequestIDs: []string{"r1"}, ErrorCode: "NotFound", Written: "t4"},
		},
	} {
		t.Run(name+"の鍵の名前と順を固定する", func(t *testing.T) {
			t.Parallel()

			got, err := canonicalJSON(c.v)
			require.NoError(t, err)
			assert.Equal(t, c.want, string(got))
		})
	}

	t.Run("上限ちょうどの env と実行 ID は通る", func(t *testing.T) {
		t.Parallel()

		_, err := recordKey(recordAttemptStart, strings.Repeat("a", 32), strings.Repeat("a", 64), 1, 0)
		require.NoError(t, err)
	})
}

func Test_manifestKey(t *testing.T) {
	t.Parallel()

	t.Run("AssumedRoleId の下に manifest を置く", func(t *testing.T) {
		t.Parallel()

		got, err := manifestKey("dev", "e-1", "AROAEXAMPLE1:e-1")
		require.NoError(t, err)
		assert.Equal(t, "dev/AROAEXAMPLE1:e-1/manifest.json", got)
	})

	for name, c := range map[string]struct{ env, id, assumed string }{
		"session の名前が実行 ID でない":   {"dev", "e-1", "AROAEXAMPLE1:e-2"},
		"role の ID が role のものでない": {"dev", "e-1", "AIDAEXAMPLE1:e-1"},
		"role の ID が無い":           {"dev", "e-1", "e-1"},
		"role の ID に小文字":          {"dev", "e-1", "AROAexample:e-1"},
		"区切りを含む AssumedRoleId":    {"dev", "e-1", "AROAEXAMPLE1/x:e-1"},
		"空の AssumedRoleId":        {"dev", "e-1", ""},
		"env の形が違う":               {"Dev", "e-1", "AROAEXAMPLE1:e-1"},
		"実行 ID の形が違う":             {"dev", "E-1", "AROAEXAMPLE1:E-1"},
	} {
		t.Run(name+"は errRecordKey", func(t *testing.T) {
			t.Parallel()

			_, err := manifestKey(c.env, c.id, c.assumed)
			require.ErrorIs(t, err, errRecordKey)
		})
	}
}

func Test_validManifestKey(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		key  string
		want bool
	}{
		"env と実行 ID の manifest の key": {"dev/AROAEXAMPLE1:e-1/manifest.json", true},
		"空":                           {"", false},
		"実行 ID の直下":                   {"dev/e-1/manifest.json", false},
		"別の実行 ID":                     {"dev/AROAEXAMPLE1:e-2/manifest.json", false},
		"別の env":                      {"stg/AROAEXAMPLE1:e-1/manifest.json", false},
		"manifest でない":                {"dev/AROAEXAMPLE1:e-1/attempt-1/start.json", false},
		"段を重ねた key":                   {"dev/x/AROAEXAMPLE1:e-1/manifest.json", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, c.want, validManifestKey(c.key, "dev", "e-1"))
		})
	}
}

func Test_checkManifestKey(t *testing.T) {
	t.Parallel()

	key := "dev/AROAEXAMPLE1:e-1/manifest.json"
	for name, c := range map[string]struct {
		assumed string
		ok      bool
	}{
		"manifest の AssumedRoleId から組み直した key と同じ": {"AROAEXAMPLE1:e-1", true},
		"別の role の ID":               {"AROAEXAMPLE2:e-1", false},
		"別の実行 ID の session":          {"AROAEXAMPLE1:e-2", false},
		"AssumedRoleId の無い manifest": {"", false},
		"AssumedRoleId の形でない":        {"AIDAEXAMPLE1:e-1", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			err := checkManifestKey(manifest{PlanSession: planSessionRecord{AssumedRoleID: c.assumed}}, key, "dev", "e-1")
			if c.ok {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, errMismatch)
			}
		})
	}

	t.Run("key の env だけが起動の env と違えば errMismatch", func(t *testing.T) {
		t.Parallel()

		err := checkManifestKey(manifest{PlanSession: planSessionRecord{AssumedRoleID: "AROAEXAMPLE1:e-1"}}, "stg/AROAEXAMPLE1:e-1/manifest.json", "dev", "e-1")
		require.ErrorIs(t, err, errMismatch)
	})
}

func Test_executionPrefix(t *testing.T) {
	t.Parallel()

	t.Run("env と実行 ID の下の接頭辞", func(t *testing.T) {
		t.Parallel()

		got, err := executionPrefix("dev", "e-1")
		require.NoError(t, err)
		assert.Equal(t, "dev/e-1/", got)
	})

	for name, c := range map[string]struct{ env, id string }{
		"長すぎる env":    {strings.Repeat("a", 33), "e-1"},
		"長すぎる実行 ID":   {"stg", strings.Repeat("a", 65)},
		"区切りを含む実行 ID": {"stg", "../x"},
	} {
		t.Run(name+"は errRecordKey", func(t *testing.T) {
			t.Parallel()

			_, err := executionPrefix(c.env, c.id)
			require.ErrorIs(t, err, errRecordKey)
		})
	}
}

func Test_readKey(t *testing.T) {
	t.Parallel()

	t.Run("行の下の読み取りの番号の key", func(t *testing.T) {
		t.Parallel()

		got, err := readKey("dev", "e-1", 2, 3, 1)
		require.NoError(t, err)
		assert.Equal(t, "dev/e-1/attempt-2/line-3/read-1.json", got)
	})

	for name, c := range map[string]struct{ attempt, line, index int }{
		"番号が 0": {1, 1, 0},
		"行が無い":  {1, 0, 1},
		"試行が無い": {0, 1, 1},
	} {
		t.Run(name+"は errRecordKey", func(t *testing.T) {
			t.Parallel()

			_, err := readKey("dev", "e-1", c.attempt, c.line, c.index)
			require.ErrorIs(t, err, errRecordKey)
		})
	}
}

func Test_readResultKey(t *testing.T) {
	t.Parallel()

	t.Run("読み取りの記録の隣の結果の key", func(t *testing.T) {
		t.Parallel()

		got, err := readResultKey("dev", "e-1", 2, 3, 1)
		require.NoError(t, err)
		assert.Equal(t, "dev/e-1/attempt-2/line-3/read-1.result.json", got)
	})
}

func Test_readKeyOf(t *testing.T) {
	t.Parallel()

	t.Run("接尾辞で組み、形の誤った env は errRecordKey", func(t *testing.T) {
		t.Parallel()

		got, err := readKeyOf("dev", "e-1", 1, 1, 1, ".x")
		require.NoError(t, err)
		assert.Equal(t, "dev/e-1/attempt-1/line-1/read-1.x", got)
		_, err = readKeyOf("Dev", "e-1", 1, 1, 1, ".json")
		require.ErrorIs(t, err, errRecordKey)
	})
}

// 次の3つは、根拠の種類ごとの承認の記録の、置かれる字面です。
const (
	testEnvironmentApprovalJSON  = `{"manifest_digest":"d","version_id":"v","environment":"stg-ops-apply","basis":"environment","run_id":"1","approver":"a","reconfirmations":[{"line":2,"line_digest":"ld","run_id":"2","approver":"a"}]}`
	testDeployBranchApprovalJSON = `{"manifest_digest":"d","version_id":"v","environment":"dev-ops-apply","basis":"deploy-branch","run_id":"1","ref":"refs/heads/develop","sha":"` + testRunSHA + `","actor":"owner"}`
	testLegacyApprovalJSON       = `{"manifest_digest":"d","version_id":"v","environment":"dev-ops-apply","run_id":"1","approver":"a","reconfirmations":[{"line":2,"line_digest":"ld","run_id":"2","approver":"a"}]}`
)

var (
	testEnvironmentApproval = approvalRecord{
		ManifestDigest: "d", VersionID: "v", Environment: "stg-ops-apply", Basis: basisEnvironment, RunID: "1", Approver: "a",
		Reconfirmations: []reconfirmation{{Line: 2, LineDigest: "ld", RunID: "2", Approver: "a"}},
	}
	testDeployBranchApproval = approvalRecord{
		ManifestDigest: "d", VersionID: "v", Environment: "dev-ops-apply", Basis: basisDeployBranch, RunID: "1",
		Ref: "refs/heads/develop", SHA: testRunSHA, Actor: "owner",
	}
	testLegacyApproval = approvalRecord{
		ManifestDigest: "d", VersionID: "v", Environment: "dev-ops-apply", RunID: "1", Approver: "a",
		Reconfirmations: []reconfirmation{{Line: 2, LineDigest: "ld", RunID: "2", Approver: "a"}},
	}
)

func Test_approvalRecord_MarshalJSON(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		v    approvalRecord
		want string
	}{
		"environment の形": {testEnvironmentApproval, testEnvironmentApprovalJSON},
		"デプロイブランチの形":     {testDeployBranchApproval, testDeployBranchApprovalJSON},
		"根拠の種類の無い旧い形":    {testLegacyApproval, testLegacyApprovalJSON},
		"再確認の無い environment の形は空の配列を書く": {
			approvalRecord{ManifestDigest: "d", VersionID: "v", Environment: "stg-ops-apply", Basis: basisEnvironment, RunID: "1", Approver: "a"},
			`{"manifest_digest":"d","version_id":"v","environment":"stg-ops-apply","basis":"environment","run_id":"1","approver":"a","reconfirmations":[]}`,
		},
		"デプロイブランチの形は、ほかの形の値を書かない": {
			func() approvalRecord {
				r := testDeployBranchApproval
				r.Approver, r.Reconfirmations = "a", []reconfirmation{{Line: 2}}

				return r
			}(),
			testDeployBranchApprovalJSON,
		},
	} {
		t.Run(name+"の鍵の名前と順を固定する", func(t *testing.T) {
			t.Parallel()

			got, err := canonicalJSON(c.v)
			require.NoError(t, err)
			assert.Equal(t, c.want, string(got))
		})
	}

	t.Run("知らない根拠の種類は errEncode", func(t *testing.T) {
		t.Parallel()

		_, err := canonicalJSON(approvalRecord{Basis: "other"})
		require.ErrorIs(t, err, errEncode)
	})
}

func Test_approvalRecord_UnmarshalJSON(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		body string
		want approvalRecord
	}{
		"environment の形":          {testEnvironmentApprovalJSON, testEnvironmentApproval},
		"デプロイブランチの形":              {testDeployBranchApprovalJSON, testDeployBranchApproval},
		"basis の項目の無い記録は旧い形として読む": {testLegacyApprovalJSON, testLegacyApproval},
	} {
		t.Run(name+"を読む", func(t *testing.T) {
			t.Parallel()

			var got approvalRecord
			require.NoError(t, strictJSON([]byte(c.body), &got))
			assert.Equal(t, c.want, got)
		})
	}

	for name, body := range map[string]string{
		"basis が空文字":                strings.Replace(testEnvironmentApprovalJSON, `"basis":"environment"`, `"basis":""`, 1),
		"basis が null":              strings.Replace(testEnvironmentApprovalJSON, `"basis":"environment"`, `"basis":null`, 1),
		"basis を知らない":               strings.Replace(testEnvironmentApprovalJSON, `"basis":"environment"`, `"basis":"merge"`, 1),
		"basis の大文字小文字が違う":          strings.Replace(testEnvironmentApprovalJSON, `"basis":"environment"`, `"basis":"Environment"`, 1),
		"basis が数":                  strings.Replace(testEnvironmentApprovalJSON, `"basis":"environment"`, `"basis":1`, 1),
		"environment の形に ref を混ぜる":  strings.Replace(testEnvironmentApprovalJSON, `"run_id":"1"`, `"run_id":"1","ref":"refs/heads/develop"`, 1),
		"デプロイブランチの形に承認者を混ぜる":        strings.Replace(testDeployBranchApprovalJSON, `"run_id":"1"`, `"run_id":"1","approver":"a"`, 1),
		"デプロイブランチの形に再確認を混ぜる":        strings.Replace(testDeployBranchApprovalJSON, `"run_id":"1"`, `"run_id":"1","reconfirmations":[]`, 1),
		"旧い形にデプロイブランチの sha を混ぜる":    strings.Replace(testLegacyApprovalJSON, `"run_id":"1"`, `"run_id":"1","sha":"`+testRunSHA+`"`, 1),
		"知らない項目":                    strings.Replace(testLegacyApprovalJSON, `"run_id":"1"`, `"run_id":"1","x":1`, 1),
		"basis の鍵が重複する（後勝ちで別の形になる）": strings.Replace(testDeployBranchApprovalJSON, `"basis":"deploy-branch"`, `"basis":"deploy-branch","basis":"environment"`, 1),
		"basis と Basis の両方を持つ":      strings.Replace(testEnvironmentApprovalJSON, `"basis":"environment"`, `"basis":"environment","Basis":"deploy-branch"`, 1),
		"旧い形に Basis を混ぜる":           strings.Replace(testLegacyApprovalJSON, `"run_id":"1"`, `"run_id":"1","Basis":"deploy-branch"`, 1),
		"旧い形に BASIS を混ぜる":           strings.Replace(testLegacyApprovalJSON, `"run_id":"1"`, `"run_id":"1","BASIS":"environment"`, 1),
		"大文字の鍵で値を上書きする":             strings.Replace(testLegacyApprovalJSON, `"run_id":"1"`, `"run_id":"1","Run_ID":"9"`, 1),
		"旧い形の鍵が重複する":                strings.Replace(testLegacyApprovalJSON, `"run_id":"1"`, `"run_id":"1","run_id":"9"`, 1),
		"再確認の要素の鍵が重複する":             strings.Replace(testLegacyApprovalJSON, `"line":2,`, `"line":2,"line":3,`, 1),
		"再確認の要素の鍵の大文字小文字が違う":        strings.Replace(testLegacyApprovalJSON, `"line":2,`, `"Line":2,`, 1),
		"object の後に余分な内容":           testLegacyApprovalJSON + `{}`,
		"object でない":                `[]`,
	} {
		t.Run(name+"は errRecord", func(t *testing.T) {
			t.Parallel()

			var got approvalRecord
			require.ErrorIs(t, got.UnmarshalJSON([]byte(body)), errRecord)
			require.ErrorIs(t, strictJSON([]byte(body), &got), errRecord)
		})
	}

	t.Run("新しい environment 記録の再確認0件は空配列を受け、欠落と null を拒む", func(t *testing.T) {
		t.Parallel()

		zero := `{"manifest_digest":"d","version_id":"v","environment":"stg-ops-apply","basis":"environment","run_id":"1","approver":"a","reconfirmations":[]}`
		var got approvalRecord
		require.NoError(t, strictJSON([]byte(zero), &got))
		assert.Equal(t, []reconfirmation{}, got.Reconfirmations)
		for name, body := range map[string]string{
			"欠落":   strings.Replace(zero, `,"reconfirmations":[]`, ``, 1),
			"null": strings.Replace(zero, `"reconfirmations":[]`, `"reconfirmations":null`, 1),
		} {
			var r approvalRecord
			require.ErrorIs(t, strictJSON([]byte(body), &r), errRecord, name)
		}
	})
}

func Test_exactKeys(t *testing.T) {
	t.Parallel()

	t.Run("最上位の鍵と値を、鍵の字面のまま返す", func(t *testing.T) {
		t.Parallel()

		got, err := exactKeys([]byte(`{"a":1,"B":{"a":2}}`))
		require.NoError(t, err)
		assert.Equal(t, map[string]json.RawMessage{"a": json.RawMessage(`1`), "B": json.RawMessage(`{"a":2}`)}, got)
	})

	for name, body := range map[string]string{
		"重複した鍵":      `{"a":1,"a":2}`,
		"object でない": `[1]`,
		"閉じない":       `{"a":1`,
		"余分な内容":      `{"a":1} 2`,
		"空":          ``,
		"最初の項目の後の鍵が壊れている": `{"a":1,2:3}`,
		"最初の項目の後の値が壊れている": `{"a":1,"b":nul}`,
	} {
		t.Run(name+"は errRecord", func(t *testing.T) {
			t.Parallel()

			got, err := exactKeys([]byte(body))
			require.ErrorIs(t, err, errRecord)
			assert.Nil(t, got, "途中まで読んだ鍵を返さない")
		})
	}
}

func Test_keysOfShape(t *testing.T) {
	t.Parallel()

	t.Run("形の json の鍵の名前だけなら通る", func(t *testing.T) {
		t.Parallel()

		require.NoError(t, keysOfShape(map[string]json.RawMessage{"line": nil, "approver": nil}, &reconfirmation{}))
	})

	for name, key := range map[string]string{"大文字小文字の違う鍵": "Line", "形に無い鍵": "basis"} {
		t.Run(name+"は errRecord", func(t *testing.T) {
			t.Parallel()

			require.ErrorIs(t, keysOfShape(map[string]json.RawMessage{key: nil}, &reconfirmation{}), errRecord)
		})
	}
}

func Test_checkReconfirmationKeys(t *testing.T) {
	t.Parallel()

	t.Run("null・空の配列・鍵の字面の合う要素は通る", func(t *testing.T) {
		t.Parallel()

		for _, raw := range []string{`null`, `[]`, `[{"line":2,"line_digest":"ld","run_id":"2","approver":"a"}]`} {
			require.NoError(t, checkReconfirmationKeys(json.RawMessage(raw)), raw)
		}
	})

	for name, raw := range map[string]string{
		"配列でない":          `{}`,
		"要素の鍵が重複する":      `[{"line":2,"line":3}]`,
		"2つ目の要素だけ鍵が重複する": `[{"line":2,"approver":"a"},{"line":3,"line":4}]`,
		"要素の鍵の大文字小文字が違う": `[{"Approver":"a"}]`,
		"要素が object でない": `[1]`,
	} {
		t.Run(name+"は errRecord", func(t *testing.T) {
			t.Parallel()

			require.ErrorIs(t, checkReconfirmationKeys(json.RawMessage(raw)), errRecord)
		})
	}
}
