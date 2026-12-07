package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_enumerate(t *testing.T) {
	t.Parallel()

	t.Run("接頭辞の資源と、宣言の tag を持つ顧客管理の鍵だけを集める", func(t *testing.T) {
		t.Parallel()

		r := destroyed(t)
		r["s3api list-buckets"] = names(t, "Buckets", "Name", thisRun+"-sandbox-tfstate-111111111111-ap-northeast-1-an", "tabp-sandbox-tfplan")
		r["iam list-roles"] = names(t, "Roles", "RoleName", "tabp-sandbox-ci-apply", thisRun+"-sandbox-ci-plan")
		f := newFakeAWS(t, r)

		inv, err := enumerate(f.aws, testDecl(t), region)
		require.NoError(t, err)
		assert.Equal(t, []string{thisRun + "-sandbox-tfstate-111111111111-ap-northeast-1-an"}, inv.buckets)
		assert.Empty(t, inv.aliases)
		assert.Equal(t, []string{thisRun + "-sandbox-ci-plan"}, inv.roles)
		require.Len(t, inv.keys, 3)
		assert.Equal(t, replicaKey{id: ownKey, run: thisRun, state: "PendingDeletion", deletion: now.Add(30 * 24 * time.Hour)}, inv.keys[0])
		assert.Equal(t, outputKey, inv.keys[1].id)
		assert.Equal(t, pastRun, inv.keys[2].run)
		// 引数列そのものを固定する。--region が落ちれば、aws は既定の region を読み、別の region の空を「残っていない」と読む。
		assert.Equal(t, []string{
			"s3api list-buckets --output json",
			"kms list-aliases --region ap-northeast-1 --output json",
			"iam list-roles --output json",
			"kms list-keys --region ap-northeast-1 --output json",
			"kms describe-key --region ap-northeast-1 --key-id " + ownKey + " --output json",
			"kms list-resource-tags --region ap-northeast-1 --key-id " + ownKey + " --output json",
			"kms describe-key --region ap-northeast-1 --key-id " + outputKey + " --output json",
			"kms list-resource-tags --region ap-northeast-1 --key-id " + outputKey + " --output json",
			"kms describe-key --region ap-northeast-1 --key-id " + pastKey + " --output json",
			"kms list-resource-tags --region ap-northeast-1 --key-id " + pastKey + " --output json",
			"kms describe-key --region ap-northeast-1 --key-id " + residentKey + " --output json",
			"kms list-resource-tags --region ap-northeast-1 --key-id " + residentKey + " --output json",
			"kms describe-key --region ap-northeast-1 --key-id " + awsKey + " --output json",
		}, f.calls)
	})

	for call, list := range map[string]string{"s3api list-buckets": "Buckets", "kms list-aliases": "Aliases", "iam list-roles": "Roles", "kms list-keys": "Keys"} {
		t.Run(call+" の応答が空なら、0件の列挙を成功にせず errResponse", func(t *testing.T) {
			t.Parallel()

			r := destroyed(t)
			r[call] = result{out: `{"` + list + `":[]}`}

			_, err := enumerate(newFakeAWS(t, r).aws, testDecl(t), region)
			require.ErrorIs(t, err, errResponse)
		})
	}

	for _, call := range []string{"s3api list-buckets", "kms list-aliases", "iam list-roles", "kms list-keys"} {
		t.Run(call+" の失敗は0件と読まずに返す", func(t *testing.T) {
			t.Parallel()

			r := destroyed(t)
			r[call] = result{err: errAWS}

			_, err := enumerate(newFakeAWS(t, r).aws, testDecl(t), region)
			require.ErrorIs(t, err, errAWS)
		})
	}
}

func Test_listNames(t *testing.T) {
	t.Parallel()

	call := func(t *testing.T, r result) ([]string, error) {
		t.Helper()

		return listNames(newFakeAWS(t, map[string]result{"s3api list-buckets": r}).aws, "Buckets", "Name", "itsb", "s3api", "list-buckets")
	}

	t.Run("接頭辞で始まる名前だけを返す", func(t *testing.T) {
		t.Parallel()

		got, err := call(t, names(t, "Buckets", "Name", "itsbx-a", "tabp-itsb", "itsby-b"))
		require.NoError(t, err)
		assert.Equal(t, []string{"itsbx-a", "itsby-b"}, got)
	})

	t.Run("接頭辞の名前が無ければ0件を返す", func(t *testing.T) {
		t.Parallel()

		got, err := call(t, names(t, "Buckets", "Name", "tabp-a"))
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	t.Run("空の list は、常駐の資源も見えない列挙の退化として errResponse", func(t *testing.T) {
		t.Parallel()

		_, err := call(t, result{out: `{"Buckets":[]}`})
		require.ErrorIs(t, err, errResponse)
	})

	for name, body := range map[string]string{
		"list の欄が無い":              `{}`,
		"list の欄が null":           `{"Buckets":null}`,
		"list の欄が配列でない":           `{"Buckets":"x"}`,
		"name の欄が無い要素":            `{"Buckets":[{"Other":"itsbx"}]}`,
		"name の欄が空の要素":            `{"Buckets":[{"Name":""},{"Name":"itsbx"}]}`,
		"name の欄が空白の要素":           `{"Buckets":[{"Name":" "},{"Name":"itsbx"}]}`,
		"続きの頁（ContinuationToken）": `{"Buckets":[{"Name":"itsbx"}],"ContinuationToken":"t"}`,
		"続きの頁（IsTruncated）":       `{"Buckets":[{"Name":"itsbx"}],"IsTruncated":true,"Marker":"m"}`,
		"続きの頁（Marker だけ）":         `{"Buckets":[{"Name":"itsbx"}],"Marker":"m"}`,
		"IsTruncated が真偽値でない":     `{"Buckets":[{"Name":"itsbx"}],"IsTruncated":"no"}`,
		"JSON でない":                `not json`,
		"空の出力":                    ``,
		"name の欄が文字列でない":          `{"Buckets":[{"Name":1}]}`,
	} {
		t.Run(name+"なら errResponse", func(t *testing.T) {
			t.Parallel()

			_, err := call(t, result{out: body})
			require.ErrorIs(t, err, errResponse)
		})
	}

	t.Run("aws の失敗はそのまま返す", func(t *testing.T) {
		t.Parallel()

		_, err := call(t, result{err: errAWS})
		require.ErrorIs(t, err, errAWS)
	})
}

func Test_truncated(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		body string
		want bool
	}{
		"続きを示す欄が無い":                         {`{"Buckets":[]}`, false},
		"IsTruncated が false で Marker が空":   {`{"IsTruncated":false,"Marker":""}`, false},
		"Truncated が false で NextMarker が空": {`{"Truncated":false,"NextMarker":""}`, false},
		"IsTruncated が true":                {`{"IsTruncated":true}`, true},
		"Truncated が true":                  {`{"Truncated":true}`, true},
		"Marker が在る":                        {`{"Marker":"m"}`, true},
		"NextMarker が在る":                    {`{"NextMarker":"m"}`, true},
		"ContinuationToken が在る":             {`{"ContinuationToken":"t"}`, true},
		"NextToken が在る":                     {`{"NextToken":"t"}`, true},
		"IsTruncated が真偽値でない":               {`{"IsTruncated":"no"}`, true},
		"Marker が文字列でない":                    {`{"Marker":1}`, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var body map[string]json.RawMessage
			require.NoError(t, json.Unmarshal([]byte(c.body), &body))
			assert.Equal(t, c.want, truncated(body))
		})
	}
}

func Test_readKeys(t *testing.T) {
	t.Parallel()

	t.Run("usecase の tag が違う鍵を数えず、run の tag が複製の形でない鍵は run を空にして返す", func(t *testing.T) {
		t.Parallel()

		r := map[string]result{"kms list-keys": listKeys(t, ownKey, otherKey, pastKey)}
		key(t, r, ownKey, "CUSTOMER", "Enabled", time.Time{}, map[string]string{"tabp:run": thisRun, "tabp:usecase": "ops-notification"})
		key(t, r, otherKey, "CUSTOMER", "Enabled", time.Time{}, map[string]string{"tabp:run": "it123451", "tabp:usecase": "state-backend"})
		key(t, r, pastKey, "CUSTOMER", "Enabled", time.Time{}, replicaTags(pastRun))

		got, err := readKeys(newFakeAWS(t, r).aws, testDecl(t), region)
		require.NoError(t, err)
		require.Len(t, got, 2)
		assert.Equal(t, replicaKey{id: otherKey, run: "", state: "Enabled"}, got[0])
		assert.Equal(t, replicaKey{id: pastKey, run: pastRun, state: "Enabled"}, got[1])
	})

	t.Run("run の tag が無い鍵も run を空にして返す", func(t *testing.T) {
		t.Parallel()

		r := map[string]result{"kms list-keys": listKeys(t, otherKey)}
		key(t, r, otherKey, "CUSTOMER", "Enabled", time.Time{}, map[string]string{"tabp:usecase": "state-backend"})

		got, err := readKeys(newFakeAWS(t, r).aws, testDecl(t), region)
		require.NoError(t, err)
		assert.Equal(t, []replicaKey{{id: otherKey, run: "", state: "Enabled"}}, got)
	})

	t.Run("鍵の一覧に続きの頁が在れば、鍵を読まずに errResponse", func(t *testing.T) {
		t.Parallel()

		for _, page := range []string{`"Truncated":true,"NextMarker":"m"`, `"NextMarker":"m"`, `"Truncated":true`} {
			r := map[string]result{"kms list-keys": {out: `{"Keys":[{"KeyId":"` + ownKey + `"}],` + page + `}`}}
			_, err := readKeys(newFakeAWS(t, r).aws, testDecl(t), region)
			require.ErrorIs(t, err, errResponse, page)
		}
	})

	t.Run("続きの頁を示さない一覧（Truncated が false で NextMarker が空）は読み進める", func(t *testing.T) {
		t.Parallel()

		r := map[string]result{"kms list-keys": {out: `{"Keys":[{"KeyId":"` + awsKey + `"}],"Truncated":false,"NextMarker":""}`}}
		key(t, r, awsKey, "AWS", "Enabled", time.Time{}, nil)
		delete(r, "kms list-resource-tags "+awsKey)

		got, err := readKeys(newFakeAWS(t, r).aws, testDecl(t), region)
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	t.Run("AWS 管理の鍵は tag を読まない", func(t *testing.T) {
		t.Parallel()

		r := map[string]result{"kms list-keys": listKeys(t, awsKey)}
		key(t, r, awsKey, "AWS", "Enabled", time.Time{}, nil)
		delete(r, "kms list-resource-tags "+awsKey)

		got, err := readKeys(newFakeAWS(t, r).aws, testDecl(t), region)
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	for name, broken := range map[string]func(r map[string]result){
		"list-keys の失敗":          func(r map[string]result) { r["kms list-keys"] = result{err: errAWS} },
		"describe-key の失敗":       func(r map[string]result) { r["kms describe-key "+ownKey] = result{err: errAWS} },
		"list-resource-tags の失敗": func(r map[string]result) { r["kms list-resource-tags "+ownKey] = result{err: errAWS} },
	} {
		t.Run(name+"は0件と読まずに返す", func(t *testing.T) {
			t.Parallel()

			r := map[string]result{"kms list-keys": listKeys(t, ownKey)}
			key(t, r, ownKey, "CUSTOMER", "Enabled", time.Time{}, replicaTags(thisRun))
			broken(r)

			_, err := readKeys(newFakeAWS(t, r).aws, testDecl(t), region)
			require.ErrorIs(t, err, errAWS)
		})
	}

	for name, body := range map[string]string{"Keys の欄が無い": `{}`, "Keys が空": `{"Keys":[]}`, "JSON でない": `x`, "空の出力": ``} {
		t.Run("list-keys の応答の"+name+"なら errResponse", func(t *testing.T) {
			t.Parallel()

			_, err := readKeys(newFakeAWS(t, map[string]result{"kms list-keys": {out: body}}).aws, testDecl(t), region)
			require.ErrorIs(t, err, errResponse)
		})
	}
}

func Test_describeKey(t *testing.T) {
	t.Parallel()

	call := func(t *testing.T, body string) (keyMetadata, error) {
		t.Helper()

		return describeKey(newFakeAWS(t, map[string]result{"kms describe-key " + ownKey: {out: body}}).aws, region, ownKey)
	}

	t.Run("ID・管理者・状態・multi-Region・削除の予定日を読む", func(t *testing.T) {
		t.Parallel()

		got, err := call(t, `{"KeyMetadata":{"KeyId":"`+ownKey+`","KeyManager":"CUSTOMER","KeyState":"PendingDeletion","MultiRegion":true,"DeletionDate":"2027-01-04T09:00:00+09:00"}}`)
		require.NoError(t, err)
		assert.Equal(t, keyMetadata{id: ownKey, manager: "CUSTOMER", state: "PendingDeletion", multi: true, deletion: time.Date(2027, 1, 4, 0, 0, 0, 0, time.UTC)}, keyMetadata{
			id: got.id, manager: got.manager, state: got.state, multi: got.multi, deletion: got.deletion.UTC(),
		})
	})

	t.Run("削除の予定日が無ければ零値", func(t *testing.T) {
		t.Parallel()

		got, err := call(t, `{"KeyMetadata":{"KeyId":"`+ownKey+`","KeyManager":"CUSTOMER","KeyState":"Enabled","MultiRegion":false}}`)
		require.NoError(t, err)
		assert.True(t, got.deletion.IsZero())
	})

	for name, body := range map[string]string{
		"KeyMetadata が無い":     `{}`,
		"KeyId が空":            `{"KeyMetadata":{"KeyManager":"CUSTOMER","KeyState":"Enabled","MultiRegion":false}}`,
		"KeyId が要求した鍵と違う":     `{"KeyMetadata":{"KeyId":"` + otherKey + `","KeyManager":"CUSTOMER","KeyState":"Enabled","MultiRegion":false}}`,
		"KeyManager が空":       `{"KeyMetadata":{"KeyId":"` + ownKey + `","KeyState":"Enabled","MultiRegion":false}}`,
		"KeyManager が空白":      `{"KeyMetadata":{"KeyId":"` + ownKey + `","KeyManager":" ","KeyState":"Enabled","MultiRegion":false}}`,
		"KeyManager が未知の値":    `{"KeyMetadata":{"KeyId":"` + ownKey + `","KeyManager":"PARTNER","KeyState":"Enabled","MultiRegion":false}}`,
		"KeyState が空":         `{"KeyMetadata":{"KeyId":"` + ownKey + `","KeyManager":"CUSTOMER","MultiRegion":false}}`,
		"削除の予定日が読めない":         `{"KeyMetadata":{"KeyId":"` + ownKey + `","KeyManager":"CUSTOMER","KeyState":"PendingDeletion","MultiRegion":false,"DeletionDate":"tomorrow"}}`,
		"削除の予定日が範囲の外":         `{"KeyMetadata":{"KeyId":"` + ownKey + `","KeyManager":"CUSTOMER","KeyState":"PendingDeletion","MultiRegion":false,"DeletionDate":1e30}}`,
		"空の出力":                ``,
		"MultiRegion が無い":     `{"KeyMetadata":{"KeyId":"` + ownKey + `","KeyManager":"CUSTOMER","KeyState":"Enabled"}}`,
		"MultiRegion が真偽値でない": `{"KeyMetadata":{"KeyId":"` + ownKey + `","KeyManager":"CUSTOMER","KeyState":"Enabled","MultiRegion":"false"}}`,
	} {
		t.Run(name+"なら errResponse", func(t *testing.T) {
			t.Parallel()

			_, err := call(t, body)
			require.ErrorIs(t, err, errResponse)
		})
	}
}

func Test_inWindow(t *testing.T) {
	t.Parallel()

	d := testDecl(t)
	due := now.Add(30 * 24 * time.Hour)

	for name, c := range map[string]struct {
		deletion time.Time
		want     bool
	}{
		"ちょうど宣言の日数の後":   {due, true},
		"ちょうど窓の前の端":     {due.Add(-24 * time.Hour), true},
		"窓の前の端の1秒前":     {due.Add(-24*time.Hour - time.Second), false},
		"ちょうど窓の後の端":     {due.Add(24 * time.Hour), true},
		"窓の後の端の1秒後":     {due.Add(24*time.Hour + time.Second), false},
		"予定日が無い（零値の時刻）": {time.Time{}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, c.want, inWindow(d, c.deletion, now))
		})
	}
}

func Test_readKeyTags(t *testing.T) {
	t.Parallel()

	t.Run("tag を key から value への表で返す", func(t *testing.T) {
		t.Parallel()

		got, err := readKeyTags(newFakeAWS(t, map[string]result{
			"kms list-resource-tags " + ownKey: {out: `{"Tags":[{"TagKey":"tabp:run","TagValue":"` + thisRun + `"}]}`},
		}).aws, region, ownKey)
		require.NoError(t, err)
		assert.Equal(t, map[string]string{"tabp:run": thisRun}, got)
	})

	t.Run("値が空文字の tag は、空文字の値として返す", func(t *testing.T) {
		t.Parallel()

		got, err := readKeyTags(newFakeAWS(t, map[string]result{
			"kms list-resource-tags " + ownKey: {out: `{"Tags":[{"TagKey":"tabp:run","TagValue":""}],"Truncated":false}`},
		}).aws, region, ownKey)
		require.NoError(t, err)
		assert.Equal(t, map[string]string{"tabp:run": ""}, got)
	})

	for name, body := range map[string]string{
		"Tags の欄が無い":          `{}`,
		"空の出力":                ``,
		"Tags が null":         `{"Tags":null}`,
		"key の欠けた tag":        `{"Tags":[{"TagValue":"` + thisRun + `"}]}`,
		"値の欠けた tag":           `{"Tags":[{"TagKey":"tabp:run"}]}`,
		"同じ key の tag が2つ":    `{"Tags":[{"TagKey":"tabp:run","TagValue":"` + thisRun + `"},{"TagKey":"tabp:run","TagValue":"` + pastRun + `"}]}`,
		"続きの頁が在る（Truncated）":  `{"Tags":[{"TagKey":"tabp:run","TagValue":"` + thisRun + `"}],"Truncated":true}`,
		"続きの頁が在る（NextMarker）": `{"Tags":[{"TagKey":"tabp:run","TagValue":"` + thisRun + `"}],"NextMarker":"m"}`,
	} {
		t.Run(name+"なら errResponse", func(t *testing.T) {
			t.Parallel()

			_, err := readKeyTags(newFakeAWS(t, map[string]result{"kms list-resource-tags " + ownKey: {out: body}}).aws, region, ownKey)
			require.ErrorIs(t, err, errResponse)
		})
	}

	t.Run("aws の失敗はそのまま返す", func(t *testing.T) {
		t.Parallel()

		_, err := readKeyTags(newFakeAWS(t, map[string]result{"kms list-resource-tags " + ownKey: {err: errAWS}}).aws, region, ownKey)
		require.ErrorIs(t, err, errAWS)
	})
}

// applied は、apply の直後の、この run の資源が宣言の数だけ在る在庫。
func applied() inventory {
	return inventory{
		buckets: []string{thisRun + "-sandbox-tfstate-x", thisRun + "-sandbox-tfplan-x", thisRun + "-sandbox-tfapply-x", pastRun + "-sandbox-tfstate-x"},
		aliases: []string{"alias/" + thisRun + "-sandbox-tfstate", "alias/" + thisRun + "-sandbox-tfoutput"},
		roles:   []string{thisRun + "-sandbox-ci-apply-identity", thisRun + "-sandbox-ci-plan", thisRun + "-sandbox-ci-unlock", thisRun + "-sandbox-ci-unlock-identity", pastRun + "-sandbox-ci-plan"},
		keys: []replicaKey{
			{id: ownKey, run: thisRun, state: "Enabled"}, {id: outputKey, run: thisRun, state: "Enabled"}, {id: pastKey, run: pastRun, state: "PendingDeletion"},
		},
	}
}

func runCheck(t *testing.T, check func(r *report)) (string, error) {
	t.Helper()

	var out bytes.Buffer

	r := &report{out: &out}
	check(r)
	assertPublic(t, out.String())

	return out.String(), r.result()
}

func Test_checkPresent(t *testing.T) {
	t.Parallel()

	t.Run("この run の資源が宣言の数だけ在れば通す", func(t *testing.T) {
		t.Parallel()

		out, err := runCheck(t, func(r *report) { checkPresent(r, testDecl(t), applied(), thisRun) })
		require.NoError(t, err)
		assert.Equal(t, 4, strings.Count(out, "✅"))
		assert.Contains(t, out, "診断: kind=residue; resource=s3-bucket; count=3")
		assert.Contains(t, out, "診断: kind=residue; resource=iam-role; count=4")
	})

	t.Run("run の値が接頭辞になる別の run の資源を数えない", func(t *testing.T) {
		t.Parallel()

		inv := applied()
		inv.buckets = append(inv.buckets, thisRun+"0-sandbox-tfstate-x")

		_, err := runCheck(t, func(r *report) { checkPresent(r, testDecl(t), inv, thisRun) })
		require.NoError(t, err)
	})

	t.Run("run の値が接頭辞になる別の run の alias と role を数えない", func(t *testing.T) {
		t.Parallel()

		d := testDecl(t)
		d = withCounts(t, d, map[string]int{"kms-alias": 2, "iam-role": 1})
		inv := applied()
		inv.aliases = append(inv.aliases, "alias/"+thisRun+"0-sandbox-tfstate")
		inv.roles = []string{thisRun + "-sandbox-ci-plan", thisRun + "0-sandbox-ci-plan"}

		out, err := runCheck(t, func(r *report) { checkPresent(r, d, inv, thisRun) })
		require.NoError(t, err)
		assert.Contains(t, out, "resource=kms-alias; count=2")
		assert.Contains(t, out, "resource=iam-role; count=1")
	})

	t.Run("過去の run の Enabled の鍵を、この run の鍵として数えない", func(t *testing.T) {
		t.Parallel()

		inv := applied()
		inv.keys = append(inv.keys, replicaKey{id: otherKey, run: pastRun, state: "Enabled"})

		out, err := runCheck(t, func(r *report) { checkPresent(r, testDecl(t), inv, thisRun) })
		require.NoError(t, err)
		assert.Contains(t, out, "resource=kms-key; count=2")
	})

	t.Run("宣言に無い種類は照らさず、行を出さない", func(t *testing.T) {
		t.Parallel()

		d := testDecl(t)
		d = withCounts(t, d, map[string]int{"kms-key": 2})

		out, err := runCheck(t, func(r *report) { checkPresent(r, d, applied(), thisRun) })
		require.NoError(t, err)
		assert.Equal(t, 1, strings.Count(out, "✅"))
		assert.NotContains(t, out, "s3-bucket")
	})

	t.Run("何も見えなければ宣言のすべての種類を NG にする", func(t *testing.T) {
		t.Parallel()

		out, err := runCheck(t, func(r *report) { checkPresent(r, testDecl(t), inventory{}, thisRun) })
		require.ErrorIs(t, err, errNG)
		assert.Equal(t, 4, strings.Count(out, "❌"))
		assert.Contains(t, out, "診断: kind=residue; resource=kms-key; count=0")
		assert.Contains(t, out, "診断: kind=residue; resource=iam-role; count=0")
	})

	t.Run("鍵が削除待ちなら数えない", func(t *testing.T) {
		t.Parallel()

		inv := applied()
		inv.keys[0].state = "PendingDeletion"

		out, err := runCheck(t, func(r *report) { checkPresent(r, testDecl(t), inv, thisRun) })
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "診断: kind=residue; resource=kms-key; count=1")
	})

	t.Run("この run の鍵が宣言より多く見えれば NG にする", func(t *testing.T) {
		t.Parallel()

		inv := applied()
		inv.keys = append(inv.keys, replicaKey{id: otherKey, run: thisRun, state: "Enabled"})

		out, err := runCheck(t, func(r *report) { checkPresent(r, testDecl(t), inv, thisRun) })
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "診断: kind=residue; resource=kms-key; count=3")
	})

	t.Run("宣言より多く見えても NG にする", func(t *testing.T) {
		t.Parallel()

		inv := applied()
		inv.aliases = append(inv.aliases, "alias/"+thisRun+"-sandbox-extra")

		out, err := runCheck(t, func(r *report) { checkPresent(r, testDecl(t), inv, thisRun) })
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "診断: kind=residue; resource=kms-alias; count=3")
	})

	t.Run("宣言の role の数も数える", func(t *testing.T) {
		t.Parallel()

		d := testDecl(t)
		d = withCounts(t, d, map[string]int{"iam-role": 2})
		inv := inventory{roles: []string{thisRun + "-sandbox-ci-plan", thisRun + "-sandbox-ci-apply", pastRun + "-sandbox-ci-plan"}}

		out, err := runCheck(t, func(r *report) { checkPresent(r, d, inv, thisRun) })
		require.NoError(t, err)
		assert.Contains(t, out, "診断: kind=residue; resource=iam-role; count=2")
	})
}

func Test_checkResidue(t *testing.T) {
	t.Parallel()

	clean := func() inventory {
		return inventory{keys: []replicaKey{
			{id: ownKey, run: thisRun, state: "PendingDeletion", deletion: now.Add(30 * 24 * time.Hour)},
			{id: outputKey, run: thisRun, state: "PendingDeletion", deletion: now.Add(30 * 24 * time.Hour)},
			{id: pastKey, run: pastRun, state: "PendingDeletion", deletion: now.Add(24 * time.Hour)},
		}}
	}

	check := func(t *testing.T, inv inventory) (string, error) {
		t.Helper()

		return runCheck(t, func(r *report) { checkResidue(r, testDecl(t), inv, thisRun, []string{ownKey, outputKey}, now) })
	}

	t.Run("期待残存だけなら通す", func(t *testing.T) {
		t.Parallel()

		out, err := check(t, clean())
		require.NoError(t, err)
		assert.Equal(t, 3, strings.Count(out, "✅"))
		assert.NotContains(t, out, "❌")
	})

	for name, add := range map[string]func(inv *inventory){
		"どの run の Bucket": func(inv *inventory) { inv.buckets = []string{pastRun + "-sandbox-tfstate-x"} },
		"alias":           func(inv *inventory) { inv.aliases = []string{"alias/" + thisRun + "-sandbox-tfstate"} },
		"role":            func(inv *inventory) { inv.roles = []string{thisRun + "-sandbox-ci-plan"} },
	} {
		t.Run(name+"が残れば余剰にする", func(t *testing.T) {
			t.Parallel()

			inv := clean()
			add(&inv)

			out, err := check(t, inv)
			require.ErrorIs(t, err, errNG)
			assert.Contains(t, out, "❌ 余剰: 複製の接頭辞の資源")
			assert.NotContains(t, out, "✅ 複製の接頭辞")
		})
	}

	t.Run("残った資源は種類の決まった順に出す", func(t *testing.T) {
		t.Parallel()

		inv := clean()
		inv.roles = []string{"itsbx-r"}
		inv.aliases = []string{"alias/itsbx"}
		inv.buckets = []string{"itsbx-b", "itsbx-c"}

		out, err := check(t, inv)
		require.ErrorIs(t, err, errNG)
		bucket := strings.Index(out, "resource=s3-bucket; count=2")
		alias := strings.Index(out, "resource=kms-alias; count=1")
		role := strings.Index(out, "resource=iam-role; count=1")
		assert.True(t, bucket >= 0 && bucket < alias && alias < role, out)
	})

	t.Run("過去の run の鍵が削除待ちでなければ余剰にする", func(t *testing.T) {
		t.Parallel()

		inv := clean()
		inv.keys[2].state = "Enabled"

		out, err := check(t, inv)
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "診断: kind=residue; resource=kms-key; state=Enabled; count=1")
	})

	t.Run("過去の同じ run の削除待ちの鍵が宣言の本数の2本なら通す", func(t *testing.T) {
		t.Parallel()

		inv := clean()
		inv.keys = append(inv.keys, replicaKey{id: otherKey, run: pastRun, state: "PendingDeletion", deletion: now.Add(time.Hour)})

		out, err := check(t, inv)
		require.NoError(t, err)
		assert.Contains(t, out, "✅ 過去の run の鍵は、run ごとに削除待ちの宣言の本数以下で、予定日の前\n診断: kind=residue; resource=kms-key; state=PendingDeletion; count=2\n")
	})

	t.Run("過去の同じ run の削除待ちの鍵が3本なら、宣言の本数を超える1本を余剰にする", func(t *testing.T) {
		t.Parallel()

		inv := clean()
		inv.keys = append(inv.keys,
			replicaKey{id: otherKey, run: pastRun, state: "PendingDeletion", deletion: now.Add(time.Hour)},
			replicaKey{id: residentKey, run: pastRun, state: "PendingDeletion", deletion: now.Add(time.Hour)},
		)

		out, err := check(t, inv)
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "❌ 余剰: 過去の run の鍵が、削除待ちの宣言の本数を超えるか、削除待ちでない\n診断: kind=residue; resource=kms-key; state=PendingDeletion; count=1\n")
		assert.NotContains(t, out, "✅ 過去の run の鍵は")
	})

	t.Run("記録の外のこの run の鍵が残れば、記録した2本が揃っていても余剰にする", func(t *testing.T) {
		t.Parallel()

		inv := clean()
		inv.keys = append(inv.keys, replicaKey{id: otherKey, run: thisRun, state: "PendingDeletion", deletion: now.Add(30 * 24 * time.Hour)})

		out, err := check(t, inv)
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "❌ 余剰: この run の鍵が、記録した鍵のほかにも残っている\n診断: kind=residue; resource=kms-key; state=PendingDeletion; count=1\n")
	})

	t.Run("別々の過去の run の削除待ちの鍵は1本ずつなら通す", func(t *testing.T) {
		t.Parallel()

		inv := clean()
		inv.keys = append(inv.keys, replicaKey{id: otherKey, run: "itsb1a2b3c4b1", state: "PendingDeletion", deletion: now.Add(time.Hour)})

		out, err := check(t, inv)
		require.NoError(t, err)
		assert.Contains(t, out, "✅ 過去の run の鍵は")
		assert.Contains(t, out, "state=PendingDeletion; count=2")
	})

	t.Run("過去の run の鍵が予定日を過ぎて残れば NG（予定日ちょうども過ぎたと読む）", func(t *testing.T) {
		t.Parallel()

		inv := clean()
		inv.keys[2].deletion = now

		out, err := check(t, inv)
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "❌ 過去の run の鍵が、削除の予定日を過ぎて残っている")
	})

	t.Run("過去の run の鍵の予定日がいまの1秒後なら、過ぎていないと読む", func(t *testing.T) {
		t.Parallel()

		inv := clean()
		inv.keys[2].deletion = now.Add(time.Second)

		_, err := check(t, inv)
		require.NoError(t, err)
	})

	t.Run("過去の run の削除待ちの鍵の予定日が無ければ、過ぎたと読んで NG にする", func(t *testing.T) {
		t.Parallel()

		inv := clean()
		inv.keys[2].deletion = time.Time{}

		out, err := check(t, inv)
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "❌ 過去の run の鍵が、削除の予定日を過ぎて残っている")
	})

	t.Run("run の tag が形に当たらない鍵は、削除待ちでも余剰にする", func(t *testing.T) {
		t.Parallel()

		inv := clean()
		inv.keys = append(inv.keys,
			replicaKey{id: otherKey, run: "", state: "PendingDeletion", deletion: now.Add(time.Hour)},
			replicaKey{id: residentKey, run: "", state: "Enabled"},
		)

		out, err := check(t, inv)
		require.ErrorIs(t, err, errNG)
		assert.Equal(t, 2, strings.Count(out, "❌ 余剰: usecase の tag を持つが、run の tag が"))
		assert.Contains(t, out, "診断: kind=residue; resource=kms-key; state=Enabled; count=1")
		assert.Contains(t, out, "診断: kind=residue; resource=kms-key; state=PendingDeletion; count=1")
		assert.NotContains(t, out, "✅ 過去の run の鍵は")
	})

	t.Run("鍵が1本も見えなければ期待残存の欠けで NG にする", func(t *testing.T) {
		t.Parallel()

		out, err := check(t, inventory{})
		require.ErrorIs(t, err, errNG)
		assert.Equal(t, 2, strings.Count(out, "❌ この run の記録した鍵が見えない"))
	})
}

func Test_checkOwnKey(t *testing.T) {
	t.Parallel()

	due := now.Add(30 * 24 * time.Hour)
	recorded := []string{ownKey, outputKey}

	pending := func(id string, deletion time.Time) replicaKey {
		return replicaKey{id: id, run: thisRun, state: "PendingDeletion", deletion: deletion}
	}

	check := func(t *testing.T, keyIDs []string, own ...replicaKey) (string, error) {
		t.Helper()

		return runCheck(t, func(r *report) { checkOwnKey(r, testDecl(t), own, keyIDs, now) })
	}

	t.Run("記録した2本がどちらも削除待ちで窓の内側なら、2本と出して通す", func(t *testing.T) {
		t.Parallel()

		out, err := check(t, recorded, pending(ownKey, due), pending(outputKey, due))
		require.NoError(t, err)
		assert.Equal(t, "✅ この run の記録した鍵は、どれも削除待ちで、予定日が宣言の日数の窓の内側\n診断: kind=residue; resource=kms-key; state=PendingDeletion; count=2\n", out)
	})

	for name, d := range map[string]time.Time{"窓の前の端": due.Add(-24 * time.Hour), "窓の後の端": due.Add(24 * time.Hour)} {
		t.Run(name+"の予定日を受ける", func(t *testing.T) {
			t.Parallel()

			_, err := check(t, recorded, pending(ownKey, due), pending(outputKey, d))
			require.NoError(t, err)
		})
	}

	for name, d := range map[string]time.Time{
		"窓の前の端の1秒前": due.Add(-24*time.Hour - time.Second), "窓の後の端の1秒後": due.Add(24*time.Hour + time.Second), "予定日が無い（零値）": {},
	} {
		t.Run("出力の鍵が"+name+"の予定日なら、窓の外として NG にする", func(t *testing.T) {
			t.Parallel()

			out, err := check(t, recorded, pending(ownKey, due), pending(outputKey, d))
			require.ErrorIs(t, err, errNG)
			assert.Equal(t, "❌ この run の鍵の削除の予定日が、宣言の日数の窓の外\n診断: kind=residue; resource=kms-key; state=PendingDeletion; count=1\n", out)
		})
	}

	narrow := func(t *testing.T, offset time.Duration) error {
		t.Helper()

		d := testDecl(t)
		d.Residue[0].ToleranceHours = 1
		d.Residue[0].DeletionAfterDays = 7
		at := now.Add(7*24*time.Hour + offset)

		_, err := runCheck(t, func(r *report) {
			checkOwnKey(r, d, []replicaKey{pending(ownKey, at), pending(outputKey, at)}, recorded, now)
		})

		return err
	}

	t.Run("宣言の窓が1時間なら、7日後の1時間後（端）を受ける", func(t *testing.T) {
		t.Parallel()

		require.NoError(t, narrow(t, time.Hour))
	})

	t.Run("宣言の窓が1時間なら、7日後の2時間後を NG にする", func(t *testing.T) {
		t.Parallel()

		require.ErrorIs(t, narrow(t, 2*time.Hour), errNG)
	})

	t.Run("記録した鍵が削除待ちでなければ余剰にする", func(t *testing.T) {
		t.Parallel()

		out, err := check(t, recorded, replicaKey{id: ownKey, run: thisRun, state: "Enabled"}, pending(outputKey, due))
		require.ErrorIs(t, err, errNG)
		assert.Equal(t, "❌ 余剰: この run の鍵が削除待ちになっていない\n診断: kind=residue; resource=kms-key; state=Enabled; count=1\n", out)
	})

	t.Run("記録した鍵のほかのこの run の鍵を余剰にし、記録した鍵も確かめる", func(t *testing.T) {
		t.Parallel()

		out, err := check(t, recorded, pending(otherKey, due), pending(ownKey, due), pending(outputKey, due))
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "❌ 余剰: この run の鍵が、記録した鍵のほかにも残っている")
		assert.Contains(t, out, "✅ この run の記録した鍵は、どれも削除待ちで")
	})

	t.Run("記録した出力の鍵が見えなければ、期待残存の欠けにする", func(t *testing.T) {
		t.Parallel()

		out, err := check(t, recorded, pending(ownKey, due))
		require.ErrorIs(t, err, errNG)
		assert.Equal(t, "❌ この run の記録した鍵が見えない（期待残存の欠け）\n診断: kind=residue; resource=kms-key; count=0\n", out)
	})

	t.Run("記録した鍵が1本も無く別の鍵だけなら、2本の欠けと余剰にする", func(t *testing.T) {
		t.Parallel()

		out, err := check(t, recorded, pending(otherKey, due))
		require.ErrorIs(t, err, errNG)
		assert.Equal(t, 2, strings.Count(out, "❌ この run の記録した鍵が見えない"))
		assert.Contains(t, out, "❌ 余剰: この run の鍵が、記録した鍵のほかにも残っている")
	})

	t.Run("記録が無く、この run の鍵も無ければ通す", func(t *testing.T) {
		t.Parallel()

		out, err := check(t, nil)
		require.NoError(t, err)
		assert.Equal(t, "✅ 記録が無く、この run の鍵も見えない（apply が鍵を作る前に止まった）\n診断: kind=residue; resource=kms-key; count=0\n", out)
	})

	t.Run("記録が無く、この run の鍵が1本なら、それを記録した鍵として確かめる", func(t *testing.T) {
		t.Parallel()

		out, err := check(t, nil, pending(otherKey, due))
		require.NoError(t, err)
		assert.Contains(t, out, "state=PendingDeletion; count=1")
	})

	t.Run("記録が無く、この run の鍵が宣言の本数の2本なら、どちらも確かめる", func(t *testing.T) {
		t.Parallel()

		out, err := check(t, nil, pending(otherKey, due), pending(ownKey, due))
		require.NoError(t, err)
		assert.Contains(t, out, "✅ この run の記録した鍵は、どれも削除待ちで")
		assert.Contains(t, out, "state=PendingDeletion; count=2")
	})

	t.Run("記録が無く、この run の鍵が1本でも削除待ちでなければ余剰にする", func(t *testing.T) {
		t.Parallel()

		_, err := check(t, nil, replicaKey{id: otherKey, run: thisRun, state: "Enabled"})
		require.ErrorIs(t, err, errNG)
	})

	t.Run("記録が無く、この run の鍵が宣言の本数を超える3本なら余剰にする", func(t *testing.T) {
		t.Parallel()

		out, err := check(t, nil, pending(otherKey, due), pending(ownKey, due), pending(outputKey, due))
		require.ErrorIs(t, err, errNG)
		assert.Equal(t, "❌ 余剰: 記録が無く、この run の鍵が宣言の本数を超えて残っている\n診断: kind=residue; resource=kms-key; count=3\n", out)
	})
}

func Test_residueFields(t *testing.T) {
	t.Parallel()

	t.Run("空の状態は欄に入れない", func(t *testing.T) {
		t.Parallel()

		out, err := runCheck(t, func(r *report) { r.ok("x", residueFields("s3-bucket", "", 2)...) })
		require.NoError(t, err)
		assert.Contains(t, out, "診断: kind=residue; resource=s3-bucket; count=2\n")
	})

	t.Run("照合が数えるどの種類も、診断の行で伏せずに出せる", func(t *testing.T) {
		t.Parallel()

		for _, rt := range declaredKinds(testDecl(t)) {
			out, err := runCheck(t, func(r *report) { r.ok("x", residueFields(rt, "PendingDeletion", 1)...) })
			require.NoError(t, err)
			assert.Contains(t, out, "resource="+rt+";", rt)
			assert.NotContains(t, out, "masked=", rt)
		}
	})

	t.Run("語彙の外の状態は伏せて数える", func(t *testing.T) {
		t.Parallel()

		out, err := runCheck(t, func(r *report) { r.ok("x", residueFields("kms-key", "Unknown state", 1)...) })
		require.NoError(t, err)
		assert.Contains(t, out, "診断: kind=residue; resource=kms-key; count=1\n")
		assert.Contains(t, out, "診断: masked=1\n")
	})
}

func Test_countPrefix(t *testing.T) {
	t.Parallel()

	t.Run("接頭辞で始まる名前だけを数える", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, 2, countPrefix([]string{"a-1", "a-2", "b-a-3", "a"}, "a-"))
	})

	t.Run("名前が無ければ0", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, 0, countPrefix(nil, "a-"))
	})
}

func Test_checkRecorded(t *testing.T) {
	t.Parallel()

	recorded := func() inventory {
		rec := testRecord()

		return inventory{
			buckets: append(rec.buckets(), pastRun+"-sandbox-tfstate-x"),
			aliases: rec.Resources["kms-alias"],
			roles:   rec.Resources["iam-role"],
			keys:    []replicaKey{{id: ownKey, run: thisRun, state: "Enabled"}, {id: outputKey, run: thisRun, state: "Enabled"}},
		}
	}

	t.Run("記録した名前と鍵がすべて見えれば、その数を出して通す", func(t *testing.T) {
		t.Parallel()

		out, err := runCheck(t, func(r *report) { checkRecorded(r, testDecl(t), testRecord(), recorded(), thisRun) })
		require.NoError(t, err)
		assert.Equal(t, "✅ 記録した資源が、すべてこの run の資源として見える\n診断: kind=residue; count=11\n", out)
	})

	for name, c := range map[string]struct {
		edit     func(inv *inventory)
		resource string
	}{
		"Bucket が1つ欠ける":        {func(inv *inventory) { inv.buckets = inv.buckets[1:] }, "s3-bucket"},
		"alias が別の名前":          {func(inv *inventory) { inv.aliases[0] = "alias/" + thisRun + "-sandbox-other" }, "kms-alias"},
		"出力の鍵の alias が欠ける":     {func(inv *inventory) { inv.aliases = inv.aliases[:1] }, "kms-alias"},
		"出力の鍵が欠ける":             {func(inv *inventory) { inv.keys = inv.keys[:1] }, "kms-key"},
		"出力の鍵が削除待ち":            {func(inv *inventory) { inv.keys[1].state = "PendingDeletion" }, "kms-key"},
		"role が1つ欠ける":          {func(inv *inventory) { inv.roles = inv.roles[:3] }, "iam-role"},
		"記録した鍵が削除待ち":           {func(inv *inventory) { inv.keys[0].state = "PendingDeletion" }, "kms-key"},
		"記録した鍵の run の tag が違う": {func(inv *inventory) { inv.keys[0].run = pastRun }, "kms-key"},
		"見える鍵が別の鍵":             {func(inv *inventory) { inv.keys[0].id = otherKey }, "kms-key"},
	} {
		t.Run(name+"なら、その種類の欠けを NG にする", func(t *testing.T) {
			t.Parallel()

			inv := recorded()
			c.edit(&inv)

			out, err := runCheck(t, func(r *report) { checkRecorded(r, testDecl(t), testRecord(), inv, thisRun) })
			require.ErrorIs(t, err, errNG)
			assert.Equal(t, "❌ 記録した資源が、この run の資源として見えない\n診断: kind=residue; resource="+c.resource+"; count=1\n", out)
		})
	}

	t.Run("何も見えなければ、すべての種類を NG にする", func(t *testing.T) {
		t.Parallel()

		out, err := runCheck(t, func(r *report) { checkRecorded(r, testDecl(t), testRecord(), inventory{}, thisRun) })
		require.ErrorIs(t, err, errNG)
		assert.Equal(t, 4, strings.Count(out, "❌"))
		assert.Contains(t, out, "resource=s3-bucket; count=3")
		assert.Contains(t, out, "resource=iam-role; count=4")
		assert.Contains(t, out, "resource=kms-alias; count=2")
		assert.Contains(t, out, "resource=kms-key; count=2")
	})
}

func Test_countMissing(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		want, got []string
		n         int
	}{
		"すべて在る":        {[]string{"a", "b"}, []string{"b", "a", "c"}, 0},
		"1つ欠ける":        {[]string{"a", "b"}, []string{"a"}, 1},
		"接頭辞が同じでも別の名前": {[]string{"a"}, []string{"ab"}, 1},
		"期待が空":         {nil, []string{"a"}, 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, c.n, countMissing(c.want, c.got))
		})
	}
}

func Test_job_present(t *testing.T) {
	t.Parallel()

	presentResponses := func(t *testing.T) map[string]result {
		t.Helper()

		rec := testRecord()
		r := destroyed(t)
		r["s3api list-buckets"] = names(t, "Buckets", "Name", rec.buckets()...)
		r["kms list-aliases"] = names(t, "Aliases", "AliasName", rec.Resources["kms-alias"]...)
		r["iam list-roles"] = names(t, "Roles", "RoleName", rec.Resources["iam-role"]...)
		key(t, r, ownKey, "CUSTOMER", "Enabled", time.Time{}, replicaTags(thisRun))
		key(t, r, outputKey, "CUSTOMER", "Enabled", time.Time{}, replicaTags(thisRun))

		return r
	}

	t.Run("記録があれば、数と記録の名前の両方を照らす", func(t *testing.T) {
		t.Parallel()

		out, err, res := runJob(t, newHarness(t, presentResponses(t)).withRecord(t, testRecord()), awsOpts("present"), (*job).present)
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Contains(t, out, "✅ 記録した資源が、すべてこの run の資源として見える")
	})

	t.Run("記録が無ければ、数だけを照らし、そのことを出す", func(t *testing.T) {
		t.Parallel()

		out, err, res := runJob(t, newHarness(t, presentResponses(t)), awsOpts("present"), (*job).present)
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Contains(t, out, "⚠️ apply の記録が無いので、記録した名前との突き合わせをしない")
		assert.NotContains(t, out, "記録した資源が")
	})

	t.Run("読めない記録は errRecord で、aws を起動しない", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)
		h.fs.files[work+"/record.json"] = []byte("x")

		_, err, _ := runJob(t, h, awsOpts("present"), (*job).present)
		require.ErrorIs(t, err, errRecord)
		assert.Empty(t, h.aws.calls)
	})

	t.Run("列挙が読めなければ確かめの行を出さない", func(t *testing.T) {
		t.Parallel()

		r := presentResponses(t)
		r["kms list-keys"] = result{err: errAWS}

		out, err, _ := runJob(t, newHarness(t, r).withRecord(t, testRecord()), awsOpts("present"), (*job).present)
		require.ErrorIs(t, err, errAWS)
		assert.Empty(t, out)
	})
}

func Test_job_residue(t *testing.T) {
	t.Parallel()

	t.Run("記録の鍵 ID で照らす", func(t *testing.T) {
		t.Parallel()

		out, err, res := runJob(t, newHarness(t, destroyed(t)).withRecord(t, testRecord()), awsOpts("residue"), (*job).residue)
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Contains(t, out, "✅ この run の記録した鍵は、どれも削除待ちで")
	})

	t.Run("記録が無ければ、この run の鍵を run の tag で照らし、そのことを出す", func(t *testing.T) {
		t.Parallel()

		out, err, res := runJob(t, newHarness(t, destroyed(t)), awsOpts("residue"), (*job).residue)
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Contains(t, out, "⚠️ apply の記録が無いので、この run の鍵を run の tag で照らす")
		assert.Contains(t, out, "✅ この run の記録した鍵は、どれも削除待ちで")
	})

	t.Run("記録の鍵と違う鍵が残れば NG", func(t *testing.T) {
		t.Parallel()

		rec := testRecord()
		withStateKey(&rec, otherKey)

		_, err, res := runJob(t, newHarness(t, destroyed(t)).withRecord(t, rec), awsOpts("residue"), (*job).residue)
		require.NoError(t, err)
		require.ErrorIs(t, res, errNG)
	})

	t.Run("記録の region が -region と違えば、aws を起動せず errRecord", func(t *testing.T) {
		t.Parallel()

		o := awsOpts("residue")
		o.region = "us-east-1"
		h := newHarness(t, nil).withRecord(t, testRecord())

		_, err, _ := runJob(t, h, o, (*job).residue)
		require.ErrorIs(t, err, errRecord)
		assert.Empty(t, h.aws.calls)
	})
}

func Test_sumValues(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		m    map[string]int
		want int
	}{
		"空":           {map[string]int{}, 0},
		"run ごとの本数の和": {map[string]int{"a": 2, "b": 1}, 3},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, tc.want, sumValues(tc.m))
		})
	}
}
