package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica/replicatest"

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
		f := replicatest.NewFakeAWS(t, r)

		inv, err := enumerate(f.Run, testDecl(t), region, nil)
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
		}, f.Calls)
	})

	for call, list := range map[string]string{"s3api list-buckets": "Buckets", "kms list-aliases": "Aliases", "iam list-roles": "Roles", "kms list-keys": "Keys"} {
		t.Run(call+" の応答が空なら、0件の列挙を成功にせず replica.ErrResponse", func(t *testing.T) {
			t.Parallel()

			r := destroyed(t)
			r[call] = replicatest.Result{Out: `{"` + list + `":[]}`}

			_, err := enumerate(replicatest.NewFakeAWS(t, r).Run, testDecl(t), region, nil)
			require.ErrorIs(t, err, replica.ErrResponse)
		})
	}

	for _, call := range []string{"s3api list-buckets", "kms list-aliases", "iam list-roles", "kms list-keys"} {
		t.Run(call+" の失敗は0件と読まずに返す", func(t *testing.T) {
			t.Parallel()

			r := destroyed(t)
			r[call] = replicatest.Result{Err: replica.ErrAWS}

			_, err := enumerate(replicatest.NewFakeAWS(t, r).Run, testDecl(t), region, nil)
			require.ErrorIs(t, err, replica.ErrAWS)
		})
	}
}

func Test_listNames(t *testing.T) {
	t.Parallel()

	call := func(t *testing.T, r replicatest.Result) ([]string, error) {
		t.Helper()

		return listNames(replicatest.NewFakeAWS(t, map[string]replicatest.Result{"s3api list-buckets": r}).Run, "Buckets", "Name", "itsb", false, "s3api", "list-buckets")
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

	t.Run("空の list は、常駐の資源も見えない列挙の退化として replica.ErrResponse", func(t *testing.T) {
		t.Parallel()

		_, err := call(t, replicatest.Result{Out: `{"Buckets":[]}`})
		require.ErrorIs(t, err, replica.ErrResponse)
	})

	t.Run("emptyOK でない一覧は、null の続きの頁の欄を、続きが無いと読む", func(t *testing.T) {
		t.Parallel()

		got, err := call(t, replicatest.Result{Out: `{"Buckets":[{"Name":"itsbx-a"}],"ContinuationToken":null,"IsTruncated":null}`})
		require.NoError(t, err)
		assert.Equal(t, []string{"itsbx-a"}, got)
	})

	lenient := func(t *testing.T, body string) ([]string, error) {
		t.Helper()

		f := replicatest.NewFakeAWS(t, map[string]replicatest.Result{"logs describe-log-groups": {Out: body}})

		return listNames(f.Run, "logGroups", "logGroupName", "itae", true, "logs", "describe-log-groups")
	}

	t.Run("emptyOK なら、空の list を0件として返す", func(t *testing.T) {
		t.Parallel()

		got, err := lenient(t, `{"logGroups":[]}`)
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	for name, body := range map[string]string{
		"list の欄が無い":       `{}`,
		"list の欄が null":    `{"logGroups":null}`,
		"続きの頁（nextToken）":  `{"logGroups":[],"nextToken":"t"}`,
		"nextToken が null": `{"logGroups":[],"nextToken":null}`,
		"name の欄が無い要素":     `{"logGroups":[{"arn":"x"}]}`,
		"空の出力":             ``,
	} {
		t.Run("emptyOK でも、"+name+"なら replica.ErrResponse", func(t *testing.T) {
			t.Parallel()

			_, err := lenient(t, body)
			require.ErrorIs(t, err, replica.ErrResponse)
		})
	}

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
		t.Run(name+"なら replica.ErrResponse", func(t *testing.T) {
			t.Parallel()

			_, err := call(t, replicatest.Result{Out: body})
			require.ErrorIs(t, err, replica.ErrResponse)
		})
	}

	t.Run("aws の失敗はそのまま返す", func(t *testing.T) {
		t.Parallel()

		_, err := call(t, replicatest.Result{Err: replica.ErrAWS})
		require.ErrorIs(t, err, replica.ErrAWS)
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
		"nextToken が在る（logs の応答の綴り）":        {`{"nextToken":"t"}`, true},
		"nextToken が空":                      {`{"logGroups":[],"nextToken":""}`, false},
		"nextToken が null":                  {`{"logGroups":[],"nextToken":null}`, true},
		"NextMarker が null":                 {`{"NextMarker":null}`, true},
		"IsTruncated が null":                {`{"IsTruncated":null}`, true},
		"IsTruncated が真偽値でない":               {`{"IsTruncated":"no"}`, true},
		"Marker が文字列でない":                    {`{"Marker":1}`, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var body map[string]json.RawMessage
			require.NoError(t, json.Unmarshal([]byte(c.body), &body))
			assert.Equal(t, c.want, truncated(body, true))
		})
	}
}

func Test_truncated_lenient(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		body string
		want bool
	}{
		"IsTruncated が null":       {`{"IsTruncated":null}`, false},
		"NextMarker が null":        {`{"NextMarker":null}`, false},
		"NextToken が null":         {`{"Buckets":[],"NextToken":null}`, false},
		"IsTruncated が true":       {`{"IsTruncated":true}`, true},
		"Marker が在る":               {`{"Marker":"m"}`, true},
		"Marker が文字列でない":           {`{"Marker":1}`, true},
		"IsTruncated が真偽値でない":      {`{"IsTruncated":"no"}`, true},
		"IsTruncated が false で空の欄": {`{"IsTruncated":false,"Marker":""}`, false},
	} {
		t.Run("strict でなければ、"+name, func(t *testing.T) {
			t.Parallel()

			var body map[string]json.RawMessage
			require.NoError(t, json.Unmarshal([]byte(c.body), &body))
			assert.Equal(t, c.want, truncated(body, false))
		})
	}
}

func Test_readKeys(t *testing.T) {
	t.Parallel()

	t.Run("usecase の tag が違う鍵を数えず、run の tag が複製の形でない鍵は run を空にして返す", func(t *testing.T) {
		t.Parallel()

		r := map[string]replicatest.Result{"kms list-keys": listKeys(t, ownKey, otherKey, pastKey)}
		key(t, r, ownKey, "CUSTOMER", "Enabled", time.Time{}, map[string]string{"tabp:run": thisRun, "tabp:usecase": "ops-notification"})
		key(t, r, otherKey, "CUSTOMER", "Enabled", time.Time{}, map[string]string{"tabp:run": "it123451", "tabp:usecase": "state-backend"})
		key(t, r, pastKey, "CUSTOMER", "Enabled", time.Time{}, replicaTags(pastRun))

		got, err := readKeys(replicatest.NewFakeAWS(t, r).Run, testDecl(t), region)
		require.NoError(t, err)
		require.Len(t, got, 2)
		assert.Equal(t, replicaKey{id: otherKey, run: "", state: "Enabled"}, got[0])
		assert.Equal(t, replicaKey{id: pastKey, run: pastRun, state: "Enabled"}, got[1])
	})

	t.Run("鍵の一覧の続きの頁の欄が null でも、続きが無いと読む", func(t *testing.T) {
		t.Parallel()

		r := map[string]replicatest.Result{"kms list-keys": {Out: `{"Keys":[{"KeyId":"` + pastKey + `"}],"Truncated":null,"NextMarker":null}`}}
		key(t, r, pastKey, "CUSTOMER", "Enabled", time.Time{}, replicaTags(pastRun))

		got, err := readKeys(replicatest.NewFakeAWS(t, r).Run, testDecl(t), region)
		require.NoError(t, err)
		require.Len(t, got, 1)
	})

	t.Run("run の tag が無い鍵も run を空にして返す", func(t *testing.T) {
		t.Parallel()

		r := map[string]replicatest.Result{"kms list-keys": listKeys(t, otherKey)}
		key(t, r, otherKey, "CUSTOMER", "Enabled", time.Time{}, map[string]string{"tabp:usecase": "state-backend"})

		got, err := readKeys(replicatest.NewFakeAWS(t, r).Run, testDecl(t), region)
		require.NoError(t, err)
		assert.Equal(t, []replicaKey{{id: otherKey, run: "", state: "Enabled"}}, got)
	})

	t.Run("鍵の一覧に続きの頁が在れば、鍵を読まずに replica.ErrResponse", func(t *testing.T) {
		t.Parallel()

		for _, page := range []string{`"Truncated":true,"NextMarker":"m"`, `"NextMarker":"m"`, `"Truncated":true`} {
			r := map[string]replicatest.Result{"kms list-keys": {Out: `{"Keys":[{"KeyId":"` + ownKey + `"}],` + page + `}`}}
			_, err := readKeys(replicatest.NewFakeAWS(t, r).Run, testDecl(t), region)
			require.ErrorIs(t, err, replica.ErrResponse, page)
		}
	})

	t.Run("続きの頁を示さない一覧（Truncated が false で NextMarker が空）は読み進める", func(t *testing.T) {
		t.Parallel()

		r := map[string]replicatest.Result{"kms list-keys": {Out: `{"Keys":[{"KeyId":"` + awsKey + `"}],"Truncated":false,"NextMarker":""}`}}
		key(t, r, awsKey, "AWS", "Enabled", time.Time{}, nil)
		delete(r, "kms list-resource-tags "+awsKey)

		got, err := readKeys(replicatest.NewFakeAWS(t, r).Run, testDecl(t), region)
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	t.Run("AWS 管理の鍵は tag を読まない", func(t *testing.T) {
		t.Parallel()

		r := map[string]replicatest.Result{"kms list-keys": listKeys(t, awsKey)}
		key(t, r, awsKey, "AWS", "Enabled", time.Time{}, nil)
		delete(r, "kms list-resource-tags "+awsKey)

		got, err := readKeys(replicatest.NewFakeAWS(t, r).Run, testDecl(t), region)
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	for name, broken := range map[string]func(r map[string]replicatest.Result){
		"list-keys の失敗": func(r map[string]replicatest.Result) { r["kms list-keys"] = replicatest.Result{Err: replica.ErrAWS} },
		"describe-key の失敗": func(r map[string]replicatest.Result) {
			r["kms describe-key "+ownKey] = replicatest.Result{Err: replica.ErrAWS}
		},
		"list-resource-tags の失敗": func(r map[string]replicatest.Result) {
			r["kms list-resource-tags "+ownKey] = replicatest.Result{Err: replica.ErrAWS}
		},
	} {
		t.Run(name+"は0件と読まずに返す", func(t *testing.T) {
			t.Parallel()

			r := map[string]replicatest.Result{"kms list-keys": listKeys(t, ownKey)}
			key(t, r, ownKey, "CUSTOMER", "Enabled", time.Time{}, replicaTags(thisRun))
			broken(r)

			_, err := readKeys(replicatest.NewFakeAWS(t, r).Run, testDecl(t), region)
			require.ErrorIs(t, err, replica.ErrAWS)
		})
	}

	for name, body := range map[string]string{"Keys の欄が無い": `{}`, "Keys が空": `{"Keys":[]}`, "JSON でない": `x`, "空の出力": ``} {
		t.Run("list-keys の応答の"+name+"なら replica.ErrResponse", func(t *testing.T) {
			t.Parallel()

			_, err := readKeys(replicatest.NewFakeAWS(t, map[string]replicatest.Result{"kms list-keys": {Out: body}}).Run, testDecl(t), region)
			require.ErrorIs(t, err, replica.ErrResponse)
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

func runCheck(t *testing.T, check func(r *replica.Report)) (string, error) {
	t.Helper()

	var out bytes.Buffer

	r := replica.NewReport(&out)
	check(r)
	assertPublic(t, out.String())

	return out.String(), r.Result()
}

func Test_checkPresent(t *testing.T) {
	t.Parallel()

	t.Run("この run の資源が宣言の数だけ在れば通す", func(t *testing.T) {
		t.Parallel()

		out, err := runCheck(t, func(r *replica.Report) { checkPresent(r, testDecl(t), applied(), thisRun) })
		require.NoError(t, err)
		assert.Equal(t, 4, strings.Count(out, "✅"))
		assert.Contains(t, out, "診断: kind=residue; resource=s3-bucket; count=3")
		assert.Contains(t, out, "診断: kind=residue; resource=iam-role; count=4")
	})

	t.Run("run の値が接頭辞になる別の run の資源を数えない", func(t *testing.T) {
		t.Parallel()

		inv := applied()
		inv.buckets = append(inv.buckets, thisRun+"0-sandbox-tfstate-x")

		_, err := runCheck(t, func(r *replica.Report) { checkPresent(r, testDecl(t), inv, thisRun) })
		require.NoError(t, err)
	})

	t.Run("run の値が接頭辞になる別の run の alias と role を数えない", func(t *testing.T) {
		t.Parallel()

		d := testDecl(t)
		d = withCounts(t, d, map[string]int{"kms-alias": 2, "iam-role": 1})
		inv := applied()
		inv.aliases = append(inv.aliases, "alias/"+thisRun+"0-sandbox-tfstate")
		inv.roles = []string{thisRun + "-sandbox-ci-plan", thisRun + "0-sandbox-ci-plan"}

		out, err := runCheck(t, func(r *replica.Report) { checkPresent(r, d, inv, thisRun) })
		require.NoError(t, err)
		assert.Contains(t, out, "resource=kms-alias; count=2")
		assert.Contains(t, out, "resource=iam-role; count=1")
	})

	t.Run("過去の run の Enabled の鍵を、この run の鍵として数えない", func(t *testing.T) {
		t.Parallel()

		inv := applied()
		inv.keys = append(inv.keys, replicaKey{id: otherKey, run: pastRun, state: "Enabled"})

		out, err := runCheck(t, func(r *replica.Report) { checkPresent(r, testDecl(t), inv, thisRun) })
		require.NoError(t, err)
		assert.Contains(t, out, "resource=kms-key; count=2")
	})

	t.Run("宣言に無い種類は照らさず、行を出さない", func(t *testing.T) {
		t.Parallel()

		d := testDecl(t)
		d = withCounts(t, d, map[string]int{"kms-key": 2})

		out, err := runCheck(t, func(r *replica.Report) { checkPresent(r, d, applied(), thisRun) })
		require.NoError(t, err)
		assert.Equal(t, 1, strings.Count(out, "✅"))
		assert.NotContains(t, out, "s3-bucket")
	})

	t.Run("何も見えなければ宣言のすべての種類を NG にする", func(t *testing.T) {
		t.Parallel()

		out, err := runCheck(t, func(r *replica.Report) { checkPresent(r, testDecl(t), inventory{}, thisRun) })
		require.ErrorIs(t, err, replica.ErrNG)
		assert.Equal(t, 4, strings.Count(out, "❌"))
		assert.Contains(t, out, "診断: kind=residue; resource=kms-key; count=0")
		assert.Contains(t, out, "診断: kind=residue; resource=iam-role; count=0")
	})

	t.Run("鍵が削除待ちなら数えない", func(t *testing.T) {
		t.Parallel()

		inv := applied()
		inv.keys[0].state = "PendingDeletion"

		out, err := runCheck(t, func(r *replica.Report) { checkPresent(r, testDecl(t), inv, thisRun) })
		require.ErrorIs(t, err, replica.ErrNG)
		assert.Contains(t, out, "診断: kind=residue; resource=kms-key; count=1")
	})

	t.Run("この run の鍵が宣言より多く見えれば NG にする", func(t *testing.T) {
		t.Parallel()

		inv := applied()
		inv.keys = append(inv.keys, replicaKey{id: otherKey, run: thisRun, state: "Enabled"})

		out, err := runCheck(t, func(r *replica.Report) { checkPresent(r, testDecl(t), inv, thisRun) })
		require.ErrorIs(t, err, replica.ErrNG)
		assert.Contains(t, out, "診断: kind=residue; resource=kms-key; count=3")
	})

	t.Run("宣言より多く見えても NG にする", func(t *testing.T) {
		t.Parallel()

		inv := applied()
		inv.aliases = append(inv.aliases, "alias/"+thisRun+"-sandbox-extra")

		out, err := runCheck(t, func(r *replica.Report) { checkPresent(r, testDecl(t), inv, thisRun) })
		require.ErrorIs(t, err, replica.ErrNG)
		assert.Contains(t, out, "診断: kind=residue; resource=kms-alias; count=3")
	})

	t.Run("宣言の role の数も数える", func(t *testing.T) {
		t.Parallel()

		d := testDecl(t)
		d = withCounts(t, d, map[string]int{"iam-role": 2})
		inv := inventory{roles: []string{thisRun + "-sandbox-ci-plan", thisRun + "-sandbox-ci-apply", pastRun + "-sandbox-ci-plan"}}

		out, err := runCheck(t, func(r *replica.Report) { checkPresent(r, d, inv, thisRun) })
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

		return runCheck(t, func(r *replica.Report) {
			checkResidue(r, testDecl(t), inv, thisRun, []string{ownKey, outputKey}, now, true)
		})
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
			require.ErrorIs(t, err, replica.ErrNG)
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
		require.ErrorIs(t, err, replica.ErrNG)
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
		require.ErrorIs(t, err, replica.ErrNG)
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
		require.ErrorIs(t, err, replica.ErrNG)
		assert.Contains(t, out, "❌ 余剰: 過去の run の鍵が、削除待ちの宣言の本数を超えるか、削除待ちでない\n診断: kind=residue; resource=kms-key; state=PendingDeletion; count=1\n")
		assert.NotContains(t, out, "✅ 過去の run の鍵は")
	})

	t.Run("記録の外のこの run の鍵が残れば、記録した2本が揃っていても余剰にする", func(t *testing.T) {
		t.Parallel()

		inv := clean()
		inv.keys = append(inv.keys, replicaKey{id: otherKey, run: thisRun, state: "PendingDeletion", deletion: now.Add(30 * 24 * time.Hour)})

		out, err := check(t, inv)
		require.ErrorIs(t, err, replica.ErrNG)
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
		require.ErrorIs(t, err, replica.ErrNG)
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
		require.ErrorIs(t, err, replica.ErrNG)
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
		require.ErrorIs(t, err, replica.ErrNG)
		assert.Equal(t, 2, strings.Count(out, "❌ 余剰: usecase の tag を持つが、run の tag が"))
		assert.Contains(t, out, "診断: kind=residue; resource=kms-key; state=Enabled; count=1")
		assert.Contains(t, out, "診断: kind=residue; resource=kms-key; state=PendingDeletion; count=1")
		assert.NotContains(t, out, "✅ 過去の run の鍵は")
	})

	t.Run("鍵が1本も見えなければ期待残存の欠けで NG にする", func(t *testing.T) {
		t.Parallel()

		out, err := check(t, inventory{})
		require.ErrorIs(t, err, replica.ErrNG)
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

		return runCheck(t, func(r *replica.Report) { checkOwnKey(r, testDecl(t), own, keyIDs, now) })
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
			require.ErrorIs(t, err, replica.ErrNG)
			assert.Equal(t, "❌ この run の鍵の削除の予定日が、宣言の日数の窓の外\n診断: kind=residue; resource=kms-key; state=PendingDeletion; count=1\n", out)
		})
	}

	narrow := func(t *testing.T, offset time.Duration) error {
		t.Helper()

		d := testDecl(t)
		d.Residue[0].ToleranceHours = 1
		d.Residue[0].DeletionAfterDays = 7
		at := now.Add(7*24*time.Hour + offset)

		_, err := runCheck(t, func(r *replica.Report) {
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

		require.ErrorIs(t, narrow(t, 2*time.Hour), replica.ErrNG)
	})

	t.Run("記録した鍵が削除待ちでなければ余剰にする", func(t *testing.T) {
		t.Parallel()

		out, err := check(t, recorded, replicaKey{id: ownKey, run: thisRun, state: "Enabled"}, pending(outputKey, due))
		require.ErrorIs(t, err, replica.ErrNG)
		assert.Equal(t, "❌ 余剰: この run の鍵が削除待ちになっていない\n診断: kind=residue; resource=kms-key; state=Enabled; count=1\n", out)
	})

	t.Run("記録した鍵のほかのこの run の鍵を余剰にし、記録した鍵も確かめる", func(t *testing.T) {
		t.Parallel()

		out, err := check(t, recorded, pending(otherKey, due), pending(ownKey, due), pending(outputKey, due))
		require.ErrorIs(t, err, replica.ErrNG)
		assert.Contains(t, out, "❌ 余剰: この run の鍵が、記録した鍵のほかにも残っている")
		assert.Contains(t, out, "✅ この run の記録した鍵は、どれも削除待ちで")
	})

	t.Run("記録した出力の鍵が見えなければ、期待残存の欠けにする", func(t *testing.T) {
		t.Parallel()

		out, err := check(t, recorded, pending(ownKey, due))
		require.ErrorIs(t, err, replica.ErrNG)
		assert.Equal(t, "❌ この run の記録した鍵が見えない（期待残存の欠け）\n診断: kind=residue; resource=kms-key; count=0\n", out)
	})

	t.Run("記録した鍵が1本も無く別の鍵だけなら、2本の欠けと余剰にする", func(t *testing.T) {
		t.Parallel()

		out, err := check(t, recorded, pending(otherKey, due))
		require.ErrorIs(t, err, replica.ErrNG)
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
		require.ErrorIs(t, err, replica.ErrNG)
	})

	t.Run("記録が無く、この run の鍵が宣言の本数を超える3本なら余剰にする", func(t *testing.T) {
		t.Parallel()

		out, err := check(t, nil, pending(otherKey, due), pending(ownKey, due), pending(outputKey, due))
		require.ErrorIs(t, err, replica.ErrNG)
		assert.Equal(t, "❌ 余剰: 記録が無く、この run の鍵が宣言の本数を超えて残っている\n診断: kind=residue; resource=kms-key; count=3\n", out)
	})
}

func Test_residueFields(t *testing.T) {
	t.Parallel()

	t.Run("空の状態は欄に入れない", func(t *testing.T) {
		t.Parallel()

		out, err := runCheck(t, func(r *replica.Report) { r.OK("x", residueFields("s3-bucket", "", 2)...) })
		require.NoError(t, err)
		assert.Contains(t, out, "診断: kind=residue; resource=s3-bucket; count=2\n")
	})

	t.Run("照合が数えるどの種類も、診断の行で伏せずに出せる", func(t *testing.T) {
		t.Parallel()

		for _, rt := range testDecl(t).DeclaredKinds() {
			out, err := runCheck(t, func(r *replica.Report) { r.OK("x", residueFields(rt, "PendingDeletion", 1)...) })
			require.NoError(t, err)
			assert.Contains(t, out, "resource="+rt+";", rt)
			assert.NotContains(t, out, "masked=", rt)
		}
	})

	t.Run("語彙の外の状態は伏せて数える", func(t *testing.T) {
		t.Parallel()

		out, err := runCheck(t, func(r *replica.Report) { r.OK("x", residueFields("kms-key", "Unknown state", 1)...) })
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
			buckets: append(rec.Buckets(), pastRun+"-sandbox-tfstate-x"),
			aliases: rec.Resources["kms-alias"],
			roles:   rec.Resources["iam-role"],
			keys:    []replicaKey{{id: ownKey, run: thisRun, state: "Enabled"}, {id: outputKey, run: thisRun, state: "Enabled"}},
		}
	}

	t.Run("記録した名前と鍵がすべて見えれば、その数を出して通す", func(t *testing.T) {
		t.Parallel()

		out, err := runCheck(t, func(r *replica.Report) { checkRecorded(r, testDecl(t), testRecord(), recorded(), thisRun) })
		require.NoError(t, err)
		assert.Equal(t, "✅ 記録した資源が、すべてこの run の資源として見える\n診断: kind=residue; count=11\n", out)
	})

	t.Run("照らす名前と鍵が記録に無ければ（ID で見分ける種類だけの宣言）、通った行を出さない", func(t *testing.T) {
		t.Parallel()

		for name, inv := range map[string]inventory{"VPC が見える": {tagged: map[string][]ec2Item{"vpc": items(netVPC)}}, "VPC が消えた": {}} {
			out, err := runCheck(t, func(r *replica.Report) { checkRecorded(r, vpcOnlyDecl(t), vpcOnlyRecord(), inv, netRun) })
			require.NoError(t, err, name)
			assert.Empty(t, out, name)
		}
	})

	t.Run("ID で見分ける種類と名前の種類を持つ宣言は、照らした名前の数だけを出す", func(t *testing.T) {
		t.Parallel()

		out, err := runCheck(t, func(r *replica.Report) {
			checkRecorded(r, networkDecl(t), netRecord(), inventory{topics: []string{netTopic}}, netRun)
		})
		require.NoError(t, err)
		assert.Equal(t, "✅ 記録した資源が、すべてこの run の資源として見える\n診断: kind=residue; count=1\n", out)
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

			out, err := runCheck(t, func(r *replica.Report) { checkRecorded(r, testDecl(t), testRecord(), inv, thisRun) })
			require.ErrorIs(t, err, replica.ErrNG)
			assert.Equal(t, "❌ 記録した資源が、この run の資源として見えない\n診断: kind=residue; resource="+c.resource+"; count=1\n", out)
		})
	}

	t.Run("何も見えなければ、すべての種類を NG にする", func(t *testing.T) {
		t.Parallel()

		out, err := runCheck(t, func(r *replica.Report) { checkRecorded(r, testDecl(t), testRecord(), inventory{}, thisRun) })
		require.ErrorIs(t, err, replica.ErrNG)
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

	presentResponses := func(t *testing.T) map[string]replicatest.Result {
		t.Helper()

		rec := testRecord()
		r := destroyed(t)
		r["s3api list-buckets"] = names(t, "Buckets", "Name", rec.Buckets()...)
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

	t.Run("読めない記録は replica.ErrRecord で、aws を起動しない", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)
		h.fs.Files[work+"/record.json"] = []byte("x")

		_, err, _ := runJob(t, h, awsOpts("present"), (*job).present)
		require.ErrorIs(t, err, replica.ErrRecord)
		assert.Empty(t, h.aws.Calls)
	})

	t.Run("列挙が読めなければ確かめの行を出さない", func(t *testing.T) {
		t.Parallel()

		r := presentResponses(t)
		r["kms list-keys"] = replicatest.Result{Err: replica.ErrAWS}

		out, err, _ := runJob(t, newHarness(t, r).withRecord(t, testRecord()), awsOpts("present"), (*job).present)
		require.ErrorIs(t, err, replica.ErrAWS)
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
		require.ErrorIs(t, res, replica.ErrNG)
	})

	t.Run("記録の region が -region と違えば、aws を起動せず replica.ErrRecord", func(t *testing.T) {
		t.Parallel()

		o := awsOpts("residue")
		o.region = "us-east-1"
		h := newHarness(t, nil).withRecord(t, testRecord())

		_, err, _ := runJob(t, h, o, (*job).residue)
		require.ErrorIs(t, err, replica.ErrRecord)
		assert.Empty(t, h.aws.Calls)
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

const noDeleteJSON = `{"usecase":"audit-evidence","name_prefix":"itae","project_max_length":16,"fixture_vars":[],
"kinds":{"s3-bucket":{"names":[{"name":"sandbox-audit","output":"bucket_name"}],"delete":"none"},
"log-group":{"names":[{"name":"sandbox-audit-access-log","output":"log_group_name"}],"delete":"none"},
"log-delivery-source":{"names":[{"name":"sandbox-audit-access-log","output":"source_name"}],"delete":"none"},
"log-delivery-destination":{"names":[{"name":"sandbox-audit-access-log","output":"destination_name"}],"delete":"none"},
"metric-alarm":{"names":[{"name":"sandbox-audit-{account-region}-delivery-stalled","output":"alarm_name"}],"delete":"none"},
"cloudtrail-trail":{"names":[{"name":"sandbox-audit-it","output":"trail_name"}],"delete":"none"}},
"residue":[],"probes":["retention"],"destroy":["clean"]}`

// keyedNoDeleteJSON は、消さない鍵と、空の一覧を受ける種類を一緒に宣言する。
const keyedNoDeleteJSON = `{"usecase":"audit-evidence","name_prefix":"itae","project_max_length":16,"fixture_vars":[],
"kinds":{"kms-key":{"keys":[{"arn_output":"key_arn","id_output":"key_id"}],"delete":"none"},
"log-group":{"names":[{"name":"sandbox-audit-access-log","output":"log_group_name"}],"delete":"none"}},
"residue":[{"kind":"kms-key","state":"PendingDeletion","deletion_after_days":30,"tolerance_hours":24}],
"probes":["retention"],"destroy":["clean"]}`

const (
	noDeleteRun  = "itae1a2b3c"
	noDeletePast = "itae9z8y7x"
)

func noDeleteDecl(t *testing.T) declaration {
	t.Helper()

	d, err := readDeclaration(func(string) ([]byte, error) { return []byte(noDeleteJSON), nil }, "decl.json")
	require.NoError(t, err)

	return d
}

// noDeleteEmpty の Bucket だけが空でないのは、sandbox に常駐のものが在るため。
func noDeleteEmpty(t *testing.T) map[string]replicatest.Result {
	t.Helper()

	return map[string]replicatest.Result{
		"s3api list-buckets":                  names(t, "Buckets", "Name", "tabp-sandbox-audit-111111111111-ap-northeast-1-an"),
		"logs describe-log-groups":            {Out: `{"logGroups":[]}`},
		"logs describe-delivery-sources":      {Out: `{"deliverySources":[]}`},
		"logs describe-delivery-destinations": {Out: `{"deliveryDestinations":[]}`},
		"cloudwatch describe-alarms":          {Out: `{"MetricAlarms":[]}`},
		"cloudtrail describe-trails":          {Out: `{"trailList":[]}`},
	}
}

func Test_enumerate_addedKinds(t *testing.T) {
	t.Parallel()

	t.Run("足した種類を、宣言の接頭辞で始まる名前だけ集め、引数列に region と接頭辞を持つ", func(t *testing.T) {
		t.Parallel()

		r := noDeleteEmpty(t)
		r["logs describe-log-groups"] = names(t, "logGroups", "logGroupName", noDeleteRun+"-sandbox-audit-access-log", noDeletePast+"-sandbox-audit-access-log")
		r["logs describe-delivery-sources"] = names(t, "deliverySources", "name", "tabp-sandbox-audit-access-log", noDeleteRun+"-sandbox-audit-access-log")
		r["logs describe-delivery-destinations"] = names(t, "deliveryDestinations", "name", noDeleteRun+"-sandbox-audit-access-log", "tabp-x")
		r["cloudwatch describe-alarms"] = names(t, "MetricAlarms", "AlarmName", noDeleteRun+"-sandbox-audit-111111111111-ap-northeast-1-an-delivery-stalled")
		r["cloudtrail describe-trails"] = names(t, "trailList", "Name", "tabp-org", noDeleteRun+"-sandbox-audit-it")
		f := replicatest.NewFakeAWS(t, r)

		inv, err := enumerate(f.Run, noDeleteDecl(t), region, nil)
		require.NoError(t, err)
		assert.Empty(t, inv.buckets)
		assert.Equal(t, []string{noDeleteRun + "-sandbox-audit-access-log", noDeletePast + "-sandbox-audit-access-log"}, inv.logGroups)
		assert.Equal(t, []string{noDeleteRun + "-sandbox-audit-access-log"}, inv.deliverySources)
		assert.Equal(t, []string{noDeleteRun + "-sandbox-audit-access-log"}, inv.deliveryDestinations)
		assert.Equal(t, []string{noDeleteRun + "-sandbox-audit-111111111111-ap-northeast-1-an-delivery-stalled"}, inv.alarms)
		assert.Equal(t, []string{noDeleteRun + "-sandbox-audit-it"}, inv.trails)
		assert.Nil(t, inv.keys)
		// 引数列そのものを固定する。--region が落ちれば別の region の空を読み、接頭辞が落ちれば常駐の名前まで読む。
		assert.Equal(t, []string{
			"s3api list-buckets --output json",
			"logs describe-log-groups --log-group-name-prefix itae --region ap-northeast-1 --output json",
			"logs describe-delivery-sources --region ap-northeast-1 --output json",
			"logs describe-delivery-destinations --region ap-northeast-1 --output json",
			"cloudwatch describe-alarms --alarm-types MetricAlarm --alarm-name-prefix itae --region ap-northeast-1 --output json",
			"cloudtrail describe-trails --no-include-shadow-trails --region ap-northeast-1 --output json",
		}, f.Calls)
	})

	t.Run("足した種類の一覧がどれも空でも、列挙は通る（空の裏づけは residue が持つ）", func(t *testing.T) {
		t.Parallel()

		inv, err := enumerate(replicatest.NewFakeAWS(t, noDeleteEmpty(t)).Run, noDeleteDecl(t), region, nil)
		require.NoError(t, err)

		for _, k := range namedKinds(noDeleteDecl(t)) {
			assert.Empty(t, inv.names(k.Name), k.Name)
		}
	})

	for _, call := range []string{
		"logs describe-log-groups", "logs describe-delivery-sources", "logs describe-delivery-destinations",
		"cloudwatch describe-alarms", "cloudtrail describe-trails",
	} {
		t.Run(call+" の応答が list の欄を持たなければ replica.ErrResponse", func(t *testing.T) {
			t.Parallel()

			r := noDeleteEmpty(t)
			r[call] = replicatest.Result{Out: `{}`}

			_, err := enumerate(replicatest.NewFakeAWS(t, r).Run, noDeleteDecl(t), region, nil)
			require.ErrorIs(t, err, replica.ErrResponse)
		})

		t.Run(call+" が拒まれれば、空と読まずに aws の失敗を返す", func(t *testing.T) {
			t.Parallel()

			r := noDeleteEmpty(t)
			r[call] = replicatest.CLIFailure(replicatest.ExplicitDenyStderr("AccessDenied", "Describe", "x:Describe", "identity-based"))

			_, err := enumerate(replicatest.NewFakeAWS(t, r).Run, noDeleteDecl(t), region, nil)
			require.ErrorIs(t, err, replica.ErrAWS)
		})
	}
}

func Test_checkResidue_addedKinds(t *testing.T) {
	t.Parallel()

	check := func(t *testing.T, inv inventory, proven bool) (string, []string, error) {
		t.Helper()

		var unproven []string

		out, err := runCheck(t, func(r *replica.Report) {
			unproven = checkResidue(r, noDeleteDecl(t), inv, noDeleteRun, nil, now, proven)
		})

		return out, unproven, err
	}

	added := []string{"log-group", "log-delivery-source", "log-delivery-destination", "metric-alarm", "cloudtrail-trail"}

	t.Run("正の対照が通っていれば、空の一覧を「残っていない」と数える", func(t *testing.T) {
		t.Parallel()

		out, unproven, err := check(t, inventory{}, true)
		require.NoError(t, err)
		assert.Empty(t, unproven)
		assert.Equal(t, "✅ 複製の接頭辞の Bucket・Log Group・配送元・配送先・alarm・trail は残っていない\n", out)
	})

	t.Run("正の対照が通っていなければ、空の一覧を受ける種類を数えず、その種類を返す", func(t *testing.T) {
		t.Parallel()

		out, unproven, err := check(t, inventory{}, false)
		require.NoError(t, err)
		assert.Equal(t, added, unproven)
		assert.Equal(t, 5, strings.Count(out, "⚠️ 正の対照が通っていないので、空の列挙を「残っていない」と数えない\n"))
		assert.Contains(t, out, "✅ 複製の接頭辞の Bucket は残っていない\n")
		assert.NotContains(t, out, "Log Group")
	})

	t.Run("正の対照が通っていなくても、残っている資源は余剰にする", func(t *testing.T) {
		t.Parallel()

		out, unproven, err := check(t, inventory{trails: []string{noDeletePast + "-sandbox-audit-it"}}, false)
		require.ErrorIs(t, err, replica.ErrNG)
		assert.Equal(t, added[:4], unproven)
		assert.Contains(t, out, "❌ 余剰: 複製の接頭辞の資源が destroy の後に残っている\n診断: kind=residue; resource=cloudtrail-trail; count=1\n")
		assert.NotContains(t, out, "✅")
	})

	t.Run("空の一覧を受ける種類だけの宣言で、正の対照が通っていなければ、「残っていない」の行を出さない", func(t *testing.T) {
		t.Parallel()

		d := withCounts(t, noDeleteDecl(t), map[string]int{"log-group": 1})

		var unproven []string

		out, err := runCheck(t, func(r *replica.Report) { unproven = checkResidue(r, d, inventory{}, noDeleteRun, nil, now, false) })
		require.NoError(t, err)
		assert.Equal(t, []string{"log-group"}, unproven)
		assert.NotContains(t, out, "✅")
	})

	t.Run("鍵と一緒に宣言しても、正の対照が通っていなければ、空の一覧を受ける種類を返す", func(t *testing.T) {
		t.Parallel()

		d, err := readDeclaration(func(string) ([]byte, error) { return []byte(keyedNoDeleteJSON), nil }, "decl.json")
		require.NoError(t, err)

		var unproven []string

		_, err = runCheck(t, func(r *replica.Report) { unproven = checkResidue(r, d, inventory{}, noDeleteRun, nil, now, false) })
		require.NoError(t, err)
		assert.Equal(t, []string{"log-group"}, unproven)
	})

	for kind, set := range map[string]func(*inventory){
		"log-group":                func(inv *inventory) { inv.logGroups = []string{noDeletePast + "-x"} },
		"log-delivery-source":      func(inv *inventory) { inv.deliverySources = []string{noDeletePast + "-x"} },
		"log-delivery-destination": func(inv *inventory) { inv.deliveryDestinations = []string{noDeletePast + "-x"} },
		"metric-alarm":             func(inv *inventory) { inv.alarms = []string{noDeletePast + "-x"} },
		"cloudtrail-trail":         func(inv *inventory) { inv.trails = []string{noDeletePast + "-x"} },
	} {
		t.Run("どの run の "+kind+" が残っても NG", func(t *testing.T) {
			t.Parallel()

			var inv inventory

			set(&inv)

			out, _, err := check(t, inv, true)
			require.ErrorIs(t, err, replica.ErrNG)
			assert.Contains(t, out, "resource="+kind+"; count=1")
		})
	}
}

func Test_job_presentPassed(t *testing.T) {
	t.Parallel()

	presentResult := filepath.Join(work, replica.ResultsDir, replica.StepPresent)

	passed := func(t *testing.T, d declaration, edit func(h *harness)) bool {
		t.Helper()

		h := newHarness(t, nil)
		edit(h)

		return (&job{o: awsOpts("residue"), decl: d, d: h.d}).presentPassed()
	}

	t.Run("空の一覧を受ける種類を宣言しない usecase は、結果を読まずに true", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)
		h.d.readFile = func(path string) ([]byte, error) {
			t.Errorf("結果を読んだ: %s", path)

			return nil, os.ErrNotExist
		}

		assert.True(t, (&job{o: awsOpts("residue"), decl: testDecl(t), d: h.d}).presentPassed())
	})

	t.Run("読み取りが、0 の中身と一緒に失敗を返しても false", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)
		h.d.readFile = func(string) ([]byte, error) { return []byte("0\n"), os.ErrPermission }

		assert.False(t, (&job{o: awsOpts("residue"), decl: noDeleteDecl(t), d: h.d}).presentPassed())
	})

	proven := func(h *harness) {
		h.fs.Files[presentResult] = []byte("0\n")
		h.fs.Files[provenPath] = fingerprintOf(noDeleteDecl(t), region)
	}

	t.Run("present の結果が 0 で、指紋がいまの宣言と run の region のものなら true", func(t *testing.T) {
		t.Parallel()

		assert.True(t, passed(t, noDeleteDecl(t), proven))
	})

	t.Run("読み取りが、指紋の中身と一緒に失敗を返しても false", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)
		h.d.readFile = func(path string) ([]byte, error) {
			if path == provenPath {
				return fingerprintOf(noDeleteDecl(t), region), os.ErrPermission
			}

			return []byte("0\n"), nil
		}

		assert.False(t, (&job{o: awsOpts("residue"), decl: noDeleteDecl(t), d: h.d}).presentPassed())
	})

	// 記録の名前の形は要素の region を含まないので、正の対照の後に宣言の region だけを変えても、記録は読める。
	changed := func(t *testing.T) declaration {
		t.Helper()

		d := noDeleteDecl(t)
		kd := d.Kinds["log-group"]
		kd.Names = append([]replica.Name{}, kd.Names...)
		kd.Names[0].Output += "_x"
		d.Kinds["log-group"] = kd

		return d
	}

	for name, edit := range map[string]func(h *harness){
		"結果は 0 だが、指紋の file が無い": func(h *harness) { h.fs.Files[presentResult] = []byte("0\n") },
		"結果は 0 だが、指紋を読めない": func(h *harness) {
			proven(h)
			h.fs.FailRead[provenPath] = true
		},
		"結果は 0 だが、指紋が空": func(h *harness) {
			proven(h)
			h.fs.Files[provenPath] = []byte("\n")
		},
		"結果は 0 だが、指紋が別の宣言のもの": func(h *harness) {
			proven(h)
			h.fs.Files[provenPath] = fingerprintOf(changed(t), region)
		},
		"結果は 0 だが、指紋が別の run の region のもの": func(h *harness) {
			proven(h)
			h.fs.Files[provenPath] = fingerprintOf(noDeleteDecl(t), "us-east-1")
		},
		"結果の file が無い": func(*harness) {}, "指紋は合うが、結果を読めない": func(h *harness) {
			proven(h)
			h.fs.FailRead[presentResult] = true
		}, "指紋は合うが、結果が 1": func(h *harness) {
			proven(h)
			h.fs.Files[presentResult] = []byte("1\n")
		}, "指紋は合うが、結果が 2（project が置き直した値）": func(h *harness) {
			proven(h)
			h.fs.Files[presentResult] = []byte("2\n")
		}, "指紋は合うが、結果が空": func(h *harness) {
			proven(h)
			h.fs.Files[presentResult] = []byte("")
		}, "指紋は合うが、結果が数でない": func(h *harness) {
			proven(h)
			h.fs.Files[presentResult] = []byte("00\n")
		},
	} {
		t.Run(name+"なら false", func(t *testing.T) {
			t.Parallel()

			assert.False(t, passed(t, noDeleteDecl(t), edit))
		})
	}
}

func Test_job_residue_addedKinds(t *testing.T) {
	t.Parallel()

	presentResult := filepath.Join(work, replica.ResultsDir, replica.StepPresent)

	record := replica.Record{
		Project: noDeleteRun, Region: region,
		Resources: map[string][]string{
			"s3-bucket":                {noDeleteRun + "-sandbox-audit-111111111111-ap-northeast-1-an"},
			"log-group":                {noDeleteRun + "-sandbox-audit-access-log"},
			"log-delivery-source":      {noDeleteRun + "-sandbox-audit-access-log"},
			"log-delivery-destination": {noDeleteRun + "-sandbox-audit-access-log"},
			"metric-alarm":             {noDeleteRun + "-sandbox-audit-111111111111-ap-northeast-1-an-delivery-stalled"},
			"cloudtrail-trail":         {noDeleteRun + "-sandbox-audit-it"},
		},
		Outputs: map[string]string{
			"bucket_name": noDeleteRun + "-sandbox-audit-111111111111-ap-northeast-1-an", "log_group_name": noDeleteRun + "-sandbox-audit-access-log",
			"source_name": noDeleteRun + "-sandbox-audit-access-log", "destination_name": noDeleteRun + "-sandbox-audit-access-log",
			"alarm_name": noDeleteRun + "-sandbox-audit-111111111111-ap-northeast-1-an-delivery-stalled", "trail_name": noDeleteRun + "-sandbox-audit-it",
		},
	}

	run := func(t *testing.T, edit func(h *harness)) (string, error, error) {
		t.Helper()

		h := newHarness(t, noDeleteEmpty(t)).withRecord(t, record)
		edit(h)

		var out bytes.Buffer

		j := &job{o: awsOpts("residue"), decl: noDeleteDecl(t), d: h.d, r: replica.NewReport(&out)}
		j.o.run = noDeleteRun
		err := j.residue()
		assertPublic(t, out.String())

		return out.String(), err, j.r.Result()
	}

	t.Run("present が 0 で、どの種類も空なら通る", func(t *testing.T) {
		t.Parallel()

		out, err, res := run(t, func(h *harness) {
			h.fs.Files[presentResult] = []byte("0\n")
			h.fs.Files[provenPath] = fingerprintOf(noDeleteDecl(t), region)
		})
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Contains(t, out, "✅ 複製の接頭辞の Bucket・Log Group・配送元・配送先・alarm・trail は残っていない\n")
	})

	for name, edit := range map[string]func(h *harness){
		"present の結果が無い": func(*harness) {},
		"present の結果は 0 だが、正の対照が見た宣言の指紋が無い": func(h *harness) { h.fs.Files[presentResult] = []byte("0\n") },
		"present の結果が 1":   func(h *harness) { h.fs.Files[presentResult] = []byte("1\n") },
		"present の結果を読めない": func(h *harness) { h.fs.FailRead[presentResult] = true },
		"present の結果は 0 だが、この run の記録が無い（別の run の結果かもしれない）": func(h *harness) {
			h.fs.Files[presentResult] = []byte("0\n")
			h.fs.Files[provenPath] = fingerprintOf(noDeleteDecl(t), region)
			delete(h.fs.Files, filepath.Join(work, replica.RecordFile))
		},
	} {
		t.Run(name+"なら、空の列挙を通さず errUnproven", func(t *testing.T) {
			t.Parallel()

			out, err, _ := run(t, edit)
			require.ErrorIs(t, err, errUnproven)
			assert.Contains(t, out, "⚠️ 正の対照が通っていないので、空の列挙を「残っていない」と数えない\n診断: kind=residue; resource=metric-alarm; count=0\n")
		})
	}
}

func Test_declaresEmptyOK(t *testing.T) {
	t.Parallel()

	assert.False(t, declaresEmptyOK(testDecl(t)))
	assert.True(t, declaresEmptyOK(noDeleteDecl(t)))
	assert.True(t, declaresEmptyOK(withCounts(t, noDeleteDecl(t), map[string]int{"cloudtrail-trail": 1})))
	assert.False(t, declaresEmptyOK(withCounts(t, noDeleteDecl(t), map[string]int{"s3-bucket": 1})))
}
