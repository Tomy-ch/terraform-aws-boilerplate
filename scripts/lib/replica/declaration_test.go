package replica

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const validJSON = `{
"usecase": "state-backend",
"name_prefix": "itsb",
"project_max_length": 16,
"fixture_vars": ["integration_role_arn", "permissions_boundary_arn"],
"kinds": {
"s3-bucket": {"names": [
{"name": "sandbox-tfstate", "output": "state_bucket_name"},
{"name": "sandbox-tfplan", "output": "plan_output_bucket_name"},
{"name": "sandbox-tfapply", "output": "apply_output_bucket_name"}], "delete": "nuke"},
"kms-alias": {"names": [
{"name": "sandbox-tfstate", "output": "state_key_alias_name"},
{"name": "sandbox-tfoutput", "output": "output_key_alias_name"}], "delete": "nuke"},
"iam-role": {"names_output": "empty_role_names", "names": [
{"name": "sandbox-ci-plan"}, {"name": "sandbox-ci-apply-identity"},
{"name": "sandbox-ci-unlock-identity"}, {"name": "sandbox-ci-unlock"}], "delete": "nuke"},
"kms-key": {"keys": [
{"arn_output": "state_key_arn", "id_output": "state_key_id"},
{"arn_output": "output_key_arn", "id_output": "output_key_id"}], "delete": "schedule"}
},
"residue": [{"kind": "kms-key", "state": "PendingDeletion", "deletion_after_days": 30, "tolerance_hours": 24}],
"probes": ["backend-write", "e2e", "deny"],
"destroy": ["not-empty", "empty-versions", "clean"]
}`

func read(t *testing.T, raw string) (Declaration, error) {
	t.Helper()

	return ReadDeclaration(func(string) ([]byte, error) { return []byte(raw), nil }, "decl.json")
}

func valid(t *testing.T) Declaration {
	t.Helper()

	d, err := read(t, validJSON)
	require.NoError(t, err)

	return d
}

// replaced は、validJSON の old を1か所だけ replacement に置き換える。old が1か所でなければテストを失敗させる。
func replaced(t *testing.T, old, replacement string) string {
	t.Helper()
	require.Equal(t, 1, strings.Count(validJSON, old), old)

	return strings.Replace(validJSON, old, replacement, 1)
}

func TestReadDeclaration(t *testing.T) {
	t.Parallel()

	t.Run("形に当たる宣言を読む", func(t *testing.T) {
		t.Parallel()

		d := valid(t)

		assert.Equal(t, "state-backend", d.Usecase)
		assert.Equal(t, 16, d.ProjectMaxLength)
		assert.Len(t, d.Kinds, 4)
		assert.Equal(t, Name{Name: "sandbox-tfstate", Output: "state_bucket_name"}, d.Kinds["s3-bucket"].Names[0])
		assert.Equal(t, KeyOutputs{ARNOutput: "output_key_arn", IDOutput: "output_key_id"}, d.Kinds["kms-key"].Keys[1])
	})

	t.Run("読めない file は誤り", func(t *testing.T) {
		t.Parallel()

		_, err := ReadDeclaration(func(string) ([]byte, error) { return nil, errors.New("x") }, "decl.json")
		require.ErrorIs(t, err, ErrDeclaration)
	})

	for name, raw := range map[string]string{
		"JSON でない":               `{`,
		"空の本文":                   ``,
		"知らない欄":                  replaced(t, `"usecase": "state-backend",`, `"usecase": "state-backend", "extra": 1,`),
		"古い形（present）":           `{"usecase":"state-backend","name_prefix":"itsb","run_tag":"tabp:run","usecase_tag":"tabp:usecase","present":{"s3-bucket":3},"residue_key":{"state":"PendingDeletion","deletion_after_days":30,"tolerance_hours":24}}`,
		"2つ目の値":                  validJSON + `{}`,
		"形に当たらない値（usecase）":      replaced(t, `"usecase": "state-backend"`, `"usecase": "State"`),
		"最上位の fixture_vars の重なり": replaced(t, `"fixture_vars": [`, `"fixture_vars": [], "fixture_vars": [`),
		"最上位の usecase の、同じ値の重なり": replaced(t, `"usecase": "state-backend",`, `"usecase": "state-backend", "usecase": "state-backend",`),
		"names の要素の name の重なり": replaced(t, `{"name": "sandbox-tfstate", "output": "state_bucket_name"}`,
			`{"name": "sandbox-x", "name": "sandbox-tfstate", "output": "state_bucket_name"}`),
		"keys の要素の id_output の重なり": replaced(t, `"id_output": "state_key_id"}`, `"id_output": "x", "id_output": "state_key_id"}`),
		"種類の delete の重なり":          replaced(t, `"delete": "schedule"`, `"delete": "none", "delete": "schedule"`),
		"kinds の同じ種類の重なり":          replaced(t, `"kms-key": {`, `"kms-key": {"keys": [{"arn_output": "a", "id_output": "b"}], "delete": "none"}, "kms-key": {`),
		"residue の要素の state の重なり":  replaced(t, `"state": "PendingDeletion",`, `"state": "Enabled", "state": "PendingDeletion",`),
		"大文字小文字だけが違う key の重なり":     replaced(t, `"fixture_vars": [`, `"Fixture_Vars": [], "fixture_vars": [`),
	} {
		t.Run(name+"は誤り", func(t *testing.T) {
			t.Parallel()

			_, err := read(t, raw)
			require.ErrorIs(t, err, ErrDeclaration)
		})
	}
}

func TestDuplicateKey(t *testing.T) {
	t.Parallel()

	for name, raw := range map[string]string{
		"最上位の object":             `{"a":1,"a":2}`,
		"float64 に収まらない数の後ろの重なり":  `{"n":1e400,"a":[1],"a":[]}`,
		"同じ値の重なり":                 `{"a":1,"a":1}`,
		"null の後ろの重なり":            `{"a":null,"a":1}`,
		"間に別の key を挟む重なり":         `{"a":1,"b":2,"a":3}`,
		"入れ子の object":             `{"a":{"b":1,"b":2}}`,
		"配列の要素の object":           `{"a":[{"b":1},{"c":1,"c":2}]}`,
		"配列の中の配列の object":         `[[{"a":1,"a":2}]]`,
		"値が object の key の重なり":    `{"a":{"x":1},"a":{"y":1}}`,
		"値が配列の key の重なり":          `{"a":[1],"a":[2]}`,
		"入れ子の後ろに続く key の重なり":      `{"a":{"x":[{}]},"b":1,"b":2}`,
		"エスケープで書いた同じ key":         `{"a":1,"\u0061":2}`,
		"大文字小文字だけが違う key":         `{"count":2,"Count":1}`,
		"重なりの後ろで切れた値（そこまでに見た重なり）": `{"a":1,"a":`,
		"重なりの後ろに、読めない字が続く値":       `{"a":1,"a":2,x`,
	} {
		t.Run(name+"は、重なりと読む", func(t *testing.T) {
			t.Parallel()

			assert.True(t, DuplicateKey([]byte(raw)))
		})
	}

	for name, raw := range map[string]string{
		"重なりの無い object":         `{"a":1,"b":2}`,
		"別の object の同じ key":     `{"a":{"x":1},"b":{"x":1}}`,
		"配列の別の要素の同じ key":        `[{"a":1},{"a":2}]`,
		"親と子の同じ key":            `{"a":{"a":{"a":1}}}`,
		"key と同じ文字列の値":          `{"a":"b","b":"a"}`,
		"配列の中の、key と同じ文字列の繰り返し": `{"a":["a","a"],"b":["a"]}`,
		"空の object と配列":         `{"a":{},"b":[],"c":{}}`,
		"object でない値":           `"a"`,
		"重なりを見る前に切れた値":          `{"a":1,`,
		"重なりの手前に、読めない字が在る値":     `{"a":1,x,"a":2}`,
		"空":       ``,
		"形に当たる宣言": validJSON,
		"入れ子を閉じた後の、子と同じ名前の key": `{"a":{"b":1},"b":2}`,
	} {
		t.Run(name+"は、重なりと読まない", func(t *testing.T) {
			t.Parallel()

			assert.False(t, DuplicateKey([]byte(raw)))
		})
	}
}

func TestDeclaration_invalid(t *testing.T) {
	t.Parallel()

	t.Run("形に当たる宣言は空文字", func(t *testing.T) {
		t.Parallel()
		assert.Empty(t, valid(t).invalid())
	})

	for name, c := range map[string]struct{ old, new, reason string }{
		"usecase が形の外":          {`"usecase": "state-backend"`, `"usecase": "-x"`, "usecase"},
		"接頭辞が1文字":               {`"name_prefix": "itsb"`, `"name_prefix": "i"`, "name_prefix"},
		"接頭辞が9文字":               {`"name_prefix": "itsb"`, `"name_prefix": "itsbitsbx"`, "name_prefix"},
		"接頭辞が数字を含む":             {`"name_prefix": "itsb"`, `"name_prefix": "itsb1"`, "name_prefix"},
		"project の上限が接頭辞 + 1":   {`"project_max_length": 16`, `"project_max_length": 5`, "project_max_length"},
		"project の上限が 65":       {`"project_max_length": 16`, `"project_max_length": 65`, "project_max_length"},
		"project の上限が無い":        {`"project_max_length": 16,`, ``, "project_max_length"},
		"表に無い種類":                {`"kms-alias": {`, `"efs-file-system": {`, "種類の表に無い種類が在ります"},
		"delete が無い":            {`{"name": "sandbox-tfapply", "output": "apply_output_bucket_name"}], "delete": "nuke"}`, `{"name": "sandbox-tfapply", "output": "apply_output_bucket_name"}]}`, "s3-bucket の delete"},
		"種類に許さない delete":        {`{"arn_output": "output_key_arn", "id_output": "output_key_id"}], "delete": "schedule"`, `{"arn_output": "output_key_arn", "id_output": "output_key_id"}], "delete": "nuke"`, "kms-key の delete"},
		"output の名前が種類をまたいで重なる": {`"output": "state_key_alias_name"`, `"output": "state_bucket_name"`, "output の名前が重なっています"},
		"output の名前が region":    {`"output": "state_key_alias_name"`, `"output": "region"`, "output の名前が重なっています"},
	} {
		t.Run(name+"は誤り", func(t *testing.T) {
			t.Parallel()

			_, err := read(t, replaced(t, c.old, c.new))
			require.ErrorIs(t, err, ErrDeclaration)
			assert.ErrorContains(t, err, c.reason)
		})
	}

	// 種類の中身の誤りは KindDecl.invalid が返す。その理由が、宣言の読み手まで届く。
	for name, c := range map[string]struct {
		kind   string
		edit   func(kd *KindDecl)
		reason string
	}{
		"種類の names が0件":     {"kms-alias", func(kd *KindDecl) { kd.Names = nil }, "kinds の kms-alias の names（1 から 99。keys は書けません）"},
		"name の output が無い": {"s3-bucket", func(kd *KindDecl) { kd.Names[1].Output = "" }, "kinds の s3-bucket の names の output"},
		"鍵の keys が0本":       {"kms-key", func(kd *KindDecl) { kd.Keys = nil }, "kinds の kms-key の keys（1 から 99。names は書けません）"},
	} {
		t.Run(name+"の宣言は、種類の理由で誤り", func(t *testing.T) {
			t.Parallel()

			d := valid(t)
			kd := d.Kinds[c.kind]
			c.edit(&kd)
			d.Kinds[c.kind] = kd

			assert.Equal(t, c.reason, d.invalid())
		})
	}

	t.Run("種類の中身の誤りは、宣言の読み取りを errDeclaration にする", func(t *testing.T) {
		t.Parallel()

		_, err := read(t, replaced(t, `{"name": "sandbox-tfplan", "output": "plan_output_bucket_name"}`, `{"name": "sandbox-tfplan"}`))
		require.ErrorIs(t, err, ErrDeclaration)
		assert.ErrorContains(t, err, "kinds の s3-bucket の names の output")
	})

	t.Run("usecase は 64 文字を受け、65 文字は誤り", func(t *testing.T) {
		t.Parallel()

		_, err := read(t, replaced(t, `"usecase": "state-backend"`, `"usecase": "a`+strings.Repeat("b", 63)+`"`))
		require.NoError(t, err)

		_, err = read(t, replaced(t, `"usecase": "state-backend"`, `"usecase": "a`+strings.Repeat("b", 64)+`"`))
		require.ErrorIs(t, err, ErrDeclaration)
	})

	t.Run("接頭辞は 2 文字と 8 文字を受ける", func(t *testing.T) {
		t.Parallel()

		for _, p := range []string{"it", "itsbabcd"} {
			_, err := read(t, replaced(t, `"name_prefix": "itsb"`, `"name_prefix": "`+p+`"`))
			require.NoError(t, err, p)
		}
	})

	t.Run("project の上限は、接頭辞 + 2 と 64 を受ける", func(t *testing.T) {
		t.Parallel()

		for _, n := range []string{"6", "64"} {
			_, err := read(t, replaced(t, `"project_max_length": 16`, `"project_max_length": `+n))
			require.NoError(t, err, n)
		}
	})

	t.Run("鍵を宣言せずに alias を宣言すれば誤り", func(t *testing.T) {
		t.Parallel()

		d := valid(t)
		delete(d.Kinds, "kms-key")
		d.Residue = nil

		assert.Equal(t, "kinds の kms-alias は、kms-key の宣言が要ります", d.invalid())

		delete(d.Kinds, "kms-alias")
		assert.Empty(t, d.invalid(), "alias も宣言しなければ通る")
	})

	t.Run("表に無い種類の名前を、理由に写さない", func(t *testing.T) {
		t.Parallel()

		_, err := read(t, replaced(t, `"kms-alias": {`, `"secret-name": {`))
		require.ErrorIs(t, err, ErrDeclaration)
		assert.NotContains(t, err.Error(), "secret")
	})

	t.Run("形の外の probe の値を、理由に写さない", func(t *testing.T) {
		t.Parallel()

		_, err := read(t, replaced(t, `["backend-write", "e2e", "deny"]`, `["Secret_Name"]`))
		require.ErrorIs(t, err, ErrDeclaration)
		assert.NotContains(t, err.Error(), "Secret")
	})

	t.Run("kinds が空は誤り", func(t *testing.T) {
		t.Parallel()

		d := valid(t)
		d.Kinds = map[string]KindDecl{}

		assert.Contains(t, d.invalid(), "kinds が空")
	})
}

func TestFixtureVarNames(t *testing.T) {
	t.Parallel()

	t.Run("書ける名前を、driver が -var を並べる順で返す", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, []string{"integration_role_arn", "permissions_boundary_arn"}, FixtureVarNames())
	})

	t.Run("返り値を書き換えても、書ける名前は変わらない", func(t *testing.T) {
		t.Parallel()

		FixtureVarNames()[0] = "x"

		assert.Equal(t, FixtureVarIntegrationRoleARN, FixtureVarNames()[0])
	})
}

func TestDeclaration_invalidFixtureVars(t *testing.T) {
	t.Parallel()

	const vars = `"fixture_vars": ["integration_role_arn", "permissions_boundary_arn"],`

	for name, c := range map[string]struct {
		field string
		want  []string
	}{
		"空の配列": {`"fixture_vars": [],`, []string{}},
		"1つだけ": {`"fixture_vars": ["permissions_boundary_arn"],`, []string{"permissions_boundary_arn"}},
		"2つ":   {vars, []string{"integration_role_arn", "permissions_boundary_arn"}},
		"書ける名前の順と逆の2つ": {
			`"fixture_vars": ["permissions_boundary_arn", "integration_role_arn"],`, []string{"permissions_boundary_arn", "integration_role_arn"},
		},
	} {
		t.Run(name+"を受ける", func(t *testing.T) {
			t.Parallel()

			d, err := read(t, replaced(t, vars, c.field))
			require.NoError(t, err)
			assert.Equal(t, c.want, d.FixtureVars)
			assert.NotNil(t, d.FixtureVars)
		})
	}

	for name, c := range map[string]struct{ field, reason string }{
		"欄の欠け":     {``, "fixture_vars がありません"},
		"null":     {`"fixture_vars": null,`, "fixture_vars がありません"},
		"集合の外の名前":  {`"fixture_vars": ["integration_role_arn", "project"],`, "書ける名前でないもの"},
		"空文字の名前":   {`"fixture_vars": [""],`, "書ける名前でないもの"},
		"重なり":      {`"fixture_vars": ["integration_role_arn", "integration_role_arn"],`, "fixture_vars（重なり）"},
		"配列でない値":   {`"fixture_vars": "integration_role_arn",`, ""},
		"文字列でない要素": {`"fixture_vars": [1],`, ""},
		"要素が null": {`"fixture_vars": [null],`, "書ける名前でないもの"},
	} {
		t.Run(name+"なら ErrDeclaration", func(t *testing.T) {
			t.Parallel()

			_, err := read(t, replaced(t, vars, c.field))
			require.ErrorIs(t, err, ErrDeclaration)
			assert.ErrorContains(t, err, c.reason)
		})
	}

	t.Run("集合の外の名前を、理由に写さない", func(t *testing.T) {
		t.Parallel()

		_, err := read(t, replaced(t, vars, `"fixture_vars": ["secret_name"],`))
		require.ErrorIs(t, err, ErrDeclaration)
		assert.NotContains(t, err.Error(), "secret")
	})

	t.Run("零値の宣言は、欄の欠けと同じ理由", func(t *testing.T) {
		t.Parallel()

		assert.Contains(t, Declaration{}.invalidFixtureVars(), "fixture_vars がありません")
		assert.Empty(t, Declaration{FixtureVars: []string{}}.invalidFixtureVars())
	})
}

func TestKindDecl_invalid(t *testing.T) {
	t.Parallel()

	bucket, _ := LookupKind("s3-bucket")
	key, _ := LookupKind("kms-key")

	names := func(n ...Name) KindDecl { return KindDecl{Names: n, Delete: DeleteNuke} }

	t.Run("名前ごとの output を、宣言の順に返す", func(t *testing.T) {
		t.Parallel()

		outputs, reason := names(Name{Name: "sandbox-a", Output: "a_name"}, Name{Name: "sandbox-b", Output: "b_name"}).invalid(bucket)

		assert.Empty(t, reason)
		assert.Equal(t, []string{"a_name", "b_name"}, outputs)
	})

	t.Run("names_output は1つの output を返す", func(t *testing.T) {
		t.Parallel()

		outputs, reason := KindDecl{Names: []Name{{Name: "sandbox-a"}, {Name: "sandbox-b"}}, NamesOutput: "all_names"}.invalid(bucket)

		assert.Empty(t, reason)
		assert.Equal(t, []string{"all_names"}, outputs)
	})

	t.Run("鍵は ARN と ID の output を返す", func(t *testing.T) {
		t.Parallel()

		outputs, reason := KindDecl{Keys: []KeyOutputs{{ARNOutput: "k_arn", IDOutput: "k_id"}}}.invalid(key)

		assert.Empty(t, reason)
		assert.Equal(t, []string{"k_arn", "k_id"}, outputs)
	})

	many := make([]Name, 100)
	for i := range many {
		many[i] = Name{Name: "n" + strings.Repeat("a", i), Output: "o" + strings.Repeat("a", i)}
	}

	keys := make([]KeyOutputs, 100)
	for i := range keys {
		keys[i] = KeyOutputs{ARNOutput: "a" + strings.Repeat("a", i), IDOutput: "i" + strings.Repeat("a", i)}
	}

	const (
		byName = "names（1 から 99。keys は書けません）"
		byID   = "keys（1 から 99。names は書けません）"
	)

	for name, c := range map[string]struct {
		kind   Kind
		decl   KindDecl
		reason string
	}{
		"名前が0件":                    {bucket, names(), byName},
		"名前が100件":                  {bucket, names(many...), byName},
		"名前の重なり":                   {bucket, names(Name{Name: "sandbox-a", Output: "a_name"}, Name{Name: "sandbox-a", Output: "b_name"}), "names（重なり）"},
		"名前が空":                     {bucket, names(Name{Name: "", Output: "a_name"}), "names の name"},
		"名前に wildcard":             {bucket, names(Name{Name: "sandbox-*", Output: "a_name"}), "names の name"},
		"名前が大文字":                   {bucket, names(Name{Name: "Sandbox", Output: "a_name"}), "names の name"},
		"名前が - で始まる":               {bucket, names(Name{Name: "-sandbox", Output: "a_name"}), "names の name"},
		"output が無い":               {bucket, names(Name{Name: "sandbox-a"}), "names の output"},
		"output が形の外":              {bucket, names(Name{Name: "sandbox-a", Output: "A"}), "names の output"},
		"names_output と名前の output": {bucket, KindDecl{Names: []Name{{Name: "sandbox-a", Output: "a_name"}}, NamesOutput: "all_names"}, "names の output（names_output と一緒には書けません）"},
		"names_output が形の外":        {bucket, KindDecl{Names: []Name{{Name: "sandbox-a"}}, NamesOutput: "All"}, "names_output"},
		"名前で見分ける種類に keys":          {bucket, KindDecl{Names: []Name{{Name: "sandbox-a", Output: "a_name"}}, Keys: []KeyOutputs{{ARNOutput: "k_arn", IDOutput: "k_id"}}}, byName},
		"鍵が0本":                     {key, KindDecl{}, byID},
		"鍵が100本":                   {key, KindDecl{Keys: keys}, byID},
		"鍵に names":                 {key, KindDecl{Names: []Name{{Name: "sandbox-a", Output: "a_name"}}, Keys: []KeyOutputs{{ARNOutput: "k_arn", IDOutput: "k_id"}}}, byID},
		"鍵に names_output":          {key, KindDecl{NamesOutput: "all_names", Keys: []KeyOutputs{{ARNOutput: "k_arn", IDOutput: "k_id"}}}, byID},
		"鍵の ARN の output が無い":      {key, KindDecl{Keys: []KeyOutputs{{ARNOutput: "", IDOutput: "k_id"}}}, "keys の output の名前"},
		"鍵の ID の output が形の外":      {key, KindDecl{Keys: []KeyOutputs{{ARNOutput: "k_arn", IDOutput: "K"}}}, "keys の output の名前"},
	} {
		t.Run(name+"は、その理由で誤り", func(t *testing.T) {
			t.Parallel()

			_, reason := c.decl.invalid(c.kind)
			assert.Equal(t, c.reason, reason)
		})
	}

	t.Run("鍵は 99 本まで受ける", func(t *testing.T) {
		t.Parallel()

		_, reason := KindDecl{Keys: keys[:99]}.invalid(key)
		assert.Empty(t, reason)
	})

	t.Run("region ごとに置く種類は、同じ名前を、run の region と us-east-1 に1つずつ受ける", func(t *testing.T) {
		t.Parallel()

		recorder, _ := LookupKind("config-recorder")

		outputs, reason := KindDecl{Names: []Name{{Name: "sandbox", Output: "a_name"}, {Name: "sandbox", Output: "b_name", Region: ExtraRegion}}, Delete: DeleteNone}.invalid(recorder)
		assert.Empty(t, reason)
		assert.Equal(t, []string{"a_name", "b_name"}, outputs)
	})

	for place, region := range map[string]string{"run の region": "", "us-east-1": ExtraRegion} {
		t.Run("region ごとに置く種類でも、"+place+"に同じ名前を2つは受けない", func(t *testing.T) {
			t.Parallel()

			recorder, _ := LookupKind("config-recorder")

			_, reason := KindDecl{Names: []Name{{Name: "sandbox", Output: "a_name", Region: region}, {Name: "sandbox", Output: "b_name", Region: region}}, Delete: DeleteNone}.invalid(recorder)
			assert.Equal(t, "names（重なり）", reason)
		})
	}

	t.Run("名前は 99 件まで受ける", func(t *testing.T) {
		t.Parallel()

		_, reason := names(many[:99]...).invalid(bucket)
		assert.Empty(t, reason)
	})
}

func TestDeclaration_invalidResidue(t *testing.T) {
	t.Parallel()

	const residue = `{"kind": "kms-key", "state": "PendingDeletion", "deletion_after_days": 30, "tolerance_hours": 24}`

	t.Run("日数と時間の範囲の両端を受ける", func(t *testing.T) {
		t.Parallel()

		for _, c := range [][2]string{{"7", "1"}, {"30", "72"}} {
			_, err := read(t, replaced(t, residue, `{"kind": "kms-key", "state": "PendingDeletion", "deletion_after_days": `+c[0]+`, "tolerance_hours": `+c[1]+`}`))
			require.NoError(t, err, c)
		}
	})

	for name, c := range map[string]struct{ new, reason string }{
		"予約で消す種類の期待残存が無い": {``, "residue に kms-key がありません"},
		"同じ種類が2つ":         {residue + `,` + residue, "residue の kind"},
		"名前で見分ける種類":       {`{"kind": "s3-bucket", "state": "PendingDeletion", "deletion_after_days": 30, "tolerance_hours": 24},` + residue, "residue の kind"},
		"表に無い種類":          {`{"kind": "x", "state": "PendingDeletion", "deletion_after_days": 30, "tolerance_hours": 24},` + residue, "residue の kind"},
		"削除待ちでない状態":       {`{"kind": "kms-key", "state": "Disabled", "deletion_after_days": 30, "tolerance_hours": 24}`, "state"},
		"日数が 6":           {`{"kind": "kms-key", "state": "PendingDeletion", "deletion_after_days": 6, "tolerance_hours": 24}`, "deletion_after_days"},
		"日数が 31":          {`{"kind": "kms-key", "state": "PendingDeletion", "deletion_after_days": 31, "tolerance_hours": 24}`, "deletion_after_days"},
		"時間が 0":           {`{"kind": "kms-key", "state": "PendingDeletion", "deletion_after_days": 30, "tolerance_hours": 0}`, "tolerance_hours"},
		"時間が 73":          {`{"kind": "kms-key", "state": "PendingDeletion", "deletion_after_days": 30, "tolerance_hours": 73}`, "tolerance_hours"},
	} {
		t.Run(name+"は誤り", func(t *testing.T) {
			t.Parallel()

			_, err := read(t, replaced(t, residue, c.new))
			require.ErrorIs(t, err, ErrDeclaration)
			assert.ErrorContains(t, err, c.reason)
		})
	}

	t.Run("宣言に無い種類の期待残存は誤り", func(t *testing.T) {
		t.Parallel()

		d := valid(t)
		delete(d.Kinds, "kms-key")

		assert.Contains(t, d.invalidResidue(), "residue の kind")
	})

	t.Run("消し方が none の鍵も、期待残存が無ければ誤り", func(t *testing.T) {
		t.Parallel()

		d := valid(t)
		kd := d.Kinds["kms-key"]
		kd.Delete = DeleteNone
		d.Kinds["kms-key"] = kd
		require.Empty(t, d.invalid())

		d.Residue = nil
		assert.Equal(t, "residue に kms-key がありません", d.invalid())
	})
}

func TestDeclaration_invalidSteps(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct{ old, new string }{
		"probes が空":                      {`["backend-write", "e2e", "deny"]`, `[]`},
		"probes の重なり":                    {`["backend-write", "e2e", "deny"]`, `["e2e", "e2e"]`},
		"probes が形の外":                    {`["backend-write", "e2e", "deny"]`, `["E2E"]`},
		"probes が共通の段と同じ名前":              {`["backend-write", "e2e", "deny"]`, `["residue"]`},
		"probes が destroy の段と同じ名前":       {`["backend-write", "e2e", "deny"]`, `["destroy-clean"]`},
		"probes が段の登録を出す目的と同じ名前":         {`["backend-write", "e2e", "deny"]`, `["steps"]`},
		"post_probes が段の登録を出す目的と同じ名前":    {`"probes": ["backend-write", "e2e", "deny"],`, `"probes": ["backend-write", "e2e", "deny"], "post_probes": ["steps"],`},
		"post_probes が空の配列":              {`"probes": ["backend-write", "e2e", "deny"],`, `"probes": ["backend-write", "e2e", "deny"], "post_probes": [],`},
		"post_probes が null":             {`"probes": ["backend-write", "e2e", "deny"],`, `"probes": ["backend-write", "e2e", "deny"], "post_probes": null,`},
		"大文字の POST_PROBES が null":        {`"probes": ["backend-write", "e2e", "deny"],`, `"probes": ["backend-write", "e2e", "deny"], "POST_PROBES": null,`},
		"Post_Probes が空の配列":              {`"probes": ["backend-write", "e2e", "deny"],`, `"probes": ["backend-write", "e2e", "deny"], "Post_Probes": [],`},
		"post_probes の重なり":               {`"probes": ["backend-write", "e2e", "deny"],`, `"probes": ["backend-write", "e2e", "deny"], "post_probes": ["after", "after"],`},
		"post_probes が形の外":               {`"probes": ["backend-write", "e2e", "deny"],`, `"probes": ["backend-write", "e2e", "deny"], "post_probes": ["After"],`},
		"post_probes が共通の段と同じ名前":         {`"probes": ["backend-write", "e2e", "deny"],`, `"probes": ["backend-write", "e2e", "deny"], "post_probes": ["residue"],`},
		"post_probes が probes と同じ名前":     {`"probes": ["backend-write", "e2e", "deny"],`, `"probes": ["backend-write", "e2e", "deny"], "post_probes": ["e2e"],`},
		"pre_probes が空の配列":               {`"probes": ["backend-write", "e2e", "deny"],`, `"probes": ["backend-write", "e2e", "deny"], "pre_probes": [],`},
		"大文字の PRE_PROBES が null":         {`"probes": ["backend-write", "e2e", "deny"],`, `"probes": ["backend-write", "e2e", "deny"], "PRE_PROBES": null,`},
		"pre_probes の重なり":                {`"probes": ["backend-write", "e2e", "deny"],`, `"probes": ["backend-write", "e2e", "deny"], "pre_probes": ["before", "before"],`},
		"pre_probes が形の外":                {`"probes": ["backend-write", "e2e", "deny"],`, `"probes": ["backend-write", "e2e", "deny"], "pre_probes": ["Before"],`},
		"pre_probes が共通の段と同じ名前":          {`"probes": ["backend-write", "e2e", "deny"],`, `"probes": ["backend-write", "e2e", "deny"], "pre_probes": ["apply"],`},
		"pre_probes が段の登録を出す目的と同じ名前":     {`"probes": ["backend-write", "e2e", "deny"],`, `"probes": ["backend-write", "e2e", "deny"], "pre_probes": ["steps"],`},
		"pre_probes が probes と同じ名前":      {`"probes": ["backend-write", "e2e", "deny"],`, `"probes": ["backend-write", "e2e", "deny"], "pre_probes": ["e2e"],`},
		"pre_probes が post_probes と同じ名前": {`"probes": ["backend-write", "e2e", "deny"],`, `"probes": ["backend-write", "e2e", "deny"], "pre_probes": ["edge"], "post_probes": ["edge"],`},
		"destroy が空":                     {`["not-empty", "empty-versions", "clean"]`, `[]`},
		"destroy が2段":                    {`["not-empty", "empty-versions", "clean"]`, `["not-empty", "clean"]`},
		"destroy の順が違う":                  {`["not-empty", "empty-versions", "clean"]`, `["empty-versions", "not-empty", "clean"]`},
		"destroy に clean が無い":            {`["not-empty", "empty-versions", "clean"]`, `["not-empty"]`},
	} {
		t.Run(name+"は誤り", func(t *testing.T) {
			t.Parallel()

			_, err := read(t, replaced(t, c.old, c.new))
			require.ErrorIs(t, err, ErrDeclaration)
		})
	}

	t.Run("clean だけの destroy を受ける", func(t *testing.T) {
		t.Parallel()

		_, err := read(t, replaced(t, `["not-empty", "empty-versions", "clean"]`, `["clean"]`))
		require.NoError(t, err)
	})

	t.Run("欄の名前の大文字小文字が違っても、空の post_probes だけを、その理由で拒む", func(t *testing.T) {
		t.Parallel()

		const probes = `"probes": ["backend-write", "e2e", "deny"],`

		for _, field := range []string{`"post_probes": []`, `"POST_PROBES": null`, `"Post_Probes": []`} {
			_, err := read(t, replaced(t, probes, probes+" "+field+","))
			require.ErrorIs(t, err, ErrDeclaration, field)
			assert.ErrorContains(t, err, "post_probes（持たない usecase は欄を書かない）", field)
		}

		d, err := read(t, replaced(t, probes, probes+` "Post_Probes": ["after"],`))
		require.NoError(t, err)
		assert.Equal(t, []string{"after"}, d.PostProbes)
	})

	t.Run("空の pre_probes を、その理由で拒む", func(t *testing.T) {
		t.Parallel()

		const probes = `"probes": ["backend-write", "e2e", "deny"],`

		_, err := read(t, replaced(t, probes, probes+` "Pre_Probes": [],`))
		require.ErrorIs(t, err, ErrDeclaration)
		assert.ErrorContains(t, err, "pre_probes（持たない usecase は欄を書かない）")
	})

	t.Run("作る前の段（pre_probes）を受け、欄が無ければ持たない", func(t *testing.T) {
		t.Parallel()

		d, err := read(t, replaced(t, `"probes": ["backend-write", "e2e", "deny"],`, `"probes": ["backend-write", "e2e", "deny"], "pre_probes": ["before"],`))
		require.NoError(t, err)
		assert.Equal(t, []string{"before"}, d.PreProbes)

		d, err = read(t, replaced(t, `"probes": ["backend-write", "e2e", "deny"],`, `"probes": ["backend-write", "e2e", "deny"],`))
		require.NoError(t, err)
		assert.Nil(t, d.PreProbes)
	})

	t.Run("destroy の後の段（post_probes）を受け、欄が無ければ持たない", func(t *testing.T) {
		t.Parallel()

		d, err := read(t, replaced(t, `"probes": ["backend-write", "e2e", "deny"],`, `"probes": ["backend-write", "e2e", "deny"], "post_probes": ["after", "later"],`))
		require.NoError(t, err)
		assert.Equal(t, []string{"after", "later"}, d.PostProbes)
		assert.Empty(t, valid(t).PostProbes)
	})
}

func TestDeclaration_Steps(t *testing.T) {
	t.Parallel()

	t.Run("3段の destroy は、probes の後に destroy の3段と residue を並べる", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, []string{
			"apply", "present", "drift", "backend-write", "e2e", "deny",
			"destroy-not-empty", "empty-versions", "destroy-clean", "residue",
		}, valid(t).Steps())
	})

	t.Run("clean だけの destroy は、版の2段を持たない", func(t *testing.T) {
		t.Parallel()

		d := valid(t)
		d.Destroy = []string{"clean"}
		d.Probes = []string{"probe"}

		assert.Equal(t, []string{"apply", "present", "drift", "probe", "destroy-clean", "residue"}, d.Steps())
	})

	t.Run("destroy の後の段は、destroy-clean と residue の間に、宣言の順で並べる", func(t *testing.T) {
		t.Parallel()

		d := valid(t)
		d.PostProbes = []string{"after", "later"}

		assert.Equal(t, []string{
			"apply", "present", "drift", "backend-write", "e2e", "deny",
			"destroy-not-empty", "empty-versions", "destroy-clean", "after", "later", "residue",
		}, d.Steps())
	})

	t.Run("clean だけの destroy でも、destroy の後の段を destroy-clean と residue の間に並べる", func(t *testing.T) {
		t.Parallel()

		d := valid(t)
		d.Destroy = []string{"clean"}
		d.Probes = []string{"probe"}
		d.PostProbes = []string{"after"}

		assert.Equal(t, []string{"apply", "present", "drift", "probe", "destroy-clean", "after", "residue"}, d.Steps())
	})

	t.Run("pre_probes は apply の前に並べる", func(t *testing.T) {
		t.Parallel()

		d := valid(t)
		d.Destroy = []string{"clean"}
		d.Probes = []string{"probe"}
		d.PreProbes = []string{"before"}
		d.PostProbes = []string{"after"}

		assert.Equal(t, []string{"before", "apply", "present", "drift", "probe", "destroy-clean", "after", "residue"}, d.Steps())
	})

	t.Run("返した一覧を書き換えても宣言は変わらない", func(t *testing.T) {
		t.Parallel()

		d := valid(t)
		d.Steps()[3] = "x"

		assert.Equal(t, []string{"backend-write", "e2e", "deny"}, d.Probes)
	})
}

func TestDeclaration_MatchesSteps(t *testing.T) {
	t.Parallel()

	d := valid(t)
	d.PreProbes = []string{"before"}
	d.PostProbes = []string{"after"}

	spec := func(name, when string) StepSpec { return StepSpec{Name: name, When: when} }
	all := []StepSpec{spec("before", WhenPre), spec("backend-write", WhenProbe), spec("e2e", WhenProbe), spec("deny", WhenProbe), spec("after", WhenPost)}

	t.Run("名前と区分がちょうど同じなら true", func(t *testing.T) {
		t.Parallel()

		assert.True(t, d.MatchesSteps(all))
	})

	for name, specs := range map[string][]StepSpec{
		"作る前の段を apply の後の区分で持つ":  append([]StepSpec{spec("before", WhenProbe)}, all[1:]...),
		"destroy の後の段を作る前の区分で持つ": append(slices.Clone(all[:4]), spec("after", WhenPre)),
		"段が欠ける":       all[1:],
		"宣言に無い段を持つ":   append(slices.Clone(all), spec("extra", WhenProbe)),
		"同じ名前の段を2つ持つ": append(slices.Clone(all), spec("e2e", WhenProbe)),
	} {
		t.Run(name+"なら false", func(t *testing.T) {
			t.Parallel()

			assert.False(t, d.MatchesSteps(specs))
		})
	}
}

func TestDeclaration_ProbeSteps(t *testing.T) {
	t.Parallel()

	t.Run("probes の後ろに post_probes を並べる", func(t *testing.T) {
		t.Parallel()

		d := valid(t)
		d.PostProbes = []string{"after"}

		assert.Equal(t, []string{"backend-write", "e2e", "deny", "after"}, d.ProbeSteps())
	})

	t.Run("pre_probes・probes・post_probes の順に並べる", func(t *testing.T) {
		t.Parallel()

		d := valid(t)
		d.PreProbes = []string{"before"}
		d.PostProbes = []string{"after"}

		assert.Equal(t, []string{"before", "backend-write", "e2e", "deny", "after"}, d.ProbeSteps())
	})

	t.Run("後の段を持たない宣言は、probes だけを返す", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, []string{"backend-write", "e2e", "deny"}, valid(t).ProbeSteps())
	})
}

func Test_emptySteps(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		raw  string
		post []string
		want bool
	}{
		"欄が無ければ偽":       {`{"probes":["e2e"]}`, nil, false},
		"段を持つ欄は偽":       {`{"post_probes":["after"]}`, []string{"after"}, false},
		"空の配列の欄は真":      {`{"post_probes":[]}`, nil, true},
		"綴りの大小が違う欄も真":   {`{"POST_PROBES":null}`, nil, true},
		"null の欄は真":     {`{"post_probes":null}`, nil, true},
		"object でない値は真": {`[]`, nil, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, c.want, emptySteps([]byte(c.raw), "post_probes", c.post))
		})
	}

	t.Run("名指した欄だけを見る", func(t *testing.T) {
		t.Parallel()

		assert.True(t, emptySteps([]byte(`{"pre_probes":[]}`), "pre_probes", nil))
		assert.False(t, emptySteps([]byte(`{"pre_probes":[]}`), "post_probes", nil))
	})
}

func TestDeclaration_DestroysVersions(t *testing.T) {
	t.Parallel()

	d := valid(t)
	assert.True(t, d.DestroysVersions())

	d.Destroy = []string{"clean"}
	assert.False(t, d.DestroysVersions())
}

func TestDeclaration_Count(t *testing.T) {
	t.Parallel()

	d := valid(t)

	assert.Equal(t, 3, d.Count("s3-bucket"))
	assert.Equal(t, 2, d.Count("kms-key"))
	assert.Equal(t, 2, d.Count("kms-alias"))
	assert.Equal(t, 4, d.Count("iam-role"))
	assert.Zero(t, d.Count("ecr-repository"))
}

func TestDeclaration_Suffixes(t *testing.T) {
	t.Parallel()

	d := valid(t)

	assert.Equal(t, []string{"sandbox-tfstate", "sandbox-tfplan", "sandbox-tfapply"}, d.Suffixes("s3-bucket"))
	assert.Empty(t, d.Suffixes("kms-key"))
	assert.Empty(t, d.Suffixes("ecr-repository"))
}

func TestCommonSteps(t *testing.T) {
	t.Parallel()

	t.Run("destroy が3段の宣言の段から、検証の段を除いたものと同じ", func(t *testing.T) {
		t.Parallel()

		d := valid(t)
		d.Probes = nil

		assert.ElementsMatch(t, d.Steps(), CommonSteps())
	})

	t.Run("返した一覧を書き換えても、次の呼び出しは変わらない", func(t *testing.T) {
		t.Parallel()

		CommonSteps()[0] = "x"

		assert.Equal(t, StepApply, CommonSteps()[0])
	})
}

func TestDeclaration_Outputs(t *testing.T) {
	t.Parallel()

	t.Run("region と、種類が名指す output を、名前の順で返す", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, []string{
			"apply_output_bucket_name", "empty_role_names", "output_key_alias_name", "output_key_arn", "output_key_id",
			"plan_output_bucket_name", "region", "state_bucket_name", "state_key_alias_name", "state_key_arn", "state_key_id",
		}, valid(t).Outputs())
	})

	t.Run("種類が無ければ region だけ", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, []string{"region"}, Declaration{}.Outputs())
	})
}

func TestDeclaration_ResidueOf(t *testing.T) {
	t.Parallel()

	d := valid(t)

	r, ok := d.ResidueOf("kms-key")
	require.True(t, ok)
	assert.Equal(t, Residue{Kind: "kms-key", State: "PendingDeletion", DeletionAfterDays: 30, ToleranceHours: 24}, r)

	_, ok = d.ResidueOf("s3-bucket")
	assert.False(t, ok)
}

func TestDeclaration_ProjectPattern(t *testing.T) {
	t.Parallel()

	assert.Equal(t, `itsb[0-9a-z]{2,12}`, valid(t).ProjectPattern())
}

func TestDeclaration_RunPattern(t *testing.T) {
	t.Parallel()

	match := valid(t).RunPattern().MatchString

	assert.True(t, match("itsbab"))
	assert.True(t, match("itsbabcdefghijkl"))
	assert.False(t, match("itsba"), "接頭辞 + 1文字")
	assert.False(t, match("itsbabcdefghijklm"), "17文字")
	assert.False(t, match("itsb-ab"))
	assert.False(t, match("xitsbab"))
	assert.False(t, match("itaeab"), "別の接頭辞")
}

// 種類ごとに固定した正規表現と、宣言から組む形が、同じ名前を受ける。
func TestDeclaration_Form(t *testing.T) {
	t.Parallel()

	d := valid(t)

	const (
		project = `itsb[0-9a-z]{2,12}`
		region  = `ap-northeast-1`
	)

	for kind, before := range map[string]string{
		"s3-bucket": `^` + project + `-sandbox-(?:tfstate|tfplan|tfapply)-[0-9]{12}-` + region + `-an$`,
		"iam-role":  `^` + project + `-sandbox-ci-(?:plan|apply-identity|unlock-identity|unlock)$`,
		"kms-alias": `^alias/` + project + `-sandbox-(?:tfstate|tfoutput)$`,
	} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()

			after := d.Form(kind, region)
			require.NotNil(t, after)

			for _, name := range []string{
				"itsbabc1-sandbox-tfstate-111111111111-ap-northeast-1-an", "itsbabc1-sandbox-tfplan-111111111111-ap-northeast-1-an",
				"itsbabc1-sandbox-tfapply-111111111111-ap-northeast-1-an", "itsbabc1-sandbox-tfoutput-111111111111-ap-northeast-1-an",
				"itsbabc1-sandbox-tfstate-11111111111-ap-northeast-1-an", "itsbabc1-sandbox-tfstate-111111111111-us-east-1-an",
				"itsbabc1-sandbox-tfstate-111111111111-ap-northeast-1-an/x", "itsbabc1-sandbox-tfstatex-111111111111-ap-northeast-1-an",
				"itsbabc1-sandbox-ci-plan", "itsbabc1-sandbox-ci-apply-identity", "itsbabc1-sandbox-ci-unlock-identity",
				"itsbabc1-sandbox-ci-unlock", "itsbabc1-sandbox-ci-apply", "itsbabc1-sandbox-ci-planx", "itsbabc1-sandbox-ci-",
				"itsbabc1-log-archive-ci-plan", "tabp-sandbox-ci-plan", "itsb", "itsba-sandbox-ci-plan",
				"alias/itsbabc1-sandbox-tfstate", "alias/itsbabc1-sandbox-tfoutput", "alias/itsbabc1-sandbox-tfplan",
				"alias/tabp-sandbox-tfstate", "itsbabc1-sandbox-tfstate", "alias/itsbabc1-sandbox-tfstate2", "",
			} {
				assert.Equal(t, regexpMatch(t, before, name), after.MatchString(name), name)
			}
		})
	}

	t.Run("宣言に無い種類と、ID で見分ける種類は形を持たない", func(t *testing.T) {
		t.Parallel()

		assert.Nil(t, d.Form("kms-key", region))
		assert.Nil(t, d.Form("ecr-repository", region))
	})
}

func TestPrefixCollision(t *testing.T) {
	t.Parallel()

	decl := func(usecase, prefix string) Declaration { return Declaration{Usecase: usecase, NamePrefix: prefix} }

	t.Run("互いに前方一致でない接頭辞は空", func(t *testing.T) {
		t.Parallel()

		a, b := PrefixCollision([]Declaration{decl("a", "itsb"), decl("b", "itae"), decl("c", "itir")})
		assert.Empty(t, a+b)
	})

	t.Run("1件と0件は空", func(t *testing.T) {
		t.Parallel()

		a, b := PrefixCollision([]Declaration{decl("a", "itsb")})
		assert.Empty(t, a+b)

		a, b = PrefixCollision(nil)
		assert.Empty(t, a+b)
	})

	for name, prefixes := range map[string][2]string{
		"同じ接頭辞":        {"itsb", "itsb"},
		"後ろが前の前方一致を持つ": {"itsb", "itsbx"},
		"前が後ろの前方一致を持つ": {"itsbx", "itsb"},
	} {
		t.Run(name+"は、その組の usecase を返す", func(t *testing.T) {
			t.Parallel()

			a, b := PrefixCollision([]Declaration{decl("z", "itzz"), decl("a", prefixes[0]), decl("b", prefixes[1])})
			assert.Equal(t, [2]string{"a", "b"}, [2]string{a, b})
		})
	}
}

func Test_duplicated(t *testing.T) {
	t.Parallel()

	assert.False(t, duplicated(nil))
	assert.False(t, duplicated([]string{"b", "a"}))
	assert.True(t, duplicated([]string{"a", "b", "a"}))

	t.Run("引数の並びを変えない", func(t *testing.T) {
		t.Parallel()

		values := []string{"b", "a"}
		duplicated(values)

		assert.Equal(t, []string{"b", "a"}, values)
	})
}

const noDeleteJSON = `{
"usecase": "audit-evidence",
"name_prefix": "itae",
"project_max_length": 16,
"fixture_vars": [],
"kinds": {
"s3-bucket": {"names": [{"name": "sandbox-audit", "output": "bucket_name"}], "delete": "none"},
"log-group": {"names": [{"name": "sandbox-audit-access-log", "output": "log_group_name"}], "delete": "none"},
"metric-alarm": {"names": [
{"name": "sandbox-audit-{account-region}-delivery-stalled", "output": "stalled_alarm_name"},
{"name": "sandbox-audit-cfg-replication-failed", "output": "failed_alarm_name"}], "delete": "none"}
},
"residue": [],
"probes": ["retention"],
"destroy": ["clean"]
}`

func TestDeclaration_invalid_addedKinds(t *testing.T) {
	t.Parallel()

	swap := func(t *testing.T, old, replacement string) string {
		t.Helper()
		require.Equal(t, 1, strings.Count(noDeleteJSON, old), old)

		return strings.Replace(noDeleteJSON, old, replacement, 1)
	}

	t.Run("消し方が全部 none で、alarm の name に AccountRegionToken を1つ持つ宣言を読む", func(t *testing.T) {
		t.Parallel()

		d, err := read(t, noDeleteJSON)
		require.NoError(t, err)
		assert.Equal(t, 2, d.Count("metric-alarm"))
		assert.True(t, d.Form("metric-alarm", "ap-northeast-1").MatchString("itae1a2b-sandbox-audit-111111111111-ap-northeast-1-an-delivery-stalled"))
	})

	t.Run("語に隣り合う11桁の数字は、12桁の字面と数えない", func(t *testing.T) {
		t.Parallel()

		_, err := read(t, swap(t, "sandbox-audit-{account-region}-delivery-stalled", "sandbox-12345678901{account-region}-x"))
		require.NoError(t, err)
	})

	for name, raw := range map[string]string{
		"AccountRegionToken を2つ持つ name":          swap(t, "sandbox-audit-{account-region}-delivery-stalled", "sandbox-{account-region}-{account-region}-x"),
		"AccountRegionToken を書けない種類の name が語を持つ": swap(t, "sandbox-audit-access-log", "sandbox-{account-region}-access-log"),
		"語を書ける種類の name が、12桁の数字を字面で持つ（語を持つ name と同じ実物の名前に当たりうる）": swap(t, "sandbox-audit-cfg-replication-failed", "sandbox-audit-111111111111-ap-northeast-1-an-delivery-stalled"),
		"知らない語を持つ name":                        swap(t, "{account-region}", "{region}"),
		"空の一覧を受ける種類に none のほかの delete":         swap(t, `"output": "log_group_name"}], "delete": "none"`, `"output": "log_group_name"}], "delete": "nuke"`),
		"空の一覧を受ける種類を宣言して、ほかの種類の delete が nuke": swap(t, `"output": "bucket_name"}], "delete": "none"`, `"output": "bucket_name"}], "delete": "nuke"`),
	} {
		t.Run(name+"なら ErrDeclaration", func(t *testing.T) {
			t.Parallel()

			_, err := read(t, raw)
			require.ErrorIs(t, err, ErrDeclaration)
		})
	}
}

func TestDeclaration_Deletes(t *testing.T) {
	t.Parallel()

	t.Run("消す種類を1つでも持てば true", func(t *testing.T) {
		t.Parallel()

		assert.True(t, valid(t).Deletes())
	})

	t.Run("消し方が全部 none なら false", func(t *testing.T) {
		t.Parallel()

		d, err := read(t, noDeleteJSON)
		require.NoError(t, err)
		assert.False(t, d.Deletes())
	})
}

func TestValidUsecase(t *testing.T) {
	t.Parallel()

	for name, want := range map[string]bool{
		"state-backend": true, "a" + strings.Repeat("b", 63): true, "a" + strings.Repeat("b", 64): false,
		"": false, "State-backend": false, "1usecase": false, "../x": false,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, want, ValidUsecase(name))
		})
	}
}

func Test_explicitProbeWhen(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		raw  string
		want bool
	}{
		"欄を持たない":         {`{"steps":[{"name":"e2e","flags":[]}]}`, false},
		"pre と post":     {`{"steps":[{"name":"a","when":"pre","flags":[]},{"name":"b","when":"post","flags":[]}]}`, false},
		"null で書く":       {`{"steps":[{"name":"e2e","when":null,"flags":[]}]}`, true},
		"空文字で書く":         {`{"steps":[{"name":"e2e","when":"","flags":[]}]}`, true},
		"形の外の値":          {`{"steps":[{"name":"e2e","when":"probe","flags":[]}]}`, true},
		"大文字の WHEN で空文字": {`{"steps":[{"name":"e2e","WHEN":"","flags":[]}]}`, true},
		"読めない JSON":      {`{`, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, c.want, explicitProbeWhen([]byte(c.raw)))
		})
	}
}
