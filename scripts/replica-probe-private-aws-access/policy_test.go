package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica/replicatest"
)

// logsStatement は、logs の endpoint の、宣言どおりの文の object。
func logsStatement() map[string]any {
	return map[string]any{
		"Sid": "AllowThisAccount", "Effect": "Allow", "Principal": "*", "Action": []string{"logs:CreateLogStream", "logs:PutLogEvents"}, "Resource": "*",
		"Condition": map[string]any{"StringEquals": map[string]any{"aws:PrincipalAccount": account, "aws:ResourceAccount": account}},
	}
}

func s3Statement() map[string]any {
	return map[string]any{"Sid": "AllowEcrLayerDownload", "Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": layerARN}
}

func doc(t *testing.T, statements ...map[string]any) string {
	t.Helper()

	return toJSON(t, map[string]any{"Version": "2012-10-17", "Statement": statements})
}

func Test_stringSet(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		raw  string
		want []string
	}{
		"単一の文字列":       {`"a"`, []string{"a"}},
		"1要素の配列":       {`["a"]`, []string{"a"}},
		"配列は並べて重なりを畳む": {`["b","a","b"]`, []string{"a", "b"}},
		"空の配列":         {`[]`, []string{}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got, ok := stringSet(json.RawMessage(c.raw))
			require.True(t, ok)
			assert.Equal(t, c.want, got)
		})
	}

	for name, raw := range map[string]string{"null": `null`, "数": `1`, "object": `{"a":"b"}`, "数の配列": `[1]`, "欄が無い（空）": ``} {
		t.Run(name+"は false", func(t *testing.T) {
			t.Parallel()

			_, ok := stringSet(json.RawMessage(raw))
			assert.False(t, ok)
		})
	}
}

func Test_parsePolicy(t *testing.T) {
	t.Parallel()

	want := statement{
		Effect: "Allow", AnyPrincipal: true, Actions: []string{"logs:CreateLogStream", "logs:PutLogEvents"}, Resources: []string{"*"},
		Condition: map[string]map[string][]string{"StringEquals": {"aws:PrincipalAccount": {account}, "aws:ResourceAccount": {account}}},
	}

	t.Run("文を正規化して返す（Action の並びと、キーの順を見ない）", func(t *testing.T) {
		t.Parallel()

		st := logsStatement()
		st["Action"] = []string{"logs:PutLogEvents", "logs:CreateLogStream"}

		got, err := parsePolicy(doc(t, st))
		require.NoError(t, err)
		assert.Equal(t, []statement{want}, got)
	})

	t.Run("Statement が1つの object でも、Condition の値が1要素の配列でも、同じ形に読む", func(t *testing.T) {
		t.Parallel()

		st := logsStatement()
		st["Resource"] = []string{"*"}
		st["Condition"] = map[string]any{"StringEquals": map[string]any{"aws:PrincipalAccount": []string{account}, "aws:ResourceAccount": account}}

		got, err := parsePolicy(toJSON(t, map[string]any{"Statement": st}))
		require.NoError(t, err)
		assert.Equal(t, []statement{want}, got)
	})

	t.Run("閉じた集合の外の key と、\"*\" でない Principal と、Action の無い文を、落とさずに持つ", func(t *testing.T) {
		t.Parallel()

		got, err := parsePolicy(doc(t, map[string]any{"Effect": "Allow", "Principal": map[string]string{"AWS": "*"}, "NotAction": "s3:*", "NotResource": "x", "Resource": "*"}))
		require.NoError(t, err)
		assert.Equal(t, []statement{{Effect: "Allow", Resources: []string{"*"}, Unknown: []string{"NotAction", "NotResource"}}}, got)
	})

	t.Run("文が2つなら、2つとも返す", func(t *testing.T) {
		t.Parallel()

		got, err := parsePolicy(doc(t, logsStatement(), s3Statement()))
		require.NoError(t, err)
		assert.Len(t, got, 2)
	})

	for name, d := range map[string]string{
		"空の文字列":               ``,
		"壊れた JSON":            `{"Statement":[`,
		"JSON の文字列":           `"x"`,
		"Statement が無い":       `{"Version":"2012-10-17"}`,
		"Statement が null":    `{"Statement":null}`,
		"Statement が空の配列":     `{"Statement":[]}`,
		"Statement が文字列":      `{"Statement":"x"}`,
		"Statement の要素が null": `{"Statement":[null]}`,
		"Effect が文字列でない":      `{"Statement":[{"Effect":1}]}`,
		"Action が数":           `{"Statement":[{"Effect":"Allow","Action":1}]}`,
		"Action が null":       `{"Statement":[{"Effect":"Allow","Action":null}]}`,
		"Resource が object":   `{"Statement":[{"Effect":"Allow","Resource":{}}]}`,
		"Condition が文字列":      `{"Statement":[{"Effect":"Allow","Condition":"x"}]}`,
		"Condition が null":    `{"Statement":[{"Effect":"Allow","Condition":null}]}`,
		"Condition の値が数":      `{"Statement":[{"Effect":"Allow","Condition":{"StringEquals":{"k":1}}}]}`,
		"同じ key が2回":          `{"Statement":[{"Effect":"Deny","Effect":"Allow"}]}`,
	} {
		t.Run(name+"は replica.ErrResponse", func(t *testing.T) {
			t.Parallel()

			_, err := parsePolicy(d)
			require.ErrorIs(t, err, replica.ErrResponse)
		})
	}
}

func Test_statementFaults(t *testing.T) {
	t.Parallel()

	who := caller{Partition: "aws", Account: account}
	parse := func(t *testing.T, st map[string]any) statement {
		t.Helper()

		got, err := parsePolicy(doc(t, st))
		require.NoError(t, err)
		require.Len(t, got, 1)

		return got[0]
	}

	t.Run("宣言どおりの文なら空（interface 型と gateway 型）", func(t *testing.T) {
		t.Parallel()

		assert.Empty(t, statementFaults(parse(t, logsStatement()), declaredStatement("logs", who, region)))
		assert.Empty(t, statementFaults(parse(t, s3Statement()), declaredStatement("s3", who, region)))
	})

	t.Run("gateway 型の空の Condition は、条件を持たないのと同じ", func(t *testing.T) {
		t.Parallel()

		st := s3Statement()
		st["Condition"] = map[string]any{}
		assert.Empty(t, statementFaults(parse(t, st), declaredStatement("s3", who, region)))
	})

	for name, c := range map[string]struct {
		service string
		edit    func(st map[string]any)
		want    []string
	}{
		"全許可（Action \"*\"）":   {"logs", func(st map[string]any) { st["Action"] = "*" }, []string{"Action の集合が違う"}},
		"service の全部の Action": {"logs", func(st map[string]any) { st["Action"] = "logs:*" }, []string{"Action の集合が違う"}},
		"Action が1つ余る": {"logs", func(st map[string]any) {
			st["Action"] = []string{"logs:CreateLogStream", "logs:PutLogEvents", "logs:CreateLogGroup"}
		}, []string{"Action の集合が違う"}},
		"Action が1つ欠ける": {"logs", func(st map[string]any) { st["Action"] = "logs:PutLogEvents" }, []string{"Action の集合が違う"}},
		"条件が片方だけ": {"logs", func(st map[string]any) {
			st["Condition"] = map[string]any{"StringEquals": map[string]any{"aws:PrincipalAccount": account}}
		}, []string{"Condition が違う"}},
		"条件が無い": {"logs", func(st map[string]any) { delete(st, "Condition") }, []string{"Condition が違う"}},
		"StringEqualsIfExists": {"logs", func(st map[string]any) {
			st["Condition"] = map[string]any{"StringEqualsIfExists": map[string]any{"aws:PrincipalAccount": account, "aws:ResourceAccount": account}}
		}, []string{"Condition が違う"}},
		"アカウントが別": {"logs", func(st map[string]any) {
			st["Condition"] = map[string]any{"StringEquals": map[string]any{"aws:PrincipalAccount": "222222222222", "aws:ResourceAccount": account}}
		}, []string{"Condition が違う"}},
		"アカウントが2つ": {"logs", func(st map[string]any) {
			st["Condition"] = map[string]any{"StringEquals": map[string]any{"aws:PrincipalAccount": []string{account, "222222222222"}, "aws:ResourceAccount": account}}
		}, []string{"Condition が違う"}},
		"条件の演算子が1つ余る": {"logs", func(st map[string]any) {
			st["Condition"].(map[string]any)["Bool"] = map[string]any{"aws:SecureTransport": "false"}
		}, []string{"Condition が違う"}},
		"Resource が限られている":         {"logs", func(st map[string]any) { st["Resource"] = "arn:aws:logs:*:*:log-group:x" }, []string{"Resource の集合が違う"}},
		"Effect が Deny":            {"logs", func(st map[string]any) { st["Effect"] = "Deny" }, []string{"Effect が Allow でない"}},
		"Principal が AWS の object": {"logs", func(st map[string]any) { st["Principal"] = map[string]string{"AWS": "*"} }, []string{`Principal が "*" でない`}},
		"NotAction を持つ":            {"logs", func(st map[string]any) { st["NotAction"] = "iam:*" }, []string{"Sid・Effect・Principal・Action・Resource・Condition のほかの key を持つ"}},
		"Action の代わりに NotAction":   {"logs", func(st map[string]any) { delete(st, "Action"); st["NotAction"] = "iam:*" }, []string{"Action の集合が違う", "Sid・Effect・Principal・Action・Resource・Condition のほかの key を持つ"}},
		"NotPrincipal を持つ":         {"logs", func(st map[string]any) { delete(st, "Principal"); st["NotPrincipal"] = "*" }, []string{`Principal が "*" でない`, "Sid・Effect・Principal・Action・Resource・Condition のほかの key を持つ"}},
		"gateway 型に条件が付く": {"s3", func(st map[string]any) {
			st["Condition"] = map[string]any{"StringEquals": map[string]any{"aws:PrincipalAccount": account}}
		}, []string{"Condition が違う"}},
		"gateway 型が別の Bucket":     {"s3", func(st map[string]any) { st["Resource"] = "arn:aws:s3:::other/*" }, []string{"Resource の集合が違う"}},
		"gateway 型が全部の Bucket":    {"s3", func(st map[string]any) { st["Resource"] = "*" }, []string{"Resource の集合が違う"}},
		"gateway 型に Bucket が1つ余る": {"s3", func(st map[string]any) { st["Resource"] = []string{layerARN, "arn:aws:s3:::other/*"} }, []string{"Resource の集合が違う"}},
		"gateway 型が書き込みも許す":       {"s3", func(st map[string]any) { st["Action"] = []string{"s3:GetObject", "s3:PutObject"} }, []string{"Action の集合が違う"}},
	} {
		t.Run(name+"は、その点を返す", func(t *testing.T) {
			t.Parallel()

			st := logsStatement()
			if c.service == "s3" {
				st = s3Statement()
			}

			c.edit(st)
			assert.Equal(t, c.want, statementFaults(parse(t, st), declaredStatement(c.service, who, region)))
		})
	}
}

func Test_declaredStatement(t *testing.T) {
	t.Parallel()

	who := caller{Partition: "aws-cn", Account: account}

	t.Run("interface 型は、service の Action を、主体と資源がこのアカウントのときだけ許す", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, statement{
			Effect: "Allow", AnyPrincipal: true, Resources: []string{"*"},
			Actions:   []string{"ecr:BatchCheckLayerAvailability", "ecr:BatchGetImage", "ecr:GetAuthorizationToken", "ecr:GetDownloadUrlForLayer"},
			Condition: map[string]map[string][]string{"StringEquals": {"aws:PrincipalAccount": {account}, "aws:ResourceAccount": {account}}},
		}, declaredStatement("ecr.dkr", who, region))
		assert.Equal(t, []string{"secretsmanager:GetSecretValue"}, declaredStatement("secretsmanager", who, region).Actions)
	})

	t.Run("gateway 型は、partition と region の layer の Bucket の object の取得だけで、条件を持たない", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, statement{
			Effect: "Allow", AnyPrincipal: true, Actions: []string{"s3:GetObject"}, Resources: []string{"arn:aws-cn:s3:::prod-cn-north-1-starport-layer-bucket/*"},
		}, declaredStatement("s3", who, "cn-north-1"))
	})
}

func Test_policy(t *testing.T) {
	t.Parallel()

	t.Run("5つの endpoint policy が宣言の文ちょうど1つなら OK で、引数列を固定する", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, responses(t)).withRecord(t, testRecord())

		out, err, res := runStage(t, h, stageArgs("policy"), policy)
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Equal(t, 5, strings.Count(out, "✅"))
		assert.Equal(t, []string{kCaller, kEndpoints}, h.aws.Calls)
	})

	t.Run("Action が単一の文字列でも、1要素の配列でも、同じに読む", func(t *testing.T) {
		t.Parallel()

		for _, action := range []any{"secretsmanager:GetSecretValue", []string{"secretsmanager:GetSecretValue"}} {
			st := logsStatement()
			st["Action"] = action

			r := withEndpoints(t, func(m map[string]map[string]any) { m["secretsmanager"]["PolicyDocument"] = doc(t, st) })

			_, err, res := runStage(t, newHarness(t, r).withRecord(t, testRecord()), stageArgs("policy"), policy)
			require.NoError(t, err)
			require.NoError(t, res)
		}
	})

	full := `{"Version":"2008-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"*","Resource":"*"}]}`

	for name, c := range map[string]struct {
		service string
		doc     func(t *testing.T) string
		want    string
	}{
		"全許可の既定の policy のまま": {"logs", func(*testing.T) string { return full }, "❌ logs の endpoint policy が、宣言と違う: Action の集合が違う、Condition が違う"},
		"gateway 型が全許可":      {"s3", func(*testing.T) string { return full }, "❌ s3 の endpoint policy が、宣言と違う: Action の集合が違う、Resource の集合が違う"},
		"文が2つ":               {"logs", func(t *testing.T) string { return doc(t, logsStatement(), s3Statement()) }, "❌ logs の endpoint policy が、宣言と違う: 文がちょうど1つでない"},
		"宣言の文に、同じ文がもう1つ":     {"s3", func(t *testing.T) string { return doc(t, s3Statement(), s3Statement()) }, "❌ s3 の endpoint policy が、宣言と違う: 文がちょうど1つでない"},
		"別の service の文":      {"ecr.api", func(t *testing.T) string { return doc(t, logsStatement()) }, "❌ ecr.api の endpoint policy が、宣言と違う: Action の集合が違う"},
	} {
		t.Run(name+"なら NG で、残りも確かめる", func(t *testing.T) {
			t.Parallel()

			r := withEndpoints(t, func(m map[string]map[string]any) { m[c.service]["PolicyDocument"] = c.doc(t) })

			out, err, res := runStage(t, newHarness(t, r).withRecord(t, testRecord()), stageArgs("policy"), policy)
			require.NoError(t, err)
			require.ErrorIs(t, res, replica.ErrNG)
			assert.Contains(t, out, c.want+"\n")
			assert.Equal(t, 4, strings.Count(out, "✅"))
		})
	}

	t.Run("アカウントが別の条件は NG（期待のアカウントは、検証の role のもの）", func(t *testing.T) {
		t.Parallel()

		r := responses(t)
		r[kCaller] = replicatest.Result{Out: toJSON(t, map[string]string{"Account": "222222222222", "Arn": "arn:aws:sts::222222222222:assumed-role/r/s"})}

		out, err, res := runStage(t, newHarness(t, r).withRecord(t, testRecord()), stageArgs("policy"), policy)
		require.NoError(t, err)
		require.ErrorIs(t, res, replica.ErrNG)
		assert.Equal(t, 4, strings.Count(out, "Condition が違う"))
		assert.Equal(t, 1, strings.Count(out, "✅"))
	})

	t.Run("endpoint の集合が宣言と違えば NG で、policy を読まない", func(t *testing.T) {
		t.Parallel()

		r := withEndpoints(t, func(m map[string]map[string]any) { delete(m, "s3") })

		out, err, res := runStage(t, newHarness(t, r).withRecord(t, testRecord()), stageArgs("policy"), policy)
		require.NoError(t, err)
		require.ErrorIs(t, res, replica.ErrNG)
		assert.Contains(t, out, "❌ VPC の endpoint の集合が、宣言の service と違う: 宣言の service の endpoint が欠ける")
		assert.NotContains(t, out, "✅")
	})

	withNull := s3Statement()
	withNull["Condition"] = nil
	nullCondition := doc(t, withNull)

	for name, edit := range map[string]func(e map[string]any){
		"PolicyDocument の欄が無い":     func(e map[string]any) { delete(e, "PolicyDocument") },
		"PolicyDocument が空":        func(e map[string]any) { e["PolicyDocument"] = "" },
		"PolicyDocument が壊れた JSON": func(e map[string]any) { e["PolicyDocument"] = `{"Statement":[{` },
		"Statement が無い":            func(e map[string]any) { e["PolicyDocument"] = `{"Version":"2012-10-17"}` },
		"Statement が空":             func(e map[string]any) { e["PolicyDocument"] = `{"Statement":[]}` },
		"S3 の Condition が null":    func(e map[string]any) { e["PolicyDocument"] = nullCondition },
	} {
		t.Run(name+"なら replica.ErrResponse（合格にしない）", func(t *testing.T) {
			t.Parallel()

			r := withEndpoints(t, func(m map[string]map[string]any) { edit(m["s3"]) })

			_, err, _ := runStage(t, newHarness(t, r).withRecord(t, testRecord()), stageArgs("policy"), policy)
			require.ErrorIs(t, err, replica.ErrResponse)
		})
	}

	t.Run("S3 の Condition が空の object なら、条件を持たないのと同じで OK", func(t *testing.T) {
		t.Parallel()

		st := s3Statement()
		st["Condition"] = map[string]any{}

		r := withEndpoints(t, func(m map[string]map[string]any) { m["s3"]["PolicyDocument"] = doc(t, st) })

		out, err, res := runStage(t, newHarness(t, r).withRecord(t, testRecord()), stageArgs("policy"), policy)
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Equal(t, 1, strings.Count(out, "✅ s3 の endpoint policy は、宣言の文ちょうど1つ\n"))
		assert.Equal(t, 5, strings.Count(out, "✅"))
		assert.Len(t, strings.Split(strings.TrimSuffix(out, "\n"), "\n"), 5)
	})

	for name, c := range map[string]struct {
		key  string
		r    replicatest.Result
		want error
	}{
		"endpoint が 0 件":          {kEndpoints, replicatest.Result{Out: `{"VpcEndpoints":[]}`}, replica.ErrResponse},
		"endpoint の一覧に NextToken": {kEndpoints, replicatest.Result{Out: `{"VpcEndpoints":[],"NextToken":"t"}`}, replica.ErrResponse},
		"呼び手を読めない":                {kCaller, replicatest.Result{Out: `{}`}, replica.ErrResponse},
		"endpoint の読み取りの失敗":       {kEndpoints, replicatest.Result{Err: replica.ErrAWS}, replica.ErrAWS},
		"呼び手の読み取りの失敗":             {kCaller, replicatest.Result{Err: replica.ErrAWS}, replica.ErrAWS},
	} {
		t.Run(name+"は、error で返す（合格にしない）", func(t *testing.T) {
			t.Parallel()

			r := responses(t)
			r[c.key] = c.r

			out, err, _ := runStage(t, newHarness(t, r).withRecord(t, testRecord()), stageArgs("policy"), policy)
			require.ErrorIs(t, err, c.want)
			assert.NotContains(t, out, "✅")
		})
	}

	t.Run("記録が無ければ aws を起動せず replica.ErrPrecondition", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)

		_, err, _ := runStage(t, h, stageArgs("policy"), policy)
		require.ErrorIs(t, err, replica.ErrPrecondition)
		assert.Empty(t, h.aws.Calls)
	})
}
