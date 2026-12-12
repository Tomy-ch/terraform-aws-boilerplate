package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path"
	"strconv"
	"strings"
	"testing"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const listOrgAnalyzers = "accessanalyzer list-analyzers --type ORGANIZATION"

const (
	analyzerTF = `locals {
	organization_analyzer_name = "${var.project}-organization-external"
}

module "access_analyzer" {
	source = "./internal/access-analyzer"

	name    = local.organization_analyzer_name
	regions = module.default_regions.used_by_partition[data.aws_partition.current.partition]
}
`
	analyzerMainTF = `resource "aws_accessanalyzer_analyzer" "this" {
	for_each = var.regions

	region        = each.key
	analyzer_name = var.name
	type          = "ORGANIZATION"
}
`
	okOrgAnalyzers = `{"analyzers":[{"arn":"arn:aws:access-analyzer:ap-northeast-1:123456789012:analyzer/tabp-organization-external","name":"tabp-organization-external","type":"ORGANIZATION","status":"ACTIVE","createdAt":"2026-12-12T00:00:00Z"}]}`
)

func analyzerFiles() map[string]string {
	files := sectoolFiles()
	files[path.Join(testUsecase, analyzerFile)] = analyzerTF
	files[path.Join(testUsecase, "internal/access-analyzer", analyzerModuleMain)] = analyzerMainTF
	files[abRegionsPath] = abRegionsTF
	files[path.Join(testUsecase, sectoolRegionsFile)] = sectoolRegionsTF

	return files
}

func analyzerOptions() options {
	o := sectoolOptions()
	o.readFile = readFiles(analyzerFiles())

	return o
}

// analyzerWorld は、security のアカウントの資格情報で、どのリージョンにも、宣言の名前の ACTIVE な組織の analyzer が1つだけ在る世界。
func analyzerWorld(t *testing.T) *fakeAWS {
	t.Helper()

	return newFakeAWS(t, map[string]awsResult{
		getAccountInfo:   ok(okSecurityInfo),
		listOrgAnalyzers: ok(okOrgAnalyzers),
	})
}

func Test_readAnalyzerDecl(t *testing.T) {
	t.Parallel()

	t.Run("名前と、module の regions が引く使うリージョンを整列して読む", func(t *testing.T) {
		t.Parallel()

		got, err := readAnalyzerDecl(analyzerOptions())
		require.NoError(t, err)
		assert.Equal(t, analyzerDecl{name: "tabp-organization-external", regions: []string{"ap-northeast-1", "us-east-1"}}, got)
	})

	t.Run("-region が us-east-1 なら us-east-1 だけを読む", func(t *testing.T) {
		t.Parallel()

		o := analyzerOptions()
		o.region = "us-east-1"

		got, err := readAnalyzerDecl(o)
		require.NoError(t, err)
		assert.Equal(t, []string{"us-east-1"}, got.regions)
	})

	t.Run("実際の security-tooling の宣言を読める", func(t *testing.T) {
		t.Parallel()

		o := analyzerOptions()
		o.usecase, o.readFile = realSectoolDir, os.ReadFile

		got, err := readAnalyzerDecl(o)
		require.NoError(t, err)
		assert.Equal(t, analyzerDecl{name: "tabp-organization-external", regions: []string{"ap-northeast-1", "us-east-1"}}, got)
	})

	mainFile := "internal/access-analyzer/" + analyzerModuleMain
	for name, tc := range map[string]struct{ file, src string }{
		"for_each が var.regions でない":        {mainFile, strings.Replace(analyzerMainTF, "for_each = var.regions", "for_each = toset([\"us-east-1\"])", 1)},
		"region が each.key でない":             {mainFile, strings.Replace(analyzerMainTF, "region        = each.key\n", "", 1)},
		"analyzer_name が var.name でない":      {mainFile, strings.Replace(analyzerMainTF, "analyzer_name = var.name", "analyzer_name = \"x\"", 1)},
		"type が ACCOUNT":                    {mainFile, strings.Replace(analyzerMainTF, "\"ORGANIZATION\"", "\"ACCOUNT\"", 1)},
		"type が無い":                          {mainFile, strings.Replace(analyzerMainTF, "type          = \"ORGANIZATION\"\n", "", 1)},
		"type が literal でない":                {mainFile, strings.Replace(analyzerMainTF, "\"ORGANIZATION\"", "var.type", 1)},
		"analyzer の resource が無い":           {mainFile, "locals {}\n"},
		"module が count を持つ":                {analyzerFile, strings.Replace(analyzerTF, "source = \"./internal/access-analyzer\"", "source = \"./internal/access-analyzer\"\n\tcount = 0", 1)},
		"module が for_each を持つ":             {analyzerFile, strings.Replace(analyzerTF, "source = \"./internal/access-analyzer\"", "source = \"./internal/access-analyzer\"\n\tfor_each = toset([])", 1)},
		"module の name が local の名前でない":      {analyzerFile, strings.Replace(analyzerTF, "name    = local.organization_analyzer_name", "name    = \"x\"", 1)},
		"regions が module の output を引かない":   {analyzerFile, strings.Replace(analyzerTF, "module.default_regions.used_by_partition[data.aws_partition.current.partition]", "toset([\"us-east-1\"])", 1)},
		"regions が by_partition（全リージョン）を引く": {analyzerFile, strings.Replace(analyzerTF, ".used_by_partition[", ".by_partition[", 1)},
		"local の名前が無い":                      {analyzerFile, strings.Replace(analyzerTF, "organization_analyzer_name = ", "other = ", 1)},
		"module access_analyzer が無い":        {analyzerFile, "locals {\n\torganization_analyzer_name = \"${var.project}-x\"\n}\n"},
	} {
		t.Run(name+"なら errDeclShape", func(t *testing.T) {
			t.Parallel()

			files := analyzerFiles()
			files[path.Join(testUsecase, tc.file)] = tc.src
			o := analyzerOptions()
			o.readFile = readFiles(files)

			_, err := readAnalyzerDecl(o)
			require.ErrorIs(t, err, errDeclShape)
		})
	}

	t.Run("regions.tf が無ければ errHCL", func(t *testing.T) {
		t.Parallel()

		files := analyzerFiles()
		delete(files, path.Join(testUsecase, sectoolRegionsFile))
		o := analyzerOptions()
		o.readFile = readFiles(files)

		_, err := readAnalyzerDecl(o)
		require.ErrorIs(t, err, errHCL)
	})

	t.Run("access-analyzer.tf が無ければ errHCL", func(t *testing.T) {
		t.Parallel()

		files := analyzerFiles()
		delete(files, path.Join(testUsecase, analyzerFile))
		o := analyzerOptions()
		o.readFile = readFiles(files)

		_, err := readAnalyzerDecl(o)
		require.ErrorIs(t, err, errHCL)
	})
}

func Test_refsUsedRegions(t *testing.T) {
	t.Parallel()

	attr := func(t *testing.T, src string) *hclsyntax.Attribute {
		t.Helper()

		f, d := hclsyntax.ParseConfig([]byte("x = "+src+"\n"), "t.tf", hcl.InitialPos)
		require.False(t, d.HasErrors())

		body, ok := f.Body.(*hclsyntax.Body)
		require.True(t, ok)

		return body.Attributes["x"]
	}

	assert.True(t, refsUsedRegions(attr(t, "module.r.used_by_partition[data.aws_partition.current.partition]")))

	for _, src := range []string{
		"module.r.by_partition[data.aws_partition.current.partition]",
		"module.r.used_by_partition",
		"var.x[\"aws\"]",
		"module.r.used_by_partition.x[\"aws\"]",
		"toset([\"us-east-1\"])",
	} {
		assert.False(t, refsUsedRegions(attr(t, src)), src)
	}

	assert.False(t, refsUsedRegions(nil))
}

func Test_isLocalRef(t *testing.T) {
	t.Parallel()

	attr := func(t *testing.T, src string) *hclsyntax.Attribute {
		t.Helper()

		f, d := hclsyntax.ParseConfig([]byte("x = "+src+"\n"), "t.tf", hcl.InitialPos)
		require.False(t, d.HasErrors())

		body, ok := f.Body.(*hclsyntax.Body)
		require.True(t, ok)

		return body.Attributes["x"]
	}

	assert.True(t, isLocalRef(attr(t, "local.a"), "a"))

	for _, src := range []string{"local.b", "var.a", "local.a.b", "\"local.a\"", "local"} {
		assert.False(t, isLocalRef(attr(t, src), "a"), src)
	}

	assert.False(t, isLocalRef(nil, "a"))
}

func Test_readOrgAnalyzers(t *testing.T) {
	t.Parallel()

	t.Run("type が ORGANIZATION の analyzer の名前・type・状態・理由を、そのリージョンで読む", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{listOrgAnalyzers: ok(`{"analyzers":[` +
			`{"name":"a","type":"ORGANIZATION","status":"ACTIVE"},` +
			`{"name":"b","type":"ORGANIZATION","status":"FAILED","statusReason":{"code":"SERVICE_LINKED_ROLE_CREATION_FAILED"}}]}`)})

		got, err := readOrgAnalyzers(testClient(f), "us-east-1")
		require.NoError(t, err)
		assert.Equal(t, []orgAnalyzer{
			{name: "a", typ: "ORGANIZATION", status: "ACTIVE"},
			{name: "b", typ: "ORGANIZATION", status: "FAILED", reason: "SERVICE_LINKED_ROLE_CREATION_FAILED"},
		}, got)
		assert.Equal(t, []string{"us-east-1"}, calledRegionsOf(f, listOrgAnalyzers))
	})

	t.Run("空の配列は0件として読む", func(t *testing.T) {
		t.Parallel()

		got, err := readOrgAnalyzers(testClient(newFakeAWS(t, map[string]awsResult{listOrgAnalyzers: ok(`{"analyzers":[]}`)})), "us-east-1")
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	t.Run("statusReason が object でなければ、理由を空にして読む", func(t *testing.T) {
		t.Parallel()

		got, err := readOrgAnalyzers(testClient(newFakeAWS(t, map[string]awsResult{listOrgAnalyzers: ok(`{"analyzers":[{"name":"a","type":"ORGANIZATION","status":"ACTIVE","statusReason":"x"}]}`)})), "us-east-1")
		require.NoError(t, err)
		assert.Equal(t, []orgAnalyzer{{name: "a", typ: "ORGANIZATION", status: "ACTIVE"}}, got)
	})

	for name, body := range map[string]string{
		"analyzers が無い":        `{}`,
		"analyzers の欄名の先頭が大文字": `{"Analyzers":[]}`,
		"analyzers が null":     `{"analyzers":null}`,
		"analyzers が配列でない":     `{"analyzers":{}}`,
		"要素が object でない":       `{"analyzers":["a"]}`,
		"要素が null":             `{"analyzers":[null]}`,
		"name が無い":             `{"analyzers":[{"type":"ORGANIZATION","status":"ACTIVE"}]}`,
		"name の欄名の先頭が大文字":      `{"analyzers":[{"Name":"a","type":"ORGANIZATION","status":"ACTIVE"}]}`,
		"type が無い":             `{"analyzers":[{"name":"a","status":"ACTIVE"}]}`,
		"status が無い":           `{"analyzers":[{"name":"a","type":"ORGANIZATION"}]}`,
		"type の欄名の先頭が大文字":      `{"analyzers":[{"name":"a","Type":"ORGANIZATION","status":"ACTIVE"}]}`,
		"status の欄名の先頭が大文字":    `{"analyzers":[{"name":"a","type":"ORGANIZATION","Status":"ACTIVE"}]}`,
		"status が文字列でない":       `{"analyzers":[{"name":"a","type":"ORGANIZATION","status":1}]}`,
		"type が空":              `{"analyzers":[{"name":"a","type":"","status":"ACTIVE"}]}`,
		"応答が object でない":       `[]`,
	} {
		t.Run(name+"なら errAWSResponse", func(t *testing.T) {
			t.Parallel()

			_, err := readOrgAnalyzers(testClient(newFakeAWS(t, map[string]awsResult{listOrgAnalyzers: ok(body)})), "us-east-1")
			require.ErrorIs(t, err, errAWSResponse)
		})
	}

	t.Run("読めなければ errAWSFailed", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{listOrgAnalyzers: fail(t, "An error occurred (AccessDeniedException) when calling the ListAnalyzers operation: x")})

		_, err := readOrgAnalyzers(testClient(f), "us-east-1")
		require.ErrorIs(t, err, errAWSFailed)
	})
}

func Test_exactString(t *testing.T) {
	t.Parallel()

	m := map[string]json.RawMessage{"a": json.RawMessage(`"x"`), "e": json.RawMessage(`""`), "n": json.RawMessage(`1`), "z": json.RawMessage(`null`)}

	got, err := exactString(m, "a")
	require.NoError(t, err)
	assert.Equal(t, "x", got)

	for _, key := range []string{"A", "e", "n", "z", "missing"} {
		_, err := exactString(m, key)
		require.Error(t, err, key)
	}
}

func Test_judgeOrgAnalyzers(t *testing.T) {
	t.Parallel()

	const name = "tabp-organization-external"

	for title, tc := range map[string]struct {
		got  []orgAnalyzer
		ok   bool
		line string
	}{
		"宣言の名前の ACTIVE な ORGANIZATION が1つ": {[]orgAnalyzer{{name: name, typ: "ORGANIZATION", status: "ACTIVE"}}, true, "us-east-1: 組織の外部アクセスの analyzer " + name + " の type が ORGANIZATION で、状態が ACTIVE"},
		"0件":              {nil, false, "us-east-1: 組織の外部アクセスの analyzer が 0 件（宣言は " + name + " の1つ）"},
		"2件":              {[]orgAnalyzer{{name: name, typ: "ORGANIZATION", status: "ACTIVE"}, {name: "other", typ: "ORGANIZATION", status: "ACTIVE"}}, false, "us-east-1: 組織の外部アクセスの analyzer が 2 件（宣言は " + name + " の1つ）"},
		"名前が宣言と違う":        {[]orgAnalyzer{{name: "other", typ: "ORGANIZATION", status: "ACTIVE"}}, false, "us-east-1: 組織の外部アクセスの analyzer の名前が、宣言の " + name + " ではない"},
		"名前の大文字小文字が違う":    {[]orgAnalyzer{{name: "Tabp-organization-external", typ: "ORGANIZATION", status: "ACTIVE"}}, false, "us-east-1: 組織の外部アクセスの analyzer の名前が、宣言の " + name + " ではない"},
		"type が ACCOUNT":  {[]orgAnalyzer{{name: name, typ: "ACCOUNT", status: "ACTIVE"}}, false, "us-east-1: 組織の外部アクセスの analyzer " + name + " の type が ACCOUNT で、状態が ACTIVE"},
		"type が小文字":       {[]orgAnalyzer{{name: name, typ: "organization", status: "ACTIVE"}}, false, "us-east-1: 組織の外部アクセスの analyzer " + name + " の type が organization で、状態が ACTIVE"},
		"DISABLED で理由が在る": {[]orgAnalyzer{{name: name, typ: "ORGANIZATION", status: "DISABLED", reason: "DELEGATED_ADMINISTRATOR_DEREGISTERED"}}, false, "us-east-1: 組織の外部アクセスの analyzer " + name + " の type が ORGANIZATION で、状態が DISABLED（理由 DELEGATED_ADMINISTRATOR_DEREGISTERED）"},
		"CREATING":        {[]orgAnalyzer{{name: name, typ: "ORGANIZATION", status: "CREATING"}}, false, "us-east-1: 組織の外部アクセスの analyzer " + name + " の type が ORGANIZATION で、状態が CREATING"},
		"状態が出してよい形でない":    {[]orgAnalyzer{{name: name, typ: "ORGANIZATION", status: "123456789012"}}, false, "us-east-1: 組織の外部アクセスの analyzer " + name + " の type が ORGANIZATION で、状態が " + shown(statusWord, "123456789012")},
	} {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			ok, line := judgeOrgAnalyzers("us-east-1", name, tc.got)
			assert.Equal(t, tc.ok, ok)
			assert.Equal(t, tc.line, line)
		})
	}
}

func Test_checkOrgAnalyzers(t *testing.T) {
	t.Parallel()

	checkOrgAnalyzersLaterRegionCases(t)
	checkOrgAnalyzersExecuteCases(t)

	t.Run("使うリージョンのすべてで宣言の名前の ACTIVE な組織の analyzer が1つなら通し、使うリージョンの外を読まず、書き込まない", func(t *testing.T) {
		t.Parallel()

		f := analyzerWorld(t)

		var out bytes.Buffer

		require.NoError(t, checkOrgAnalyzers(analyzerOptions(), testClient(f), &out))

		for _, region := range []string{"ap-northeast-1", "us-east-1"} {
			assert.Contains(t, out.String(), "✅ "+region+": 組織の外部アクセスの analyzer tabp-organization-external の type が ORGANIZATION で、状態が ACTIVE")
		}

		assert.Equal(t, []string{"ap-northeast-1", "us-east-1"}, calledRegionsOf(f, listOrgAnalyzers))
		assert.Empty(t, f.writes())
	})

	t.Run("provider の region が us-east-1 なら、宣言から読んだ us-east-1 だけを読む", func(t *testing.T) {
		t.Parallel()

		f := analyzerWorld(t)
		o := analyzerOptions()
		o.region = "us-east-1"

		var out bytes.Buffer

		require.NoError(t, checkOrgAnalyzers(o, testClient(f), &out))
		assert.Equal(t, []string{"us-east-1"}, calledRegionsOf(f, listOrgAnalyzers))
	})

	for name, tc := range map[string]struct {
		body string
		line string
	}{
		"0件":           {`{"analyzers":[]}`, "❌ ap-northeast-1: 組織の外部アクセスの analyzer が 0 件"},
		"type が違う":     {`{"analyzers":[{"name":"tabp-organization-external","type":"ACCOUNT","status":"ACTIVE"}]}`, "❌ ap-northeast-1: 組織の外部アクセスの analyzer tabp-organization-external の type が ACCOUNT"},
		"DISABLED":     {`{"analyzers":[{"name":"tabp-organization-external","type":"ORGANIZATION","status":"DISABLED"}]}`, "❌ ap-northeast-1: 組織の外部アクセスの analyzer tabp-organization-external の type が ORGANIZATION で、状態が DISABLED"},
		"読めない応答":       {`{}`, "❌ ap-northeast-1: 組織の analyzer の一覧を読めない"},
		"名前が宣言と違う":     {`{"analyzers":[{"name":"x","type":"ORGANIZATION","status":"ACTIVE"}]}`, "❌ ap-northeast-1: 組織の外部アクセスの analyzer の名前が、宣言の tabp-organization-external ではない"},
		"宣言の外の名前を出さない": {`{"analyzers":[{"name":"secret-name","type":"ORGANIZATION","status":"ACTIVE"},{"name":"tabp-organization-external","type":"ORGANIZATION","status":"ACTIVE"}]}`, "❌ ap-northeast-1: 組織の外部アクセスの analyzer が 2 件"},
	} {
		t.Run(name+"なら errNG で、ほかのリージョンへ進む", func(t *testing.T) {
			t.Parallel()

			f := analyzerWorld(t)
			d := testDeps(f, "", nil)
			base := d.aws
			d.aws = func(args ...string) awsResult {
				if args[len(args)-1] == "ap-northeast-1" && strings.Join(stripCommon(args), " ") == listOrgAnalyzers {
					return ok(tc.body)
				}

				return base(args...)
			}

			var out bytes.Buffer

			require.ErrorIs(t, checkOrgAnalyzers(analyzerOptions(), &client{aws: d.aws, region: testRegion}, &out), errNG)
			assert.Contains(t, out.String(), tc.line)
			assert.Contains(t, out.String(), "✅ us-east-1: 組織の外部アクセスの analyzer tabp-organization-external の type が ORGANIZATION で、状態が ACTIVE")
			assert.NotContains(t, out.String(), "secret-name")
		})
	}

	t.Run("一覧を読めなければ、code だけを出して errNG", func(t *testing.T) {
		t.Parallel()

		f := analyzerWorld(t)
		f.responses[listOrgAnalyzers] = fail(t, "An error occurred (AccessDeniedException) when calling the ListAnalyzers operation: User: arn:aws:sts::123456789012:assumed-role/r/s is not authorized")

		var out bytes.Buffer

		require.ErrorIs(t, checkOrgAnalyzers(analyzerOptions(), testClient(f), &out), errNG)
		assert.Contains(t, out.String(), "❌ ap-northeast-1: 組織の analyzer の一覧を読めない")
		assert.Contains(t, out.String(), "AccessDeniedException")
		assert.NotContains(t, out.String(), "assumed-role")
	})

	t.Run("資格情報が security のアカウントでなければ、何も読まずに errPrecondition", func(t *testing.T) {
		t.Parallel()

		f := analyzerWorld(t)
		f.responses[getAccountInfo] = ok(`{"AccountName":"tabp-dev","AccountState":"ACTIVE"}`)

		var out bytes.Buffer

		require.ErrorIs(t, checkOrgAnalyzers(analyzerOptions(), testClient(f), &out), errPrecondition)
		assert.Empty(t, calledRegionsOf(f, listOrgAnalyzers))
	})

	t.Run("regions が全リージョンの by_partition を引けば、一覧を読まずに errDeclShape", func(t *testing.T) {
		t.Parallel()

		f := analyzerWorld(t)
		files := analyzerFiles()
		files[path.Join(testUsecase, analyzerFile)] = strings.Replace(analyzerTF, ".used_by_partition[", ".by_partition[", 1)
		o := analyzerOptions()
		o.readFile = readFiles(files)

		var out bytes.Buffer

		require.ErrorIs(t, checkOrgAnalyzers(o, testClient(f), &out), errDeclShape)
		assert.Empty(t, calledRegionsOf(f, listOrgAnalyzers))
	})

	t.Run("宣言を読めなければ、何も読まずに errDeclShape", func(t *testing.T) {
		t.Parallel()

		f := analyzerWorld(t)
		files := analyzerFiles()
		files[path.Join(testUsecase, "internal/access-analyzer", analyzerModuleMain)] = strings.Replace(analyzerMainTF, "\"ORGANIZATION\"", "\"ACCOUNT\"", 1)
		o := analyzerOptions()
		o.readFile = readFiles(files)

		var out bytes.Buffer

		require.ErrorIs(t, checkOrgAnalyzers(o, testClient(f), &out), errDeclShape)
		assert.Empty(t, calledRegionsOf(f, listOrgAnalyzers))
	})
}

// regionCalls は、f の呼び出しを「操作 @ --region の値」の形で、呼ばれた順に返す。
func regionCalls(f *fakeAWS) []string {
	f.mu.Lock()
	defer f.mu.Unlock()

	out := make([]string, len(f.calls))
	for i, c := range f.calls {
		out[i] = strings.Join(stripCommon(c), " ") + " @" + c[len(c)-1]
	}

	return out
}

// analyzerRegional は、list-analyzers だけを region ごとの応答に差し替えた aws。
func analyzerRegional(f *fakeAWS, by map[string]awsResult) awsFunc {
	base := f.fn()

	return func(args ...string) awsResult {
		r := base(args...)
		if got, ok := by[args[len(args)-1]]; ok && strings.Join(stripCommon(args), " ") == listOrgAnalyzers {
			return got
		}

		return r
	}
}

// checkOrgAnalyzersLaterRegionCases は、後のリージョンだけが崩れたときの判定と、出力の全行と、呼び出しの順を見る。
func checkOrgAnalyzersLaterRegionCases(t *testing.T) {
	t.Helper()

	const (
		title  = "# IAM Access Analyzer の組織の外部アクセスの analyzer（security のアカウント、ap-northeast-1・us-east-1）\n"
		okLine = "✅ ap-northeast-1: 組織の外部アクセスの analyzer tabp-organization-external の type が ORGANIZATION で、状態が ACTIVE\n"
	)

	for name, tc := range map[string]struct {
		body string
		want string
	}{
		"後のリージョンが0件":      {`{"analyzers":[]}`, "❌ us-east-1: 組織の外部アクセスの analyzer が 0 件（宣言は tabp-organization-external の1つ）\n"},
		"後のリージョンの一覧を読めない": {"", "❌ us-east-1: 組織の analyzer の一覧を読めない（aws 読み取り: AccessDeniedException（ListAnalyzers）: aws の呼び出しが失敗しました）\n"},
		// 欄の名前は大文字小文字まで一致させる。読めない応答の文は、errAWSResponse と理由の2行になる。
		"後のリージョンの type の欄名の先頭が大文字": {
			`{"analyzers":[{"name":"tabp-organization-external","Type":"ORGANIZATION","status":"ACTIVE"}]}`,
			"❌ us-east-1: 組織の analyzer の一覧を読めない（aws の応答を読めません\naccessanalyzer list-analyzers（us-east-1）: type がありません）\n",
		},
	} {
		t.Run(name+"なら errNG で、その行だけが ❌ になり、使うリージョンを順に1回ずつ読む", func(t *testing.T) {
			t.Parallel()

			got := ok(tc.body)
			if tc.body == "" {
				got = fail(t, "An error occurred (AccessDeniedException) when calling the ListAnalyzers operation: x")
			}

			f := analyzerWorld(t)
			c := &client{aws: analyzerRegional(f, map[string]awsResult{"us-east-1": got}), region: testRegion}

			var out bytes.Buffer

			require.ErrorIs(t, checkOrgAnalyzers(analyzerOptions(), c, &out), errNG)
			assert.Equal(t, title+okLine+tc.want, out.String())
			assert.Equal(t, []string{
				getAccountInfo + " @" + testRegion,
				listOrgAnalyzers + " @ap-northeast-1",
				listOrgAnalyzers + " @us-east-1",
			}, regionCalls(f))
		})
	}
}

// checkOrgAnalyzersExecuteCases は、入口 sectool-access-analyzer-check の終了コードを見る。
func checkOrgAnalyzersExecuteCases(t *testing.T) {
	t.Helper()

	for name, tc := range map[string]struct {
		files map[string]string
		by    map[string]awsResult
		code  int
	}{
		"どのリージョンでも ACTIVE": {analyzerFiles(), nil, 0},
		"後のリージョンが0件":       {analyzerFiles(), map[string]awsResult{"us-east-1": ok(`{"analyzers":[]}`)}, 1},
		"先のリージョンの一覧を読めない":  {analyzerFiles(), map[string]awsResult{"ap-northeast-1": {}}, 1},
		"宣言の type が ACCOUNT": {func() map[string]string {
			files := analyzerFiles()
			files[path.Join(testUsecase, "internal/access-analyzer", analyzerModuleMain)] = strings.Replace(analyzerMainTF, "\"ORGANIZATION\"", "\"ACCOUNT\"", 1)

			return files
		}(), nil, 2},
	} {
		t.Run(name+"なら、入口の終了コードが "+strconv.Itoa(tc.code), func(t *testing.T) {
			t.Parallel()

			f := analyzerWorld(t)
			by := map[string]awsResult{}

			for region, r := range tc.by {
				if r.stdout == nil && r.err == nil {
					r = fail(t, "An error occurred (AccessDeniedException) when calling the ListAnalyzers operation: x")
				}

				by[region] = r
			}

			d := testDeps(f, "", nil)
			d.readFile = readFiles(tc.files)
			d.aws = analyzerRegional(f, by)

			var out bytes.Buffer

			code := execute([]string{"sectool-access-analyzer-check", "-project", testProject, "-region", testRegion, "-usecase", testUsecase}, &out, d)
			assert.Equal(t, tc.code, code, out.String())
			assert.Empty(t, f.writes())
		})
	}
}
