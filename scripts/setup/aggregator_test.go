package main

import (
	"bytes"
	"maps"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/tfregion"
)

const (
	aggregatorTF = `locals {
	config_aggregator_name      = "${var.project}-organization"
	config_aggregator_role_name = "${var.project}-security-sec-config-org"
}
`
	aggName = "tabp-organization"
	aggRole = "tabp-security-sec-config-org"

	describeAggregators = "configservice describe-configuration-aggregators"
	describeAggStatus   = "configservice describe-configuration-aggregator-sources-status --configuration-aggregator-name " + aggName
	aggCountsHead       = "configservice get-aggregate-discovered-resource-counts --configuration-aggregator-name " + aggName
	aggByAccount        = aggCountsHead + " --group-by-key ACCOUNT_ID --limit 1000"
)

// aggAccount は、桁 d を 12 個並べたアカウントの ID。
func aggAccount(d string) string {
	return strings.Repeat(d, 12)
}

func aggSecurity() string { return aggAccount("3") }
func aggDev() string      { return aggAccount("4") }
func aggSandbox() string  { return aggAccount("5") }
func aggStranger() string { return aggAccount("6") }

// aggPlaced は、fixture の account-baseline が Config の記録を置く env（sandbox のほか）の、env の順のアカウントの ID。
func aggPlaced() []string {
	return []string{auditAdmin, aggDev(), aggAccount("7"), aggAccount("9"), aggSecurity(), aggAccount("8")}
}

func aggRoleARN() string {
	return "arn:aws:iam::" + aggSecurity() + ":role/" + aggRole
}

func aggByRegion(account string) string {
	return aggCountsHead + " --group-by-key AWS_REGION --limit 1000 --filters AccountId=" + account
}

func aggFiles() map[string]string {
	ab := path.Join(testUsecase, accountBaselineFromSectool)

	files := map[string]string{
		path.Join(testUsecase, sectoolAggregatorFile):                     aggregatorTF,
		path.Join(ab, abVariablesFile):                                    abVariablesTF,
		path.Join(ab, abMainFile):                                         abMainTF,
		path.Join(ab, "../../modules/default-regions", moduleOutputsFile): abRegionsTF,
	}

	for _, env := range []string{"admin", "security", "log-archive", sandboxEnv, "dev", "stg", "prd"} {
		files[path.Join(testUsecase, envRootsFromSectool, env, "providers.tf")] = "provider \"aws\" {\n  region = \"" + testRegion + "\"\n}\n"
	}

	return files
}

func aggOptions() options {
	o := testOptions()
	o.usecase = testUsecase
	o.readFile = readFiles(aggFiles())

	return o
}

func aggIDs() map[string]string {
	return map[string]string{
		"admin": auditAdmin, "security": aggSecurity(), "dev": aggDev(), sandboxEnv: aggSandbox(),
		"log-archive": aggAccount("7"), "stg": aggAccount("8"), "prd": aggAccount("9"),
	}
}

func aggIDsParam() awsResult {
	items := []string{}

	for env, id := range aggIDs() {
		if env != "admin" {
			items = append(items, `"`+env+`":"`+id+`"`)
		}
	}

	return paramResponse(`{` + strings.Join(items, ",") + `}`)
}

func allPlacedCounts() awsResult {
	groups := []string{}
	for _, id := range aggPlaced() {
		groups = append(groups, group(id, "15"))
	}

	return counts(groupByAccount, groups...)
}

func okAggregator(name string) string {
	return `{"ConfigurationAggregatorName":"` + name + `","ConfigurationAggregatorArn":"arn:aws:config:ap-northeast-1:` + aggSecurity() + `:config-aggregator/config-aggregator-abcd1234","AccountAggregationSources":[],"OrganizationAggregationSource":{"AllAwsRegions":true,"RoleArn":"arn:aws:iam::` + aggSecurity() + `:role/` + aggRole + `"}}`
}

func aggregators(items ...string) awsResult {
	return ok(`{"ConfigurationAggregators":[` + strings.Join(items, ",") + `]}`)
}

func statusRows(rows ...string) awsResult {
	return ok(`{"AggregatedSourceStatusList":[` + strings.Join(rows, ",") + `]}`)
}

func statusRow(region, status, code string) string {
	return `{"SourceId":"o-abcdefghij","SourceType":"ORGANIZATION","AwsRegion":"` + region + `","LastUpdateStatus":"` + status + `","LastErrorCode":"` + code + `"}`
}

func counts(key string, groups ...string) awsResult {
	return ok(`{"TotalDiscoveredResources":0,"GroupByKey":"` + key + `","GroupedResourceCounts":[` + strings.Join(groups, ",") + `]}`)
}

func group(name string, n string) string {
	return `{"GroupName":"` + name + `","ResourceCount":` + n + `}`
}

func bothRegions() awsResult {
	return counts(groupByRegion, group("ap-northeast-1", "12"), group("us-east-1", "3"))
}

func okAggregatorResponses() map[string]awsResult {
	m := map[string]awsResult{
		getAccountInfo:      ok(okSecurityInfo),
		describeOrg:         orgOf(auditOrgID),
		accountIDsParam:     aggIDsParam(),
		describeAggregators: aggregators(okAggregator(aggName)),
		describeAggStatus:   statusRows(statusRow("ap-northeast-1", "SUCCEEDED", ""), statusRow("us-east-1", "SUCCEEDED", "")),
		aggByAccount:        allPlacedCounts(),
	}
	maps.Copy(m, map[string]awsResult{callerIdentity: callerOf(aggSecurity())})

	for _, id := range aggPlaced() {
		m[aggByRegion(id)] = bothRegions()
	}

	return m
}

func runAggregator(t *testing.T, responses map[string]awsResult) (string, *fakeAWS, error) {
	t.Helper()

	f := newFakeAWS(t, responses)

	var out bytes.Buffer

	err := checkAggregator(aggOptions(), testClient(f), &out)

	return out.String(), f, err
}

func Test_readAggregatorDecl(t *testing.T) {
	t.Parallel()

	t.Run("aggregator と role の名前を project で評価する", func(t *testing.T) {
		t.Parallel()

		got, err := readAggregatorDecl(aggOptions())
		require.NoError(t, err)
		assert.Equal(t, aggregatorDecl{name: aggName, role: aggRole}, got)
	})

	t.Run("実物の usecase から読める", func(t *testing.T) {
		t.Parallel()

		o := testOptions()
		o.usecase, o.readFile = realSectoolDir, os.ReadFile
		got, err := readAggregatorDecl(o)
		require.NoError(t, err)
		assert.Equal(t, aggregatorDecl{name: aggName, role: aggRole}, got)
	})

	t.Run("ファイルが無ければ errHCL", func(t *testing.T) {
		t.Parallel()

		o := aggOptions()
		o.readFile = readFiles(map[string]string{})
		_, err := readAggregatorDecl(o)
		require.ErrorIs(t, err, errHCL)
	})

	t.Run("local が欠けていれば errDeclShape", func(t *testing.T) {
		t.Parallel()

		for _, src := range []string{
			"locals {\n\tconfig_aggregator_name = \"${var.project}-organization\"\n}\n",
			"locals {\n\tconfig_aggregator_role_name = \"x\"\n}\n",
			"",
		} {
			o := aggOptions()
			o.readFile = readFiles(map[string]string{path.Join(testUsecase, sectoolAggregatorFile): src})
			_, err := readAggregatorDecl(o)
			require.ErrorIs(t, err, errDeclShape, src)
		}
	})

	t.Run("名前が空なら errDeclShape", func(t *testing.T) {
		t.Parallel()

		o := aggOptions()
		o.readFile = readFiles(map[string]string{path.Join(testUsecase, sectoolAggregatorFile): "locals {\n\tconfig_aggregator_name = \"\"\n\tconfig_aggregator_role_name = \"x\"\n}\n"})
		_, err := readAggregatorDecl(o)
		require.ErrorIs(t, err, errDeclShape)
	})
}

func Test_expectedAggregation(t *testing.T) {
	t.Parallel()

	t.Run("recorder を置く env のアカウントと、その partition のリージョンを、env の順に返す", func(t *testing.T) {
		t.Parallel()

		sources, regions, err := expectedAggregation(aggOptions(), aggIDs(), "aws")
		require.NoError(t, err)
		assert.Equal(t, []aggregatorSource{{"admin", auditAdmin}, {"dev", aggDev()}, {"log-archive", aggAccount("7")}, {"prd", aggAccount("9")}, {"security", aggSecurity()}, {"stg", aggAccount("8")}}, sources)
		assert.Equal(t, []string{"ap-northeast-1", "us-east-1"}, regions)
	})

	t.Run("実物の宣言では、sandbox のほかの6つの env と、env の root の provider のリージョンと us-east-1 になる", func(t *testing.T) {
		t.Parallel()

		_, self, _, ok := runtime.Caller(0)
		require.True(t, ok)

		root := filepath.Join(filepath.Dir(self), "..", "..")
		o := testOptions()
		o.usecase, o.readFile = filepath.Join(root, "usecases", "security-tooling"), os.ReadFile

		ids := map[string]string{}
		for i, env := range []string{"admin", "security", "log-archive", sandboxEnv, "dev", "stg", "prd"} {
			ids[env] = aggAccount(string(rune('1' + i)))
		}

		sources, regions, err := expectedAggregation(o, ids, "aws")
		require.NoError(t, err)

		envs := []string{}
		for _, s := range sources {
			envs = append(envs, s.env)
		}

		assert.Equal(t, []string{"admin", "dev", "log-archive", "prd", "security", "stg"}, envs)

		src, err := os.ReadFile(filepath.Join(root, "env", "security", "providers.tf"))
		require.NoError(t, err)

		home, err := tfregion.Providers(string(src))
		require.NoError(t, err)

		want := []string{home, "us-east-1"}
		slices.Sort(want)
		assert.Equal(t, slices.Compact(want), regions)
	})

	// -region（security の root のリージョン）ではなく、各 env の root のリージョンから組む。
	t.Run("リージョンは、-region ではなく各 env の root の provider のリージョンから組む", func(t *testing.T) {
		t.Parallel()

		files := aggFiles()
		for _, env := range []string{"admin", "security", "log-archive", sandboxEnv, "dev", "stg", "prd"} {
			files[path.Join(testUsecase, envRootsFromSectool, env, "providers.tf")] = "provider \"aws\" {\n  region = \"us-east-1\"\n}\n"
		}

		o := aggOptions()
		o.readFile = readFiles(files)
		require.NotEqual(t, "us-east-1", o.region)

		_, regions, err := expectedAggregation(o, aggIDs(), "aws")
		require.NoError(t, err)
		assert.Equal(t, []string{"us-east-1"}, regions)
	})

	t.Run("記録を置かない sandbox の root の providers.tf は読まない（無くても通る）", func(t *testing.T) {
		t.Parallel()

		files := aggFiles()
		delete(files, path.Join(testUsecase, envRootsFromSectool, sandboxEnv, "providers.tf"))

		o := aggOptions()
		o.readFile = readFiles(files)

		_, regions, err := expectedAggregation(o, aggIDs(), "aws")
		require.NoError(t, err)
		assert.Equal(t, []string{"ap-northeast-1", "us-east-1"}, regions)
	})

	t.Run("env の root の provider のリージョンが env によって違えば errDeclShape", func(t *testing.T) {
		t.Parallel()

		files := aggFiles()
		files[path.Join(testUsecase, envRootsFromSectool, "prd", "providers.tf")] = "provider \"aws\" {\n  region = \"us-east-1\"\n}\n"

		o := aggOptions()
		o.readFile = readFiles(files)

		_, _, err := expectedAggregation(o, aggIDs(), "aws")
		require.ErrorIs(t, err, errDeclShape)
	})

	t.Run("env の root の providers.tf が無いか、リージョンが1つに決まらなければ errDeclShape", func(t *testing.T) {
		t.Parallel()

		for name, content := range map[string]string{
			"無い":   "",
			"0件":   "provider \"aws\" {}\n",
			"食い違う": "provider \"aws\" {\n  region = \"ap-northeast-1\"\n}\nprovider \"aws\" {\n  alias  = \"x\"\n  region = \"us-east-1\"\n}\n",
			"形が違う": "provider \"aws\" {\n  region = \"Tokyo\"\n}\n",
		} {
			files := aggFiles()
			key := path.Join(testUsecase, envRootsFromSectool, "dev", "providers.tf")

			if content == "" {
				delete(files, key)
			} else {
				files[key] = content
			}

			o := aggOptions()
			o.readFile = readFiles(files)

			_, _, err := expectedAggregation(o, aggIDs(), "aws")
			require.ErrorIs(t, err, errDeclShape, name)
		}
	})

	t.Run("recorder を置く env が対応表から欠けていれば errAWSResponse（欠けた env を、期待から黙って外さない）", func(t *testing.T) {
		t.Parallel()

		for _, env := range []string{"prd", "admin", "security"} {
			ids := aggIDs()
			delete(ids, env)
			_, _, err := expectedAggregation(aggOptions(), ids, "aws")
			require.ErrorIs(t, err, errAWSResponse, env)

			for _, id := range ids {
				assert.NotContains(t, err.Error(), id, env)
			}
		}

		_, _, err := expectedAggregation(aggOptions(), map[string]string{}, "aws")
		require.ErrorIs(t, err, errAWSResponse)
	})

	t.Run("recorder を置かない env（sandbox）は、対応表に無くてもよい", func(t *testing.T) {
		t.Parallel()

		ids := aggIDs()
		delete(ids, sandboxEnv)
		sources, _, err := expectedAggregation(aggOptions(), ids, "aws")
		require.NoError(t, err)
		assert.Len(t, sources, 6)
	})

	t.Run("2つの env が同じアカウントに解ければ errAWSResponse", func(t *testing.T) {
		t.Parallel()

		for _, pair := range [][2]string{{"prd", "dev"}, {sandboxEnv, "dev"}} {
			ids := aggIDs()
			ids[pair[0]] = ids[pair[1]]
			_, _, err := expectedAggregation(aggOptions(), ids, "aws")
			require.ErrorIs(t, err, errAWSResponse, pair)
			assert.NotContains(t, err.Error(), ids[pair[1]])
		}

		// 対応表の key は、宣言に無い文字列でも在りうる。重複の error に、key も値も出さない。
		ids := aggIDs()
		ids["stg"] = ids["dev"]
		_, _, err := expectedAggregation(aggOptions(), ids, "aws")
		require.ErrorIs(t, err, errAWSResponse)
		assert.Contains(t, err.Error(), "同じアカウントに解けます")

		for _, mark := range []string{"stg", "dev", ids["dev"]} {
			assert.NotContains(t, strings.TrimPrefix(err.Error(), errAWSResponse.Error()), mark)
		}
	})

	t.Run("partition のリージョンの集合が無ければ errDeclShape", func(t *testing.T) {
		t.Parallel()

		_, _, err := expectedAggregation(aggOptions(), aggIDs(), "aws-cn")
		require.ErrorIs(t, err, errDeclShape)
	})

	t.Run("対応表に、account-baseline の宣言に無い env が在れば errAWSResponse で、key も値も出さない", func(t *testing.T) {
		t.Parallel()

		ids := aggIDs()
		ids["o-abcdefghij"] = aggStranger()
		_, _, err := expectedAggregation(aggOptions(), ids, "aws")
		require.ErrorIs(t, err, errAWSResponse)
		assert.NotContains(t, err.Error(), "o-abcdefghij")
		assert.NotContains(t, err.Error(), aggStranger())

		// env と ID の対応がずれた対応表（prd が別のアカウントを指し、本来の ID が宣言に無い key に在る）も、ここで止まる。
		swapped := aggIDs()
		swapped["other"], swapped["prd"] = swapped["prd"], aggStranger()
		_, _, err = expectedAggregation(aggOptions(), swapped, "aws")
		require.ErrorIs(t, err, errAWSResponse)
	})

	t.Run("Config の記録を置く env が宣言に1つも無ければ errDeclShape", func(t *testing.T) {
		t.Parallel()

		o := aggOptions()
		files := aggFiles()
		ab := path.Join(testUsecase, accountBaselineFromSectool)
		files[path.Join(ab, abVariablesFile)] = strings.Replace(abVariablesTF, `contains(["admin", "security", "log-archive", "sandbox", "dev", "stg", "prd"], var.env)`, `contains(["sandbox"], var.env)`, 1)
		o.readFile = readFiles(files)
		_, _, err := expectedAggregation(o, map[string]string{sandboxEnv: aggSandbox()}, "aws")
		require.ErrorIs(t, err, errDeclShape)
	})

	t.Run("account-baseline の宣言を読めなければ errHCL", func(t *testing.T) {
		t.Parallel()

		o := aggOptions()
		o.readFile = readFiles(map[string]string{path.Join(testUsecase, sectoolAggregatorFile): aggregatorTF})
		_, _, err := expectedAggregation(o, aggIDs(), "aws")
		require.ErrorIs(t, err, errHCL)
	})
}

func Test_checkAggregator(t *testing.T) {
	t.Parallel()

	t.Run("aggregator が1つで、状態が成功で、宣言のアカウントのデータが在れば成功する", func(t *testing.T) {
		t.Parallel()

		out, _, err := runAggregator(t, okAggregatorResponses())
		require.NoError(t, err)
		assert.Equal(t, 0, strings.Count(out, "❌"), out)
		assert.Equal(t, 14, strings.Count(out, "✅"), out)
		assert.Contains(t, out, "✅ aggregator "+aggName+" がちょうど1つ在る（1 件）")
		assert.Contains(t, out, "✅ source の状態が、どの行も SUCCEEDED（SUCCEEDED 2）")
		assert.Contains(t, out, "✅ admin: データが集まっている（resource 15 件、宣言のリージョン 2/2）")
		assert.Contains(t, out, "アカウント × リージョンの組のうち、resource が集まっている組: 12/12")
		assert.Contains(t, out, "✅ Config に渡している role が、このアカウントの "+aggRole)
		assert.Contains(t, out, "✅ アカウントごとの数にも、データの在る宣言のアカウントが現れる（現れない 0 アカウント）")
		assert.Contains(t, out, "source の種類ごとの行の数: ORGANIZATION 2")
	})

	t.Run("アカウントの ID を出さない", func(t *testing.T) {
		t.Parallel()

		responses := with(okAggregatorResponses(), aggByAccount, counts(groupByAccount, group(auditAdmin, "1"), group(aggSandbox(), "2"), group(aggStranger(), "3")))
		responses[describeAggStatus] = statusRows(statusRow("ap-northeast-1", "FAILED", "AccessDenied for "+aggDev()), statusRow("o-abcdefghij", "o-abcdefghij", "o-abcdefghij"))
		out, _, err := runAggregator(t, responses)
		require.ErrorIs(t, err, errNG)

		for _, id := range []string{auditAdmin, aggSecurity(), aggDev(), aggSandbox(), aggStranger(), "o-abcdefghij"} {
			assert.NotContains(t, out, id)
		}
	})

	t.Run("資格情報が security のアカウントでなければ、aggregator を読まずに errPrecondition", func(t *testing.T) {
		t.Parallel()

		for _, info := range []string{`{"AccountName":"tabp-dev","AccountState":"ACTIVE"}`, `{"AccountName":"tabp-security","AccountState":"SUSPENDED"}`} {
			_, f, err := runAggregator(t, map[string]awsResult{callerIdentity: callerOf(aggSecurity()), getAccountInfo: ok(info)})
			require.ErrorIs(t, err, errPrecondition)
			assert.Len(t, f.calls, 2)
		}
	})

	t.Run("aggregator が0件か2件なら ❌ で、状態と範囲を読まない", func(t *testing.T) {
		t.Parallel()

		for name, tc := range map[string]struct {
			r    awsResult
			line string
		}{
			"0件":      {aggregators(), "❌ aggregator " + aggName + " がちょうど1つ在る（0 件）"},
			"別の名前だけ":  {aggregators(okAggregator("other")), "❌ aggregator " + aggName + " がちょうど1つ在る（0 件）"},
			"同じ名前が2件": {aggregators(okAggregator(aggName), okAggregator(aggName)), "❌ aggregator " + aggName + " がちょうど1つ在る（2 件）"},
		} {
			responses := okAggregatorResponses()
			responses[describeAggregators] = tc.r

			for k := range responses {
				if k == describeAggStatus || strings.HasPrefix(k, aggCountsHead) {
					delete(responses, k)
				}
			}

			out, _, err := runAggregator(t, responses)
			require.ErrorIs(t, err, errNG, name)
			assert.Contains(t, out, tc.line, name)
		}
	})

	t.Run("ほかの aggregator が在れば ❌", func(t *testing.T) {
		t.Parallel()

		out, _, err := runAggregator(t, with(okAggregatorResponses(), describeAggregators, aggregators(okAggregator(aggName), okAggregator("other"))))
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "✅ aggregator "+aggName+" がちょうど1つ在る（1 件）")
		assert.Contains(t, out, "❌ この region に、ほかの aggregator が無い（ほかに 1 件）")
	})

	t.Run("source の形が違えば ❌", func(t *testing.T) {
		t.Parallel()

		role := `"RoleArn":"arn:aws:iam::` + aggSecurity() + `:role/` + aggRole + `"`
		head := `{"ConfigurationAggregatorName":"` + aggName + `",`

		for name, tc := range map[string]struct{ item, line string }{
			"すべてのリージョンでない":       {head + `"OrganizationAggregationSource":{"AllAwsRegions":false,` + role + `}}`, "❌ source が組織の1つで"},
			"リージョンを列挙している":       {head + `"OrganizationAggregationSource":{"AllAwsRegions":true,"AwsRegions":["us-east-1"],` + role + `}}`, "❌ source が組織の1つで"},
			"アカウントの source を持つ":  {head + `"AccountAggregationSources":[{"AllAwsRegions":true}],"OrganizationAggregationSource":{"AllAwsRegions":true,` + role + `}}`, "❌ source が組織の1つで"},
			"組織の source が無い":     {head + `"AccountAggregationSources":[{"AllAwsRegions":true}]}`, "❌ source が組織の1つで"},
			"別の role":            {head + `"OrganizationAggregationSource":{"AllAwsRegions":true,"RoleArn":"arn:aws:iam::` + aggSecurity() + `:role/other"}}`, "❌ Config に渡している role が、このアカウントの " + aggRole},
			"role の名前が後ろに続く":     {head + `"OrganizationAggregationSource":{"AllAwsRegions":true,"RoleArn":"arn:aws:iam::` + aggSecurity() + `:role/` + aggRole + `-2"}}`, "❌ Config に渡している role が、このアカウントの " + aggRole},
			"別のアカウントの同じ名前の role": {head + `"OrganizationAggregationSource":{"AllAwsRegions":true,"RoleArn":"arn:aws:iam::` + aggStranger() + `:role/` + aggRole + `"}}`, "❌ Config に渡している role が、このアカウントの " + aggRole},
			"path を持つ role":      {head + `"OrganizationAggregationSource":{"AllAwsRegions":true,"RoleArn":"arn:aws:iam::` + aggSecurity() + `:role/team/` + aggRole + `"}}`, "❌ Config に渡している role が、このアカウントの " + aggRole},
		} {
			out, _, err := runAggregator(t, with(okAggregatorResponses(), describeAggregators, aggregators(tc.item)))
			require.ErrorIs(t, err, errNG, name)
			assert.Contains(t, out, tc.line, name)
		}
	})

	t.Run("source の状態の行が0件なら ❌", func(t *testing.T) {
		t.Parallel()

		out, _, err := runAggregator(t, with(okAggregatorResponses(), describeAggStatus, statusRows()))
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "❌ source の状態の行が在る（0 行）")
	})

	t.Run("成功でない状態と、知らない状態の行が在れば ❌ で、その行のリージョンと error code を出す", func(t *testing.T) {
		t.Parallel()

		for _, status := range []string{"FAILED", "OUTDATED", "PENDING"} {
			out, _, err := runAggregator(t, with(okAggregatorResponses(), describeAggStatus, statusRows(statusRow("ap-northeast-1", "SUCCEEDED", ""), statusRow("us-east-1", status, "AccessDenied"))))
			require.ErrorIs(t, err, errNG, status)
			assert.Contains(t, out, "❌ source の状態が、どの行も SUCCEEDED（"+status+" 1、SUCCEEDED 1）", status)
			assert.Contains(t, out, "  us-east-1: "+status+" AccessDenied", status)
			assert.NotContains(t, out, "  ap-northeast-1: SUCCEEDED", status)
		}
	})

	t.Run("宣言のアカウントのデータが0件なら、そのアカウントの行が ❌", func(t *testing.T) {
		t.Parallel()

		for name, r := range map[string]awsResult{
			"行が無い":   counts(groupByRegion),
			"数が0":    counts(groupByRegion, group("ap-northeast-1", "0")),
			"宣言の外だけ": counts(groupByRegion, group("eu-west-1", "0")),
		} {
			out, _, err := runAggregator(t, with(okAggregatorResponses(), aggByRegion(aggDev()), r))
			require.ErrorIs(t, err, errNG, name)
			assert.Contains(t, out, "❌ dev: データが集まっている（resource 0 件、宣言のリージョン 0/2）", name)
			assert.Contains(t, out, "✅ admin: データが集まっている", name)
			assert.Contains(t, out, "resource が集まっている組: 10/12", name)
		}
	})

	t.Run("一部のリージョンだけが集まっていても ✅ で、組の数に出す", func(t *testing.T) {
		t.Parallel()

		out, _, err := runAggregator(t, with(okAggregatorResponses(), aggByRegion(aggDev()), counts(groupByRegion, group("us-east-1", "3"))))
		require.NoError(t, err)
		assert.Contains(t, out, "✅ dev: データが集まっている（resource 3 件、宣言のリージョン 1/2）")
		assert.Contains(t, out, "resource が集まっている組: 11/12")
	})

	t.Run("宣言の外のリージョンのデータは、行として出し、組に数えない", func(t *testing.T) {
		t.Parallel()

		out, _, err := runAggregator(t, with(okAggregatorResponses(), aggByRegion(aggDev()), counts(groupByRegion, group("us-east-1", "3"), group("eu-west-1", "4"))))
		require.NoError(t, err)
		assert.Contains(t, out, "✅ dev: データが集まっている（resource 7 件、宣言のリージョン 1/2）")
		assert.Contains(t, out, "  dev: 宣言の外のリージョンのデータが 1 リージョンに在ります")
		assert.Contains(t, out, "resource が集まっている組: 11/12")
	})

	t.Run("sandbox のデータは行として出すだけで、宣言の外のアカウントのデータは ❌", func(t *testing.T) {
		t.Parallel()

		base := []string{}
		for _, id := range aggPlaced() {
			base = append(base, group(id, "15"))
		}

		out, _, err := runAggregator(t, with(okAggregatorResponses(), aggByAccount, counts(groupByAccount, append(base, group(aggSandbox(), "2"))...)))
		require.NoError(t, err)
		assert.Contains(t, out, "  sandbox: recorder を置かない env のデータが在ります（resource 2 件。由来は、この確認では判定しません）")
		assert.Contains(t, out, "✅ 宣言の外のアカウントのデータが無い（0 アカウント）")

		out, _, err = runAggregator(t, with(okAggregatorResponses(), aggByAccount, counts(groupByAccount, append(base, group(aggStranger(), "2"))...)))
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "❌ 宣言の外のアカウントのデータが無い（1 アカウント）")

		out, _, err = runAggregator(t, with(okAggregatorResponses(), aggByAccount, counts(groupByAccount, append(base, group(aggStranger(), "0"))...)))
		require.NoError(t, err)
		assert.Contains(t, out, "✅ 宣言の外のアカウントのデータが無い（0 アカウント）")
	})

	t.Run("アカウントごとの数に、データの在る宣言のアカウントが現れなければ ❌", func(t *testing.T) {
		t.Parallel()

		others := []string{}
		for _, id := range aggPlaced() {
			if id != aggDev() {
				others = append(others, group(id, "15"))
			}
		}

		for name, tc := range map[string]struct {
			r    awsResult
			line string
		}{
			"行が無い":    {counts(groupByAccount), "現れない 6 アカウント"},
			"1つだけ欠ける": {counts(groupByAccount, others...), "現れない 1 アカウント"},
			"1つだけ数が0": {counts(groupByAccount, append(slices.Clone(others), group(aggDev(), "0"))...), "現れない 1 アカウント"},
		} {
			out, _, err := runAggregator(t, with(okAggregatorResponses(), aggByAccount, tc.r))
			require.ErrorIs(t, err, errNG, name)
			assert.Contains(t, out, "❌ アカウントごとの数にも、データの在る宣言のアカウントが現れる（"+tc.line+"）", name)
		}
	})

	t.Run("一覧の続きの token が残る応答は errAWSResponse", func(t *testing.T) {
		t.Parallel()

		_, _, err := runAggregator(t, with(okAggregatorResponses(), describeAggregators, ok(`{"ConfigurationAggregators":[`+okAggregator(aggName)+`],"NextToken":"t"}`)))
		require.ErrorIs(t, err, errAWSResponse)

		_, _, err = runAggregator(t, with(okAggregatorResponses(), describeAggStatus, ok(`{"AggregatedSourceStatusList":[`+statusRow("us-east-1", "SUCCEEDED", "")+`],"NextToken":"t"}`)))
		require.ErrorIs(t, err, errAWSResponse)
	})

	t.Run("対応表から、記録を置く env が欠けていれば、aggregator を読まずに errAWSResponse", func(t *testing.T) {
		t.Parallel()

		responses := map[string]awsResult{
			callerIdentity: callerOf(aggSecurity()), getAccountInfo: ok(okSecurityInfo), describeOrg: orgOf(auditOrgID),
			accountIDsParam: paramResponse(`{"security":"` + aggSecurity() + `"}`),
		}
		_, f, err := runAggregator(t, responses)
		require.ErrorIs(t, err, errAWSResponse)
		assert.Len(t, f.calls, 4)
	})

	t.Run("読めない応答は errAWSResponse", func(t *testing.T) {
		t.Parallel()

		for name, tc := range map[string]struct {
			key string
			r   awsResult
		}{
			"aggregator の一覧が無い":    {describeAggregators, ok(`{}`)},
			"aggregator の一覧が null": {describeAggregators, ok(`{"ConfigurationAggregators":null}`)},
			"名前の欠けた aggregator":    {describeAggregators, ok(`{"ConfigurationAggregators":[{}]}`)},
			"状態の一覧が無い":             {describeAggStatus, ok(`{}`)},
			"状態の欠けた行":              {describeAggStatus, ok(`{"AggregatedSourceStatusList":[{"AwsRegion":"us-east-1"}]}`)},
			"数の一覧が無い":              {aggByRegion(aggDev()), ok(`{"GroupByKey":"AWS_REGION"}`)},
			"まとめた key が違う":         {aggByRegion(aggDev()), counts(groupByAccount, group("us-east-1", "1"))},
			"まとめた key が無い":         {aggByRegion(aggDev()), ok(`{"GroupedResourceCounts":[]}`)},
			"名前の欠けた行":              {aggByRegion(aggDev()), ok(`{"GroupByKey":"AWS_REGION","GroupedResourceCounts":[{"ResourceCount":1}]}`)},
			"数の欠けた行":               {aggByRegion(aggDev()), ok(`{"GroupByKey":"AWS_REGION","GroupedResourceCounts":[{"GroupName":"us-east-1"}]}`)},
			"負の数":                  {aggByRegion(aggDev()), counts(groupByRegion, group("us-east-1", "-1"))},
			"同じ名前の行が2つ":            {aggByRegion(aggDev()), counts(groupByRegion, group("us-east-1", "1"), group("us-east-1", "2"))},
			"アカウントごとの数の一覧が無い":      {aggByAccount, ok(`{"GroupByKey":"ACCOUNT_ID"}`)},
			"JSON の object でない":    {describeAggStatus, ok(`[]`)},
		} {
			_, _, err := runAggregator(t, with(okAggregatorResponses(), tc.key, tc.r))
			require.ErrorIs(t, err, errAWSResponse, name)
		}
	})

	t.Run("aws の失敗は errAWSFailed で、メッセージの本文を出さない", func(t *testing.T) {
		t.Parallel()

		secret := "arn:aws:sts::" + aggSecurity() + ":assumed-role/role-mark/session-mark"

		for _, key := range []string{callerIdentity, describeAggregators, describeAggStatus, aggByRegion(aggDev()), aggByAccount} {
			out, _, err := runAggregator(t, with(okAggregatorResponses(), key, fail(t, "An error occurred (AccessDeniedException) when calling the X operation: User: "+secret+" is not authorized")))
			require.ErrorIs(t, err, errAWSFailed, key)
			for _, mark := range []string{"role-mark", "session-mark", aggSecurity()} {
				assert.NotContains(t, err.Error(), mark, key)
				assert.NotContains(t, out, mark, key)
			}
		}
	})

	t.Run("NextToken をたどって、頁をまたぐ数を足す", func(t *testing.T) {
		t.Parallel()

		responses := okAggregatorResponses()
		responses[aggByRegion(aggDev())] = ok(`{"GroupByKey":"AWS_REGION","GroupedResourceCounts":[` + group("ap-northeast-1", "1") + `],"NextToken":"t1"}`)
		responses[aggByRegion(aggDev())+" --next-token t1"] = counts(groupByRegion, group("us-east-1", "2"))

		out, _, err := runAggregator(t, responses)
		require.NoError(t, err)
		assert.Contains(t, out, "✅ dev: データが集まっている（resource 3 件、宣言のリージョン 2/2）")
	})

	t.Run("同じ NextToken が繰り返されたら errAWSResponse", func(t *testing.T) {
		t.Parallel()

		responses := okAggregatorResponses()
		page := ok(`{"GroupByKey":"AWS_REGION","GroupedResourceCounts":[],"NextToken":"t1"}`)
		responses[aggByRegion(aggDev())] = page
		responses[aggByRegion(aggDev())+" --next-token t1"] = page

		_, f, err := runAggregator(t, responses)
		require.ErrorIs(t, err, errAWSResponse)

		pages := 0

		for _, call := range f.joined() {
			if strings.HasPrefix(call, aggByRegion(aggDev())) {
				pages++
			}
		}

		assert.Equal(t, 2, pages)
	})

	t.Run("書き込みの操作を1つも起動しない", func(t *testing.T) {
		t.Parallel()

		_, f, err := runAggregator(t, okAggregatorResponses())
		require.NoError(t, err)
		require.NotEmpty(t, f.calls)

		for _, call := range f.calls {
			assert.True(t, isRead(entries["sectool-aggregator-check"].namedReads, call), call)
			require.GreaterOrEqual(t, len(call), 2)
			assert.Equal(t, []string{"--region", testRegion}, call[len(call)-2:], call)
		}

		lists := 0

		for _, call := range f.joined() {
			if call == describeAggregators {
				lists++
			}
		}

		assert.Equal(t, 1, lists)
	})
}

func Test_tally(t *testing.T) {
	t.Parallel()

	t.Run("key の順に並べ、空の key に印を付ける", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, "(出さない値) 5、(空) 1、FAILED 2、SUCCEEDED 3", tally(map[string]int{"SUCCEEDED": 3, "": 1, "FAILED": 2, "o-abcdefghij": 4, "x y": 1}))
		assert.Empty(t, tally(map[string]int{}))
	})
}

func Test_checkAggregatorShape(t *testing.T) {
	t.Parallel()

	d := aggregatorDecl{name: aggName, role: aggRole}

	t.Run("ちょうど1つで形が合えば、4行の ✅ を出して true", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		r := newReport(&out, "t")
		one, err := checkAggregatorShape(testClient(newFakeAWS(t, map[string]awsResult{describeAggregators: aggregators(okAggregator(aggName))})), d, aggRoleARN(), r, &out)
		require.NoError(t, err)
		assert.True(t, one)
		assert.Equal(t, 4, strings.Count(out.String(), "✅"))
		require.NoError(t, r.result())
	})

	t.Run("0件なら false で、形の行を出さない", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		r := newReport(&out, "t")
		one, err := checkAggregatorShape(testClient(newFakeAWS(t, map[string]awsResult{describeAggregators: aggregators()})), d, aggRoleARN(), r, &out)
		require.NoError(t, err)
		assert.False(t, one)
		assert.NotContains(t, out.String(), "source が組織の1つで")
		require.ErrorIs(t, r.result(), errNG)
	})

	t.Run("aws の失敗は errAWSFailed", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		_, err := checkAggregatorShape(testClient(newFakeAWS(t, map[string]awsResult{describeAggregators: fail(t, "An error occurred (AccessDeniedException)")})), d, aggRoleARN(), newReport(&out, "t"), &out)
		require.ErrorIs(t, err, errAWSFailed)
	})
}

func Test_checkAggregatorStatus(t *testing.T) {
	t.Parallel()

	d := aggregatorDecl{name: aggName, role: aggRole}

	run := func(t *testing.T, r awsResult) (string, *report, error) {
		t.Helper()

		var out bytes.Buffer

		rep := newReport(&out, "t")
		err := checkAggregatorStatus(testClient(newFakeAWS(t, map[string]awsResult{describeAggStatus: r})), d, rep, &out)

		return out.String(), rep, err
	}

	t.Run("どの行も SUCCEEDED なら2行の ✅", func(t *testing.T) {
		t.Parallel()

		out, rep, err := run(t, statusRows(statusRow("us-east-1", "SUCCEEDED", "")))
		require.NoError(t, err)
		require.NoError(t, rep.result())
		assert.Equal(t, 2, strings.Count(out, "✅"))
	})

	t.Run("行が0件なら ❌ の1行だけ", func(t *testing.T) {
		t.Parallel()

		out, rep, err := run(t, statusRows())
		require.NoError(t, err)
		require.ErrorIs(t, rep.result(), errNG)
		assert.Equal(t, 1, strings.Count(out, "❌"))
		assert.NotContains(t, out, "SUCCEEDED")
	})

	t.Run("状態と error code とリージョンは、形の合う値だけを出す", func(t *testing.T) {
		t.Parallel()

		out, _, err := run(t, statusRows(statusRow("us-east-1", "FAILED", "Denied "+aggDev()), statusRow("o-abcdefghij", "FAILED", "o-abcdefghij"), statusRow("ap-northeast-1", "OUTDATED", "")))
		require.NoError(t, err)
		assert.Contains(t, out, "  us-east-1: FAILED (出さない値)")
		assert.Contains(t, out, "  (出さない値): FAILED (出さない値)")
		assert.Contains(t, out, "  ap-northeast-1: OUTDATED (空)")
		assert.NotContains(t, out, aggDev())
		assert.NotContains(t, out, "o-abcdefghij")
	})

	t.Run("状態の欠けた行は errAWSResponse", func(t *testing.T) {
		t.Parallel()

		_, _, err := run(t, ok(`{"AggregatedSourceStatusList":[{}]}`))
		require.ErrorIs(t, err, errAWSResponse)
	})
}

func Test_aggregateCounts(t *testing.T) {
	t.Parallel()

	t.Run("key ごとの数を返し、アカウントを渡せば filter を付ける", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{aggByRegion(aggDev()): bothRegions(), aggByAccount: counts(groupByAccount, group(aggDev(), "7"))})

		got, err := aggregateCounts(testClient(f), aggName, groupByRegion, aggDev())
		require.NoError(t, err)
		assert.Equal(t, map[string]int64{"ap-northeast-1": 12, "us-east-1": 3}, got)

		got, err = aggregateCounts(testClient(f), aggName, groupByAccount, "")
		require.NoError(t, err)
		assert.Equal(t, map[string]int64{aggDev(): 7}, got)
	})

	t.Run("行が無ければ空の表", func(t *testing.T) {
		t.Parallel()

		got, err := aggregateCounts(testClient(newFakeAWS(t, map[string]awsResult{aggByAccount: counts(groupByAccount)})), aggName, groupByAccount, "")
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	t.Run("頁が上限を超えたら errAWSResponse", func(t *testing.T) {
		t.Parallel()

		responses := map[string]awsResult{aggByAccount: ok(`{"GroupByKey":"ACCOUNT_ID","GroupedResourceCounts":[],"NextToken":"t0"}`)}
		for i := range aggregatorPagesMax {
			responses[aggByAccount+" --next-token t"+strconv.Itoa(i)] = ok(`{"GroupByKey":"ACCOUNT_ID","GroupedResourceCounts":[],"NextToken":"t` + strconv.Itoa(i+1) + `"}`)
		}

		f := newFakeAWS(t, responses)
		_, err := aggregateCounts(testClient(f), aggName, groupByAccount, "")
		require.ErrorIs(t, err, errAWSResponse)
		assert.Len(t, f.calls, aggregatorPagesMax)
	})

	t.Run("まとめた key が違えば errAWSResponse", func(t *testing.T) {
		t.Parallel()

		_, err := aggregateCounts(testClient(newFakeAWS(t, map[string]awsResult{aggByAccount: counts(groupByRegion)})), aggName, groupByAccount, "")
		require.ErrorIs(t, err, errAWSResponse)
	})

	t.Run("同じ名前の行が、別の頁に在っても errAWSResponse", func(t *testing.T) {
		t.Parallel()

		responses := map[string]awsResult{
			aggByAccount:                      ok(`{"GroupByKey":"ACCOUNT_ID","GroupedResourceCounts":[` + group(aggDev(), "1") + `],"NextToken":"t1"}`),
			aggByAccount + " --next-token t1": counts(groupByAccount, group(aggDev(), "2")),
		}
		_, err := aggregateCounts(testClient(newFakeAWS(t, responses)), aggName, groupByAccount, "")
		require.ErrorIs(t, err, errAWSResponse)
		assert.NotContains(t, err.Error(), aggDev())
	})

	t.Run("上限の頁がちょうど最後の頁なら成功し、上限の回数だけ読む", func(t *testing.T) {
		t.Parallel()

		responses := map[string]awsResult{aggByAccount: ok(`{"GroupByKey":"ACCOUNT_ID","GroupedResourceCounts":[],"NextToken":"t1"}`)}
		for i := 1; i < aggregatorPagesMax-1; i++ {
			responses[aggByAccount+" --next-token t"+strconv.Itoa(i)] = ok(`{"GroupByKey":"ACCOUNT_ID","GroupedResourceCounts":[],"NextToken":"t` + strconv.Itoa(i+1) + `"}`)
		}

		responses[aggByAccount+" --next-token t"+strconv.Itoa(aggregatorPagesMax-1)] = counts(groupByAccount, group(aggDev(), "3"))

		f := newFakeAWS(t, responses)
		got, err := aggregateCounts(testClient(f), aggName, groupByAccount, "")
		require.NoError(t, err)
		assert.Equal(t, map[string]int64{aggDev(): 3}, got)
		assert.Len(t, f.calls, aggregatorPagesMax)
	})
}

func Test_checkAggregatorCoverage(t *testing.T) {
	t.Parallel()

	d := aggregatorDecl{name: aggName, role: aggRole}
	sources := []aggregatorSource{{"dev", aggDev()}}
	regions := []string{"ap-northeast-1", "us-east-1"}

	run := func(t *testing.T, responses map[string]awsResult) (string, *report, error) {
		t.Helper()

		var out bytes.Buffer

		rep := newReport(&out, "t")
		err := checkAggregatorCoverage(testClient(newFakeAWS(t, responses)), d, sources, regions, aggIDs(), rep, &out)

		return out.String(), rep, err
	}

	t.Run("期待のアカウントのデータが在り、ほかのアカウントのデータが無ければ ✅ の3行", func(t *testing.T) {
		t.Parallel()

		out, rep, err := run(t, map[string]awsResult{aggByRegion(aggDev()): bothRegions(), aggByAccount: counts(groupByAccount, group(aggDev(), "15"))})
		require.NoError(t, err)
		require.NoError(t, rep.result())
		assert.Equal(t, 3, strings.Count(out, "✅"))
		assert.Contains(t, out, "resource が集まっている組: 2/2")
	})

	t.Run("期待のアカウントが、アカウントごとの数に現れなくても、リージョンごとの数で判定する", func(t *testing.T) {
		t.Parallel()

		out, rep, err := run(t, map[string]awsResult{aggByRegion(aggDev()): counts(groupByRegion), aggByAccount: counts(groupByAccount)})
		require.NoError(t, err)
		require.ErrorIs(t, rep.result(), errNG)
		assert.Contains(t, out, "❌ dev: データが集まっている（resource 0 件、宣言のリージョン 0/2）")
		assert.Contains(t, out, "✅ アカウントごとの数にも、データの在る宣言のアカウントが現れる（現れない 0 アカウント）")
		assert.Contains(t, out, "✅ 宣言の外のアカウントのデータが無い（0 アカウント）")
	})

	t.Run("リージョンごとの数を読めなければ、アカウントごとの数を読まずに返す", func(t *testing.T) {
		t.Parallel()

		_, _, err := run(t, map[string]awsResult{aggByRegion(aggDev()): ok(`{}`)})
		require.ErrorIs(t, err, errAWSResponse)
	})
}

func Test_shown(t *testing.T) {
	t.Parallel()

	t.Run("形の合う値はそのまま、合わない値は印、空は空の印", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, "SUCCEEDED", shown(statusWord, "SUCCEEDED"))
		assert.Equal(t, "ap-northeast-1", shown(regionName, "ap-northeast-1"))
		assert.Equal(t, "us-gov-west-1", shown(regionName, "us-gov-west-1"))
		assert.Equal(t, "(空)", shown(statusWord, ""))
		assert.Equal(t, strings.Repeat("A", 64), shown(statusWord, strings.Repeat("A", 64)))

		for _, v := range []string{"us-east-1/session-mark", "session-mark/us-east-1", "us-east-1 x", "x us-east-1"} {
			assert.Equal(t, "(出さない値)", shown(regionName, v), v)
		}

		for _, v := range []string{"FAILED-x", "x FAILED", "FAILED\n"} {
			assert.Equal(t, "(出さない値)", shown(statusWord, v), v)
		}

		for _, v := range []string{"o-abcdefghij", "Access Denied", aggDev(), "a\nb", strings.Repeat("A", 65)} {
			assert.Equal(t, "(出さない値)", shown(statusWord, v), v)
			assert.Equal(t, "(出さない値)", shown(regionName, v), v)
		}
	})
}

// 入口から起動したときの終了コード: 確認の NG は 1、読めない応答は 2。❌ を出したまま 0 で返らない。
func Test_checkAggregator_exitCode(t *testing.T) {
	t.Parallel()

	runIn := func(t *testing.T, region string, responses map[string]awsResult, flags ...string) (int, string, *fakeAWS) {
		t.Helper()

		f := newFakeAWS(t, responses)
		d := testDeps(f, "", nil)
		d.readFile = readFiles(aggFiles())

		var out bytes.Buffer

		args := append([]string{"sectool-aggregator-check", "-project", testProject, "-region", region, "-usecase", testUsecase}, flags...)
		code := execute(args, &out, d)

		return code, out.String(), f
	}

	run := func(t *testing.T, responses map[string]awsResult) (int, string) {
		t.Helper()

		code, out, _ := runIn(t, testRegion, responses)

		return code, out
	}

	without := func(keep func(string) bool) map[string]awsResult {
		m := okAggregatorResponses()

		for k := range m {
			if !keep(k) {
				delete(m, k)
			}
		}

		return m
	}

	t.Run("通れば 0", func(t *testing.T) {
		t.Parallel()

		code, out := run(t, okAggregatorResponses())
		assert.Equal(t, 0, code, out)
		assert.NotContains(t, out, "❌")
	})

	t.Run("aggregator が0件なら、その行の ❌ と 1", func(t *testing.T) {
		t.Parallel()

		responses := without(func(k string) bool { return k != describeAggStatus && !strings.HasPrefix(k, aggCountsHead) })
		responses[describeAggregators] = aggregators()

		code, out := run(t, responses)
		assert.Equal(t, 1, code, out)
		assert.Contains(t, out, "❌ aggregator "+aggName+" がちょうど1つ在る（0 件）")
	})

	t.Run("aggregator の一覧の欄が無ければ 2", func(t *testing.T) {
		t.Parallel()

		responses := without(func(k string) bool { return k != describeAggStatus && !strings.HasPrefix(k, aggCountsHead) })
		responses[describeAggregators] = ok(`{}`)

		code, out := run(t, responses)
		assert.Equal(t, 2, code, out)
	})

	t.Run("対応表の2つの env が同じアカウントなら、重複の診断を出して 2", func(t *testing.T) {
		t.Parallel()

		items := []string{}

		for env, id := range aggIDs() {
			switch env {
			case "admin":
			case "stg":
				items = append(items, `"stg":"`+aggDev()+`"`)
			default:
				items = append(items, `"`+env+`":"`+id+`"`)
			}
		}

		responses := map[string]awsResult{
			callerIdentity: callerOf(aggSecurity()), getAccountInfo: ok(okSecurityInfo), describeOrg: orgOf(auditOrgID),
			accountIDsParam: paramResponse(`{` + strings.Join(items, ",") + `}`),
		}

		code, out, _ := runIn(t, testRegion, responses)
		assert.Equal(t, 2, code, out)
		assert.Contains(t, out, "同じアカウントに解けます")
		assert.NotContains(t, out, aggDev())
	})

	t.Run("Config の読み取りは、渡した region で起動し、aggregator の一覧は名前で絞らずに1回だけ読む", func(t *testing.T) {
		t.Parallel()

		const other = "eu-west-1"

		responses := okAggregatorResponses()
		param := responses[accountIDsParam]
		delete(responses, accountIDsParam)
		responses[strings.Replace(accountIDsParam, testRegion, other, 1)] = param

		code, out, f := runIn(t, other, responses)
		assert.Equal(t, 0, code, out)

		lists := 0

		for _, call := range f.calls {
			if len(call) < 2 || call[0] != "configservice" {
				continue
			}

			assert.Equal(t, []string{"--region", other}, call[len(call)-2:], call)

			if call[1] == "describe-configuration-aggregators" {
				lists++

				assert.NotContains(t, call, "--configuration-aggregator-names")
			}
		}

		assert.Equal(t, 1, lists)
	})
}

func Test_envProviderRegion(t *testing.T) {
	t.Parallel()

	key := path.Join(testUsecase, envRootsFromSectool, "dev", "providers.tf")

	t.Run("env の root の providers.tf の provider のリージョンを返す", func(t *testing.T) {
		t.Parallel()

		o := aggOptions()
		o.readFile = readFiles(map[string]string{key: "provider \"aws\" {\n  region = \"eu-west-1\"\n}\n"})

		got, err := envProviderRegion(o, "dev")
		require.NoError(t, err)
		assert.Equal(t, "eu-west-1", got)
	})

	t.Run("providers.tf が無ければ、読み取りの失敗を包んだ errDeclShape", func(t *testing.T) {
		t.Parallel()

		o := aggOptions()
		o.readFile = readFiles(map[string]string{})

		_, err := envProviderRegion(o, "dev")
		require.ErrorIs(t, err, errDeclShape)
	})

	t.Run("リージョンが1つに決まらないか形が違えば、理由を包んだ errDeclShape", func(t *testing.T) {
		t.Parallel()

		for content, want := range map[string]error{
			"provider \"aws\" {}\n": tfregion.ErrNotOne,
			"provider \"aws\" {\n  region = \"ap-northeast-1\"\n}\nprovider \"aws\" {\n  alias  = \"x\"\n  region = \"us-east-1\"\n}\n": tfregion.ErrNotOne,
			"provider \"aws\" {\n  region = \"Tokyo\"\n}\n": tfregion.ErrMalformed,
		} {
			o := aggOptions()
			o.readFile = readFiles(map[string]string{key: content})

			_, err := envProviderRegion(o, "dev")
			require.ErrorIs(t, err, errDeclShape, content)
			require.ErrorIs(t, err, want, content)
			assert.Contains(t, err.Error(), key, content)
		}
	})
}
