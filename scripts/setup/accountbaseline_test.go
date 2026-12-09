package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

const (
	abVariablesTF = `variable "env" {
	type = string

	validation {
		condition     = contains(["admin", "security", "log-archive", "sandbox", "dev", "stg", "prd"], var.env)
		error_message = "x"
	}
}

variable "security_contact" {
	type = object({
		name          = string
		title         = string
		email_address = string
		phone_number  = string
	})
	sensitive = true

	validation {
		condition     = length(trimspace(var.security_contact.name)) > 0 && length(var.security_contact.name) <= 64
		error_message = "security_contact.name は1文字以上64文字以内にしてください。"
	}

	validation {
		condition     = length(trimspace(var.security_contact.title)) > 0 && length(var.security_contact.title) <= 50
		error_message = "security_contact.title は1文字以上50文字以内にしてください。"
	}

	validation {
		condition     = length(var.security_contact.email_address) <= 254 && can(regex("^[A-Za-z0-9_+=.#|!&-]+@[A-Za-z0-9_.-]+\\.[A-Za-z0-9_]+$", var.security_contact.email_address))
		error_message = "security_contact.email_address は254文字以内のメールアドレスにしてください。"
	}

	validation {
		condition     = can(regex("^[+][0-9][0-9 ()-]{3,23}$", var.security_contact.phone_number))
		error_message = "security_contact.phone_number は + と数字で始まる国際形式の電話番号（25文字以内）にしてください。"
	}
}
`
	abMainTF = `module "default_regions" {
	source = "../../modules/default-regions"

	home_region = data.aws_region.current.region
}

module "config_recorder" {
	source = "./internal/config-recorder"
	count  = var.env == "sandbox" ? 0 : 1

	regions = module.default_regions.used_by_partition[data.aws_partition.current.partition]
}
`
	abRegionsTF = `output "by_partition" {
	value = {
		aws = toset(["ap-northeast-1", "us-east-1"])
	}
}

output "used_by_partition" {
	value = {
		aws = toset([var.home_region, "us-east-1"])
	}
}
`
	getConfigRole      = "iam get-role --role-name " + configRole
	describeRecorder   = "configservice describe-configuration-recorders"
	describeChannel    = "configservice describe-delivery-channels"
	contactParam       = "/tabp/account-baseline/security-contact"
	getSecurityContact = "ssm get-parameter --name " + contactParam
	putContactParam    = "ssm put-parameter"
	// 入力の値は、出力とエラーに現れないことを確かめるため、ほかの文字列と紛れない字面にする。
	scName  = "Zelda Quixote"
	scTitle = "Chief Wizard"
	scEmail = "zelda.q@example.org"
	scPhone = "+81 90-1234-5678"
)

var abRegionsPath = path.Join(testUsecase, "../../modules/default-regions", moduleOutputsFile)

func abFiles() map[string]string {
	return map[string]string{
		path.Join(testUsecase, abVariablesFile): abVariablesTF,
		path.Join(testUsecase, abMainFile):      abMainTF,
		abRegionsPath:                           abRegionsTF,
	}
}

func abOptions(files map[string]string) options {
	o := testOptions()
	o.usecase = testUsecase
	o.env = "dev"
	o.readFile = readFiles(files)

	return o
}

func contactValues() []string {
	return []string{scName, scTitle, scEmail, scPhone}
}

func securityContactJSON(t *testing.T, m map[string]string) string {
	t.Helper()

	b, err := json.Marshal(m)
	require.NoError(t, err)

	return string(b)
}

func desiredContact() map[string]string {
	return map[string]string{"name": scName, "title": scTitle, "email_address": scEmail, "phone_number": scPhone}
}

func contactParamResponse(t *testing.T, typ, value string) awsResult {
	t.Helper()

	b, err := json.Marshal(map[string]any{"Parameter": map[string]string{"Name": contactParam, "Type": typ, "Value": value}})
	require.NoError(t, err)

	return ok(string(b))
}

// contactHidden は、宣言の順の4つの key のそれぞれを2回ずつ返す伏せた入力。
func contactHidden(values ...string) func() ([]byte, error) {
	var lines []string
	for _, v := range values {
		lines = append(lines, v, v)
	}

	return hiddenLines(lines...)
}

// regional は、f の応答の前に、--region ごとの応答を引く aws の偽物。
func regional(f *fakeAWS, byRegion map[string]map[string]awsResult) awsFunc {
	inner := f.fn()

	return func(args ...string) awsResult {
		region := args[len(args)-1]
		if r, ok := byRegion[region][strings.Join(stripCommon(args), " ")]; ok {
			f.mu.Lock()
			f.calls = append(f.calls, args)
			f.mu.Unlock()

			return r
		}

		return inner(args...)
	}
}

func preflightWorld(t *testing.T, extra map[string]awsResult) *fakeAWS {
	t.Helper()

	m := callerResult("111111111111", roleCaller)
	m[getConfigRole] = fail(t, "An error occurred (NoSuchEntity) when calling the GetRole operation")
	m[describeRecorder] = ok(`{"ConfigurationRecorders":[]}`)
	m[describeChannel] = ok(`{"DeliveryChannels":[]}`)

	for k, v := range extra {
		m[k] = v
	}

	return newFakeAWS(t, m)
}

func Test_readConfigShape(t *testing.T) {
	t.Parallel()

	t.Run("Config を置く env なら placed で、partition ごとのリージョンを読む", func(t *testing.T) {
		t.Parallel()

		got, err := readConfigShape(abOptions(abFiles()))
		require.NoError(t, err)
		assert.Equal(t, configShape{placed: true, regions: map[string][]string{"aws": {"ap-northeast-1", "us-east-1"}}}, got)
	})

	t.Run("count が 0 になる env なら placed でない", func(t *testing.T) {
		t.Parallel()

		o := abOptions(abFiles())
		o.env = "sandbox"
		got, err := readConfigShape(o)
		require.NoError(t, err)
		assert.False(t, got.placed)
	})

	t.Run("宣言に無い env は errEnvName", func(t *testing.T) {
		t.Parallel()

		o := abOptions(abFiles())
		o.env = "qa"
		_, err := readConfigShape(o)
		require.ErrorIs(t, err, errEnvName)
	})

	for _, name := range []string{path.Join(testUsecase, abVariablesFile), path.Join(testUsecase, abMainFile), abRegionsPath} {
		t.Run(name+" を読めなければ errHCL", func(t *testing.T) {
			t.Parallel()

			files := abFiles()
			delete(files, name)
			_, err := readConfigShape(abOptions(files))
			require.ErrorIs(t, err, errHCL)
			require.ErrorIs(t, err, os.ErrNotExist)
		})
	}

	t.Run("config_recorder の module が無ければ errDeclShape", func(t *testing.T) {
		t.Parallel()

		files := abFiles()
		files[path.Join(testUsecase, abMainFile)] = "module \"default_regions\" {\n\tsource = \"../../modules/default-regions\"\n}\n"
		_, err := readConfigShape(abOptions(files))
		require.ErrorIs(t, err, errDeclShape)
	})

	// ADR-0702 決定17 の但し書き: 写しと正本のずれを検出する検査は、実物を読む。
	t.Run("実際の account-baseline を読め、sandbox だけが Config を置かず、集合が使うリージョン（-region と us-east-1）", func(t *testing.T) {
		t.Parallel()

		_, self, _, ok := runtime.Caller(0)
		require.True(t, ok)

		root := filepath.Join(filepath.Dir(self), "..", "..")
		o := testOptions()
		o.usecase = filepath.Join(root, "usecases", "account-baseline")
		o.readFile = os.ReadFile
		o.region = "eu-west-1"

		for _, env := range []string{"admin", "security", "log-archive", "sandbox", "dev", "stg", "prd"} {
			o.env = env
			got, err := readConfigShape(o)
			require.NoError(t, err, env)
			assert.Equal(t, env != "sandbox", got.placed, env)
			assert.Equal(t, []string{"eu-west-1", "us-east-1"}, got.regions["aws"], env)
		}
	})
}

func Test_configRecorderModule(t *testing.T) {
	t.Parallel()

	t.Run("source が一致する module をただ1つ返す", func(t *testing.T) {
		t.Parallel()

		got, err := configRecorderModule(parseBody(t, abMainTF))
		require.NoError(t, err)
		assert.Equal(t, []string{"config_recorder"}, got.Labels)
	})

	for name, src := range map[string]string{
		"無ければ":              `module "a" { source = "./other" }`,
		"2つなら":              `module "a" { source = "./internal/config-recorder" }` + "\n" + `module "b" { source = "./internal/config-recorder" }`,
		"source がリテラルでなければ": `module "a" { source = var.x }`,
	} {
		t.Run(name+" errDeclShape", func(t *testing.T) {
			t.Parallel()

			_, err := configRecorderModule(parseBody(t, src))
			require.ErrorIs(t, err, errDeclShape)
		})
	}
}

func Test_moduleBySource(t *testing.T) {
	t.Parallel()

	src := `module "a" { source = "./x" }` + "\n" + `module "b" { source = "./y" }` + "\n" + `module "c" { source = "./y" }`

	t.Run("source が一致する module をただ1つ返す", func(t *testing.T) {
		t.Parallel()

		got, err := moduleBySource(parseBody(t, src), "./x")
		require.NoError(t, err)
		assert.Equal(t, []string{"a"}, got.Labels)
	})

	for name, source := range map[string]string{"無ければ": "./z", "2つなら": "./y"} {
		t.Run(name+" errDeclShape", func(t *testing.T) {
			t.Parallel()

			_, err := moduleBySource(parseBody(t, src), source)
			require.ErrorIs(t, err, errDeclShape)
		})
	}
}

func Test_moduleCount(t *testing.T) {
	t.Parallel()

	module := func(t *testing.T, count string) *hclsyntax.Block {
		t.Helper()

		src := "module \"m\" {\n\tsource = \"./x\"\n"
		if count != "" {
			src += "\tcount = " + count + "\n"
		}

		return parseBody(t, src+"}\n").Blocks[0]
	}

	for name, tc := range map[string]struct {
		count string
		env   string
		want  bool
	}{
		"count が無ければ置く":         {"", "dev", true},
		"count が 1 に評価されれば置く":   {`var.env == "sandbox" ? 0 : 1`, "dev", true},
		"count が 0 に評価されれば置かない": {`var.env == "sandbox" ? 0 : 1`, "sandbox", false},
		"count がリテラルの 0 なら置かない": {"0", "dev", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got, err := moduleCount(module(t, tc.count), tc.env)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}

	for name, count := range map[string]string{
		"count が 2 なら":             "2",
		"count が var.env 以外を参照すれば": "var.enabled ? 1 : 0",
		"count が数でなければ":            `"1"`,
		"count が 0 と 1 の間の数なら":     "0.5",
		"count が null なら":          "null",
	} {
		t.Run(name+" errDeclShape", func(t *testing.T) {
			t.Parallel()

			_, err := moduleCount(module(t, count), "dev")
			require.ErrorIs(t, err, errDeclShape)
		})
	}
}

const usedMainTF = "module \"default_regions\" {\n\tsource = \"../../modules/default-regions\"\n\thome_region = data.aws_region.current.region\n}\nmodule \"r\" {\n\tsource = \"./internal/config-recorder\"\n\tregions = module.default_regions.used_by_partition[data.aws_partition.current.partition]\n}\n"

func Test_usedRegions(t *testing.T) {
	t.Parallel()

	module := func(t *testing.T, src string) *hclsyntax.Block {
		t.Helper()

		for _, b := range parseBody(t, src).Blocks {
			if b.Type == "module" && b.Labels[0] == "default_regions" {
				return b
			}
		}

		t.Fatal("default_regions が無い")

		return nil
	}

	regions := func(region string) options {
		o := abOptions(abFiles())
		o.region = region

		return o
	}

	cases := map[string]struct {
		region string
		want   []string
	}{
		"provider のリージョンと us-east-1 を返す":       {"ap-northeast-1", []string{"ap-northeast-1", "us-east-1"}},
		"provider のリージョンが us-east-1 なら1つだけを返す": {"us-east-1", []string{"us-east-1"}},
	}

	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got, err := usedRegions(regions(c.region), module(t, usedMainTF), parseBody(t, abRegionsTF))
			require.NoError(t, err)
			assert.Equal(t, map[string][]string{"aws": c.want}, got)
		})
	}

	t.Run("-region が既定で有効なリージョンの集合に無ければ errDeclShape", func(t *testing.T) {
		t.Parallel()

		_, err := usedRegions(regions("eu-west-1"), module(t, usedMainTF), parseBody(t, abRegionsTF))
		require.ErrorIs(t, err, errDeclShape)
	})

	for name, src := range map[string]string{
		"home_region が無ければ":          strings.Replace(usedMainTF, "\thome_region = data.aws_region.current.region\n", "", 1),
		"home_region が literal なら":   strings.Replace(usedMainTF, "data.aws_region.current.region", `"ap-northeast-1"`, 1),
		"home_region が別の data の参照なら": strings.Replace(usedMainTF, "data.aws_region.current.region", "data.aws_partition.current.partition", 1),
	} {
		t.Run(name+" errDeclShape", func(t *testing.T) {
			t.Parallel()

			_, err := usedRegions(regions("ap-northeast-1"), module(t, src), parseBody(t, abRegionsTF))
			require.ErrorIs(t, err, errDeclShape)
		})
	}

	used := "output \"used_by_partition\" {\n\tvalue = { aws = toset([var.home_region, \"us-east-1\"]) }\n}\n"
	byPartition := "output \"by_partition\" {\n\tvalue = { aws = toset([\"ap-northeast-1\", \"us-east-1\"]) }\n}\n"

	// used_by_partition の形を満たしたうえで、by_partition の読み取りの分岐に届かせる。
	for name, outputs := range map[string]string{
		"used_by_partition が無ければ":  byPartition,
		"used_by_partition の形が違えば": byPartition + "output \"used_by_partition\" {\n\tvalue = { aws = toset([\"ap-northeast-1\", \"us-east-1\"]) }\n}\n",
		"by_partition が無ければ":       used,
		"by_partition が2つなら":       used + byPartition + byPartition,
		"by_partition が読めなければ":     used + "output \"by_partition\" {\n\tvalue = local.x\n}\n",
	} {
		t.Run(name+" errDeclShape", func(t *testing.T) {
			t.Parallel()

			_, err := usedRegions(regions("ap-northeast-1"), module(t, usedMainTF), parseBody(t, outputs))
			require.ErrorIs(t, err, errDeclShape)
		})
	}
}

func Test_isRegionRef(t *testing.T) {
	t.Parallel()

	for src, want := range map[string]bool{
		"x = data.aws_region.current.region":       true,
		"x = data.aws_region.current.name":         false,
		"x = data.aws_partition.current.partition": false,
		"x = var.region":                           false,
		`x = "ap-northeast-1"`:                     false,
	} {
		t.Run(src, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, want, isRegionRef(parseBody(t, src).Attributes["x"]))
		})
	}

	t.Run("属性が無ければ false", func(t *testing.T) {
		t.Parallel()

		assert.False(t, isRegionRef(nil))
	})
}

func Test_moduleRegions(t *testing.T) {
	t.Parallel()

	recorder := func(t *testing.T, body *hclsyntax.Body) *hclsyntax.Block {
		t.Helper()

		b, err := configRecorderModule(body)
		require.NoError(t, err)

		return b
	}

	t.Run("used_by_partition を引くなら、-region と us-east-1 を返す", func(t *testing.T) {
		t.Parallel()

		body := parseBody(t, usedMainTF)
		got, err := moduleRegions(abOptions(abFiles()), body, recorder(t, body), "regions")
		require.NoError(t, err)
		assert.Equal(t, map[string][]string{"aws": {"ap-northeast-1", "us-east-1"}}, got)
	})

	t.Run("regions が引く module の output から読む", func(t *testing.T) {
		t.Parallel()

		body := parseBody(t, abMainTF)
		got, err := moduleRegions(abOptions(abFiles()), body, recorder(t, body), "regions")
		require.NoError(t, err)
		assert.Equal(t, map[string][]string{"aws": {"ap-northeast-1", "us-east-1"}}, got)
	})

	for name, src := range map[string]string{
		"regions が無ければ":             "module \"default_regions\" {\n\tsource = \"../../modules/default-regions\"\n}\nmodule \"r\" {\n\tsource = \"./internal/config-recorder\"\n}\n",
		"regions が添字の式でなければ":        "module \"r\" {\n\tsource = \"./internal/config-recorder\"\n\tregions = [\"us-east-1\"]\n}\n",
		"regions が module の参照でなければ": "module \"r\" {\n\tsource = \"./internal/config-recorder\"\n\tregions = local.x[data.aws_partition.current.partition]\n}\n",
		"参照する module が無ければ":         "module \"r\" {\n\tsource = \"./internal/config-recorder\"\n\tregions = module.default_regions.by_partition[data.aws_partition.current.partition]\n}\n",
		"参照する module の source が外なら": "module \"default_regions\" {\n\tsource = \"hashicorp/x/aws\"\n}\nmodule \"r\" {\n\tsource = \"./internal/config-recorder\"\n\tregions = module.default_regions.by_partition[data.aws_partition.current.partition]\n}\n",
		"添字が partition の参照でなければ":    "module \"default_regions\" {\n\tsource = \"../../modules/default-regions\"\n}\nmodule \"r\" {\n\tsource = \"./internal/config-recorder\"\n\tregions = module.default_regions.by_partition[\"aws\"]\n}\n",
		"参照する output が無ければ":         "module \"default_regions\" {\n\tsource = \"../../modules/default-regions\"\n}\nmodule \"r\" {\n\tsource = \"./internal/config-recorder\"\n\tregions = module.default_regions.other[data.aws_partition.current.partition]\n}\n",
		"参照する module が2つなら":         "module \"default_regions\" {\n\tsource = \"../../modules/default-regions\"\n}\n" + abMainTF,
	} {
		t.Run(name+" errDeclShape", func(t *testing.T) {
			t.Parallel()

			body := parseBody(t, src)
			_, err := moduleRegions(abOptions(abFiles()), body, recorder(t, body), "regions")
			require.ErrorIs(t, err, errDeclShape)
		})
	}

	for name, outputs := range map[string]string{
		"参照する output が2つなら":         abRegionsTF + abRegionsTF,
		"参照する output に value が無ければ": "output \"by_partition\" {\n\tdescription = \"x\"\n}\n",
	} {
		t.Run(name+" errDeclShape", func(t *testing.T) {
			t.Parallel()

			files := abFiles()
			files[abRegionsPath] = outputs
			body := parseBody(t, abMainTF)
			_, err := moduleRegions(abOptions(files), body, recorder(t, body), "regions")
			require.ErrorIs(t, err, errDeclShape)
		})
	}

	t.Run("参照する module の outputs.tf を読めなければ errHCL", func(t *testing.T) {
		t.Parallel()

		files := abFiles()
		delete(files, abRegionsPath)
		body := parseBody(t, abMainTF)
		_, err := moduleRegions(abOptions(files), body, recorder(t, body), "regions")
		require.ErrorIs(t, err, errHCL)
	})

	t.Run("参照する module の outputs.tf が構文の誤りなら errHCL", func(t *testing.T) {
		t.Parallel()

		files := abFiles()
		files[abRegionsPath] = "output \"by_partition\" {\n\tvalue = {\n"
		body := parseBody(t, abMainTF)
		_, err := moduleRegions(abOptions(files), body, recorder(t, body), "regions")
		require.ErrorIs(t, err, errHCL)
	})
}

func Test_partitionRegionSets(t *testing.T) {
	t.Parallel()

	value := func(t *testing.T, src string) hclsyntax.Expression {
		t.Helper()

		e, d := hclsyntax.ParseExpression([]byte(src), "x.tf", hcl.InitialPos)
		require.False(t, d.HasErrors(), d.Error())

		return e
	}

	t.Run("partition ごとの集合を宣言の順に読む", func(t *testing.T) {
		t.Parallel()

		got, err := partitionRegionSets(value(t, `{ aws = toset(["us-east-1", "eu-west-1"]), "aws-cn" = toset(["cn-north-1"]) }`))
		require.NoError(t, err)
		assert.Equal(t, map[string][]string{"aws": {"us-east-1", "eu-west-1"}, "aws-cn": {"cn-north-1"}}, got)
	})

	for name, src := range map[string]string{
		"空の object なら":           `{}`,
		"object でなければ":           `toset(["us-east-1"])`,
		"空の集合なら":                 `{ aws = toset([]) }`,
		"toset でなければ":            `{ aws = ["us-east-1"] }`,
		"リージョンの名前でない要素があれば":      `{ aws = toset(["us-east-1", "nowhere"]) }`,
		"リテラルでない要素があれば":          `{ aws = toset([var.region]) }`,
		"重複があれば":                 `{ aws = toset(["us-east-1", "us-east-1"]) }`,
		"partition の key が2回あれば": `{ aws = toset(["us-east-1"]), aws = toset(["us-west-2"]) }`,
		"key がリテラルでなければ":         `{ (var.p) = toset(["us-east-1"]) }`,
		"key が空の文字列なら":           `{ "" = toset(["us-east-1"]) }`,
		"tolist なら":              `{ aws = tolist(["us-east-1"]) }`,
		"toset の引数が2つなら":         `{ aws = toset(["us-east-1"], ["us-west-2"]) }`,
		"toset の引数が一覧でなければ":      `{ aws = toset(var.regions) }`,
	} {
		t.Run(name+" errDeclShape", func(t *testing.T) {
			t.Parallel()

			_, err := partitionRegionSets(value(t, src))
			require.ErrorIs(t, err, errDeclShape)
		})
	}
}

func Test_callerPartition(t *testing.T) {
	t.Parallel()

	t.Run("ARN の partition を返す", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, callerResult("111111111111", "arn:aws-cn:sts::111111111111:assumed-role/r/s"))
		got, err := callerPartition(testClient(f))
		require.NoError(t, err)
		assert.Equal(t, "aws-cn", got)
	})

	for name, arn := range map[string]string{
		"ARN が空なら":       "",
		"arn で始まらなければ":   "xrn:aws:sts::111111111111:assumed-role/r/s",
		"partition が空なら": "arn::sts::111111111111:assumed-role/r/s",
		"区切りが足りなければ":     "arn:aws:sts",
		"区切りが5つなら":       "arn:aws:sts::111111111111",
	} {
		t.Run(name+" errAWSResponse", func(t *testing.T) {
			t.Parallel()

			f := newFakeAWS(t, callerResult("111111111111", arn))
			_, err := callerPartition(testClient(f))
			require.ErrorIs(t, err, errAWSResponse)
		})
	}

	t.Run("区切りが6つ（ちょうど足りる）なら partition を返す", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, callerResult("111111111111", "arn:aws:sts::111111111111:x"))
		got, err := callerPartition(testClient(f))
		require.NoError(t, err)
		assert.Equal(t, "aws", got)
	})

	t.Run("aws が失敗すれば errAWSFailed", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{"sts get-caller-identity": fail(t, "boom")})
		_, err := callerPartition(testClient(f))
		require.ErrorIs(t, err, errAWSFailed)
	})
}

func Test_configNames(t *testing.T) {
	t.Parallel()

	t.Run("名前を並べ、指定の region で読む", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{describeRecorder: ok(`{"ConfigurationRecorders":[{"name":"default"},{"name":"x"}]}`)})
		got, err := configNames(testClient(f), "us-east-1", "describe-configuration-recorders", "ConfigurationRecorders")
		require.NoError(t, err)
		assert.Equal(t, []string{"default", "x"}, got)
		assert.Equal(t, "us-east-1", lastRegion(f.calls[0]))
	})

	t.Run("空の一覧なら空を返す", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{describeChannel: ok(`{"DeliveryChannels":[]}`)})
		got, err := configNames(testClient(f), "us-east-1", "describe-delivery-channels", "DeliveryChannels")
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	for name, body := range map[string]string{
		"一覧の key が無ければ":       `{}`,
		"一覧が null なら":         `{"ConfigurationRecorders":null}`,
		"name の欠けた項目があれば":     `{"ConfigurationRecorders":[{"roleARN":"x"}]}`,
		"JSON の object でなければ": `[]`,
	} {
		t.Run(name+" errAWSResponse", func(t *testing.T) {
			t.Parallel()

			f := newFakeAWS(t, map[string]awsResult{describeRecorder: ok(body)})
			_, err := configNames(testClient(f), "us-east-1", "describe-configuration-recorders", "ConfigurationRecorders")
			require.ErrorIs(t, err, errAWSResponse)
		})
	}

	t.Run("aws が失敗すれば errAWSFailed", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{describeChannel: fail(t, "An error occurred (AccessDeniedException)")})
		_, err := configNames(testClient(f), "us-east-1", "describe-delivery-channels", "DeliveryChannels")
		require.ErrorIs(t, err, errAWSFailed)
		require.NotErrorIs(t, err, errAWSResponse)
	})
}

func Test_checkAccountBaselinePreflight(t *testing.T) {
	t.Parallel()

	t.Run("SLR も recorder も delivery channel も無ければ通し、集合のすべてのリージョンを読む", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		f := preflightWorld(t, nil)
		require.NoError(t, checkAccountBaselinePreflight(abOptions(abFiles()), testClient(f), &out))
		assert.Contains(t, out.String(), "✅ "+configRole+" が無い")
		assert.Contains(t, out.String(), "✅ ap-northeast-1 に configuration recorder が無い（今: なし）")
		assert.Contains(t, out.String(), "✅ us-east-1 に delivery channel が無い（今: なし）")

		var regions []string

		for _, c := range f.calls {
			if op(stripCommon(c)) == describeRecorder {
				regions = append(regions, lastRegion(c))
			}
		}

		assert.Equal(t, []string{"ap-northeast-1", "us-east-1"}, regions)
	})

	t.Run("SLR が在れば NG を出して errNG で、ほかの項目も出す", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		f := preflightWorld(t, map[string]awsResult{getConfigRole: ok(`{"Role":{"RoleName":"` + configRole + `"}}`)})
		require.ErrorIs(t, checkAccountBaselinePreflight(abOptions(abFiles()), testClient(f), &out), errNG)
		assert.Contains(t, out.String(), "❌ "+configRole+" が無い")
		assert.Contains(t, out.String(), "✅ us-east-1 に delivery channel が無い")
	})

	t.Run("1つのリージョンに recorder と delivery channel が在れば、その名前とともに NG を出して errNG", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		f := preflightWorld(t, nil)
		c := &client{aws: regional(f, map[string]map[string]awsResult{"us-east-1": {
			describeRecorder: ok(`{"ConfigurationRecorders":[{"name":"default"}]}`),
			describeChannel:  ok(`{"DeliveryChannels":[{"name":"default"}]}`),
		}}), region: testRegion}
		require.ErrorIs(t, checkAccountBaselinePreflight(abOptions(abFiles()), c, &out), errNG)
		assert.Contains(t, out.String(), "✅ ap-northeast-1 に configuration recorder が無い")
		assert.Contains(t, out.String(), "❌ us-east-1 に configuration recorder が無い（今: default）")
		assert.Contains(t, out.String(), "❌ us-east-1 に delivery channel が無い（今: default）")
	})

	t.Run("集合を持たない partition なら NG を出して errNG", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		f := newFakeAWS(t, callerResult("111111111111", "arn:aws-cn:sts::111111111111:assumed-role/r/s"))
		require.ErrorIs(t, checkAccountBaselinePreflight(abOptions(abFiles()), testClient(f), &out), errNG)
		assert.Contains(t, out.String(), "❌ partition aws-cn に既定のリージョンの集合が在る")
		assert.NotContains(t, f.joined(), getConfigRole)
	})

	t.Run("Config を置かない env なら aws を起動せずに errConfigNotPlaced", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, nil)
		o := abOptions(abFiles())
		o.env = "sandbox"
		require.ErrorIs(t, checkAccountBaselinePreflight(o, testClient(f), &bytes.Buffer{}), errConfigNotPlaced)
		assert.Empty(t, f.calls)
	})

	t.Run("宣言のリージョンの集合が空なら、aws を起動せずに errDeclShape", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, nil)
		files := abFiles()
		files[abRegionsPath] = "output \"by_partition\" {\n\tvalue = {\n\t\taws = toset([])\n\t}\n}\n"
		require.ErrorIs(t, checkAccountBaselinePreflight(abOptions(files), testClient(f), &bytes.Buffer{}), errDeclShape)
		assert.Empty(t, f.calls)
	})

	t.Run("SLR の応答に RoleName が無ければ errAWSResponse", func(t *testing.T) {
		t.Parallel()

		f := preflightWorld(t, map[string]awsResult{getConfigRole: ok(`{"Role":{}}`)})
		require.ErrorIs(t, checkAccountBaselinePreflight(abOptions(abFiles()), testClient(f), &bytes.Buffer{}), errAWSResponse)
	})

	t.Run("get-role が NoSuchEntity 以外で失敗すれば errAWSFailed", func(t *testing.T) {
		t.Parallel()

		f := preflightWorld(t, map[string]awsResult{getConfigRole: fail(t, "An error occurred (AccessDenied)")})
		require.ErrorIs(t, checkAccountBaselinePreflight(abOptions(abFiles()), testClient(f), &bytes.Buffer{}), errAWSFailed)
	})

	t.Run("delivery channel の応答を読めなければ errAWSResponse", func(t *testing.T) {
		t.Parallel()

		f := preflightWorld(t, map[string]awsResult{describeChannel: ok(`{}`)})
		require.ErrorIs(t, checkAccountBaselinePreflight(abOptions(abFiles()), testClient(f), &bytes.Buffer{}), errAWSResponse)
	})

	t.Run("recorder の応答に ConfigurationRecorders が無ければ errAWSResponse", func(t *testing.T) {
		t.Parallel()

		f := preflightWorld(t, map[string]awsResult{describeRecorder: ok(`{}`)})
		require.ErrorIs(t, checkAccountBaselinePreflight(abOptions(abFiles()), testClient(f), &bytes.Buffer{}), errAWSResponse)
	})

	t.Run("後のリージョンで recorder の読み取りが失敗すれば、前のリージョンの NG を出していても errAWSFailed", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		f := preflightWorld(t, nil)
		c := &client{aws: regional(f, map[string]map[string]awsResult{
			"ap-northeast-1": {describeRecorder: ok(`{"ConfigurationRecorders":[{"name":"default"}]}`)},
			"us-east-1":      {describeRecorder: fail(t, "An error occurred (AccessDeniedException)")},
		}), region: testRegion}
		err := checkAccountBaselinePreflight(abOptions(abFiles()), c, &out)
		require.ErrorIs(t, err, errAWSFailed)
		require.NotErrorIs(t, err, errNG)
		assert.Contains(t, out.String(), "❌ ap-northeast-1 に configuration recorder が無い（今: default）")
	})

	t.Run("sts get-caller-identity が失敗すれば、iam を起動せずに errAWSFailed", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{"sts get-caller-identity": fail(t, "An error occurred (ExpiredToken)")})
		require.ErrorIs(t, checkAccountBaselinePreflight(abOptions(abFiles()), testClient(f), &bytes.Buffer{}), errAWSFailed)
		assert.Equal(t, []string{"sts get-caller-identity"}, f.ops())
	})
}

func Test_securityContactParameter(t *testing.T) {
	t.Parallel()

	t.Run("project の下の account-baseline の名前を返す", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, contactParam, securityContactParameter(testProject))
	})
}

func testContactShape(t *testing.T) contactShape {
	t.Helper()

	shape, err := readContactShape(abOptions(abFiles()))
	require.NoError(t, err)

	return shape
}

func Test_readContactShape(t *testing.T) {
	t.Parallel()

	t.Run("key を宣言の順に読み、validation を key ごとに束ねる", func(t *testing.T) {
		t.Parallel()

		shape := testContactShape(t)
		assert.Equal(t, []string{"name", "title", "email_address", "phone_number"}, shape.fields)

		fields := make([]string, len(shape.rules))
		for i, r := range shape.rules {
			fields[i] = r.field
		}

		assert.Equal(t, []string{"name", "title", "email_address", "phone_number"}, fields)
	})

	t.Run("宣言に無い env は errEnvName", func(t *testing.T) {
		t.Parallel()

		o := abOptions(abFiles())
		o.env = "qa"
		_, err := readContactShape(o)
		require.ErrorIs(t, err, errEnvName)
	})

	t.Run("variables.tf を読めなければ errHCL", func(t *testing.T) {
		t.Parallel()

		files := abFiles()
		delete(files, path.Join(testUsecase, abVariablesFile))
		_, err := readContactShape(abOptions(files))
		require.ErrorIs(t, err, errHCL)
	})

	phoneRule := "\n\tvalidation {\n\t\tcondition     = can(regex(\"^[+][0-9][0-9 ()-]{3,23}$\", var.security_contact.phone_number))\n\t\terror_message = \"security_contact.phone_number は + と数字で始まる国際形式の電話番号（25文字以内）にしてください。\"\n\t}\n"

	for name, src := range map[string]string{
		"variable security_contact が無ければ": strings.SplitN(abVariablesTF, "variable \"security_contact\"", 2)[0],
		"key の1つに validation が無ければ":       strings.Replace(abVariablesTF, phoneRule, "", 1),
		"validation が無ければ":                strings.SplitN(abVariablesTF, "\tsensitive = true", 2)[0] + "}\n",
		"type が無ければ":                      strings.Replace(abVariablesTF, "\ttype = object({", "\tx = object({", 1),
		"variable security_contact が2つなら": abVariablesTF + "variable \"security_contact\" {\n\ttype = string\n}\n",
		"有効な validation を持つ key に、評価できない関数の validation が足されれば": strings.Replace(abVariablesTF, phoneRule,
			phoneRule+"\n\tvalidation {\n\t\tcondition     = startswith(var.security_contact.phone_number, \"+\")\n\t\terror_message = \"m\"\n\t}\n", 1),
	} {
		t.Run(name+" errDeclShape", func(t *testing.T) {
			t.Parallel()

			files := abFiles()
			files[path.Join(testUsecase, abVariablesFile)] = src
			_, err := readContactShape(abOptions(files))
			require.ErrorIs(t, err, errDeclShape)
		})
	}

	// ADR-0702 決定17 の但し書き: 写しと正本のずれを検出する検査は、実物を読む。
	t.Run("実際の account-baseline を読め、key と境界の値を Terraform と同じく判定する", func(t *testing.T) {
		t.Parallel()

		_, self, _, ok := runtime.Caller(0)
		require.True(t, ok)

		o := testOptions()
		o.usecase = filepath.Join(filepath.Dir(self), "..", "..", "usecases", "account-baseline")
		o.readFile = os.ReadFile
		o.env = "admin"

		shape, err := readContactShape(o)
		require.NoError(t, err)
		assert.Equal(t, []string{"name", "title", "email_address", "phone_number"}, shape.fields)

		for field, v := range desiredContact() {
			require.NoError(t, shape.validate(field, v), field)
		}

		for _, tc := range []struct {
			field, value string
			ok           bool
		}{
			{"name", strings.Repeat("a", 64), true},
			{"name", strings.Repeat("a", 65), false},
			{"name", " ", false},
			{"title", strings.Repeat("a", 50), true},
			{"title", strings.Repeat("a", 51), false},
			{"email_address", strings.Repeat("a", 242) + "@example.org", true},
			{"email_address", strings.Repeat("a", 243) + "@example.org", false},
			{"email_address", "a@b", false},
			{"phone_number", "+1" + strings.Repeat("0", 23), true},
			{"phone_number", "+1" + strings.Repeat("0", 24), false},
			{"phone_number", "090-1234-5678", false},
		} {
			err := shape.validate(tc.field, tc.value)
			if tc.ok {
				require.NoError(t, err, tc.field)
			} else {
				require.ErrorIs(t, err, errContactInput, tc.field)
			}
		}
	})
}

func Test_objectStringKeys(t *testing.T) {
	t.Parallel()

	attr := func(t *testing.T, src string) *hclsyntax.Attribute {
		t.Helper()

		return parseBody(t, "type = "+src+"\n").Attributes["type"]
	}

	t.Run("object の key を宣言の順に返す", func(t *testing.T) {
		t.Parallel()

		got, err := objectStringKeys(attr(t, "object({ b = string, a = string })"))
		require.NoError(t, err)
		assert.Equal(t, []string{"b", "a"}, got)
	})

	t.Run("type が無ければ errDeclShape", func(t *testing.T) {
		t.Parallel()

		_, err := objectStringKeys(nil)
		require.ErrorIs(t, err, errDeclShape)
	})

	for name, src := range map[string]string{
		"object でなければ":     "map(string)",
		"空の object なら":     "object({})",
		"string でない属性があれば": "object({ a = string, b = number })",
		"key が重複すれば":       "object({ a = string, a = string })",
		"key が式なら":         `object({ (var.k) = string })`,
	} {
		t.Run(name+" errDeclShape", func(t *testing.T) {
			t.Parallel()

			_, err := objectStringKeys(attr(t, src))
			require.ErrorIs(t, err, errDeclShape)
		})
	}
}

func Test_readContactRule(t *testing.T) {
	t.Parallel()

	fields := []string{"name", "title"}
	block := func(t *testing.T, body string) *hclsyntax.Block {
		t.Helper()

		return parseBody(t, "validation {\n"+body+"\n}\n").Blocks[0]
	}

	t.Run("参照する key と condition と error_message を読む", func(t *testing.T) {
		t.Parallel()

		got, err := readContactRule(block(t, `condition = length(var.security_contact.name) <= 3 && length(trimspace(var.security_contact.name)) > 0
error_message = "m"`), fields)
		require.NoError(t, err)
		assert.Equal(t, "name", got.field)
		assert.Equal(t, "m", got.message)
	})

	for name, body := range map[string]string{
		"condition が無ければ":                 `error_message = "m"`,
		"error_message がリテラルでなければ":        "condition = length(var.security_contact.name) > 0\nerror_message = var.m",
		"2つの key を参照すれば":                  "condition = var.security_contact.name == var.security_contact.title\nerror_message = \"m\"",
		"key を参照しなければ":                    "condition = true\nerror_message = \"m\"",
		"宣言に無い key を参照すれば":                "condition = length(var.security_contact.other) > 0\nerror_message = \"m\"",
		"ほかの変数を参照すれば":                     "condition = length(var.security_contact.name) > length(var.x)\nerror_message = \"m\"",
		"評価できない関数を使えば":                    "condition = startswith(var.security_contact.name, \"a\")\nerror_message = \"m\"",
		"var.security_contact そのものを参照すれば": "condition = length(var.security_contact) > 0\nerror_message = \"m\"",
	} {
		t.Run(name+" errDeclShape", func(t *testing.T) {
			t.Parallel()

			_, err := readContactRule(block(t, body), fields)
			require.ErrorIs(t, err, errDeclShape)
		})
	}
}

func Test_contactField(t *testing.T) {
	t.Parallel()

	traversal := func(t *testing.T, src string) hcl.Traversal {
		t.Helper()

		tr, d := hclsyntax.ParseTraversalAbs([]byte(src), "x.tf", hcl.InitialPos)
		require.False(t, d.HasErrors(), d.Error())

		return tr
	}

	t.Run("var.security_contact.<key> なら key を返す", func(t *testing.T) {
		t.Parallel()

		got, ok := contactField(traversal(t, "var.security_contact.title"))
		assert.True(t, ok)
		assert.Equal(t, "title", got)
	})

	for name, src := range map[string]string{
		"var でなければ":       "local.security_contact.title",
		"ほかの variable なら": "var.other.title",
		"key が無ければ":       "var.security_contact",
		"key の後に続けば":      "var.security_contact.title.x",
		"key が添字なら":       `var.security_contact["title"]`,
	} {
		t.Run(name+" false", func(t *testing.T) {
			t.Parallel()

			_, ok := contactField(traversal(t, src))
			assert.False(t, ok)
		})
	}
}

func Test_contactShape_validate(t *testing.T) {
	t.Parallel()

	shape := testContactShape(t)

	t.Run("宣言の validation に通る値は通す", func(t *testing.T) {
		t.Parallel()

		for field, v := range desiredContact() {
			require.NoError(t, shape.validate(field, v), field)
		}
	})

	t.Run("通らなければ、その validation の error_message で errContactInput にし、値を載せない", func(t *testing.T) {
		t.Parallel()

		err := shape.validate("email_address", "zelda-at-example")
		require.ErrorIs(t, err, errContactInput)
		assert.Contains(t, err.Error(), "security_contact.email_address は254文字以内のメールアドレスにしてください。")
		assert.NotContains(t, err.Error(), "zelda-at-example")
	})

	t.Run("ほかの key の validation では判定しない", func(t *testing.T) {
		t.Parallel()

		require.NoError(t, shape.validate("title", "x"))
	})

	for name, tc := range map[string]struct{ field, value string }{
		"name が64文字を超えれば":           {"name", strings.Repeat("あ", 65)},
		"name が空白だけなら":              {"name", "   "},
		"title が空なら":                {"title", ""},
		"email_address の @ が無ければ":   {"email_address", "a.example.org"},
		"phone_number が + で始まらなければ": {"phone_number", "81 90"},
	} {
		t.Run(name+" errContactInput", func(t *testing.T) {
			t.Parallel()

			require.ErrorIs(t, shape.validate(tc.field, tc.value), errContactInput)
		})
	}

	t.Run("name の長さは書記素で数え、64文字のかなは通す", func(t *testing.T) {
		t.Parallel()

		require.NoError(t, shape.validate("name", strings.Repeat("あ", 64)))
	})

	t.Run("condition が bool に評価されなければ errDeclShape", func(t *testing.T) {
		t.Parallel()

		body := parseBody(t, "validation {\n\tcondition = length(var.security_contact.name)\n\terror_message = \"m\"\n}\n")
		rule, err := readContactRule(body.Blocks[0], []string{"name"})
		require.NoError(t, err)

		bad := contactShape{fields: []string{"name"}, rules: []contactRule{rule}}
		err = bad.validate("name", scName)
		require.ErrorIs(t, err, errDeclShape)
		assert.NotContains(t, err.Error(), scName)
	})

	rule := func(t *testing.T, body string) contactRule {
		t.Helper()

		r, err := readContactRule(parseBody(t, "validation {\n"+body+"\n}\n").Blocks[0], []string{"name"})
		require.NoError(t, err)

		return r
	}

	t.Run("同じ key の2つ目の validation に通らなければ、2つ目の error_message で errContactInput", func(t *testing.T) {
		t.Parallel()

		two := contactShape{fields: []string{"name"}, rules: []contactRule{
			rule(t, "condition = length(var.security_contact.name) > 0\nerror_message = \"first\""),
			rule(t, "condition = length(var.security_contact.name) <= 3\nerror_message = \"second\""),
		}}
		err := two.validate("name", scName)
		require.ErrorIs(t, err, errContactInput)
		assert.Contains(t, err.Error(), "second")
		assert.NotContains(t, err.Error(), "first")
		assert.NotContains(t, err.Error(), scName)
	})

	t.Run("condition の評価が型の不一致で失敗すれば errDeclShape で、値を載せない", func(t *testing.T) {
		t.Parallel()

		bad := contactShape{fields: []string{"name"}, rules: []contactRule{
			rule(t, "condition = var.security_contact.name + 1 > 0\nerror_message = \"m\""),
		}}
		err := bad.validate("name", scName)
		require.ErrorIs(t, err, errDeclShape)
		assert.NotContains(t, err.Error(), scName)
	})

	t.Run("ルールが0件の key を validate に渡せば errDeclShape", func(t *testing.T) {
		t.Parallel()

		none := contactShape{fields: []string{"name"}}
		require.ErrorIs(t, none.validate("name", scName), errDeclShape)
	})
}

func Test_readSecurityContact(t *testing.T) {
	t.Parallel()

	t.Run("String の JSON object を読む", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{getSecurityContact: contactParamResponse(t, "String", securityContactJSON(t, desiredContact()))})
		got, found, err := readSecurityContact(testClient(f), contactParam)
		require.NoError(t, err)
		assert.True(t, found)
		assert.Equal(t, desiredContact(), got)
	})

	t.Run("ParameterNotFound なら found が false", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{getSecurityContact: fail(t, "An error occurred (ParameterNotFound)")})
		_, found, err := readSecurityContact(testClient(f), contactParam)
		require.NoError(t, err)
		assert.False(t, found)
	})

	t.Run("String でなければ errPrecondition で、値を載せない", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{getSecurityContact: contactParamResponse(t, "SecureString", securityContactJSON(t, desiredContact()))})
		_, found, err := readSecurityContact(testClient(f), contactParam)
		require.ErrorIs(t, err, errPrecondition)
		assert.True(t, found)

		for _, v := range contactValues() {
			assert.NotContains(t, err.Error(), v)
		}
	})

	for name, value := range map[string]string{
		"JSON でなければ":   scName,
		"null なら":      "null",
		"文字列でない値があれば":  `{"name":1}`,
		"object でなければ": `["` + scName + `"]`,
	} {
		t.Run(name+" errParameterUnreadable で、値を載せない", func(t *testing.T) {
			t.Parallel()

			f := newFakeAWS(t, map[string]awsResult{getSecurityContact: contactParamResponse(t, "String", value)})
			_, found, err := readSecurityContact(testClient(f), contactParam)
			require.ErrorIs(t, err, errParameterUnreadable)
			assert.True(t, found)
			assert.NotContains(t, err.Error(), scName)
		})
	}

	t.Run("ほかの失敗は errAWSFailed", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{getSecurityContact: fail(t, "An error occurred (AccessDenied)")})
		_, _, err := readSecurityContact(testClient(f), contactParam)
		require.ErrorIs(t, err, errAWSFailed)
	})
}

func Test_withoutValues(t *testing.T) {
	t.Parallel()

	t.Run("nil は nil", func(t *testing.T) {
		t.Parallel()

		require.NoError(t, withoutValues(nil, contactValues()))
	})

	t.Run("値を含まなければそのまま返す", func(t *testing.T) {
		t.Parallel()

		err := withoutValues(errAWSResponse, contactValues())
		require.ErrorIs(t, err, errAWSResponse)
	})

	t.Run("aws の失敗が値を含めば、伏せた errAWSFailed にする", func(t *testing.T) {
		t.Parallel()

		err := withoutValues(xerrors.Wrap(errAWSFailed, "aws ssm put-parameter: bad "+scEmail), contactValues())
		require.ErrorIs(t, err, errAWSFailed)
		require.ErrorIs(t, err, errContactRedacted)
		assert.NotContains(t, err.Error(), scEmail)
	})

	t.Run("起動の失敗が値を含んでも伏せる", func(t *testing.T) {
		t.Parallel()

		err := withoutValues(xerrors.Join(errAWSStart, xerrors.New("exec "+scPhone)), contactValues())
		require.ErrorIs(t, err, errAWSFailed)
		require.ErrorIs(t, err, errContactRedacted)
		require.NotErrorIs(t, err, errAWSStart)
		assert.NotContains(t, err.Error(), scPhone)
	})

	t.Run("JSON で逃がした値を含んでも伏せる", func(t *testing.T) {
		t.Parallel()

		v := `A "B" \ C`
		err := withoutValues(xerrors.Wrap(errAWSFailed, `aws ssm put-parameter: {"Value":"A \"B\" \\ C"}`), []string{v})
		require.ErrorIs(t, err, errContactRedacted)
		assert.NotContains(t, err.Error(), `\"B\"`)
		assert.NotContains(t, err.Error(), v)
	})

	t.Run("空の値では伏せない", func(t *testing.T) {
		t.Parallel()

		err := withoutValues(errAWSResponse, []string{""})
		require.ErrorIs(t, err, errAWSResponse)
		require.NotErrorIs(t, err, errContactRedacted)
	})

	t.Run("中断が値を含めば、中断として伏せる", func(t *testing.T) {
		t.Parallel()

		err := withoutValues(xerrors.Wrap(errInterrupted, "x "+scName), contactValues())
		require.ErrorIs(t, err, errInterrupted)
		require.ErrorIs(t, err, errContactRedacted)
		assert.NotContains(t, err.Error(), scName)
	})
}

func Test_changedKeys(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		current, desired map[string]string
		want             []string
	}{
		"同じなら無い":             {map[string]string{"a": "1"}, map[string]string{"a": "1"}, nil},
		"値が変わる key を並べる":     {map[string]string{"a": "1", "b": "2"}, map[string]string{"a": "1", "b": "3"}, []string{"b"}},
		"足される key と消える key":  {map[string]string{"a": "1", "x": "9"}, map[string]string{"a": "1", "b": "2"}, []string{"b", "x"}},
		"current が nil なら全部": {nil, map[string]string{"b": "2", "a": "1"}, []string{"a", "b"}},
		"空の値の key が足されれば変わる": {map[string]string{"a": "1"}, map[string]string{"a": "1", "b": ""}, []string{"b"}},
		"空の値の key が消えれば変わる":  {map[string]string{"a": "1", "x": ""}, map[string]string{"a": "1"}, []string{"x"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, tc.want, changedKeys(tc.current, tc.desired))
		})
	}
}

func Test_askContactField(t *testing.T) {
	t.Parallel()

	shape := testContactShape(t)

	terminalWith := func(hidden func() ([]byte, error)) (*terminal, *bytes.Buffer) {
		term, out := tty("")
		term.hidden = hidden

		return term, out
	}

	t.Run("2回一致し validation に通れば返し、値を出さない", func(t *testing.T) {
		t.Parallel()

		term, out := terminalWith(hiddenLines(scEmail, scEmail))
		got, err := askContactField(term, shape, "email_address")
		require.NoError(t, err)
		assert.Equal(t, scEmail, got)
		assert.Contains(t, out.String(), "security_contact.email_address（表示しません）: ")
		assert.NotContains(t, out.String(), scEmail)
	})

	t.Run("2回が一致しなければ errContactMismatch で、どちらの値も載せない", func(t *testing.T) {
		t.Parallel()

		term, out := terminalWith(hiddenLines(scEmail, "other@example.org"))
		_, err := askContactField(term, shape, "email_address")
		require.ErrorIs(t, err, errContactMismatch)
		assert.Contains(t, err.Error(), "security_contact.email_address")

		for _, s := range []string{err.Error(), out.String()} {
			assert.NotContains(t, s, scEmail)
			assert.NotContains(t, s, "other@example.org")
		}
	})

	t.Run("validation に通らなければ errContactInput で、値を載せない", func(t *testing.T) {
		t.Parallel()

		term, out := terminalWith(hiddenLines("0312345678", "0312345678"))
		_, err := askContactField(term, shape, "phone_number")
		require.ErrorIs(t, err, errContactInput)
		assert.NotContains(t, err.Error()+out.String(), "0312345678")
	})

	t.Run("2回目の入力が尽きれば errNoHidden", func(t *testing.T) {
		t.Parallel()

		term, _ := terminalWith(hiddenLines(scEmail))
		_, err := askContactField(term, shape, "email_address")
		require.ErrorIs(t, err, errNoHidden)
	})

	t.Run("端末でなければ errNotTerminal", func(t *testing.T) {
		t.Parallel()

		term := newTerminal(strings.NewReader(""), &bytes.Buffer{}, false)
		term.hidden = hiddenLines(scEmail, scEmail)
		_, err := askContactField(term, shape, "email_address")
		require.ErrorIs(t, err, errNotTerminal)
	})
}

// contactWorld は、parameter の今の応答 current と、書いた後の応答 after の世界。after が空なら書いた後も current。
func contactWorld(t *testing.T, current, after awsResult) *fakeAWS {
	t.Helper()

	f := newFakeAWS(t, map[string]awsResult{getSecurityContact: current, putContactParam: ok(`{"Version":1}`)})
	if after.stdout != nil || after.err != nil {
		f.onWrite(putContactParam, map[string]awsResult{getSecurityContact: after})
	}

	return f
}

// assertNoContactValues は、出力とエラーと引数のどれにも入力の値が無いことを確かめる。
func assertNoContactValues(t *testing.T, f *fakeAWS, out string, err error) {
	t.Helper()

	texts := append([]string{out}, f.joined()...)
	if err != nil {
		texts = append(texts, err.Error())
	}

	for _, s := range texts {
		for _, v := range contactValues() {
			assert.NotContains(t, s, v)
		}
	}
}

func contactTerminal(input string, hidden func() ([]byte, error)) (*terminal, *bytes.Buffer) {
	term, out := tty(input)
	term.hidden = hidden

	return term, out
}

func Test_putSecurityContact(t *testing.T) {
	t.Parallel()

	written := func(t *testing.T) awsResult {
		t.Helper()

		return contactParamResponse(t, "String", securityContactJSON(t, desiredContact()))
	}

	t.Run("無ければ確認の後に Overwrite 無しで置き、読み直し、値をどこにも出さない", func(t *testing.T) {
		t.Parallel()

		f := contactWorld(t, fail(t, "An error occurred (ParameterNotFound)"), written(t))
		term, out := contactTerminal("tabp\n", contactHidden(contactValues()...))
		err := putSecurityContact(abOptions(abFiles()), testClient(f, putContactParam), term)
		require.NoError(t, err)

		assert.Equal(t, []string{putContactParam}, f.writes())
		require.Len(t, f.secrets, 1)

		var params map[string]any
		require.NoError(t, json.Unmarshal([]byte(f.secrets[0]), &params))
		assert.Equal(t, map[string]any{"Name": contactParam, "Type": "String", "Value": securityContactJSON(t, desiredContact())}, params)

		assert.Contains(t, out.String(), contactParam+" を新しく置きます（key: name・title・email_address・phone_number。値は出しません）")
		assert.Contains(t, out.String(), "✅ "+contactParam+" を置き、読み直して一致を確かめました")
		assertNoContactValues(t, f, out.String(), err)
	})

	t.Run("在れば変わる key だけを示し、Overwrite で置き直す", func(t *testing.T) {
		t.Parallel()

		old := desiredContact()
		old["phone_number"] = "+81 3-0000-0000"
		f := contactWorld(t, contactParamResponse(t, "String", securityContactJSON(t, old)), written(t))
		term, out := contactTerminal("tabp\n", contactHidden(contactValues()...))
		err := putSecurityContact(abOptions(abFiles()), testClient(f, putContactParam), term)
		require.NoError(t, err)

		require.Len(t, f.secrets, 1)

		var params map[string]any
		require.NoError(t, json.Unmarshal([]byte(f.secrets[0]), &params))
		assert.Equal(t, true, params["Overwrite"])
		assert.Contains(t, out.String(), contactParam+" の key phone_number の値を置き直します（値は出しません）")
		assert.NotContains(t, out.String(), "+81 3-0000-0000")
		assertNoContactValues(t, f, out.String(), err)
	})

	t.Run("今の値を読めなければ、全体を置き直すと示して Overwrite で置く", func(t *testing.T) {
		t.Parallel()

		f := contactWorld(t, contactParamResponse(t, "String", "not json"), written(t))
		term, out := contactTerminal("tabp\n", contactHidden(contactValues()...))
		require.NoError(t, putSecurityContact(abOptions(abFiles()), testClient(f, putContactParam), term))
		assert.Contains(t, out.String(), "⚠️ 今の "+contactParam+" の値を読めないので、全体を置き直します")
		assert.Contains(t, f.secrets[0], `"Overwrite":true`)
	})

	t.Run("既に入力どおりなら確認を求めず書かない", func(t *testing.T) {
		t.Parallel()

		f := contactWorld(t, written(t), awsResult{})
		term, out := contactTerminal("", contactHidden(contactValues()...))
		err := putSecurityContact(abOptions(abFiles()), testClient(f, putContactParam), term)
		require.NoError(t, err)
		assert.Empty(t, f.writes())
		assert.Contains(t, out.String(), "✅ "+contactParam+" は既に入力どおりです。書き込みません")
		assertNoContactValues(t, f, out.String(), err)
	})

	t.Run("確認の入力が一致しなければ errNotConfirmed で書かない", func(t *testing.T) {
		t.Parallel()

		f := contactWorld(t, fail(t, "An error occurred (ParameterNotFound)"), awsResult{})
		term, out := contactTerminal("nope\n", contactHidden(contactValues()...))
		err := putSecurityContact(abOptions(abFiles()), testClient(f, putContactParam), term)
		require.ErrorIs(t, err, errNotConfirmed)
		assert.Empty(t, f.writes())
		assertNoContactValues(t, f, out.String(), err)
	})

	t.Run("入力が validation に通らなければ errContactInput で書かず、値を出さない", func(t *testing.T) {
		t.Parallel()

		f := contactWorld(t, fail(t, "An error occurred (ParameterNotFound)"), awsResult{})
		term, out := contactTerminal("tabp\n", contactHidden(scName, scTitle, "zelda-at-example", scPhone))
		err := putSecurityContact(abOptions(abFiles()), testClient(f, putContactParam), term)
		require.ErrorIs(t, err, errContactInput)
		assert.Empty(t, f.writes())
		assert.NotContains(t, out.String()+err.Error(), "zelda-at-example")
		assertNoContactValues(t, f, out.String(), err)
	})

	t.Run("parameter が String でなければ、入力を読まずに errPrecondition", func(t *testing.T) {
		t.Parallel()

		f := contactWorld(t, contactParamResponse(t, "SecureString", "x"), awsResult{})
		term, _ := contactTerminal("tabp\n", func() ([]byte, error) {
			t.Fatal("入力を読みました")

			return nil, nil
		})
		require.ErrorIs(t, putSecurityContact(abOptions(abFiles()), testClient(f, putContactParam), term), errPrecondition)
		assert.Empty(t, f.writes())
	})

	t.Run("端末でなければ errNotTerminal で書かない", func(t *testing.T) {
		t.Parallel()

		f := contactWorld(t, fail(t, "An error occurred (ParameterNotFound)"), awsResult{})
		term := newTerminal(strings.NewReader("tabp\n"), &bytes.Buffer{}, false)
		term.hidden = contactHidden(contactValues()...)
		require.ErrorIs(t, putSecurityContact(abOptions(abFiles()), testClient(f, putContactParam), term), errNotTerminal)
		assert.Empty(t, f.writes())
	})

	t.Run("読み直した値が違えば errVerify で、どちらの値も載せない", func(t *testing.T) {
		t.Parallel()

		other := desiredContact()
		other["title"] = "Court Jester"
		f := contactWorld(t, fail(t, "An error occurred (ParameterNotFound)"), contactParamResponse(t, "String", securityContactJSON(t, other)))
		term, out := contactTerminal("tabp\n", contactHidden(contactValues()...))
		err := putSecurityContact(abOptions(abFiles()), testClient(f, putContactParam), term)
		require.ErrorIs(t, err, errVerify)
		assert.NotContains(t, out.String()+err.Error(), "Court Jester")
		assertNoContactValues(t, f, out.String(), err)
	})

	t.Run("書いた後に parameter が見えなければ errVerify", func(t *testing.T) {
		t.Parallel()

		missing := fail(t, "An error occurred (ParameterNotFound)")
		f := contactWorld(t, missing, missing)
		term, _ := contactTerminal("tabp\n", contactHidden(contactValues()...))
		require.ErrorIs(t, putSecurityContact(abOptions(abFiles()), testClient(f, putContactParam), term), errVerify)
	})

	t.Run("put-parameter の失敗のメッセージが値を含めば伏せる", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{
			getSecurityContact: fail(t, "An error occurred (ParameterNotFound)"),
			putContactParam:    fail(t, "An error occurred (ValidationException): value "+scEmail+" is invalid"),
		})
		term, out := contactTerminal("tabp\n", contactHidden(contactValues()...))
		err := putSecurityContact(abOptions(abFiles()), testClient(f, putContactParam), term)
		require.ErrorIs(t, err, errAWSFailed)
		require.ErrorIs(t, err, errContactRedacted)
		assertNoContactValues(t, f, out.String(), err)
	})

	t.Run("put-parameter の失敗のメッセージが値を含まなければ、そのまま返す", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{
			getSecurityContact: fail(t, "An error occurred (ParameterNotFound)"),
			putContactParam:    fail(t, "An error occurred (AccessDeniedException)"),
		})
		term, _ := contactTerminal("tabp\n", contactHidden(contactValues()...))
		err := putSecurityContact(abOptions(abFiles()), testClient(f, putContactParam), term)
		require.ErrorIs(t, err, errAWSFailed)
		assert.Contains(t, err.Error(), "AccessDeniedException")
	})

	t.Run("置いた後の読み直しが失敗すれば errAWSFailed で、値を出さない", func(t *testing.T) {
		t.Parallel()

		f := contactWorld(t, fail(t, "An error occurred (ParameterNotFound)"), fail(t, "An error occurred (AccessDeniedException)"))
		term, out := contactTerminal("tabp\n", contactHidden(contactValues()...))
		err := putSecurityContact(abOptions(abFiles()), testClient(f, putContactParam), term)
		require.ErrorIs(t, err, errAWSFailed)
		require.NotErrorIs(t, err, errVerify)
		assert.Equal(t, []string{putContactParam}, f.writes())
		assertNoContactValues(t, f, out.String(), err)
	})

	t.Run("置いた後に読み直した値が JSON でなければ errParameterUnreadable で、値を出さない", func(t *testing.T) {
		t.Parallel()

		f := contactWorld(t, fail(t, "An error occurred (ParameterNotFound)"), contactParamResponse(t, "String", scName))
		term, out := contactTerminal("tabp\n", contactHidden(contactValues()...))
		err := putSecurityContact(abOptions(abFiles()), testClient(f, putContactParam), term)
		require.ErrorIs(t, err, errParameterUnreadable)
		assertNoContactValues(t, f, out.String(), err)
	})

	t.Run("最初の get-parameter が AccessDenied なら、入力を読まず書かずに errAWSFailed", func(t *testing.T) {
		t.Parallel()

		f := contactWorld(t, fail(t, "An error occurred (AccessDeniedException)"), awsResult{})
		term, _ := contactTerminal("tabp\n", func() ([]byte, error) {
			t.Fatal("入力を読みました")

			return nil, nil
		})
		require.ErrorIs(t, putSecurityContact(abOptions(abFiles()), testClient(f, putContactParam), term), errAWSFailed)
		assert.Empty(t, f.writes())
	})

	t.Run("宣言を読めなければ aws を起動しない", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, nil)
		files := abFiles()
		delete(files, path.Join(testUsecase, abVariablesFile))
		term, _ := contactTerminal("tabp\n", contactHidden(contactValues()...))
		require.ErrorIs(t, putSecurityContact(abOptions(files), testClient(f, putContactParam), term), errHCL)
		assert.Empty(t, f.calls)
	})

	t.Run("入力の順は宣言の key の順", func(t *testing.T) {
		t.Parallel()

		f := contactWorld(t, fail(t, "An error occurred (ParameterNotFound)"), written(t))
		term, out := contactTerminal("tabp\n", contactHidden(contactValues()...))
		require.NoError(t, putSecurityContact(abOptions(abFiles()), testClient(f, putContactParam), term))

		var idx []int
		for _, k := range []string{"name", "title", "email_address", "phone_number"} {
			idx = append(idx, strings.Index(out.String(), "security_contact."+k+"（表示しません）"))
		}

		assert.True(t, slices.IsSorted(idx) && idx[0] >= 0, idx)
	})
}

func Test_isPartitionRef(t *testing.T) {
	t.Parallel()

	cases := map[string]bool{
		"data.aws_partition.current.partition": true,
		"data.aws_partition.other.partition":   true,
		`"aws"`:                                false,
		"data.aws_region.current.region":       false,
		"data.aws_partition.current.id":        false,
		"local.partition":                      false,
	}

	for src, want := range cases {
		t.Run(src+" の判定", func(t *testing.T) {
			t.Parallel()

			expr, diags := hclsyntax.ParseExpression([]byte(src), "x.tf", hcl.InitialPos)
			require.False(t, diags.HasErrors())
			assert.Equal(t, want, isPartitionRef(expr))
		})
	}
}

func Test_containsValue(t *testing.T) {
	t.Parallel()

	t.Run("そのまま含めば true", func(t *testing.T) {
		t.Parallel()
		assert.True(t, containsValue("bad a@example.com", "a@example.com"))
	})

	t.Run("JSON で逃がした形で含めば true", func(t *testing.T) {
		t.Parallel()
		assert.True(t, containsValue(`{"v":"A \"B\""}`, `A "B"`))
	})

	t.Run("含まなければ false", func(t *testing.T) {
		t.Parallel()
		assert.False(t, containsValue("bad", "a@example.com"))
	})
}

func Test_usedOutputShape(t *testing.T) {
	t.Parallel()

	output := func(value string) string {
		return "output \"used_by_partition\" {\n\tvalue = " + value + "\n}\n"
	}

	t.Run("{ aws = toset([var.home_region, \"us-east-1\"]) } を受ける", func(t *testing.T) {
		t.Parallel()

		assert.True(t, usedOutputShape(parseBody(t, abRegionsTF)))
	})

	t.Run("output が無いか2つ在るか value が無ければ受けない", func(t *testing.T) {
		t.Parallel()

		ok := output(`{ aws = toset([var.home_region, "us-east-1"]) }`)

		for name, src := range map[string]string{
			"無い":        "output \"by_partition\" {\n\tvalue = {}\n}\n",
			"2つ":        ok + ok,
			"value が無い": "output \"used_by_partition\" {\n\tdescription = \"x\"\n}\n",
		} {
			assert.False(t, usedOutputShape(parseBody(t, src)), name)
		}
	})

	t.Run("値の形が違えば受けない", func(t *testing.T) {
		t.Parallel()

		for _, value := range []string{
			`{ aws = toset(["ap-northeast-1", "us-east-1"]) }`,
			`{ aws = toset([var.home_region]) }`,
			`{ aws = toset([var.home_region, "us-east-1", "us-west-2"]) }`,
			`{ aws = toset([var.other, "us-east-1"]) }`,
			`{ aws = toset([var.home_region, "us-west-2"]) }`,
			`{ aws = toset([var.home_region, "${var.x}"]) }`,
			`{ aws = tolist([var.home_region, "us-east-1"]) }`,
			`{ aws = [var.home_region, "us-east-1"] }`,
			`{ aws-us-gov = toset([var.home_region, "us-east-1"]) }`,
			`{ aws = toset([var.home_region, "us-east-1"]), aws-cn = toset([var.home_region, "us-east-1"]) }`,
			`{ aws = toset([var.home_region, "us-east-1"]...) }`,
			`var.used`,
		} {
			assert.False(t, usedOutputShape(parseBody(t, output(value))), value)
		}
	})
}

func Test_readConfigPlacement(t *testing.T) {
	t.Parallel()

	t.Run("sandbox では置かず、ほかの env では置き、リージョンを読まない", func(t *testing.T) {
		t.Parallel()

		files := abFiles()
		// リージョンの読み取りに届けば落ちる形にして、置くかの判定がリージョンに依らないことを確かめる。
		delete(files, abRegionsPath)

		for env, want := range map[string]bool{"sandbox": false, "dev": true, "admin": true} {
			o := abOptions(files)
			o.env = env

			placed, body, recorder, err := readConfigPlacement(o)
			require.NoError(t, err, env)
			assert.Equal(t, want, placed, env)
			require.NotNil(t, body, env)
			require.NotNil(t, recorder, env)
			assert.Equal(t, "config_recorder", recorder.Labels[0], env)
		}
	})

	t.Run("宣言に無い env は errEnvName", func(t *testing.T) {
		t.Parallel()

		o := abOptions(abFiles())
		o.env = "qa"

		_, _, _, err := readConfigPlacement(o)
		require.ErrorIs(t, err, errEnvName)
	})

	t.Run("config_recorder の module が無ければ errDeclShape", func(t *testing.T) {
		t.Parallel()

		files := abFiles()
		files[path.Join(testUsecase, abMainFile)] = "module \"default_regions\" {\n\tsource = \"../../modules/default-regions\"\n}\n"

		_, _, _, err := readConfigPlacement(abOptions(files))
		require.ErrorIs(t, err, errDeclShape)
	})
}
