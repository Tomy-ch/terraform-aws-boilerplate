package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/cientry"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
)

const (
	configFixtureTF = `locals {
	region  = data.aws_region.current.region
	regions = toset([local.region, "us-east-1"])
}

module "config_recorder" {
	source  = "../../../internal/config-recorder"
	regions = local.regions
}
`
	configRootTF = `module "default_regions" {
	source      = "../../modules/default-regions"
	home_region = data.aws_region.current.region
}

module "config_recorder" {
	source  = "./internal/config-recorder"
	regions = module.default_regions.used_by_partition[data.aws_partition.current.partition]
}
`
	defaultRegionsTF = `output "used_by_partition" {
	value = {
		aws = toset([var.home_region, "us-east-1"])
	}
}
`
)

var (
	configFixtureMain = filepath.Join(repo, "usecases", configUsecase, "tests", "integration", "replica", "main.tf")
	configRootMain    = filepath.Join(repo, "usecases", configUsecase, "main.tf")
	defaultRegionsOut = filepath.Join(repo, "modules", "default-regions", "outputs.tf")
)

// configRepo は、Config の region の集合の3つの正本が揃い、互いに合うリポジトリ。
func configRepo(t *testing.T) *harness {
	t.Helper()

	h := newHarness(t, nil)
	h.fs.Files[configFixtureMain] = []byte(configFixtureTF)
	h.fs.Files[configRootMain] = []byte(configRootTF)
	h.fs.Files[defaultRegionsOut] = []byte(defaultRegionsTF)

	return h
}

func checkRegions(h *harness, d declaration) string {
	var out bytes.Buffer

	(&job{o: options{repo: repo}, d: h.d, r: replica.NewReport(&out)}).checkConfigRegions(d)

	return out.String()
}

const (
	unreadableFixture = "❌ 検証の fixture が internal/config-recorder に渡す region の集合を読めない（toset([local.region, \"<region>\", ...]) の形でない）\n"
	unreadableRoot    = "❌ usecase の root が internal/config-recorder に渡す region の集合を読めない（modules/default-regions の used_by_partition の aws でない）\n"
	mismatch          = "❌ 検証の fixture が internal/config-recorder に渡す region の集合が、usecase の root が渡す集合と違う\n"
)

func Test_job_checkConfigRegions(t *testing.T) {
	t.Parallel()

	t.Run("fixture と root と宣言の置き場が同じなら何も出さない", func(t *testing.T) {
		t.Parallel()

		assert.Empty(t, checkRegions(configRepo(t), configDecl(t)))
	})

	t.Run("Config の種類を宣言しないほかの usecase は、何も読まない", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)

		assert.Empty(t, checkRegions(h, testDecl(t)))
	})

	t.Run("ほかの usecase が Config の種類を宣言すれば NG", func(t *testing.T) {
		t.Parallel()

		d := configDecl(t)
		d.Usecase = "other"

		assert.Equal(t, "❌ Config の recorder と delivery channel を宣言できるのは account-baseline だけ（region の集合の正本を持つ）: other\n", checkRegions(configRepo(t), d))
	})

	for _, kind := range configKinds {
		t.Run(configUsecase+" の宣言が "+kind+" を持たなければ NG", func(t *testing.T) {
			t.Parallel()

			d := configDecl(t)
			delete(d.Kinds, kind)

			assert.Equal(t, "❌ account-baseline の宣言が、Config の種類を持たない\n診断: resource="+kind+"\n", checkRegions(configRepo(t), d))
		})
	}

	t.Run("宣言の delivery channel が us-east-1 の要素を持たなければ、その種類を NG", func(t *testing.T) {
		t.Parallel()

		d := configDecl(t)
		kd := d.Kinds["config-delivery-channel"]
		kd.Names = kd.Names[:1]
		d.Kinds["config-delivery-channel"] = kd

		assert.Equal(t, "❌ 期待残存の宣言の置き場が、検証の fixture が recorder を置く region の集合と違う\n診断: resource=config-delivery-channel\n", checkRegions(configRepo(t), d))
	})

	t.Run("fixture と root が同じく us-west-2 を足しても、宣言の置き場と違えば NG", func(t *testing.T) {
		t.Parallel()

		h := configRepo(t)
		h.fs.Files[configFixtureMain] = []byte(strings.Replace(configFixtureTF, `"us-east-1"]`, `"us-east-1", "us-west-2"]`, 1))
		h.fs.Files[defaultRegionsOut] = []byte(strings.Replace(defaultRegionsTF, `"us-east-1"]`, `"us-east-1", "us-west-2"]`, 1))

		out := checkRegions(h, configDecl(t))
		assert.Equal(t, 2, strings.Count(out, "❌ 期待残存の宣言の置き場が"))
	})

	for name, c := range map[string]struct{ path, old, new, want string }{
		"fixture がリテラルの region を足す":              {configFixtureMain, `"us-east-1"]`, `"us-east-1", "us-west-2"]`, mismatch},
		"fixture がリテラルの region を欠く":              {configFixtureMain, `[local.region, "us-east-1"]`, `[local.region]`, mismatch},
		"root の集合がリテラルの region を足す":              {defaultRegionsOut, `"us-east-1"]`, `"us-east-1", "us-west-2"]`, mismatch},
		"fixture の module が local.regions を渡さない": {configFixtureMain, "regions = local.regions", `regions = toset(["us-east-1"])`, unreadableFixture},
		"fixture の local の region が provider の region でない": {
			configFixtureMain, "region  = data.aws_region.current.region", `region  = "ap-northeast-1"`, unreadableFixture,
		},
		"fixture の集合が provider の region を持たない": {configFixtureMain, `[local.region, "us-east-1"]`, `["ap-northeast-1", "us-east-1"]`, unreadableFixture},
		"fixture の集合が provider の region を2つ持つ": {configFixtureMain, `[local.region, "us-east-1"]`, `[local.region, local.region, "us-east-1"]`, unreadableFixture},
		"fixture の集合のリテラルが重なる":                 {configFixtureMain, `"us-east-1"]`, `"us-east-1", "us-east-1"]`, unreadableFixture},
		"fixture の集合のリテラルが region の形でない":       {configFixtureMain, `"us-east-1"]`, `"nowhere"]`, unreadableFixture},
		"fixture の集合の要素が補間を持つ":                 {configFixtureMain, `"us-east-1"]`, `"us-${local.region}"]`, unreadableFixture},
		"fixture の集合が toset でない":               {configFixtureMain, "toset(", "tolist(", unreadableFixture},
		"fixture の集合が展開の引数を持つ":                 {configFixtureMain, `toset([local.region, "us-east-1"])`, `toset([local.region, "us-east-1"]...)`, unreadableFixture},
		"fixture の .tf を解釈できない":                {configFixtureMain, "locals {", "locals {{", unreadableFixture},
		"root の module が used_by_partition を渡さない": {
			configRootMain, "regions = module.default_regions.used_by_partition[data.aws_partition.current.partition]", `regions = toset(["us-east-1"])`, unreadableRoot,
		},
		"root の default_regions の home_region が provider の region でない": {
			configRootMain, "home_region = data.aws_region.current.region", `home_region = "ap-northeast-1"`, unreadableRoot,
		},
		"fixture の module の source がほかの module":       {configFixtureMain, `"../../../internal/config-recorder"`, `"../../../internal/other"`, unreadableFixture},
		"root の config_recorder の source がほかの module": {configRootMain, `"./internal/config-recorder"`, `"./internal/other"`, unreadableRoot},
		"root の default_regions の source がほかの module": {configRootMain, `"../../modules/default-regions"`, `"../../modules/other"`, unreadableRoot},
		"used_by_partition が aws を2つ持つ": {
			defaultRegionsOut, "aws = toset([var.home_region, \"us-east-1\"])", "aws = toset([var.home_region, \"us-east-1\"])\n\t\taws = toset([var.home_region])", unreadableRoot,
		},
		"used_by_partition が aws を持たない":        {defaultRegionsOut, "aws = ", "aws-cn = ", unreadableRoot},
		"used_by_partition が object でない":       {defaultRegionsOut, "value = {\n\t\taws = toset([var.home_region, \"us-east-1\"])\n\t}", "value = var.x", unreadableRoot},
		"used_by_partition の aws が home を持たない": {defaultRegionsOut, "[var.home_region, ", "[", unreadableRoot},
	} {
		t.Run(name+"なら NG", func(t *testing.T) {
			t.Parallel()

			h := configRepo(t)
			src := string(h.fs.Files[c.path])
			require.Contains(t, src, c.old)

			h.fs.Files[c.path] = []byte(strings.Replace(src, c.old, c.new, 1))

			assert.Equal(t, c.want, checkRegions(h, configDecl(t)))
		})
	}

	for name, path := range map[string]string{
		"fixture の directory が無い":         configFixtureMain,
		"usecase の root の directory が無い":  configRootMain,
		"default-regions の directory が無い": defaultRegionsOut,
	} {
		t.Run(name+"なら NG", func(t *testing.T) {
			t.Parallel()

			h := configRepo(t)
			delete(h.fs.Files, path)

			want := unreadableRoot
			if path == configFixtureMain {
				want = unreadableFixture
			}

			assert.Equal(t, want, checkRegions(h, configDecl(t)))
		})
	}

	for name, path := range map[string]string{
		"fixture":         filepath.Join(filepath.Dir(configFixtureMain), "extra.tf.json"),
		"default-regions": filepath.Join(filepath.Dir(defaultRegionsOut), "override.tf.json"),
	} {
		t.Run(name+" の directory が .tf.json を持てば NG", func(t *testing.T) {
			t.Parallel()

			h := configRepo(t)
			h.fs.Files[path] = []byte("{}")

			want := unreadableRoot
			if name == "fixture" {
				want = unreadableFixture
			}

			assert.Equal(t, want, checkRegions(h, configDecl(t)))
		})
	}

	t.Run("fixture の .tf を読めなければ NG", func(t *testing.T) {
		t.Parallel()

		h := configRepo(t)
		h.fs.FailRead = map[string]bool{configFixtureMain: true}

		assert.Equal(t, unreadableFixture, checkRegions(h, configDecl(t)))
	})

	// 読めない file を読み飛ばすと、同居する正しい file だけで一致と数える。
	t.Run("正しい main.tf と構文の誤った extra.tf が同居すれば NG", func(t *testing.T) {
		t.Parallel()

		h := configRepo(t)
		h.fs.Files[filepath.Join(filepath.Dir(configFixtureMain), "extra.tf")] = []byte("locals {{")

		assert.Equal(t, unreadableFixture, checkRegions(h, configDecl(t)))
	})

	t.Run("正しい main.tf と読めない extra.tf が同居すれば NG", func(t *testing.T) {
		t.Parallel()

		h := configRepo(t)
		extra := filepath.Join(filepath.Dir(configRootMain), "extra.tf")
		h.fs.Files[extra] = []byte("locals {}\n")
		h.fs.FailRead = map[string]bool{extra: true}

		assert.Equal(t, unreadableRoot, checkRegions(h, configDecl(t)))
	})

	t.Run("module が local.regions を渡しても、local の regions が無ければ NG", func(t *testing.T) {
		t.Parallel()

		h := configRepo(t)
		h.fs.Files[configFixtureMain] = []byte(strings.Replace(configFixtureTF, "\tregions = toset([local.region, \"us-east-1\"])\n", "", 1))
		require.NotContains(t, string(h.fs.Files[configFixtureMain]), "toset(")

		assert.Equal(t, unreadableFixture, checkRegions(h, configDecl(t)))
	})

	t.Run("同じ属性を持つ block が2つ在れば、読めない集合にする", func(t *testing.T) {
		t.Parallel()

		h := configRepo(t)
		h.fs.Files[filepath.Join(filepath.Dir(configFixtureMain), "more.tf")] = []byte("locals {\n  regions = toset([local.region, \"us-east-1\"])\n}\n")

		assert.Equal(t, unreadableFixture, checkRegions(h, configDecl(t)))
	})

	t.Run("Terraform が読まない file は数えない", func(t *testing.T) {
		t.Parallel()

		h := configRepo(t)
		h.fs.Files[filepath.Join(filepath.Dir(configFixtureMain), ".hidden.tf")] = []byte("locals {{")

		assert.Empty(t, checkRegions(h, configDecl(t)))
	})
}

func regionsJob(h *harness) *job {
	return &job{o: options{repo: repo}, d: h.d, r: replica.NewReport(&bytes.Buffer{})}
}

func Test_job_fixtureConfigRegions(t *testing.T) {
	t.Parallel()

	t.Run("provider の region のほかのリテラルを返す", func(t *testing.T) {
		t.Parallel()

		got, ok := regionsJob(configRepo(t)).fixtureConfigRegions()
		require.True(t, ok)
		assert.Equal(t, []string{"us-east-1"}, got)
	})

	t.Run("module が config_recorder を呼ばなければ false", func(t *testing.T) {
		t.Parallel()

		h := configRepo(t)
		h.fs.Files[configFixtureMain] = []byte(strings.Replace(configFixtureTF, `module "config_recorder"`, `module "other"`, 1))

		_, ok := regionsJob(h).fixtureConfigRegions()
		assert.False(t, ok)
	})
}

func Test_job_rootConfigRegions(t *testing.T) {
	t.Parallel()

	t.Run("used_by_partition の aws の、home のほかのリテラルを返す", func(t *testing.T) {
		t.Parallel()

		got, ok := regionsJob(configRepo(t)).rootConfigRegions()
		require.True(t, ok)
		assert.Equal(t, []string{"us-east-1"}, got)
	})

	t.Run("used_by_partition の output が無ければ false", func(t *testing.T) {
		t.Parallel()

		h := configRepo(t)
		h.fs.Files[defaultRegionsOut] = []byte(strings.Replace(defaultRegionsTF, `"used_by_partition"`, `"other"`, 1))

		_, ok := regionsJob(h).rootConfigRegions()
		assert.False(t, ok)
	})
}

func Test_job_tfFiles(t *testing.T) {
	t.Parallel()

	dir := filepath.Join("usecases", configUsecase)

	t.Run("Terraform が読む .tf だけを解釈して返す", func(t *testing.T) {
		t.Parallel()

		h := configRepo(t)
		h.fs.Files[filepath.Join(repo, dir, "notes.txt")] = []byte("{{")
		h.fs.Files[filepath.Join(repo, dir, "main.tf~")] = []byte("{{")

		files, ok := regionsJob(h).tfFiles(dir)
		require.True(t, ok)
		assert.Len(t, files, 1)
	})

	t.Run(".tf が1つも無ければ false", func(t *testing.T) {
		t.Parallel()

		h := configRepo(t)
		delete(h.fs.Files, configRootMain)
		h.fs.Files[filepath.Join(repo, dir, "README.md")] = []byte("x")

		_, ok := regionsJob(h).tfFiles(dir)
		assert.False(t, ok)
	})
}

func parsedTF(t *testing.T, src string) []tfFile {
	t.Helper()

	f, diags := hclsyntax.ParseConfig([]byte(src), "main.tf", hcl.InitialPos)
	require.False(t, diags.HasErrors())

	return []tfFile{{src: []byte(src), body: f.Body.(*hclsyntax.Body)}}
}

func Test_attribute(t *testing.T) {
	t.Parallel()

	files := parsedTF(t, configFixtureTF)

	t.Run("label の合う block の属性を返す。locals は label を見ない", func(t *testing.T) {
		t.Parallel()

		f, a := attribute(files, "module", "config_recorder", "regions")
		require.NotNil(t, a)
		assert.Equal(t, "local.regions", exprText(f, a.Expr))

		_, a = attribute(files, "locals", "", "region")
		assert.NotNil(t, a)
	})

	t.Run("当たる block か属性が無ければ nil", func(t *testing.T) {
		t.Parallel()

		_, a := attribute(files, "module", "default_regions", "regions")
		assert.Nil(t, a)

		_, a = attribute(files, "module", "config_recorder", "name_prefix")
		assert.Nil(t, a)
	})
}

func Test_regionLiterals(t *testing.T) {
	t.Parallel()

	read := func(t *testing.T, expr string) ([]string, bool) {
		t.Helper()

		files := parsedTF(t, "locals {\n  x = "+expr+"\n}\n")
		f, a := attribute(files, "locals", "", "x")
		require.NotNil(t, a)

		return regionLiterals(f, a.Expr, "local.region")
	}

	t.Run("home の参照の外のリテラルを辞書順で返す", func(t *testing.T) {
		t.Parallel()

		got, ok := read(t, `toset(["us-west-2", local.region, "us-east-1"])`)
		require.True(t, ok)
		assert.Equal(t, []string{"us-east-1", "us-west-2"}, got)
	})

	t.Run("home だけなら空を返す", func(t *testing.T) {
		t.Parallel()

		got, ok := read(t, `toset([local.region])`)
		require.True(t, ok)
		assert.Empty(t, got)
	})

	for name, expr := range map[string]string{
		"tuple を直に書く":   `[local.region, "us-east-1"]`,
		"引数が2つ":         `toset([local.region], ["us-east-1"])`,
		"tuple でない引数":   `toset(local.list)`,
		"ほかの参照":         `toset([local.region, local.other])`,
		"home が無い":      `toset(["us-east-1"])`,
		"region の形でない語": `toset([local.region, "nowhere"])`,
		"重なったリテラル":      `toset([local.region, "us-east-1", "us-east-1"])`,
		"補間を持つ文字列":      `toset([local.region, "us-${local.x}"])`,
		"展開の引数":         `toset([local.region]...)`,
	} {
		t.Run(name+"なら false", func(t *testing.T) {
			t.Parallel()

			_, ok := read(t, expr)
			assert.False(t, ok)
		})
	}
}

func Test_exprText(t *testing.T) {
	t.Parallel()

	t.Run("式の字面から空白と改行を除く", func(t *testing.T) {
		t.Parallel()

		files := parsedTF(t, "locals {\n  x = module.a.b[\n    data.c.d.e\n  ]\n}\n")
		f, a := attribute(files, "locals", "", "x")
		require.NotNil(t, a)
		assert.Equal(t, "module.a.b[data.c.d.e]", exprText(f, a.Expr))
	})
}

func Test_moduleSource(t *testing.T) {
	t.Parallel()

	files := parsedTF(t, configRootTF)

	t.Run("source が文字列のリテラルで want と同じなら true", func(t *testing.T) {
		t.Parallel()

		assert.True(t, moduleSource(files, "config_recorder", "./internal/config-recorder"))
		assert.True(t, moduleSource(files, "default_regions", "../../modules/default-regions"))
	})

	t.Run("source が違うか、module が無ければ false", func(t *testing.T) {
		t.Parallel()

		assert.False(t, moduleSource(files, "config_recorder", "../../../internal/config-recorder"))
		assert.False(t, moduleSource(files, "other", "./internal/config-recorder"))
	})

	t.Run("source が文字列のリテラルでなければ false", func(t *testing.T) {
		t.Parallel()

		f := parsedTF(t, "module \"config_recorder\" {\n\tsource = \"./internal/${local.x}\"\n}\n")
		assert.False(t, moduleSource(f, "config_recorder", "./internal/config-recorder"))
	})
}

// withConfig は、Config の種類を宣言する usecase（account-baseline）の宣言・fixture・root・Policy Test の宣言・入口を足す。
func withConfig(h *harness) {
	fixtureDir := filepath.Dir(configFixtureMain)

	h.fs.Files[filepath.Join(repo, declarationsDir, configUsecase+".json")] = []byte(configJSON)
	h.fs.Files[configFixtureMain] = []byte(configFixtureTF)
	h.fs.Files[filepath.Join(fixtureDir, "outputs.tf")] = outputsTF(
		"region", "recorder_name", "recorder_name_us_east_1", "delivery_channel_name", "delivery_channel_name_us_east_1",
	)
	h.fs.Files[filepath.Join(fixtureDir, "variables.tf")] = variablesTF("project")
	h.fs.Files[configRootMain] = []byte(configRootTF)
	h.fs.Files[defaultRegionsOut] = []byte(defaultRegionsTF)
	h.fs.Files[filepath.Join(repo, policyDeclFile)] = []byte(
		`{"policy_plan":{"deployment_identity":{"replica_usecases":{"state-backend":{"prefix":"itsb"},"account-baseline":{"prefix":"itab"}}}}}`)
	h.d.ciEntries = func(string) ([]cientry.Entry, error) {
		return append(entries("state-backend"), cientry.Entry{Kind: cientry.Kind{Name: cientry.Test}, Env: "sandbox", Usecase: configUsecase}), nil
	}
	h.fs.Files[probeMain(configUsecase)] = []byte("package main\n")
}

// 照合は宣言の検査の入口（declarations）から走る。入口から外れた照合は、単体のテストが通っても何も見ない。
func Test_job_declarations_configRegions(t *testing.T) {
	t.Parallel()

	t.Run("Config の region の集合が揃えば 0", func(t *testing.T) {
		t.Parallel()

		h := declarationsRepo(t)
		withConfig(h)

		code, out := runDeclarations(h)
		assert.Equal(t, 0, code, out)
		assert.Equal(t, "✅ 期待残存の宣言は、互いにも、IAM の接頭辞の表・ci.mk の入口・fixture とも食い違わない: account-baseline state-backend\n", out)
	})

	t.Run("root の集合にだけ region を足せば、入口が 1 にする", func(t *testing.T) {
		t.Parallel()

		h := declarationsRepo(t)
		withConfig(h)
		h.fs.Files[defaultRegionsOut] = []byte(strings.Replace(defaultRegionsTF, `"us-east-1"]`, `"us-east-1", "us-west-2"]`, 1))

		code, out := runDeclarations(h)
		assert.Equal(t, 1, code, out)
		assert.Equal(t, mismatch+replica.ErrNG.Error()+"\n", out)
	})
}
