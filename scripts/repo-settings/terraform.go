package main

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/cientry"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

const (
	envDir             = "env"
	identityUseCaseDir = "usecases/deployment-identity"
)

// identitySuffixes は、deployment-identity の role の信頼条件が名指す environment 名の接尾辞 `-<role>`。
// role は CI の入口の種別の登録簿（lib/cientry）から導く。`<env>` に続く形は deployment-identity の公開契約で、
// tests/contract.tftest.hcl が固定する。
var identitySuffixes = func() []string {
	roles := cientry.Roles()
	out := make([]string, len(roles))
	for i, r := range roles {
		out[i] = "-" + r
	}
	return out
}()

var (
	errTerraform           = xerrors.New("Terraform のソースから deployment-identity の env を読めません")
	errNoIdentityRoot      = xerrors.New("deployment-identity を呼ぶ root が1件もありません")
	errValidationRoot      = xerrors.New("検証の器の env の root が在るのに、その env の deployment-identity を呼ぶ module がありません")
	errEnvironmentMismatch = xerrors.New("environment の宣言が deployment-identity の信頼条件と一致しません")
	errDeployMismatch      = xerrors.New("branches.json のデプロイブランチが deployment-identity の env と一致しません")
)

// identityEnvs は env/ の下の .tf を読み、source が deployment-identity を指す module の env の値を返します。
// source と env はリテラルの文字列に限る。それ以外は読めないものとしてエラーにする（ADR-0702 決定14）。
// .tf.json と symlink は読めない形式としてエラーにする。
// 見分けた module の件数は、ソースの字面に現れる deployment-identity の件数と突き合わせる（ADR-0702 決定15）。
func identityEnvs(root string) ([]string, error) {
	target := filepath.Join(root, identityUseCaseDir)
	seen := map[string]bool{}
	var envs []string
	modules, mentions := 0, 0
	err := filepath.WalkDir(filepath.Join(root, envDir), func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		switch {
		case d.IsDir() && d.Name() == ".terraform":
			return filepath.SkipDir
		case d.IsDir():
			return nil
		case d.Type()&fs.ModeSymlink != 0:
			return xerrors.Wrapf(errTerraform, "%s: symlink は読みません", path)
		case strings.HasSuffix(path, ".tf.json"):
			return xerrors.Wrapf(errTerraform, "%s: JSON の構成は読みません", path)
		case !strings.HasSuffix(path, ".tf"):
			return nil
		}
		found, mentioned, err := moduleEnvs(path, target)
		if err != nil {
			return err
		}
		modules += len(found)
		mentions += mentioned
		for _, e := range found {
			if !seen[e] {
				seen[e] = true
				envs = append(envs, e)
			}
		}
		return nil
	})
	if err != nil {
		return nil, xerrors.Wrapf(err, "%s の走査", envDir)
	}
	if modules != mentions {
		return nil, xerrors.Wrapf(errTerraform, "%s の字面に %s が %d 回現れますが、見分けた module は %d 件です", envDir, identityUseCaseDir, mentions, modules)
	}
	if len(envs) == 0 {
		return nil, xerrors.Wrapf(errNoIdentityRoot, "%s", envDir)
	}
	sort.Strings(envs)
	return envs, nil
}

// moduleEnvs は、見分けた module の env の値と、ソースの字面に identityUseCaseDir が現れた回数を返します。
func moduleEnvs(path, target string) ([]string, int, error) {
	src, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, 0, xerrors.Wrapf(err, "%s の読み取り", path)
	}
	mentioned := bytes.Count(src, []byte(identityUseCaseDir))
	file, diags := hclsyntax.ParseConfig(src, path, hcl.InitialPos)
	if diags.HasErrors() {
		return nil, 0, xerrors.Wrapf(errTerraform, "%s: %s", path, diags.Error())
	}
	body, ok := file.Body.(*hclsyntax.Body)
	if !ok {
		return nil, 0, xerrors.Wrapf(errTerraform, "%s: 本体を読めません", path)
	}
	var envs []string
	for _, block := range body.Blocks {
		if block.Type != "module" {
			continue
		}
		source, err := literalString(block.Body, "source")
		if err != nil {
			return nil, 0, xerrors.Wrapf(err, "%s の module %q", path, strings.Join(block.Labels, "."))
		}
		if filepath.Join(filepath.Dir(path), source) != target {
			continue
		}
		env, err := literalString(block.Body, "env")
		if err != nil {
			return nil, 0, xerrors.Wrapf(err, "%s の module %q", path, strings.Join(block.Labels, "."))
		}
		envs = append(envs, env)
	}
	return envs, mentioned, nil
}

// literalString は body の属性 name を、変数も関数も使わないリテラルの文字列として読みます。
func literalString(body *hclsyntax.Body, name string) (string, error) {
	attr, ok := body.Attributes[name]
	if !ok {
		return "", xerrors.Wrapf(errTerraform, "%s がありません", name)
	}
	value, diags := attr.Expr.Value(nil)
	if diags.HasErrors() || value.Type() != cty.String || !value.IsKnown() || value.IsNull() {
		return "", xerrors.Wrapf(errTerraform, "%s がリテラルの文字列ではありません", name)
	}
	if value.AsString() == "" {
		return "", xerrors.Wrapf(errTerraform, "%s が空です", name)
	}
	return value.AsString(), nil
}

// hasIdentityRoot は、env の identity root（env/<env>/identity/）に .tf が在るかを返します。env が空なら偽です。
// 検証の器の env は、その root が在るときにだけ environment と sandbox への apply の context を求める
// （.github/settings/README.md の branches.json の節）。管理アカウントの root がその env の deployment-identity を
// 呼んでいても、root はまだ無い（立ち上げの間）。
func hasIdentityRoot(root, env string) (bool, error) {
	if env == "" {
		return false, nil
	}
	dir := filepath.Join(root, envDir, env, "identity")
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, xerrors.Wrapf(err, "%s の読み取り", dir)
	}
	found := false
	for _, e := range entries {
		switch name := e.Name(); {
		case strings.HasSuffix(name, ".tf.json"):
			return false, xerrors.Wrapf(errTerraform, "%s: JSON の構成は読みません", filepath.Join(dir, name))
		case !strings.HasSuffix(name, ".tf"):
		case e.Type()&fs.ModeSymlink != 0:
			return false, xerrors.Wrapf(errTerraform, "%s: symlink は読みません", filepath.Join(dir, name))
		case e.Type().IsRegular():
			found = true
		}
	}
	return found, nil
}

// environmentEnvs は、environment の宣言を求める env を返します。検証の器の env は、root が無い間は外す。
// root が在るのに、その env の deployment-identity をどの root も呼ばなければ失敗する —— sandbox への apply の
// context だけを求め、その environment を1つも求めない形になる。
func environmentEnvs(identity []string, validation string, hasRoot bool) ([]string, error) {
	if hasRoot {
		if !slices.Contains(identity, validation) {
			return nil, xerrors.Wrapf(errValidationRoot, "env/%s/identity", validation)
		}
		return identity, nil
	}
	return slices.DeleteFunc(slices.Clone(identity), func(e string) bool { return e == validation }), nil
}

// checkIdentityEnvironments は、各 env について、その env を対象とする種別の role（cientry.RolesFor）の信頼条件が
// 名指す environment がすべて宣言に在り、宣言の identitySuffixes の environment がどれも、その role を作る env に
// 当たることを見ます（deployment-identity/ADR-0001 決定1）。
func checkIdentityEnvironments(envs []string, declared []environment) error {
	names := map[string]bool{}
	for _, e := range declared {
		names[e.Name] = true
	}
	known := map[string]bool{}
	var problems []string
	for _, env := range envs {
		known[env] = true
		for _, role := range cientry.RolesFor(env) {
			if !names[env+"-"+role] {
				problems = append(problems, "environment "+env+"-"+role+" が宣言にありません")
			}
		}
	}
	for _, e := range declared {
		base, suffix, ok := splitIdentity(e.Name)
		switch {
		case !ok:
		case !known[base]:
			problems = append(problems, "environment "+e.Name+" に当たる deployment-identity の env がありません")
		case !slices.Contains(cientry.RolesFor(base), strings.TrimPrefix(suffix, "-")):
			problems = append(problems, "environment "+e.Name+" の role を env "+base+" には作りません")
		}
	}
	if len(problems) > 0 {
		return xerrors.Wrapf(errEnvironmentMismatch, "%s", strings.Join(problems, "; "))
	}
	return nil
}

// checkDeployEnvs は、deployment-identity の各 env にデプロイブランチが1つ在り、env を持つデプロイブランチが
// どれも deployment-identity の env を指すことを見ます。apply の environment は env のデプロイブランチだけを許す
// （ADR-0602 決定14）ので、それが無い env の apply はどこからも起動できない。例外は branches.json の validation が
// 名指す検証の器の env だけで、その apply は Pull Request から起動する（ADR-0601 決定4）。
func checkDeployEnvs(envs []string, b branches) error {
	known := map[string]bool{}
	var problems []string
	for _, env := range envs {
		known[env] = true
		if env == b.ValidationEnv() {
			continue
		}
		if _, ok := b.DeployForEnv(env); !ok {
			problems = append(problems, "env "+env+" のデプロイブランチがありません")
		}
	}
	for _, d := range b.Deploy {
		if d.Env != "" && !known[d.Env] {
			problems = append(problems, "デプロイブランチ "+d.Branch+" の env "+d.Env+" を deployment-identity が持ちません")
		}
	}
	if len(problems) > 0 {
		return xerrors.Wrapf(errDeployMismatch, "%s", strings.Join(problems, "; "))
	}
	return nil
}

func identityBase(name string) (string, bool) {
	base, _, ok := splitIdentity(name)
	return base, ok
}

// splitIdentity は、environment 名を env と identitySuffixes の接尾辞に分けます。
func splitIdentity(name string) (string, string, bool) {
	for _, suffix := range identitySuffixes {
		if base, ok := strings.CutSuffix(name, suffix); ok && base != "" {
			return base, suffix, true
		}
	}
	return "", "", false
}
