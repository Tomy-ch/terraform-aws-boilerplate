// Package bootstrapclose は、メンバーアカウントの立ち上げを閉じる順序の判定です（repository-wide/ADR-0604 決定6）。
//
// 管理アカウントの identity root が、メンバーアカウントの bootstrap の構成物の module を `removed` block で手放すとき、
// そのメンバーの identity root の plan が変更なしで、取り込んだ構成物を持っていなければならない。管理アカウントの
// plan の job はメンバーの state を読めず、`removed` block は plan の JSON に出ないので、判定はメンバーの plan の
// 入口が、checkout した木の管理アカウントの identity root を読んで行う。管理アカウントの plan の入口は、`removed`
// block が名指す env のメンバーの plan が gate に数えられること（検証の器の env では、管理アカウントのデプロイブランチの
// sandbox への apply が判定すること）と、管理アカウントの state のメンバーの構成物がメンバーの identity root の
// `import` block に書かれていることを確かめる。メンバーの入口は、取り込みの前の plan が作成と削除を含まないことも見る。
//
// 手放す module の名前は module.<bootstrap のユースケースの _ 形>_<env の _ 形>、メンバーの identity root での名前は
// module.<bootstrap のユースケースの _ 形> とする（docs/setup/member-bootstrap.md）。
package bootstrapclose

import (
	"encoding/json"
	"errors"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/branchdecl"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/checksdecl"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/cientry"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

// DeclFile は、管理アカウントの env と bootstrap のユースケースの宣言の、リポジトリ直下からの位置。
const DeclFile = "conftest/hcl/root/decl.json"

const (
	bootstrapRole = "bootstrap"
	controlRole   = "control"
)

var (
	// ErrInput は、宣言か管理アカウントの identity root か plan を読めないか、形が誤っていること。判定には届いていない。
	ErrInput = xerrors.New("❌ 立ち上げを閉じる順序を判定する入力を読めません")
	// ErrOrder は、立ち上げを閉じる順序が守られていないこと。
	ErrOrder = xerrors.New("❌ 立ち上げを閉じる順序が守られていません")
	// ErrUncounted は、手放す env のメンバーの plan が gate に数えられないこと。メンバーの plan の判定がどこでも走らない。
	ErrUncounted = xerrors.New("❌ 手放す env のメンバーの plan が gate に数えられません")

	removedLine = regexp.MustCompile(`(?m)^removed\s*\{`)
)

// Decl は、conftest/hcl/root/decl.json の root_decl のうち、この判定が読む値。
type Decl struct {
	ManagementEnv string
	// Usecases は bootstrap のユースケースの名前（state-backend など）。
	Usecases []string
}

// ParseDecl は root_decl を読む。bootstrap のユースケースが1つも無ければ、どの removed block も判定できないので誤りとする。
func ParseDecl(raw []byte) (Decl, error) {
	var v struct {
		RootDecl struct {
			ManagementEnv string            `json:"management_env"`
			Usecases      map[string]string `json:"usecases"`
		} `json:"root_decl"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		return Decl{}, xerrors.Wrapf(ErrInput, "%s: %v", DeclFile, err)
	}
	d := Decl{ManagementEnv: v.RootDecl.ManagementEnv}
	for u, role := range v.RootDecl.Usecases {
		switch role {
		case bootstrapRole:
			d.Usecases = append(d.Usecases, u)
		case controlRole:
		default:
			// 知らない役割を bootstrap でないと読むと、そのユースケースの手放しが判定から黙って外れる。
			return Decl{}, xerrors.Wrapf(ErrInput, "%s: usecases.%s の役割 %q を知りません", DeclFile, u, role)
		}
	}
	slices.Sort(d.Usecases)
	if !cientry.ValidEnv(d.ManagementEnv) || len(d.Usecases) == 0 {
		return Decl{}, xerrors.Wrapf(ErrInput, "%s: management_env と bootstrap のユースケースがありません", DeclFile)
	}

	return d, nil
}

// Target は、管理アカウントの identity root の removed block 1つが手放すメンバーの bootstrap の構成物。
type Target struct {
	// From は removed block の from（module.state_backend_log_archive）。
	From string
	// File は removed block を持つファイルの、リポジトリ直下からの位置。
	File    string
	Env     string
	Usecase string
}

// MemberModule は、メンバーの identity root での module の address（module.state_backend）。
func (t Target) MemberModule() string { return "module." + snake(t.Usecase) }

func snake(s string) string { return strings.ReplaceAll(s, "-", "_") }

// Read は、管理アカウントの identity root（fsys の env/<管理 env>/identity）の removed block を読み、手放す構成物を返す。
// fsys はリポジトリ直下。メンバーの env は、env/<env>/identity に .tf を持つディレクトリから決める。読んだ .tf の数も返す。
//
// .tf が無い、.tf.json がある、HCL として読めない、removed block の数が行頭の `removed {` の数と違う、from が
// bootstrap の module の形でない、identity root を持たない env を名指す、destroy = false でない —— はどれも ErrInput。
// 読み飛ばすと、手放しが判定の対象から黙って外れる。
func Read(fsys fs.FS, d Decl) ([]Target, int, error) {
	envs, err := memberEnvs(fsys, d.ManagementEnv)
	if err != nil {
		return nil, 0, err
	}
	dir := cientry.RootIdentity.Dir(d.ManagementEnv)
	entries, err := fs.ReadDir(fsys, dir)
	if err != nil {
		return nil, 0, xerrors.Wrapf(ErrInput, "%s: %v", dir, err)
	}
	var targets []Target
	files := 0
	for _, e := range entries {
		name := e.Name()
		switch {
		case e.IsDir():
			continue
		case strings.HasSuffix(name, ".tf.json"):
			return nil, 0, xerrors.Wrapf(ErrInput, "%s: .tf.json の removed block は読みません", path.Join(dir, name))
		case !strings.HasSuffix(name, ".tf"):
			continue
		}
		files++
		file := path.Join(dir, name)
		found, err := readFile(fsys, file, d, envs)
		if err != nil {
			return nil, 0, err
		}
		targets = append(targets, found...)
	}
	if files == 0 {
		return nil, 0, xerrors.Wrapf(ErrInput, "%s に .tf がありません", dir)
	}

	return targets, files, nil
}

func memberEnvs(fsys fs.FS, management string) ([]string, error) {
	matches, err := fs.Glob(fsys, "env/*/identity/*.tf")
	if err != nil {
		return nil, xerrors.Wrapf(ErrInput, "env の identity root: %v", err)
	}
	var envs []string
	for _, m := range matches {
		env := strings.Split(m, "/")[1]
		if env != management && !slices.Contains(envs, env) {
			envs = append(envs, env)
		}
	}

	return envs, nil
}

func readFile(fsys fs.FS, file string, d Decl, envs []string) ([]Target, error) {
	raw, err := fs.ReadFile(fsys, file)
	if err != nil {
		return nil, xerrors.Wrapf(ErrInput, "%s: %v", file, err)
	}
	f, diags := hclsyntax.ParseConfig(raw, file, hcl.InitialPos)
	if diags.HasErrors() {
		return nil, xerrors.Wrapf(ErrInput, "%s: %s", file, diags.Error())
	}
	body, ok := f.Body.(*hclsyntax.Body)
	if !ok {
		return nil, xerrors.Wrapf(ErrInput, "%s: HCL の本体ではありません", file)
	}
	var targets []Target
	for _, b := range body.Blocks {
		if b.Type != "removed" {
			continue
		}
		t, err := target(b, file, d, envs)
		if err != nil {
			return nil, err
		}
		targets = append(targets, t)
	}
	// 独立の経路で数え、解析が removed block を取りこぼしていないことを確かめる。
	if n := len(removedLine.FindAll(raw, -1)); n != len(targets) {
		return nil, xerrors.Wrapf(ErrInput, "%s: removed block を %d 件読みましたが、行頭の removed { は %d 件です", file, len(targets), n)
	}

	return targets, nil
}

func target(b *hclsyntax.Block, file string, d Decl, envs []string) (Target, error) {
	at := func(format string, args ...any) error {
		return xerrors.Wrapf(ErrInput, "%s:%d: removed block の"+format, append([]any{file, b.TypeRange.Start.Line}, args...)...)
	}
	attr, ok := b.Body.Attributes["from"]
	if !ok {
		return Target{}, at("from がありません")
	}
	tr, diags := hcl.AbsTraversalForExpr(attr.Expr)
	if diags.HasErrors() || len(tr) != 2 || tr.RootName() != "module" {
		return Target{}, at("from が module 1つの address ではありません")
	}
	step, ok := tr[1].(hcl.TraverseAttr)
	if !ok {
		return Target{}, at("from が module 1つの address ではありません")
	}
	from := "module." + step.Name
	t, n := resolve(step.Name, d.Usecases, envs)
	if n != 1 {
		return Target{}, at("from（%s）が、bootstrap のユースケースと identity root を持つ env の module.<ユースケース>_<env> のちょうど1つに当たりません（%d 件）", from, n)
	}
	t.From, t.File = from, file
	if !destroyFalse(b) {
		return Target{}, at("lifecycle の destroy が false ではありません（%s の実体を消します）", from)
	}

	return t, nil
}

// resolve は、module の名前に当たるユースケースと env の組と、当たった組の数を返す。名前が2つ以上の組に読めるときは、
// どちらを手放すのか決められない。
func resolve(name string, usecases, envs []string) (Target, int) {
	var found Target
	n := 0
	for _, u := range usecases {
		rest, ok := strings.CutPrefix(name, snake(u)+"_")
		if !ok {
			continue
		}
		for _, e := range envs {
			if snake(e) == rest {
				found = Target{Env: e, Usecase: u}
				n++
			}
		}
	}

	return found, n
}

func destroyFalse(b *hclsyntax.Block) bool {
	for _, lc := range b.Body.Blocks {
		if lc.Type != "lifecycle" {
			continue
		}
		attr, ok := lc.Body.Attributes["destroy"]
		if !ok {
			return false
		}
		v, diags := attr.Expr.Value(nil)

		return !diags.HasErrors() && v.Type() == cty.Bool && v.IsKnown() && v.False()
	}

	return false
}

// ForEnv は、env の構成物を手放す Target。
func ForEnv(targets []Target, env string) []Target {
	return slices.DeleteFunc(slices.Clone(targets), func(t Target) bool { return t.Env != env })
}

type planJSON struct {
	ResourceChanges []struct {
		Address string `json:"address"`
		Mode    string `json:"mode"`
		Change  struct {
			Actions []string `json:"actions"`
		} `json:"change"`
	} `json:"resource_changes"`
}

// CheckMember は、メンバーの env の identity root の plan（JSON と、終了コードが変更ありを示したか）を、その env を
// 手放す Target に照らす。plan が変更を含む、または手放す module に当たるメンバーの module の下に変更の無い resource が
// 1件も無ければ ErrOrder。返す文は env・module の address・件数だけを持つ。
func CheckMember(plan []byte, changed bool, env string, targets []Target) ([]string, error) {
	mine := ForEnv(targets, env)
	if len(mine) == 0 {
		return nil, nil
	}
	var p planJSON
	if err := json.Unmarshal(plan, &p); err != nil || p.ResourceChanges == nil {
		return nil, xerrors.Wrapf(ErrInput, "plan の JSON の resource_changes を読めません")
	}
	changes := 0
	held := map[string]int{}
	for _, rc := range p.ResourceChanges {
		if rc.Mode != "managed" {
			continue
		}
		if !slices.Equal(rc.Change.Actions, []string{"no-op"}) {
			changes++

			continue
		}
		for _, t := range mine {
			if strings.HasPrefix(rc.Address, t.MemberModule()+".") {
				held[t.MemberModule()]++
			}
		}
	}
	var lines, missing []string
	for _, t := range mine {
		lines = append(lines, t.From+" → "+env+" の "+t.MemberModule()+"（変更の無い resource "+strconv.Itoa(held[t.MemberModule()])+" 件）")
		if held[t.MemberModule()] == 0 {
			missing = append(missing, t.MemberModule())
		}
	}
	switch {
	case changed || changes > 0:
		return lines, xerrors.Wrapf(ErrOrder, "管理アカウントの identity root が %s の bootstrap の構成物を手放しますが、%s の identity root の plan が変更なしではありません（変わる resource %d 件）。取り込みの apply を先に当ててください", env, env, changes)
	case len(missing) > 0:
		return lines, xerrors.Wrapf(ErrOrder, "管理アカウントの identity root が %s の bootstrap の構成物を手放しますが、%s の identity root の plan が %s の resource を持ちません。取り込みの apply を先に当ててください", env, env, strings.Join(missing, "・"))
	}

	return lines, nil
}

// CheckManagement は、Target が名指す env ごとに、その env のメンバーの plan が gate に数えられることを確かめる。
// 数えられるとは、checks.json に plan_env がその env の required の検査があり、gate が removed block を持つファイルを
// 変えたリリース線宛の Pull Request でそれを走らせ（checksdecl の Select と同じ規則）、ci.mk にその env の identity root
// の plan の入口があること。
//
// 検証の器の env（branches.json の validation）は Pull Request の plan を持たない（ADR-0604 決定8）。その env では代わりに、
// 管理アカウントのデプロイブランチの ruleset の宣言（managementContexts）が sandbox への apply（sandboxContext）を required と
// し、ci.mk にその env の identity root の apply の入口があることを求める。手放しは管理アカウントのデプロイブランチへの
// merge の後に当たり、その Pull Request の sandbox への apply が、apply の前にメンバーの plan を判定する（ADR-0604 決定6）。
func CheckManagement(targets []Target, checks checksdecl.Decl, entries []cientry.Entry, b branchdecl.Branches, managementContexts []string, sandboxContext string) ([]string, error) {
	line, ok := b.LineName(branchdecl.RoleRelease, branchdecl.Version{})
	if !ok {
		return nil, xerrors.Wrapf(ErrInput, "%s にリリース線がありません", branchdecl.File)
	}
	var lines, uncounted []string
	seen := map[string]bool{}
	for _, t := range targets {
		key := t.Env + " " + t.File
		if seen[key] {
			continue
		}
		seen[key] = true
		if t.Env == b.ValidationEnv() {
			if slices.Contains(managementContexts, sandboxContext) && hasEntry(entries, cientry.Apply, t.Env) {
				lines = append(lines, t.Env+" のメンバーの plan は、管理アカウントのデプロイブランチの required の "+sandboxContext+" が apply の前に判定します（"+t.File+"）")

				continue
			}
		} else {
			check, ok, err := counted(checks, t, line, b)
			if err != nil {
				return nil, errors.Join(ErrInput, err)
			}
			if ok && hasEntry(entries, cientry.Plan, t.Env) {
				lines = append(lines, t.Env+" のメンバーの plan は検査 "+check+" で gate に数えられます（"+t.File+"）")

				continue
			}
		}
		if !slices.Contains(uncounted, t.Env) {
			uncounted = append(uncounted, t.Env)
		}
	}
	if len(uncounted) > 0 {
		return lines, xerrors.Wrapf(ErrUncounted, "%s（%s の plan_env の required の検査と %s の ci-plan-<env>-identity が要ります。検証の器の env は、管理アカウントのデプロイブランチの ruleset の required の %s と %s の ci-apply-<env>-identity が要ります）", strings.Join(uncounted, "・"), checksdecl.File, cientry.Makefile, sandboxContext, cientry.Makefile)
	}

	return lines, nil
}

// counted は、リリース線 line 宛で t.File を変えた Pull Request で、gate が t.Env の plan_env を持つ required の検査を
// 走らせるかを返す。
func counted(checks checksdecl.Decl, t Target, line string, b branchdecl.Branches) (string, bool, error) {
	for _, c := range checks.Checks {
		if !c.IsRequired() || c.PlanEnv != t.Env {
			continue
		}
		ok, err := c.Selected([]string{t.File}, line, b)
		if err != nil {
			return "", false, err
		}
		if ok {
			return c.Name, true, nil
		}
	}

	return "", false, nil
}

func hasEntry(entries []cientry.Entry, kind, env string) bool {
	return slices.ContainsFunc(entries, func(e cientry.Entry) bool {
		return e.Kind.Name == kind && e.Env == env && e.Root == cientry.RootIdentity
	})
}
