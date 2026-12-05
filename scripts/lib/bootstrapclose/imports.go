package bootstrapclose

import (
	"encoding/json"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/cientry"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

var (
	// ErrImports は、管理アカウントの state が持つメンバーの bootstrap の構成物の resource が、メンバーの identity root の
	// import block の取り込み先に書かれていないこと。手放した後、その resource はどちらの state にも無くなる。
	ErrImports = xerrors.New("❌ メンバーの identity root の import block が、管理アカウントの state のメンバーの構成物を覆っていません")
	// ErrFirstImport は、bootstrap の構成物を state に持たないメンバーの identity root の plan が、作成か削除を含むこと。
	// 取り込みの書き漏れが、既に在る構成物の作り直しになる。
	ErrFirstImport = xerrors.New("❌ bootstrap の構成物を state に持たないメンバーの identity root の plan が、作成か削除を含みます")

	// ErrMemberDelete は、管理アカウントの identity root の plan が、メンバーの bootstrap の構成物の resource を削除すること。
	// 手放しは removed block（destroy = false）の forget であり、削除ではない。removed block を落とすと削除になる。
	ErrMemberDelete = xerrors.New("❌ 管理アカウントの identity root の plan が、メンバーの bootstrap の構成物を削除します")

	importLine = regexp.MustCompile(`(?m)^import\s*\{`)
)

// stateModule は、plan の JSON の prior_state の module 1つ。
type stateModule struct {
	Resources []struct {
		Address string `json:"address"`
		Mode    string `json:"mode"`
	} `json:"resources"`
	ChildModules []stateModule `json:"child_modules"`
}

type planState struct {
	PriorState *struct {
		Values *struct {
			RootModule stateModule `json:"root_module"`
		} `json:"values"`
	} `json:"prior_state"`
	ResourceChanges []struct {
		Address string `json:"address"`
		// PreviousAddress は、moved block で移した resource の移す前の address。
		PreviousAddress string `json:"previous_address"`
		Mode            string `json:"mode"`
		Change          struct {
			Actions   []string        `json:"actions"`
			Importing json.RawMessage `json:"importing"`
		} `json:"change"`
	} `json:"resource_changes"`
}

// parsePlan は plan の JSON を読む。prior_state が state の resource を持たないのに、resource_changes が取り込みでない既存の
// resource の操作（no-op・update・delete）を持てば、prior_state を読めていないので ErrInput —— 読めなかった state を空の
// state と読むと、判定が何も見ずに通る。
func parsePlan(plan []byte) (planState, error) {
	var p planState
	if err := json.Unmarshal(plan, &p); err != nil || p.ResourceChanges == nil {
		return planState{}, xerrors.Wrapf(ErrInput, "plan の JSON の resource_changes を読めません")
	}
	if len(p.priorManaged()) > 0 {
		return p, nil
	}
	for _, rc := range p.ResourceChanges {
		if rc.Mode != "managed" || len(rc.Change.Importing) > 0 {
			continue
		}
		for _, a := range rc.Change.Actions {
			if a == "no-op" || a == "update" || a == "delete" {
				return planState{}, xerrors.Wrapf(ErrInput, "plan の JSON の prior_state に resource がありませんが、resource_changes の %s が既存の resource の操作（%s）です", rc.Address, a)
			}
		}
	}

	return p, nil
}

// priorManaged は、prior_state の managed の resource の address を返す。state が空なら prior_state は無い。
func (p planState) priorManaged() []string {
	if p.PriorState == nil || p.PriorState.Values == nil {
		return nil
	}
	var out []string
	var walk func(m stateModule)
	walk = func(m stateModule) {
		for _, r := range m.Resources {
			if r.Mode == "managed" {
				out = append(out, r.Address)
			}
		}
		for _, c := range m.ChildModules {
			walk(c)
		}
	}
	walk(p.PriorState.Values.RootModule)

	return out
}

// stripIndex は、address から instance の添字（[0]・["key"]・[each.key]）を外す。比べるのは resource の block である。
func stripIndex(addr string) string {
	var b strings.Builder
	depth, quoted, escaped := 0, false, false
	for _, r := range addr {
		switch {
		case depth > 0 && quoted && escaped:
			escaped = false
		case depth > 0 && quoted && r == '\\':
			escaped = true
		case depth > 0 && r == '"':
			quoted = !quoted
		case !quoted && r == '[':
			depth++
		case !quoted && r == ']' && depth > 0:
			depth--
		case depth == 0 && !unicodeSpace(r):
			b.WriteRune(r)
		}
	}

	return b.String()
}

func unicodeSpace(r rune) bool { return r == ' ' || r == '\t' || r == '\n' || r == '\r' }

// memberAddress は、管理アカウントの state の address（module.state_backend_dev.module.s3.aws_s3_bucket.this）を、メンバーの
// identity root での address（module.state_backend.module.s3.aws_s3_bucket.this）と env に読み替える。bootstrap の構成物で
// なければ ok は偽。名前が2つ以上の組に読めれば ErrInput。
func memberAddress(addr string, d Decl, envs []string) (string, string, bool, error) {
	first, rest, _ := strings.Cut(stripIndex(addr), ".")
	if first != "module" {
		return "", "", false, nil
	}
	name, tail, _ := strings.Cut(rest, ".")
	t, n := resolve(name, d.Usecases, envs)
	switch n {
	case 0:
		return "", "", false, nil
	case 1:
		return t.MemberModule() + "." + tail, t.Env, true, nil
	default:
		return "", "", false, xerrors.Wrapf(ErrInput, "管理アカウントの state の module.%s が、bootstrap のユースケースと env の組の %d 件に当たります", name, n)
	}
}

// ReadImports は、env の identity root（fsys の env/<env>/identity）の import block の取り込み先を、添字を外して返す。
// .tf.json が在る、HCL として読めない、to が無い、import block の数が行頭の `import {` の数と違う —— は ErrInput。
func ReadImports(fsys fs.FS, env string) ([]string, error) {
	dir := cientry.RootIdentity.Dir(env)
	entries, err := fs.ReadDir(fsys, dir)
	if err != nil {
		return nil, xerrors.Wrapf(ErrInput, "%s: %v", dir, err)
	}
	var out []string
	for _, e := range entries {
		name := e.Name()
		switch {
		case e.IsDir():
			continue
		case strings.HasSuffix(name, ".tf.json"):
			return nil, xerrors.Wrapf(ErrInput, "%s: .tf.json の import block は読みません", path.Join(dir, name))
		case !strings.HasSuffix(name, ".tf"):
			continue
		}
		found, err := readImportFile(fsys, path.Join(dir, name))
		if err != nil {
			return nil, err
		}
		out = append(out, found...)
	}

	return out, nil
}

func readImportFile(fsys fs.FS, file string) ([]string, error) {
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
	var out []string
	blocks := 0
	for _, b := range body.Blocks {
		if b.Type != "import" {
			continue
		}
		blocks++
		attr, ok := b.Body.Attributes["to"]
		if !ok {
			return nil, xerrors.Wrapf(ErrInput, "%s:%d: import block の to がありません", file, b.TypeRange.Start.Line)
		}
		out = append(out, stripIndex(string(attr.Expr.Range().SliceBytes(raw))))
	}
	// 独立の経路で数え、解析が import block を取りこぼしていないことを確かめる。
	if n := len(importLine.FindAll(raw, -1)); n != blocks {
		return nil, xerrors.Wrapf(ErrInput, "%s: import block を %d 件読みましたが、行頭の import { は %d 件です", file, blocks, n)
	}

	return out, nil
}

// CheckImports は、管理アカウントの identity root の plan（JSON）の prior_state が持つメンバーの bootstrap の構成物の
// resource が、そのメンバーの identity root の import block の取り込み先にすべて書かれていることを確かめる。identity root
// を持たないメンバーの構成物は対象にしない（立ち上げの中）。返す文は env と件数だけを持つ。
func CheckImports(fsys fs.FS, plan []byte, d Decl) ([]string, error) {
	p, err := parsePlan(plan)
	if err != nil {
		return nil, err
	}
	envs, err := memberEnvs(fsys, d.ManagementEnv)
	if err != nil {
		return nil, err
	}
	want := map[string][]string{}
	for _, addr := range p.priorManaged() {
		member, env, ok, err := memberAddress(addr, d, envs)
		if err != nil {
			return nil, err
		}
		if ok && !slices.Contains(want[env], member) {
			want[env] = append(want[env], member)
		}
	}
	var lines, problems []string
	for _, env := range envs {
		if len(want[env]) == 0 {
			continue
		}
		have, err := ReadImports(fsys, env)
		if err != nil {
			return nil, err
		}
		var missing []string
		for _, w := range want[env] {
			if !slices.Contains(have, w) {
				missing = append(missing, w)
			}
		}
		lines = append(lines, env+": 管理アカウントの state のメンバーの構成物 "+strconv.Itoa(len(want[env]))+" 件のうち、"+cientry.RootIdentity.Dir(env)+" の import block に無いもの "+strconv.Itoa(len(missing))+" 件")
		if len(missing) > 0 {
			slices.Sort(missing)
			problems = append(problems, env+" の "+strings.Join(missing, "・"))
		}
	}
	if len(problems) > 0 {
		return lines, xerrors.Wrapf(ErrImports, "%s。取り込みの import block を足してください", strings.Join(problems, "; "))
	}

	return lines, nil
}

// CheckFirstImport は、メンバーの identity root の plan（JSON）を確かめる。state が bootstrap の構成物の resource を1件も
// 持たない（取り込みの前）なら、plan は作成も削除も含んではならない。取り込みの書き漏れは、既に在る構成物の作成になる。
// state が構成物を1件でも持てば何も求めない —— 取り込みが途中で落ちた後の作成は見ない（ADR-0604 決定6 の字義）。
// 返す文は件数だけを持つ。
func CheckFirstImport(plan []byte, d Decl) ([]string, error) {
	p, err := parsePlan(plan)
	if err != nil {
		return nil, err
	}
	for _, addr := range p.priorManaged() {
		for _, u := range d.Usecases {
			if strings.HasPrefix(stripIndex(addr), "module."+snake(u)+".") {
				return nil, nil
			}
		}
	}
	creates, deletes := 0, 0
	for _, rc := range p.ResourceChanges {
		if rc.Mode != "managed" {
			continue
		}
		if slices.Contains(rc.Change.Actions, "create") {
			creates++
		}
		if slices.Contains(rc.Change.Actions, "delete") {
			deletes++
		}
	}
	lines := []string{"state に bootstrap の構成物がありません（取り込みの前）。作成 " + strconv.Itoa(creates) + " 件、削除 " + strconv.Itoa(deletes) + " 件"}
	if creates > 0 || deletes > 0 {
		return lines, xerrors.Wrapf(ErrFirstImport, "作成 %d 件、削除 %d 件。import block の書き漏れを直してください", creates, deletes)
	}

	return lines, nil
}

// CheckMemberDelete は、管理アカウントの identity root の plan（JSON）が、メンバーの bootstrap の構成物の resource
// （名前が <ユースケース>_ で始まる module の下）の削除（置換を含む）と、別の名前の module（メンバー同士を含む）か
// module の外への移動（moved block）を1件も持たないことを確かめる。移した先の名前はこの形に当たらず、後の削除を見逃す。
// identity root の有無を問わず、立ち上げの中のメンバーも対象にする。管理アカウント自身の module.<ユースケース> は
// 対象にしない。返す文は件数だけを持つ。
func CheckMemberDelete(plan []byte, d Decl) ([]string, error) {
	p, err := parsePlan(plan)
	if err != nil {
		return nil, err
	}
	var deleted, moved []string
	for _, rc := range p.ResourceChanges {
		if rc.Mode != "managed" {
			continue
		}
		name, member := memberModule(rc.Address, d)
		if member && slices.Contains(rc.Change.Actions, "delete") {
			deleted = append(deleted, rc.Address)
		}
		if rc.PreviousAddress == "" {
			continue
		}
		if from, ok := memberModule(rc.PreviousAddress, d); ok && from != name {
			moved = append(moved, rc.PreviousAddress+" → "+rc.Address)
		}
	}
	lines := []string{"メンバーの bootstrap の構成物の削除 " + strconv.Itoa(len(deleted)) + " 件、その module の外への移動 " + strconv.Itoa(len(moved)) + " 件"}
	if len(deleted)+len(moved) > 0 {
		slices.Sort(deleted)
		slices.Sort(moved)
		return lines, xerrors.Wrapf(ErrMemberDelete, "%s。手放すなら removed block（destroy = false）で外してください", strings.Join(append(deleted, moved...), "・"))
	}

	return lines, nil
}

// memberModule は、address の先頭の module の名前と、それがメンバーの bootstrap の構成物の module（<ユースケース>_<env>）か
// を返す。
func memberModule(addr string, d Decl) (string, bool) {
	first, rest, _ := strings.Cut(stripIndex(addr), ".")
	if first != "module" {
		return "", false
	}
	name, _, _ := strings.Cut(rest, ".")
	for _, u := range d.Usecases {
		if strings.HasPrefix(name, snake(u)+"_") {
			return name, true
		}
	}

	return name, false
}
