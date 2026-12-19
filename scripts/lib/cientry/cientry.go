// Package cientry は CI の入口の種別と種別ごとの属性の登録簿と、.makefiles/terraform/operation/ci.mk の
// 入口の読み取りです。
//
// 入口は `ci-<種別>-<env>-<root>` のターゲットで、その振る舞いは ci.mk の `define CI_<種別>` が持ちます。root を持たず
// env を対象とする種別（[Kind.EnvOnly]）の入口は `ci-<種別>-<env>` です。種別は対象の env を限れます（[Kind.Targets]）。
// 種別を足すときは、ci.mk の define と入口に加えて、登録簿に1件足します。ci.mk に在って登録簿に無い種別と
// role のずれは [Parse] が、登録簿に在って ci.mk に入口が無い種別は [CheckDeclared] が落とします。
//
// 登録簿の role と、deployment-identity が作る role（[TerraformRolesFile] の `local.roles`）との過不足は
// [CheckTerraformRoles] が落とします。
package cientry

import (
	"fmt"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"

	"terraform-aws-boilerplate/scripts/lib/xerrors"
)

// Makefile は CI の入口を持つ Makefile の、リポジトリの直下からのパスです。
const Makefile = ".makefiles/terraform/operation/ci.mk"

// 種別の名前。
const (
	Plan      = "plan"
	Apply     = "apply"
	Unlock    = "unlock"
	Hold      = "hold"
	Drift     = "drift"
	OpsPlan   = "opsplan"
	OpsApply  = "opsapply"
	OpsVerify = "opsverify"
)

// opsKinds は ops-migrate の種別。role は ops-migrate だけが引き受け（[OpsRoles]）、拒否を段2 から確かめられるのも
// この種別だけ（[DeniedAfterStage2]）。
var opsKinds = []string{OpsPlan, OpsApply, OpsVerify}

// 種別の起動として許すイベント。
const (
	EventPullRequest      = "pull_request"
	EventPush             = "push"
	EventWorkflowDispatch = "workflow_dispatch"
	EventSchedule         = "schedule"
)

var events = []string{EventPullRequest, EventPush, EventWorkflowDispatch, EventSchedule}

// Root は入口が触れる root の種類です（ADR-0604 決定5）。
type Root string

// root の種類。
const (
	RootIdentity Root = "identity"
	RootWorkload Root = "workload"
)

// Dir は、env の root のディレクトリを、リポジトリの直下からの相対パスで返します（ADR-0604 決定5）。
func (r Root) Dir(env string) string {
	if r == RootIdentity {
		return path.Join("env", env, "identity")
	}

	return path.Join("env", env)
}

// Lock は入口が state の lock をどう扱うかです。
type Lock int

// lock の扱い。
const (
	LockSkip    Lock = iota + 1 // lock を取らない（-lock=false）
	LockRelease                 // terraform が lock を取り、終わりに外す
	LockKeep                    // terraform に lock を取らせ、外さずに残す
	LockRemove                  // 残った lock を外す。terraform を呼ばない
)

// DenyStage は、plan の job が、種別の role の assume の拒否を確かめ始める時点です（[DeniedRoles]）。
type DenyStage int

const (
	// DeniedAlways は、role を作る identity root の段によらず確かめる。
	DeniedAlways DenyStage = iota
	// DeniedAfterStage2 は、identity root が段2（`ops_ledger_key_lookup = true`）に入ってから拒否を確かめる
	// （deployment-identity/ADR-0201 決定24）。
	DeniedAfterStage2
)

// Kind は入口の種別1件と、その属性です。
type Kind struct {
	// Name は `[a-z]+` の1語。入口は ci-<Name>-<env>-<root>、define は CI_<NAME>。
	Name      string
	Terraform bool
	Lock      Lock
	// Events は起動として許すイベント。入口を走らせる workflow の起動は、この空でない部分集合に限る。
	Events []string
	// Daily は、入口を走らせる workflow が schedule を1日1回の cron 1つで持つことを要求する。Events に schedule を
	// 持つ種別だけが立てられる。
	Daily bool
	// IdentityRole と WorkloadRole は、identity root と workload root の入口が取る role
	// （ADR-0604 決定3・4・8）。EnvRole を持つ種別では空。
	IdentityRole string
	WorkloadRole string
	// EnvRole は、root を持たず env を対象とする種別の入口が取る role。root の種類の role を持つ種別では空。
	EnvRole string
	// Envs は種別が対象とする env。空ならすべての env を対象とする。種別の role は、対象の env でだけ作る
	// （deployment-identity/ADR-0001 決定1）。
	Envs []string
	// AssumeDeniedFrom は、pull_request で起動しない種別の role の assume の拒否を、plan の job が確かめ始める時点。
	AssumeDeniedFrom DenyStage
}

// Role は root の種類 r の入口が取る role を返します。知らない root の種類と、env を対象とする種別には空文字を
// 返します。
func (k Kind) Role(r Root) string {
	switch r {
	case RootIdentity:
		return k.IdentityRole
	case RootWorkload:
		return k.WorkloadRole
	}
	return ""
}

// EnvOnly は、種別の入口が root を持たず env を対象とするかを返します。
func (k Kind) EnvOnly() bool {
	return k.EnvRole != ""
}

// Targets は、種別が env を対象とするかを返します。Envs が空なら、どの env にも真を返します。
func (k Kind) Targets(env string) bool {
	return len(k.Envs) == 0 || slices.Contains(k.Envs, env)
}

// Roles は種別の入口が取る role を、重複を除いて返します。順は identity、workload か、env の role です。
func (k Kind) Roles() []string {
	if k.EnvOnly() {
		return []string{k.EnvRole}
	}
	if k.IdentityRole == k.WorkloadRole {
		return []string{k.IdentityRole}
	}
	return []string{k.IdentityRole, k.WorkloadRole}
}

func (k Kind) clone() Kind {
	k.Events = slices.Clone(k.Events)
	k.Envs = slices.Clone(k.Envs)
	return k
}

// Entry は ci.mk の入口1件です。
type Entry struct {
	// Target は ci-<種別>-<env>-<root> か ci-<種別>-<env>。
	Target string
	Kind   Kind
	Env    string
	// Root は、env を対象とする種別（[Kind.EnvOnly]）では空です。
	Root Root
	// Role は入口の TF_LOCAL_PROFILE が名指す role。
	Role string
	// Line はルール行の行番号（1始まり）。
	Line int
}

var (
	// ErrParse は ci.mk の入口の形を読めない場合のエラー。
	ErrParse = xerrors.New("ci.mk の CI の入口を解釈できません")
	// ErrKindUnknown は ci.mk の入口の種別が登録簿に無い場合のエラー。
	ErrKindUnknown = xerrors.New("ci.mk の入口の種別が登録簿にありません")
	// ErrRole は ci.mk の入口の role、または拒否を確かめる role の一覧が登録簿と一致しない場合のエラー。
	ErrRole = xerrors.New("ci.mk の入口の role が登録簿と一致しません")
	// ErrKindAbsent は登録簿の種別の入口が ci.mk に1件も無い場合のエラー。
	ErrKindAbsent = xerrors.New("登録簿の種別の入口が ci.mk にありません")
	// ErrEnv は ci.mk の入口の env を、その種別が対象としない場合のエラー。
	ErrEnv = xerrors.New("ci.mk の入口の env を種別が対象としません")

	errRegistry = xerrors.New("CI の入口の種別の登録簿が不正です")
)

const envWord = `[a-z0-9]+(?:-[a-z0-9]+)*`

var (
	kindNameRe = regexp.MustCompile(`^[a-z]+$`)
	roleRe     = regexp.MustCompile(`^[a-z]+(?:-[a-z]+)*$`)
	ruleRe     = regexp.MustCompile(`^(ci-[a-z0-9-]+):$`)
	callRe     = regexp.MustCompile(`^\t@\$\(call CI_([A-Z]+),(` + envWord + `)(?:,([a-z]+))?\)$`)
	// callWordsRe は種別の名前が1語でない呼び出し。
	callWordsRe = regexp.MustCompile(`^\t@\$\(call CI_[A-Z]+_[A-Z_]+,`)
	profileRe   = regexp.MustCompile(`^(ci-[a-z0-9-]+): TF_LOCAL_PROFILE := \$\(call CI_PROFILE,(` + envWord + `),([a-z-]+)\)$`)
	defineRe    = regexp.MustCompile(`^define CI_([A-Z_]+)$`)
	envRe       = regexp.MustCompile(`^` + envWord + `$`)
)

// ValidEnv は、env が入口の名前の env の形（英小文字と数字の語をハイフンでつないだもの）かを返します。予約した末尾
// （[ReservedEnv]）は見ません。
func ValidEnv(env string) bool {
	return envRe.MatchString(env)
}

// ReservedEnv は、env が、environment の名前 `<env>-<role>` を一通りに切れなくする予約した末尾で終わるかを返します。
// 予約した末尾は、ある role の末尾が別の role と同じとき、その前の部分です（ops-plan と plan なら ops）。
func ReservedEnv(env string) bool {
	return std.reservedEnv(env)
}

func (r registry) reservedEnv(env string) bool {
	return slices.ContainsFunc(reservedEnvWords(r.roles()), func(w string) bool {
		return env == w || strings.HasSuffix(env, "-"+w)
	})
}

func reservedEnvWords(roles []string) []string {
	var out []string
	for _, a := range roles {
		for _, b := range roles {
			if w, ok := strings.CutSuffix(a, "-"+b); ok && a != b && !slices.Contains(out, w) {
				out = append(out, w)
			}
		}
	}
	return out
}

// SplitEnvironment は、GitHub の environment の名前 `<env>-<role>` を、登録簿の role のうち長いものから順に後ろに当て、
// 最初に当たったもので切ります。どの role にも当たらないか、env が空か予約した末尾（[ReservedEnv]）で終わるなら偽を
// 返します。env がその role を作るか（[RolesFor]）は見ません。
func SplitEnvironment(name string) (env, role string, ok bool) {
	return std.splitEnvironment(name)
}

func (r registry) splitEnvironment(name string) (string, string, bool) {
	roles := r.roles()
	slices.SortStableFunc(roles, func(a, b string) int { return len(b) - len(a) })
	for _, role := range roles {
		if env, found := strings.CutSuffix(name, "-"+role); found {
			if env == "" || r.reservedEnv(env) {
				return "", "", false
			}
			return env, role, true
		}
	}
	return "", "", false
}

// callPrefix は入口の呼び出しの行の字面。読めた入口の件数と突き合わせる（ADR-0702 決定15）。
const callPrefix = "\t@$(call CI_"

// nonEntries は ci- で始まるが入口ではないターゲット。root を持たない。名前は種別の入口の接頭辞
// （ci-<種別>-）で始めない —— workflow の検査は、その接頭辞で始まる語を入口として数える。
var nonEntries = []string{"ci-aws-credentials", "ci-assume-denied", "ci-target-drift", "ci-report-drift"}

type registry []Kind

var std = func() registry {
	r, err := newRegistry(
		Kind{Name: Plan, Terraform: true, Lock: LockSkip, Events: []string{EventPullRequest},
			IdentityRole: "plan", WorkloadRole: "plan"},
		Kind{Name: Apply, Terraform: true, Lock: LockRelease, Events: []string{EventPush, EventWorkflowDispatch},
			IdentityRole: "apply-identity", WorkloadRole: "apply"},
		Kind{Name: Unlock, Terraform: false, Lock: LockRemove, Events: []string{EventWorkflowDispatch},
			IdentityRole: "unlock-identity", WorkloadRole: "unlock"},
		Kind{Name: Hold, Terraform: true, Lock: LockKeep, Events: []string{EventWorkflowDispatch},
			IdentityRole: "apply-identity", WorkloadRole: "apply"},
		Kind{Name: Drift, Terraform: true, Lock: LockSkip, Events: []string{EventSchedule, EventWorkflowDispatch}, Daily: true,
			IdentityRole: "plan", WorkloadRole: "plan"},
		// 資格情報は ops-migrate が引き受ける（ADR-0606 決定12・17、deployment-identity/ADR-0201 決定24）。
		Kind{Name: OpsPlan, Terraform: false, Lock: LockSkip, Events: []string{EventWorkflowDispatch},
			EnvRole: "ops-plan", AssumeDeniedFrom: DeniedAlways},
		Kind{Name: OpsApply, Terraform: false, Lock: LockSkip, Events: []string{EventWorkflowDispatch},
			EnvRole: "ops-apply", AssumeDeniedFrom: DeniedAlways},
		Kind{Name: OpsVerify, Terraform: false, Lock: LockSkip, Events: []string{EventWorkflowDispatch},
			EnvRole: "ops-verify", AssumeDeniedFrom: DeniedAlways},
	)
	if err != nil {
		panic(err)
	}
	return r
}()

func newRegistry(kinds ...Kind) (registry, error) {
	if len(kinds) == 0 {
		return nil, xerrors.Wrap(errRegistry, "種別が1件もありません")
	}
	var roles []string
	for i, k := range kinds {
		if !kindNameRe.MatchString(k.Name) {
			return nil, xerrors.Wrapf(errRegistry, "種別 %q: 名前は1語（[a-z]+）に限ります", k.Name)
		}
		if slices.ContainsFunc(kinds[:i], func(p Kind) bool { return p.Name == k.Name }) {
			return nil, xerrors.Wrapf(errRegistry, "種別 %s が重複しています", k.Name)
		}
		if k.Lock < LockSkip || k.Lock > LockRemove {
			return nil, xerrors.Wrapf(errRegistry, "種別 %s: lock の扱い %d を知りません", k.Name, k.Lock)
		}
		if len(k.Events) == 0 {
			return nil, xerrors.Wrapf(errRegistry, "種別 %s: 起動のイベントがありません", k.Name)
		}
		for j, e := range k.Events {
			if !slices.Contains(events, e) {
				return nil, xerrors.Wrapf(errRegistry, "種別 %s: 起動のイベント %q を知りません", k.Name, e)
			}
			if slices.Contains(k.Events[:j], e) {
				return nil, xerrors.Wrapf(errRegistry, "種別 %s: 起動のイベント %s が重複しています", k.Name, e)
			}
		}
		if k.Daily && !slices.Contains(k.Events, EventSchedule) {
			return nil, xerrors.Wrapf(errRegistry, "種別 %s: 1日1回の schedule を要求するのに、起動のイベントに schedule がありません", k.Name)
		}
		for _, n := range nonEntries {
			if strings.HasPrefix(n, "ci-"+k.Name+"-") {
				return nil, xerrors.Wrapf(errRegistry, "種別 %s: 入口でないターゲット %s が入口の接頭辞で始まります", k.Name, n)
			}
		}
		for j, env := range k.Envs {
			if !ValidEnv(env) {
				return nil, xerrors.Wrapf(errRegistry, "種別 %s: 対象の env %q を読めません", k.Name, env)
			}
			if slices.Contains(k.Envs[:j], env) {
				return nil, xerrors.Wrapf(errRegistry, "種別 %s: 対象の env %s が重複しています", k.Name, env)
			}
		}
		modes := 0
		for _, has := range []bool{k.IdentityRole != "" || k.WorkloadRole != "", k.EnvOnly()} {
			if has {
				modes++
			}
		}
		if modes != 1 {
			return nil, xerrors.Wrapf(errRegistry, "種別 %s: root の種類の role と env の role のどちらか一方だけを持ちます", k.Name)
		}
		if !k.EnvOnly() && (k.IdentityRole == "" || k.WorkloadRole == "") {
			return nil, xerrors.Wrapf(errRegistry, "種別 %s: identity root と workload root の role の両方が要ります", k.Name)
		}
		if k.AssumeDeniedFrom < DeniedAlways || k.AssumeDeniedFrom > DeniedAfterStage2 {
			return nil, xerrors.Wrapf(errRegistry, "種別 %s: 拒否を確かめ始める時点 %d を知りません", k.Name, k.AssumeDeniedFrom)
		}
		if k.AssumeDeniedFrom != DeniedAlways && slices.Contains(k.Events, EventPullRequest) {
			return nil, xerrors.Wrapf(errRegistry, "種別 %s: pull_request で起動する種別の role は拒否を確かめないので、確かめ始める時点を持てません", k.Name)
		}
		if k.AssumeDeniedFrom == DeniedAfterStage2 && !slices.Contains(opsKinds, k.Name) {
			return nil, xerrors.Wrapf(errRegistry, "種別 %s: 段2 から拒否を確かめられるのは ops-migrate の種別だけです", k.Name)
		}
		for _, role := range k.Roles() {
			if !roleRe.MatchString(role) {
				return nil, xerrors.Wrapf(errRegistry, "種別 %s: role %q を読めません", k.Name, role)
			}
			if !slices.Contains(roles, role) {
				roles = append(roles, role)
			}
		}
	}
	// ops-migrate の role を汎用の資格情報の入口が拒む（[OpsRoles]）ので、ほかの種別と共有させない。
	reg := registry(kinds)
	for _, k := range kinds {
		if slices.Contains(opsKinds, k.Name) {
			continue
		}
		for _, role := range k.Roles() {
			if slices.Contains(reg.opsRoles(), role) {
				return nil, xerrors.Wrapf(errRegistry, "種別 %s: role %s は ops-migrate の種別の role です", k.Name, role)
			}
		}
	}
	// environment の名前 <env>-<role> は長い role から切る（[SplitEnvironment]）。予約した末尾の env を対象にすると、
	// 長い role の environment と読み分けられない。
	words := reservedEnvWords(roles)
	for _, k := range kinds {
		for _, env := range k.Envs {
			if slices.ContainsFunc(words, func(w string) bool { return env == w || strings.HasSuffix(env, "-"+w) }) {
				return nil, xerrors.Wrapf(errRegistry, "種別 %s: 対象の env %s は予約した末尾で終わります", k.Name, env)
			}
		}
	}
	out := make(registry, len(kinds))
	for i, k := range kinds {
		out[i] = k.clone()
	}
	return out, nil
}

// Kinds は登録簿の種別を、登録簿の順で返します。返り値を書き換えても登録簿は変わりません。
func Kinds() []Kind {
	out := make([]Kind, len(std))
	for i, k := range std {
		out[i] = k.clone()
	}
	return out
}

// Lookup は名前が name の種別を返します。無ければ偽を返します。
func Lookup(name string) (Kind, bool) {
	for _, k := range std {
		if k.Name == name {
			return k.clone(), true
		}
	}
	return Kind{}, false
}

// Roles は登録簿の種別が取る role を、どの env を対象とするかを問わず、重複を除いて返します。順は種別の順に
// [Kind.Roles] の順です。
func Roles() []string {
	return std.roles()
}

func (r registry) roles() []string {
	return r.rolesFor(func(Kind) bool { return true })
}

// RolesFor は、env を対象とする種別（[Kind.Targets]）が取る role を、重複を除いて登録簿の順で返します。env の
// role はこの集合だけを作ります（deployment-identity/ADR-0001 決定1）。env の形は見ません。
func RolesFor(env string) []string {
	return std.rolesFor(func(k Kind) bool { return k.Targets(env) })
}

func (r registry) rolesFor(match func(Kind) bool) []string {
	var out []string
	for _, k := range r {
		if !match(k) {
			continue
		}
		for _, role := range k.Roles() {
			if !slices.Contains(out, role) {
				out = append(out, role)
			}
		}
	}
	return out
}

// OpsRoles は ops-migrate の種別が取る role を、重複を除いて登録簿の順で返します。資格情報は ops-migrate が実行 ID を
// session 名にして引き受けるので、汎用の資格情報の入口（ci-aws-credentials）はこの role を拒みます。段2 からは、
// 拒否の確認（[DeniedRoles]）がこの role の引き受けも試みます。
func OpsRoles() []string {
	return std.opsRoles()
}

func (r registry) opsRoles() []string {
	return r.rolesFor(func(k Kind) bool { return slices.Contains(opsKinds, k.Name) })
}

// OpsMergeApproved は、env が ops-migrate でデプロイブランチの merge を承認とする env かを返します（ADR-0606 決定12）。
// その env の apply は environment の承認を読まず、承認の environment（`<env>-ops-approve`）を持たない。集合はここだけが
// 持ち、environment の承認者の有無から導かない。
func OpsMergeApproved(env string) bool {
	return env == "dev"
}

// DeniedRoles は、plan job が同じ OIDC token で assume の拒否を確かめる role を返します。env に作らない role は、
// 拒否を確認しても信頼条件を検証できないため含めません。
func DeniedRoles(env string) []string {
	return std.deniedRoles(env)
}

func (r registry) deniedRoles(env string) []string {
	var allowed []string
	for _, k := range r {
		if slices.Contains(k.Events, EventPullRequest) || k.AssumeDeniedFrom == DeniedAfterStage2 {
			allowed = append(allowed, k.Roles()...)
		}
	}

	roles := r.rolesFor(func(k Kind) bool { return k.Targets(env) })
	return slices.DeleteFunc(roles, func(role string) bool { return slices.Contains(allowed, role) })
}

// roleEnvs は role を取る種別が対象とする env の和を、登録簿の順で返します。role を取る種別のどれかが env を限らない
// か、role を取る種別が無ければ nil を返します。
func (r registry) roleEnvs(role string) []string {
	var out []string
	found := false
	for _, k := range r {
		if !slices.Contains(k.Roles(), role) {
			continue
		}
		if len(k.Envs) == 0 {
			return nil
		}
		found = true
		for _, env := range k.Envs {
			if !slices.Contains(out, env) {
				out = append(out, env)
			}
		}
	}
	if !found {
		return nil
	}
	return out
}

// SplitEnvRoot は入口の名前の `<env>-<root>` を、末尾の -identity か -workload で切ります。
// どちらの接尾辞でもないか、env が空なら偽を返します。
func SplitEnvRoot(envRoot string) (string, Root, bool) {
	for _, r := range []Root{RootIdentity, RootWorkload} {
		if env, ok := strings.CutSuffix(envRoot, "-"+string(r)); ok {
			if env == "" {
				return "", "", false
			}
			return env, r, true
		}
	}
	return "", "", false
}

// MustPattern は、kinds の名前のどれかを prefix と suffix で挟んだ正規表現を組みます。kinds が空か、名前が
// 登録簿の種別の名前の形（[a-z]+ の1語）でない種別があれば panic します。引き損ねた種別の零値 Kind{} から、
// 何にも当たらない正規表現を組まないためです。
func MustPattern(prefix, suffix string, kinds ...Kind) *regexp.Regexp {
	if len(kinds) == 0 {
		panic("cientry.MustPattern: 種別がありません")
	}
	names := make([]string, len(kinds))
	for i, k := range kinds {
		if !kindNameRe.MatchString(k.Name) {
			panic(fmt.Sprintf("cientry.MustPattern: 種別の名前 %q は [a-z]+ の1語ではありません", k.Name))
		}
		names[i] = k.Name
	}
	return regexp.MustCompile(prefix + `(?:` + strings.Join(names, "|") + `)` + suffix)
}

// Parse は ci.mk の入口を、書かれた順で返します。
//
// ci- で始まるターゲットは、入口か、入口でないと名指したもの（nonEntries）の
// どちらかでなければなりません。入口は、`.PHONY` の行・`TF_LOCAL_PROFILE` の行・ルール行を1つずつ持ち、
// ルール行の次の行が `$(call CI_<種別>,<env>,<identity|workload>)` で、その種別の define を持ちます。env を対象とする
// 種別では3つ目の引数を持ちません。env が予約した末尾（[ReservedEnv]）で終われば [ErrParse] です。
// 形を読めなければ [ErrParse]、種別が登録簿に無ければ [ErrKindUnknown]、TF_LOCAL_PROFILE の role が
// 登録簿と一致しなければ [ErrRole]、種別が入口の env を対象としなければ [ErrEnv] を返します。入口が1件も無ければ
// [ErrParse] です。
func Parse(data string) ([]Entry, error) {
	lines := strings.Split(data, "\n")
	entries, err := std.parseRules(lines)
	if err != nil {
		return nil, err
	}
	if len(entries) == 0 {
		return nil, xerrors.Wrap(ErrParse, "入口が 1 件もありません")
	}
	if err := checkTargets(lines, entries); err != nil {
		return nil, err
	}
	if err := checkDefines(lines, entries); err != nil {
		return nil, err
	}
	calls := 0
	for _, l := range lines {
		if strings.HasPrefix(l, callPrefix) {
			calls++
		}
	}
	if calls != len(entries) {
		return nil, xerrors.Wrap(ErrParse, fmt.Sprintf("呼び出しの行 %d 件 / 読めた入口 %d 件", calls, len(entries)))
	}
	return entries, nil
}

func (r registry) parseRules(lines []string) ([]Entry, error) {
	var entries []Entry
	for i, l := range lines {
		m := ruleRe.FindStringSubmatch(l)
		if m == nil || slices.Contains(nonEntries, m[1]) {
			continue
		}
		target := m[1]
		if slices.ContainsFunc(entries, func(e Entry) bool { return e.Target == target }) {
			return nil, xerrors.Wrap(ErrParse, fmt.Sprintf("%d 行目: %s が重複しています", i+1, target))
		}
		var next string
		if i+1 < len(lines) {
			next = lines[i+1]
		}
		c := callRe.FindStringSubmatch(next)
		if c == nil {
			reason := ""
			if callWordsRe.MatchString(next) {
				reason = "。種別は1語（[a-z]+）に限ります"
			}
			return nil, xerrors.Wrap(ErrParse, fmt.Sprintf("%d 行目: %s の次の行が $(call CI_<種別>,<env>[,<identity|workload>]) ではありません%s", i+1, target, reason))
		}
		name, env, last := strings.ToLower(c[1]), c[2], c[3]
		want := "ci-" + name + "-" + env
		if last != "" {
			want += "-" + last
		}
		if target != want {
			return nil, xerrors.Wrap(ErrParse, fmt.Sprintf("%d 行目: %s の呼び出しは %s の入口です", i+1, target, want))
		}
		at := slices.IndexFunc(r, func(k Kind) bool { return k.Name == name })
		if at < 0 {
			return nil, xerrors.Wrap(ErrKindUnknown, fmt.Sprintf("%d 行目: %s（種別 %s）", i+1, target, name))
		}
		k := r[at].clone()
		if r.reservedEnv(env) {
			return nil, xerrors.Wrap(ErrParse, fmt.Sprintf("%d 行目: %s の env %s は予約した末尾で終わります", i+1, target, env))
		}
		if k.EnvOnly() != (last == "") {
			want := "2つの引数（<env>）です"
			if !k.EnvOnly() {
				want = "3つの引数です"
			}
			return nil, xerrors.Wrap(ErrParse, fmt.Sprintf("%d 行目: %s の種別 %s の呼び出しは %s", i+1, target, name, want))
		}
		if !k.EnvOnly() && last != string(RootIdentity) && last != string(RootWorkload) {
			return nil, xerrors.Wrap(ErrParse, fmt.Sprintf("%d 行目: %s の種別 %s の呼び出しの3つ目の引数は identity か workload です", i+1, target, name))
		}
		if !k.Targets(env) {
			return nil, xerrors.Wrap(ErrEnv, fmt.Sprintf("%d 行目: %s（種別 %s が対象とする env は %s）", i+1, target, name, strings.Join(k.Envs, ", ")))
		}
		e := Entry{Target: target, Kind: k, Env: env, Root: Root(last), Line: i + 1}
		entries = append(entries, e)
	}
	return entries, nil
}

// checkTargets は ci- で始まるターゲットの行と `.PHONY` の行を入口と突き合わせ、入口ごとの role を埋めます。
func checkTargets(lines []string, entries []Entry) error {
	index := map[string]int{}
	for i, e := range entries {
		index[e.Target] = i
	}
	known := func(target string) bool {
		_, ok := index[target]
		return ok || slices.Contains(nonEntries, target)
	}
	phony := map[string]int{}
	profiles := map[string]int{}
	for n, l := range lines {
		if rest, ok := strings.CutPrefix(l, ".PHONY:"); ok {
			body, _, _ := strings.Cut(rest, " ##")
			for _, f := range strings.Fields(body) {
				if !strings.HasPrefix(f, "ci-") {
					continue
				}
				if !known(f) {
					return xerrors.Wrap(ErrParse, fmt.Sprintf("%d 行目: .PHONY の %s は入口でも、入口でないと名指したターゲットでもありません", n+1, f))
				}
				phony[f]++
			}
			continue
		}
		if !strings.HasPrefix(l, "ci-") {
			continue
		}
		head, rest, ok := strings.Cut(l, ":")
		if !ok {
			return xerrors.Wrap(ErrParse, fmt.Sprintf("%d 行目: ci- で始まる行を読めません", n+1))
		}
		target := strings.TrimSpace(head)
		if !known(target) {
			return xerrors.Wrap(ErrParse, fmt.Sprintf("%d 行目: %s は入口でも、入口でないと名指したターゲットでもありません", n+1, target))
		}
		if !strings.HasPrefix(strings.TrimSpace(rest), "TF_LOCAL_PROFILE") {
			continue
		}
		i, entry := index[target]
		m := profileRe.FindStringSubmatch(l)
		if !entry || m == nil {
			return xerrors.Wrap(ErrParse, fmt.Sprintf("%d 行目: %s の TF_LOCAL_PROFILE は <入口>: TF_LOCAL_PROFILE := $(call CI_PROFILE,<env>,<role>) ではありません", n+1, target))
		}
		e := &entries[i]
		if m[2] != e.Env {
			return xerrors.Wrap(ErrParse, fmt.Sprintf("%d 行目: %s の TF_LOCAL_PROFILE の env %s が入口の env %s と違います", n+1, target, m[2], e.Env))
		}
		want := e.Kind.Role(e.Root)
		if e.Kind.EnvOnly() {
			want = e.Kind.EnvRole
		}
		if m[3] != want {
			return xerrors.Wrap(ErrRole, fmt.Sprintf("%d 行目: %s の role %s（登録簿は %s）", n+1, target, m[3], want))
		}
		e.Role = m[3]
		profiles[target]++
	}
	for _, e := range entries {
		if phony[e.Target] != 1 {
			return xerrors.Wrap(ErrParse, fmt.Sprintf("%d 行目: %s の .PHONY の行が %d 行です（1行を期待）", e.Line, e.Target, phony[e.Target]))
		}
		if profiles[e.Target] != 1 {
			return xerrors.Wrap(ErrParse, fmt.Sprintf("%d 行目: %s の TF_LOCAL_PROFILE の行が %d 行です（1行を期待）", e.Line, e.Target, profiles[e.Target]))
		}
	}
	return nil
}

// checkDefines は、入口が使う種別ごとに define CI_<種別> がちょうど1つ在ることを見ます。
// 無い define の $(call) は空に展開され、入口は何もせずに成功します。
func checkDefines(lines []string, entries []Entry) error {
	defines := map[string]int{}
	for _, l := range lines {
		if m := defineRe.FindStringSubmatch(l); m != nil {
			defines[m[1]]++
		}
	}
	for _, e := range entries {
		if n := defines[strings.ToUpper(e.Kind.Name)]; n != 1 {
			return xerrors.Wrap(ErrParse, fmt.Sprintf("%s の define CI_%s が %d 個です（1個を期待）", e.Target, strings.ToUpper(e.Kind.Name), n))
		}
	}
	return nil
}

// ParseRepo はリポジトリ repo の [Makefile] を読んで [Parse] します。
func ParseRepo(repo string) ([]Entry, error) {
	r, err := os.OpenRoot(repo)
	if err != nil {
		return nil, xerrors.Wrap(err, "open "+repo)
	}
	defer func() { _ = r.Close() }()
	data, err := r.ReadFile(Makefile)
	if err != nil {
		return nil, xerrors.Wrap(err, "read "+Makefile)
	}
	entries, err := Parse(string(data))
	if err != nil {
		return nil, xerrors.Wrap(err, Makefile)
	}
	return entries, nil
}

// CheckDeclared は、登録簿のすべての種別が entries に入口を1件以上持つことを見ます。欠けた種別があれば
// [ErrKindAbsent] を返します。
func CheckDeclared(entries []Entry) error {
	return std.checkDeclared(entries)
}

func (r registry) checkDeclared(entries []Entry) error {
	if len(r) == 0 {
		return xerrors.Wrap(errRegistry, "種別が1件もありません")
	}
	var missing []string
	for _, k := range r {
		if !slices.ContainsFunc(entries, func(e Entry) bool { return e.Kind.Name == k.Name }) {
			missing = append(missing, k.Name)
		}
	}
	if len(missing) > 0 {
		return xerrors.Wrap(ErrKindAbsent, strings.Join(missing, ", "))
	}
	return nil
}
