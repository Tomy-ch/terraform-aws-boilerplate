package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"terraform-aws-boilerplate/scripts/lib/branchdecl"
	"terraform-aws-boilerplate/scripts/lib/cientry"
	"terraform-aws-boilerplate/scripts/lib/workflow"
	"terraform-aws-boilerplate/scripts/lib/xerrors"
)

// 分岐のパターンの単一宣言（ADR-0603 決定1）。読み方と検証は branchdecl が持つ。
type branches = branchdecl.Branches

// environment は、デプロイの environment 1件の宣言（ADR-0603 決定4）。
// パターンは持たず、deploy_from が種類を名指す。展開は branches から行う（同 決定3）。
type environment struct {
	Name       string `json:"name"`
	DeployFrom string `json:"deploy_from"`
	// CanAdminsBypass は省略を許さないためにポインタで受ける。
	CanAdminsBypass *bool `json:"can_admins_bypass"`
	// Reviewers は承認者（ADR-0603 決定46）。省略と空の一覧を分けるためにポインタで受ける。値は記号
	// [reviewerRepositoryOwner] だけで、適用と突合がリポジトリの所有者の ID に解く。
	Reviewers *[]string `json:"reviewers"`
}

const reviewerRepositoryOwner = "repository-owner"

// opsApproveRole は、ops-migrate の承認だけの run が使う environment の接尾辞。role を持たないので登録簿（cientry）には
// 無く、対になる apply の environment（[opsApplyRole]）から導く。
const opsApproveRole = "ops-approve"

const (
	deployFromProtected    = "protected"
	deployFromProtectedPR  = "protected-and-pull-requests"
	deployFromDeployBranch = "deploy-branch"
	deployFromAny          = "any"
)

// pullRequestRef は、plan の environment が Pull Request の job を通すために許す ref。宣言の値ではなく GitHub が Pull Request の run に与える ref の形である。
const pullRequestRef = "refs/pull/*/merge"

var (
	errDeclaration      = branchdecl.ErrDeclaration
	errEmptyDeclaration = branchdecl.ErrEmpty
)

var environmentKeys = map[string]bool{"name": true, "deploy_from": true, "can_admins_bypass": true, "reviewers": true}

func opsApplyRole() string {
	k, _ := cientry.Lookup(cientry.OpsApply)
	return k.EnvRole
}

func approvePair(name string) (string, bool) {
	base, ok := strings.CutSuffix(name, "-"+opsApproveRole)
	if !ok {
		return "", false
	}
	pair := base + "-" + opsApplyRole()
	if env, role, ok := cientry.SplitEnvironment(pair); !ok || env != base || role != opsApplyRole() {
		return "", false
	}
	return pair, true
}

func requiresReviewers(name string) bool {
	if _, ok := approvePair(name); ok {
		return true
	}
	env, role, ok := cientry.SplitEnvironment(name)
	return ok && role == opsApplyRole() && !cientry.OpsMergeApproved(env)
}

// mergeApprovedEnv は、name が、デプロイブランチの merge を承認とする env（[cientry.OpsMergeApproved]）の ops-migrate の
// apply か承認の environment なら、その env を返します（ADR-0603 決定46）。
func mergeApprovedEnv(name string) (string, bool) {
	if pair, ok := approvePair(name); ok {
		name = pair
	}
	env, role, ok := cientry.SplitEnvironment(name)
	if !ok || role != opsApplyRole() || !cientry.OpsMergeApproved(env) {
		return "", false
	}
	return env, true
}

func envBase(name string) (string, bool) {
	if pair, ok := approvePair(name); ok {
		name = pair
	}
	return identityBase(name)
}

func validateReviewers(e environment) error {
	if env, ok := mergeApprovedEnv(e.Name); ok {
		if _, approve := approvePair(e.Name); approve {
			return xerrors.Wrapf(errDeclaration, "environment %q は宣言できません（env %s はデプロイブランチの merge を承認とし、承認の environment を持ちません）", e.Name, env)
		}
		if e.Reviewers != nil {
			return xerrors.Wrapf(errDeclaration, "environment %q は reviewers を持てません（env %s はデプロイブランチの merge を承認とします）", e.Name, env)
		}
		return nil
	}
	if !requiresReviewers(e.Name) {
		if e.Reviewers != nil {
			return xerrors.Wrapf(errDeclaration, "environment %q は reviewers を持てません（持てるのは ops-migrate の apply と承認の environment だけです）", e.Name)
		}
		return nil
	}
	if e.Reviewers == nil || !slices.Equal(*e.Reviewers, []string{reviewerRepositoryOwner}) {
		return xerrors.Wrapf(errDeclaration, "environment %q の reviewers は [%q] でなければなりません", e.Name, reviewerRepositoryOwner)
	}
	return nil
}

func checkApprovePairs(envs []environment) error {
	names := map[string]bool{}
	for _, e := range envs {
		names[e.Name] = true
	}
	var missing []string
	for _, e := range envs {
		if pair, ok := approvePair(e.Name); ok && !names[pair] {
			missing = append(missing, pair)
		}
		if base, role, ok := cientry.SplitEnvironment(e.Name); ok && role == opsApplyRole() && !cientry.OpsMergeApproved(base) && !names[base+"-"+opsApproveRole] {
			missing = append(missing, base+"-"+opsApproveRole)
		}
	}
	if len(missing) > 0 {
		return xerrors.Wrapf(errDeclaration, "対になる environment %s が宣言にありません", strings.Join(missing, ", "))
	}
	return nil
}

// vulnerabilityReporting は、Private Vulnerability Reporting の宣言（ADR-0603 決定4）。
type vulnerabilityReporting struct {
	// Enabled は省略と null を許さないためにポインタで受ける。
	Enabled *bool `json:"enabled"`
}

var vulnerabilityReportingKeys = map[string]bool{"enabled": true}

func readVulnerabilityReporting(path string) (bool, error) {
	var v vulnerabilityReporting
	if err := branchdecl.DecodeStrict(path, &v, vulnerabilityReportingKeys); err != nil {
		return false, err
	}
	if v.Enabled == nil {
		return false, xerrors.Wrapf(errDeclaration, "%s: enabled がありません", path)
	}
	return *v.Enabled, nil
}

// readEnvironments は environment の宣言を読み、検証します。
func readEnvironments(path string) ([]environment, error) {
	var envs []environment
	if err := branchdecl.DecodeStrict(path, &envs, environmentKeys); err != nil {
		return nil, err
	}
	if err := rejectNullReviewers(path); err != nil {
		return nil, err
	}
	if err := validateEnvironments(envs); err != nil {
		return nil, xerrors.Wrapf(err, "%s", path)
	}
	return envs, nil
}

// rejectNullReviewers は、path の宣言のどれかの environment が reviewers に null を書いていれば errDeclaration を返します。
// encoding/json は null を省略と同じ nil にするので、承認者を持てない environment（省略だけが正しい形）に書いた null が
// 省略として通る。
func rejectNullReviewers(path string) error {
	src, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return xerrors.Wrapf(err, "%s の読み取り", path)
	}
	var raw []map[string]json.RawMessage
	if err := json.Unmarshal(src, &raw); err != nil {
		return xerrors.Wrapf(errDeclaration, "%s: %v", path, err)
	}
	for i, e := range raw {
		if v, ok := e["reviewers"]; ok && string(bytes.TrimSpace(v)) == "null" {
			return xerrors.Wrapf(errDeclaration, "%s: %d 件目の environment の reviewers が null です。承認者を持たないなら reviewers を書かないでください", path, i+1)
		}
	}
	return nil
}

// validateEnvironments は、名前の接尾辞と deploy_from の対応（ADR-0602 決定14）を宣言の側で固定します。
func validateEnvironments(envs []environment) error {
	if len(envs) == 0 {
		return errEmptyDeclaration
	}
	seen := map[string]bool{}
	for _, e := range envs {
		if e.Name == "" {
			return xerrors.Wrap(errDeclaration, "name が空の environment があります")
		}
		if seen[e.Name] {
			return xerrors.Wrapf(errDeclaration, "environment %q が重複しています", e.Name)
		}
		seen[e.Name] = true
		switch e.DeployFrom {
		case deployFromProtected, deployFromProtectedPR, deployFromAny:
		case deployFromDeployBranch:
			if _, ok := envBase(e.Name); !ok {
				return xerrors.Wrapf(errDeclaration, "environment %q は deployment-identity の env の名前ではないので deploy_from %q を使えません", e.Name, e.DeployFrom)
			}
		default:
			return xerrors.Wrapf(errDeclaration, "environment %q の deploy_from %q", e.Name, e.DeployFrom)
		}
		if e.CanAdminsBypass == nil || *e.CanAdminsBypass {
			return xerrors.Wrapf(errDeclaration, "environment %q の can_admins_bypass は false でなければなりません", e.Name)
		}
		if want, ok := requiredDeployFrom(e.Name); ok && e.DeployFrom != want {
			return xerrors.Wrapf(errDeclaration, "environment %q の deploy_from は %q でなければなりません", e.Name, want)
		}
		if err := validateReviewers(e); err != nil {
			return err
		}
	}
	return checkApprovePairs(envs)
}

func requiredDeployFrom(name string) (string, bool) {
	if pair, ok := approvePair(name); ok {
		name = pair
	}
	_, suffix, ok := splitIdentity(name)
	switch {
	case !ok:
		return "", false
	case isPullRequestSuffix(suffix):
		return deployFromProtectedPR, true
	default:
		return deployFromDeployBranch, true
	}
}

// rulesetIncludes は、保護対象の全集合（common の conditions.ref_name.include に置く値）を返します。
// 線は階層をまたいで保護する。
func rulesetIncludes(b branches) []string {
	out := make([]string, 0, len(b.Deploy)+len(b.Lines.Prefixes()))
	for _, name := range b.DeployNames() {
		out = append(out, "refs/heads/"+name)
	}
	for _, prefix := range b.Lines.Prefixes() {
		out = append(out, "refs/heads/"+prefix+"**/*")
	}
	return out
}

// workflow の印 `# branch-set: <集合>` が名指す集合。
const (
	// setRuleset は、ruleset が保護する集合（デプロイブランチと各線）。
	setRuleset = "ruleset"
	setDeploy  = workflow.SetDeploy
	setLines   = workflow.SetLines
	// setGate は、線の ruleset の対象（env を持たないデプロイブランチと各線。[linesIncludes] と同じ集合）。
	setGate = "gate"
	// setDeployEnv は、env を持つデプロイブランチの集合（ruleset deploy-<branch> の対象を合わせたもの）。
	setDeployEnv = "deploy-env"
)

// deployNamesByEnv は、env を持つ（withEnv が真）か持たないデプロイブランチの名前を宣言の順に返します。
func deployNamesByEnv(b branches, withEnv bool) []string {
	var out []string
	for _, d := range b.Deploy {
		if (d.Env != "") == withEnv {
			out = append(out, d.Branch)
		}
	}
	return out
}

// triggerPatterns は、workflow の on.<event>.branches に置く集合 set の値を返します。線は ruleset と同じく
// 階層をまたぐ（<prefix>**）。
func triggerPatterns(b branches, set string) ([]string, error) {
	var out []string
	switch set {
	case setRuleset:
		out = append(out, b.DeployNames()...)
		out = append(out, lineGlobs(b)...)
	case setDeploy:
		out = append(out, b.DeployNames()...)
	case setLines:
		out = append(out, lineGlobs(b)...)
	case setGate:
		out = append(out, deployNamesByEnv(b, false)...)
		out = append(out, lineGlobs(b)...)
	case setDeployEnv:
		out = append(out, deployNamesByEnv(b, true)...)
	default:
		env, ok := workflow.DeployEnvOf(set)
		if !ok {
			return nil, xerrors.Wrapf(errBranchSet, "未知の集合 %q（%s / %s / %s / %s / %s / %s<env>）", set, setRuleset, setDeploy, setLines, setGate, setDeployEnv, workflow.SetDeployEnvOf)
		}
		d, found := b.DeployForEnv(env)
		if !found {
			return nil, xerrors.Wrapf(errBranchSet, "集合 %q の env %q を apply するデプロイブランチがありません", set, env)
		}
		out = append(out, d.Branch)
	}
	if len(out) == 0 {
		return nil, xerrors.Wrapf(errBranchSet, "集合 %s の展開が0件です", set)
	}
	return out, nil
}

func lineGlobs(b branches) []string {
	prefixes := b.Lines.Prefixes()
	out := make([]string, 0, len(prefixes))
	for _, p := range prefixes {
		out = append(out, p+"**")
	}
	return out
}

// environmentPatterns は、environment の deploy_from を deployment branch policy のパターンへ展開します。
// any は policy を持たないので nil を返す。deploy-branch は、名前の env のデプロイブランチ1つだけを許す。
// env のデプロイブランチが宣言に在ることは checkDeployEnvs が先に確かめる。
func environmentPatterns(b branches, e environment) []string {
	switch e.DeployFrom {
	case deployFromAny:
		return nil
	case deployFromDeployBranch:
		env, _ := envBase(e.Name)
		if d, ok := b.DeployForEnv(env); ok {
			return []string{d.Branch}
		}
		return []string{}
	}
	out := make([]string, 0, len(b.Deploy)+len(b.Lines.Prefixes())+1)
	out = append(out, b.DeployNames()...)
	for _, prefix := range b.Lines.Prefixes() {
		out = append(out, prefix+"*")
	}
	if e.DeployFrom == deployFromProtectedPR {
		out = append(out, pullRequestRef)
	}
	return out
}

// predecessorEnvs は、prd の昇格の先行（prd のデプロイブランチの after）が名指すべきデプロイブランチの env。本番と同じ
// workload の構成を持ち、prd より先に同じ head を apply する env だけを置く。admin・security・log-archive を
// 先行にすると、prd へ入る木を prd と同じ構成で先に当てたことにならない。
var predecessorEnvs = []string{"dev", "stg"}

// promotionEnv は、昇格の先行を求める env（本番）。
const promotionEnv = "prd"

// validatePromotionOrder は、prd のデプロイブランチが在るとき、それが after を持ち、その集合が predecessorEnvs の env の
// デプロイブランチとちょうど一致することを確かめます。先行の env のデプロイブランチが欠けていても、prd が在る限り拒む
// （検査の対象を消すことで必須を外せないようにする）。prd のデプロイブランチが無い宣言は、after を持たないことだけを見る
// （after を持てるのは release_base の要素だけで、branchdecl が確かめる）。
func validatePromotionOrder(b branchdecl.Branches) error {
	prd, ok := b.DeployForEnv(promotionEnv)
	if !ok {
		for _, d := range b.Deploy {
			if d.After != nil {
				return xerrors.Wrapf(branchdecl.ErrDeclaration, "%s は after を持つが、env %s のデプロイブランチがありません", d.Branch, promotionEnv)
			}
		}
		return nil
	}
	var want []string
	for _, env := range predecessorEnvs {
		d, ok := b.DeployForEnv(env)
		if !ok {
			return xerrors.Wrapf(branchdecl.ErrDeclaration, "env %s のデプロイブランチ %s の先行になる env %s のデプロイブランチがありません", promotionEnv, prd.Branch, env)
		}
		want = append(want, d.Branch)
	}
	got := slices.Clone(prd.After)
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		return xerrors.Wrapf(branchdecl.ErrDeclaration, "%s の after %v は、先行 %v とちょうど一致しなければなりません", prd.Branch, prd.After, want)
	}
	return nil
}
