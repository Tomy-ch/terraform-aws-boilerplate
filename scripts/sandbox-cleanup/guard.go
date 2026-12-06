package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/leftover"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/publicdiag"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

const (
	// guardFile は、guard が確かめた値を nuke へ渡す、作業ディレクトリの非公開の作業ファイル。
	guardFile = "guard.json"
	// accountIDsParameter は、管理アカウントが RAM で組織へ共有するアカウントの ID の一覧の parameter の名前の、project の
	// 後ろ（organization-baseline の internal/account-ids、ADR-0605）。
	accountIDsParameter = "/organization-baseline/account-ids"
	// sandboxEnv は、掃除する検証の器の env（ADR-0401 決定14）。
	sandboxEnv = "sandbox"
	// recordTTL は、guard と nuke が読む作業ファイル（照合の余剰と確認の記録）の古さの上限。同じ job の中の前の目的が
	// 書いたものだけを読む。
	recordTTL = time.Hour
	// maxAlias は、IAM の account alias の長さの上限。
	maxAlias = 63
)

// defaultBlocklistTerm は、aws-nuke が blocklist-terms に必ず足す語（no-blocklist-terms-default を書かないので残る）。
const defaultBlocklistTerm = "prod"

var (
	partitionPattern = regexp.MustCompile(`^aws(?:-[a-z]+)*$`)
	digestPattern    = regexp.MustCompile(`^[0-9a-f]{64}$`)
	termPattern      = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)

	errGuard = xerrors.New("❌ 確認の記録を読めません")
)

// guardRecord は、guard が確かめた sandbox の値と、guard が確かめた余剰の作業ファイルのバイト列の SHA-256。nuke は
// aws-nuke の accounts・blocklist・blocklist-terms をここから組み、余剰の作業ファイルが guard の読んだものと同じかを
// LeftoversSHA256 で確かめる。
type guardRecord struct {
	Region          string    `json:"region"`
	Profile         string    `json:"profile"`
	Project         string    `json:"project"`
	Account         string    `json:"account"`
	Blocklist       []string  `json:"blocklist"`
	BlocklistTerms  []string  `json:"blocklist_terms"`
	LeftoversSHA256 string    `json:"leftovers_sha256"`
	CheckedAt       time.Time `json:"checked_at"`
}

func aliasFor(project, account string) string {
	return project + "-" + sandboxEnv + "-" + account
}

// invalid は、記録が guard の不変条件に当たらない理由を返します。当たれば空文字を返す。blocklist は重なりの無い昇順の
// 12桁の ID で、空でなく sandbox を含まない。blocklist-terms は重なりの無い昇順で、alias がどの語も含まない。
func (g guardRecord) invalid() string {
	switch {
	case !publicdiag.IsRegion(g.Region):
		return "region"
	case g.Profile == "" || strings.ContainsAny(g.Profile, " \t\n"):
		return "profile"
	case !projectPattern.MatchString(g.Project) || len(aliasFor(g.Project, g.Account)) > maxAlias:
		return "project"
	case !accountPattern.MatchString(g.Account):
		return "account"
	case len(g.Blocklist) == 0 || slices.Contains(g.Blocklist, g.Account) || !sortedUnique(g.Blocklist):
		return "blocklist"
	case g.BlocklistTerms == nil || !sortedUnique(g.BlocklistTerms) || containsTerm(aliasFor(g.Project, g.Account), g.BlocklistTerms):
		return "blocklist_terms"
	case !digestPattern.MatchString(g.LeftoversSHA256):
		return "leftovers_sha256"
	case g.CheckedAt.IsZero():
		return "checked_at"
	}

	for _, id := range g.Blocklist {
		if !accountPattern.MatchString(id) {
			return "blocklist"
		}
	}

	for _, t := range g.BlocklistTerms {
		if !termPattern.MatchString(t) {
			return "blocklist_terms"
		}
	}

	return ""
}

func sortedUnique(values []string) bool {
	return slices.IsSorted(values) && len(slices.Compact(slices.Clone(values))) == len(values)
}

// containsTerm は、alias が terms か aws-nuke の既定の語のどれかを含むかを返します（aws-nuke と同じく小文字で比べる）。
func containsTerm(alias string, terms []string) bool {
	lower := strings.ToLower(alias)

	return slices.ContainsFunc(append(slices.Clone(terms), defaultBlocklistTerm), func(t string) bool { return strings.Contains(lower, t) })
}

// readGuard は、作業ディレクトリの確認の記録を読みます。無いか、読めないか、知らない欄・2つ目の値があるか、不変条件に
// 当たらなければ errGuard にする。
func readGuard(readFile func(string) ([]byte, error), work string) (guardRecord, error) {
	raw, err := readFile(filepath.Join(work, guardFile))
	if errors.Is(err, fs.ErrNotExist) {
		return guardRecord{}, xerrors.Wrap(errGuard, "guard の記録が無い（guard が通っていない）")
	}

	if err != nil {
		return guardRecord{}, errGuard
	}

	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()

	var g guardRecord
	if err := dec.Decode(&g); err != nil {
		return guardRecord{}, errGuard
	}

	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return guardRecord{}, xerrors.Wrap(errGuard, "値が2つ以上あります")
	}

	if reason := g.invalid(); reason != "" {
		return guardRecord{}, xerrors.Wrap(errGuard, reason)
	}

	return g, nil
}

// awsJSON は、aws を profile・region・JSON の出力で起動し、応答の object を v へ読みます。null と object でない応答は、
// 読む先をゼロ値のまま成功させるので errResponse にする。
func (j *job) awsJSON(v any, args ...string) error {
	raw, err := j.d.aws(append(args, "--profile", j.o.profile, "--region", j.o.region, "--output", "json")...)
	if err != nil {
		return err
	}

	if b := bytes.TrimSpace(raw); len(b) == 0 || b[0] != '{' || json.Unmarshal(b, v) != nil {
		return xerrors.Wrap(errResponse, strings.Join(args[:2], " "))
	}

	return nil
}

// guardValues は、guard が aws から読んだ値。
type guardValues struct {
	caller     string
	partition  string
	management string
	ids        map[string]string
	aliases    []string
}

// readGuardValues は、呼び出し元・管理アカウント・共有の parameter・account alias を読みます。読めないか、欄が無いか
// 形に当たらない値は errResponse にする（0件や空として読まない）。
func (j *job) readGuardValues() (guardValues, error) {
	var v guardValues

	var caller struct {
		Account string `json:"Account"`
		Arn     string `json:"Arn"`
	}

	if err := j.awsJSON(&caller, "sts", "get-caller-identity"); err != nil {
		return v, err
	}

	arn := strings.Split(caller.Arn, ":")
	if !accountPattern.MatchString(caller.Account) || len(arn) < 6 || arn[0] != "arn" || !partitionPattern.MatchString(arn[1]) || arn[4] != caller.Account {
		return v, xerrors.Wrap(errResponse, "sts get-caller-identity: 呼び出し元のアカウントと partition を読めません")
	}

	v.caller, v.partition = caller.Account, arn[1]

	var org struct {
		Organization struct {
			MasterAccountID string `json:"MasterAccountId"`
		} `json:"Organization"`
	}

	if err := j.awsJSON(&org, "organizations", "describe-organization"); err != nil {
		return v, err
	}

	if !accountPattern.MatchString(org.Organization.MasterAccountID) {
		return v, xerrors.Wrap(errResponse, "organizations describe-organization: 管理アカウントの ID を読めません")
	}

	v.management = org.Organization.MasterAccountID

	name := "arn:" + v.partition + ":ssm:" + j.o.region + ":" + v.management + ":parameter/" + j.o.project + accountIDsParameter

	var param struct {
		Parameter struct {
			Value *string `json:"Value"`
		} `json:"Parameter"`
	}

	if err := j.awsJSON(&param, "ssm", "get-parameter", "--name", name); err != nil {
		return v, err
	}

	ids, err := parseAccountIDs(param.Parameter.Value)
	if err != nil {
		return v, err
	}

	v.ids = ids

	var aliases struct {
		AccountAliases []string `json:"AccountAliases"`
	}

	if err := j.awsJSON(&aliases, "iam", "list-account-aliases"); err != nil {
		return v, err
	}

	if aliases.AccountAliases == nil {
		return v, xerrors.Wrap(errResponse, "iam list-account-aliases: AccountAliases がありません")
	}

	v.aliases = aliases.AccountAliases

	return v, nil
}

// parseAccountIDs は、共有の parameter の値（env から ID への JSON）を読みます。値が無いか、空か、env の名前か ID の形に
// 当たらないか、sandbox が無ければ errResponse にする。
func parseAccountIDs(value *string) (map[string]string, error) {
	var ids map[string]string
	if value == nil || json.Unmarshal([]byte(*value), &ids) != nil || len(ids) == 0 {
		return nil, xerrors.Wrap(errResponse, "ssm get-parameter: アカウントの ID の一覧を読めません")
	}

	for env, id := range ids {
		if !termPattern.MatchString(env) || !accountPattern.MatchString(id) {
			return nil, xerrors.Wrap(errResponse, "ssm get-parameter: アカウントの ID の一覧に env の名前か ID の形に当たらない値があります")
		}
	}

	if _, ok := ids[sandboxEnv]; !ok {
		return nil, xerrors.Wrap(errResponse, "ssm get-parameter: アカウントの ID の一覧に "+sandboxEnv+" がありません")
	}

	return ids, nil
}

// guard は、前の確認の記録と目的の結果を置き直し、照合の余剰を読んでから、aws の読み取りで sandbox の三者の一致・alias・
// blocklist と、照合の余剰の alias の参照先を確かめ、すべて当たれば、読んだ余剰の SHA-256 とともに確認の記録を書きます。
// 余剰が readLeftovers の前提に当たらないか、region が -region と違えば、aws を起動せずに errPrecondition にする。
func (j *job) guard() error {
	if err := resetResults(j.d, j.o.work); err != nil {
		return err
	}

	if err := j.d.remove(filepath.Join(j.o.work, guardFile)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return xerrors.Wrap(errPrecondition, "前の確認の記録を消せません")
	}

	s, digest, err := readLeftovers(j.d.readFile, j.o.work, j.d.now())
	if err != nil {
		return err
	}

	if s.Region != j.o.region {
		return xerrors.Wrap(errPrecondition, "余剰の region が -region と違います")
	}

	v, err := j.readGuardValues()
	if err != nil {
		return err
	}

	g := guardRecord{Region: j.o.region, Profile: j.o.profile, Project: j.o.project, Account: v.caller, LeftoversSHA256: digest, CheckedAt: j.d.now().UTC()}

	sandbox := v.ids[sandboxEnv]

	j.check(v.caller == j.o.expectedAccount, "呼び出し元のアカウントが、期待のアカウント（-expected-account）と一致する")
	j.check(sandbox == v.caller, "共有の parameter の "+sandboxEnv+" のアカウントが、呼び出し元のアカウントと一致する")
	j.check(v.management != v.caller, "呼び出し元のアカウントが管理アカウントでない")

	blocklist := []string{v.management}
	terms := []string{}

	for env, id := range v.ids {
		if env != sandboxEnv {
			blocklist = append(blocklist, id)
			terms = append(terms, env)
		}
	}

	slices.Sort(blocklist)
	slices.Sort(terms)
	g.Blocklist, g.BlocklistTerms = slices.Compact(blocklist), terms

	j.check(!slices.Contains(g.Blocklist, sandbox) && !slices.Contains(g.Blocklist, v.caller),
		fmt.Sprintf("blocklist（ほかの env と管理アカウント）が %d 件で、%s と呼び出し元のアカウントを含まない", len(g.Blocklist), sandboxEnv))

	alias := aliasFor(j.o.project, v.caller)
	j.check(len(v.aliases) == 1 && v.aliases[0] == alias, fmt.Sprintf("account alias が <project>-%s-<アカウントの ID> の1つだけ（alias は %d 件）", sandboxEnv, len(v.aliases)))
	j.check(!containsTerm(alias, terms), "account alias が blocklist の語（ほかの env の名前と "+defaultBlocklistTerm+"）を含まない")

	if j.r.ng {
		return nil
	}

	if err := j.checkAliasTargets(s); err != nil {
		return err
	}

	if j.r.ng {
		return nil
	}

	if reason := g.invalid(); reason != "" {
		return xerrors.Wrap(errGuard, reason)
	}

	raw, err := json.Marshal(g)
	if err != nil {
		return xerrors.Wrap(errGuard, "確認の記録を組めません")
	}

	if err := j.d.writeFile(filepath.Join(j.o.work, guardFile), raw, 0o600); err != nil {
		return xerrors.Wrap(errPrecondition, "確認の記録を書けません")
	}

	return nil
}

// check は、ok なら text を ✅ の行で、そうでなければ ❌ の行で出します。
func (j *job) check(ok bool, text string) {
	if ok {
		j.r.ok(text)

		return
	}

	j.r.fail(text)
}

// checkAliasTargets は、照合の余剰 s の alias の、いまの参照先の鍵が、照合が所有の根拠を確かめた参照先と同じかを、aws の
// 読み取り（kms list-aliases）で確かめます。aws-nuke（v3.69.1）の KMSAlias は参照先の鍵を一覧の行に出さない（TargetKeyID を
// 埋めない）ので、dry-run の照らし合わせは alias の名前しか比べられない。参照先は nuke の直前の目的であるここで確かめ、
// 違うか、alias が無くなっていれば NG にする。一覧を読めなければ errResponse にする。
func (j *job) checkAliasTargets(s leftover.Set) error {
	if len(s.Aliases) == 0 {
		j.r.ok("照合の余剰に alias が無い（参照先を確かめる alias が無い）")

		return nil
	}

	current, err := j.aliasTargets()
	if err != nil {
		return err
	}

	differs := 0

	for _, a := range s.Aliases {
		if target, ok := current[a.Name]; !ok || target != a.Target {
			differs++
		}
	}

	j.check(differs == 0, fmt.Sprintf("照合の余剰の alias の参照先が、いまの参照先と同じ（%d 件のうち違うか無いもの %d 件）", len(s.Aliases), differs))

	return nil
}

// aliasTargets は、region の alias の名前から参照先の鍵の ID への対応を読みます。一覧の欄が無いか、名前の無い要素か、
// 同じ名前が2つあれば errResponse にする。参照先の無い alias は空文字にする。
func (j *job) aliasTargets() (map[string]string, error) {
	var body struct {
		Aliases *[]struct {
			AliasName   *string `json:"AliasName"`
			TargetKeyID string  `json:"TargetKeyId"`
		} `json:"Aliases"`
	}

	if err := j.awsJSON(&body, "kms", "list-aliases"); err != nil {
		return nil, err
	}

	if body.Aliases == nil {
		return nil, xerrors.Wrap(errResponse, "kms list-aliases: Aliases がありません")
	}

	targets := map[string]string{}

	for _, a := range *body.Aliases {
		if a.AliasName == nil {
			return nil, xerrors.Wrap(errResponse, "kms list-aliases: AliasName がありません")
		}

		if _, ok := targets[*a.AliasName]; ok {
			return nil, xerrors.Wrap(errResponse, "kms list-aliases: 同じ alias が2つあります")
		}

		targets[*a.AliasName] = a.TargetKeyID
	}

	return targets, nil
}
