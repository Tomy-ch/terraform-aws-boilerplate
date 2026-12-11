package main

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"terraform-aws-boilerplate/scripts/lib/xerrors"
)

// macieCreateMember は、この入口が起動してよい唯一の書き込みの操作。招待（CreateInvitations）は打たない。組織のアカウントは
// 招待なしに Enabled になる（Macie User Guide）。
const macieCreateMember = "macie2 create-member"

// macieDisconnected は、Amazon Macie API Reference の relationshipStatus の値のうち、委任管理者との関係が終わったか成り立たな
// かった状態。宣言の外のアカウントがこの状態なら判定に使わない。ほかの値（Enabled・Paused・Invited・Created・
// EmailVerificationInProgress・RegionDisabled・AccountSuspended と、一覧に無い値）は、宣言の外のメンバーとして書かずに止める。
var macieDisconnected = []string{"Removed", "Resigned", "EmailVerificationFailed"}

// macieMemberEmails は、-org-profile の管理アカウントの資格情報で組織のアカウントの一覧を読み、members の env ごとのメールを返す。
// アカウントが一覧に無いか、名前が <project>-<env> でないか、ACTIVE でないか、メールが無ければ errPrecondition（書かない）。
// メールは返すだけで、出さない。
func macieMemberEmails(o options, members map[string]string) (map[string]string, error) {
	partition, err := managementPartition(o.orgAWS)
	if err != nil {
		return nil, err
	}

	if partition != "aws" {
		return nil, xerrors.Wrap(errPrecondition, "-org-profile の partition "+partition+" は、Macie を置く partition（aws）ではありません")
	}

	accounts, err := listAccounts(o.orgAWS)
	if err != nil {
		return nil, quietAWS("organizations list-accounts", err)
	}

	emails := map[string]string{}

	for env, id := range members {
		i := slices.IndexFunc(accounts, func(a orgAccount) bool { return a.ID == id })

		switch {
		case i < 0:
			return nil, xerrors.Wrap(errPrecondition, "組織のアカウントの一覧に、"+env+" のアカウントがありません")
		case accounts[i].Name != accountName(o.project, env):
			return nil, xerrors.Wrap(errPrecondition, env+" の ID のアカウントの名前が "+accountName(o.project, env)+" ではありません")
		case accounts[i].State != "ACTIVE":
			return nil, xerrors.Wrap(errPrecondition, accountName(o.project, env)+" が ACTIVE ではありません")
		case accounts[i].Email == "":
			return nil, xerrors.Wrap(errPrecondition, accountName(o.project, env)+" のメールを、組織のアカウントの一覧から読めません")
		}

		emails[env] = accounts[i].Email
	}

	return emails, nil
}

// requireMacieAdmin は、-org-profile の管理アカウントの資格情報で、region の Macie の委任管理者がちょうど security で、ENABLED で
// あることを確かめる。違えば errPrecondition。
func requireMacieAdmin(c *client, region, security string) error {
	var res struct {
		AdminAccounts *[]struct {
			AccountID string `json:"accountId"`
			Status    string `json:"status"`
		} `json:"adminAccounts"`
	}

	if err := c.readIn(region, &res, "macie2", "list-organization-admin-accounts"); err != nil {
		return quietAWS("macie2 list-organization-admin-accounts（"+region+"）", err)
	}

	if res.AdminAccounts == nil {
		return xerrors.Wrap(errAWSResponse, "macie2 list-organization-admin-accounts（"+region+"）: adminAccounts がありません")
	}

	admins := *res.AdminAccounts
	if len(admins) != 1 || admins[0].AccountID != security || admins[0].Status != macieSessionEnabled {
		return xerrors.Wrap(errPrecondition, region+" の Macie の委任管理者が、ENABLED の security のアカウントの1つではありません")
	}

	return nil
}

// readMacieMemberList は、security の資格情報で、region の Macie のメンバーの、アカウントの ID から関係の状態への対応を読む。
// 関係の無くなったアカウントも含める（--only-associated false）。メールは読まない。
func readMacieMemberList(c *client, region string) (map[string]string, error) {
	var res struct {
		Members *[]struct {
			AccountID          string `json:"accountId"`
			RelationshipStatus string `json:"relationshipStatus"`
		} `json:"members"`
	}

	if err := c.readIn(region, &res, "macie2", "list-members", "--only-associated", "false"); err != nil {
		return nil, err
	}

	if res.Members == nil {
		return nil, xerrors.Wrap(errAWSResponse, "macie2 list-members（"+region+"）: members がありません")
	}

	out := map[string]string{}

	for _, m := range *res.Members {
		if !accountID.MatchString(m.AccountID) || m.RelationshipStatus == "" {
			return nil, xerrors.Wrap(errAWSResponse, "macie2 list-members（"+region+"）: accountId か relationshipStatus の読めないメンバーがあります")
		}

		out[m.AccountID] = m.RelationshipStatus
	}

	return out, nil
}

// macieRegionPlan は、1つのリージョンの、足す env・済みの env・足さない理由。
type macieRegionPlan struct {
	region   string
	add      []string
	done     []string
	problems []string
	// ignored は、宣言の外のアカウントのうち関係の無い状態のものの、状態の一覧（判定に使わない）。
	ignored []string
}

// planMacieMembers は、region の現状 current（ID から関係の状態）と、期待するメンバー members（env から ID）から、足す env
// （現状に無いもの）と済みの env（Enabled）を決める。期待するメンバーがほかの状態か、宣言の外のアカウントが関係の続く状態なら、
// problems に足す（書かない）。
func planMacieMembers(region string, members, current map[string]string) macieRegionPlan {
	p := macieRegionPlan{region: region}

	expected := map[string]bool{}

	for _, env := range slices.Sorted(maps.Keys(members)) {
		id := members[env]
		expected[id] = true

		st, ok := current[id]

		switch {
		case !ok:
			p.add = append(p.add, env)
		case st == macieMemberEnabled:
			p.done = append(p.done, env)
		default:
			p.problems = append(p.problems, fmt.Sprintf("%s: %s のメンバーの状態が %s（足さない。状態を読んでから決める）", region, env, shown(statusWord, st)))
		}
	}

	var extra, ignored []string

	for id, st := range current {
		switch {
		case expected[id]:
		case slices.Contains(macieDisconnected, st):
			ignored = append(ignored, st)
		default:
			extra = append(extra, fmt.Sprintf("%s: 宣言の外のアカウントがメンバーとして %s", region, shown(statusWord, st)))
		}
	}

	slices.Sort(extra)
	slices.Sort(ignored)

	p.problems = append(p.problems, extra...)
	p.ignored = ignored

	return p
}

// addMacieMembers は、使うリージョンの各リージョンで、共有のアカウントの ID の一覧の security のほかのアカウントのうち、Macie の
// メンバーでないものを、project の名前の打ち込みを受けてから委任管理者のメンバーに足す（security-tooling/ADR-0403）。
// 前提（security の資格情報、管理アカウントの資格情報、メール、委任管理者、security の session）が崩れているか、期待しない状態の
// メンバーが在れば書かない。すべて Enabled なら書かずに通す。メールは引数にも出力にも載せず、所有者だけが読める一時ファイルで
// aws へ渡す（repository-wide/ADR-0702 決定27）。書き込みの後にすべてを読み直す。
func addMacieMembers(o options, c *client, t *terminal) error {
	caller, err := readCaller(c)
	if err != nil {
		return err
	}

	if err := requireSecurityAccount(o, c); err != nil {
		return err
	}

	org, err := readOrgIdentity(c)
	if err != nil {
		return err
	}

	ids, err := readAccountIDsParameter(c, c.region, "aws", o.project, org.management)
	if err != nil {
		return err
	}

	security, err := requireSecurityCaller(caller.account, ids)
	if err != nil {
		return err
	}

	members, err := macieMembers(ids)
	if err != nil {
		return err
	}

	regions, err := readMacieRegions(o)
	if err != nil {
		return err
	}

	emails, err := macieMemberEmails(o, members)
	if err != nil {
		return err
	}

	plans := make([]macieRegionPlan, 0, len(regions))

	for _, region := range regions {
		if err := requireMacieAdmin(o.orgAWS, region, security); err != nil {
			return err
		}

		st, err := readMacieSessionStatus(c, region)
		if err != nil {
			return quietAWS("macie2 get-macie-session（"+region+"）", err)
		}

		if st != macieSessionEnabled {
			return xerrors.Wrap(errPrecondition, region+" の security の Macie の session が "+shown(statusWord, st)+" です")
		}

		// 組織の設定は security の workload root の apply が置く。その apply の前には足さない。
		on, err := readMacieAutoEnable(c, region)
		if err != nil {
			return quietAWS("macie2 describe-organization-configuration（"+region+"）", err)
		}

		if !on {
			return xerrors.Wrap(errPrecondition, region+" の Macie の組織の設定の autoEnable が true ではありません。security の workload root の apply の後に打ちます")
		}

		current, err := readMacieMemberList(c, region)
		if err != nil {
			return quietAWS("macie2 list-members（"+region+"）", err)
		}

		plans = append(plans, planMacieMembers(region, members, current))
	}

	return applyMacieMembers(o, c, t, plans, members, emails, regions)
}

// applyMacieMembers は、plans を示し、期待しない状態が無く足すものが在れば、打ち込みを受けてから足し、読み直す。
func applyMacieMembers(o options, c *client, t *terminal, plans []macieRegionPlan, members, emails map[string]string, regions []string) error {
	fmt.Fprintf(t.out, "Macie のメンバー（security のアカウント、%s）\n", strings.Join(regions, "・"))

	var problems, pending int

	for _, p := range plans {
		for _, env := range p.done {
			fmt.Fprintf(t.out, "  済み: %s: %s（Enabled）\n", p.region, env)
		}

		for _, env := range p.add {
			fmt.Fprintf(t.out, "  足す: %s: %s\n", p.region, env)
		}

		for _, st := range p.ignored {
			fmt.Fprintf(t.out, "  判定しない: %s: 宣言の外のアカウントが %s\n", p.region, st)
		}

		for _, line := range p.problems {
			fmt.Fprintln(t.out, "❌ "+line)
		}

		problems += len(p.problems)
		pending += len(p.add)
	}

	if problems > 0 {
		return xerrors.Wrap(errPrecondition, "期待しない状態のメンバーがあるので、書きません")
	}

	if pending == 0 {
		fmt.Fprintln(t.out, "✅ すべてのメンバーが Enabled です。足すものはありません")

		return nil
	}

	fmt.Fprintf(t.out, "「足す」の %d 組を、Macie のメンバーに足します（招待はしません。この入口は外せません）\n", pending)

	if err := t.confirm(o.project); err != nil {
		return err
	}

	r := newReport(t.out, "Macie のメンバーを足す")

	if err := createMacieMembers(c, r, plans, members, emails); err != nil {
		return err
	}

	for _, region := range regions {
		current, err := readMacieMemberList(c, region)
		if err != nil {
			r.ng(region + ": 足した後を読めない（" + quietAWS("読み取り", err).Error() + "）")

			continue
		}

		for _, env := range slices.Sorted(maps.Keys(members)) {
			st, ok := current[members[env]]
			if !ok {
				r.ng("足した後: " + region + ": " + env + " がメンバーにない")

				continue
			}

			r.check(st == macieMemberEnabled, "足した後: "+region+": "+env+" のメンバーの状態が "+shown(statusWord, st))
		}
	}

	return r.result()
}

// createMacieMembers は、plans の足す組を順に CreateMember で足す。失敗したら止め、足した組と残りの組を出す（打ち直すと、
// 読み取りからやり直す）。中断のシグナルは、その error を返す。
func createMacieMembers(c *client, r *report, plans []macieRegionPlan, members, emails map[string]string) error {
	type pair struct{ region, env string }

	var all []pair

	for _, p := range plans {
		for _, env := range p.add {
			all = append(all, pair{p.region, env})
		}
	}

	for i, x := range all {
		input := map[string]any{"account": map[string]string{"accountId": members[x.env], "email": emails[x.env]}}

		err := c.writeSecretIn(x.region, input, "macie2", "create-member")
		if xerrors.Is(err, errInterrupted) {
			// 中断と書き込みの失敗が重なると、aws の stderr（メールを含みうる）が error に混じる。その本文を返さない。
			if xerrors.Is(err, errAWSFailed) {
				return xerrors.Wrap(errInterrupted, x.region+": "+x.env+" の登録の結果は未確定です。make setup-security-tooling-macie-check で確かめてください")
			}

			return err
		}

		if err != nil {
			r.ng(x.region + ": " + x.env + " を足せない（" + quietAWS(macieCreateMember, err).Error() + "）")

			for _, rest := range all[i+1:] {
				fmt.Fprintf(r.w, "  残り: %s: %s\n", rest.region, rest.env)
			}

			return nil
		}

		r.check(true, x.region+": "+x.env+" を足した")
	}

	return nil
}
