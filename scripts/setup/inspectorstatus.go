package main

import (
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"

	"terraform-aws-boilerplate/scripts/lib/xerrors"
)

// showInspectorStatus は、Inspector の有効化の policy を付ける前と後の観測: 判定せずに、Root での INSPECTOR_POLICY の状態と、
// 委任管理者から読んだリージョンごとの自動の有効化・関連づけ・scan type ごとの状態を出す。Root で ENABLED のときだけ、
// 管理アカウントを除く ACTIVE のアカウントの実効の policy の有無も出す。アカウントごとの失敗は無効と読まずに失敗として
// 出し、宣言の scan type の状態を1つも読めなければ errAWSResponse。
func showInspectorStatus(o options, c *client, w io.Writer, org organization) error {
	d, err := readInspectorDecl(o)
	if err != nil {
		return err
	}

	world, err := readInspectorWorld(o, c, d, org)
	if err != nil {
		return err
	}

	root, err := readRoot(o.orgAWS)
	if err != nil {
		return quietAWS("organizations list-roots", err)
	}

	status, err := inspectorPolicyTypeStatus(root)
	if err != nil {
		return err
	}

	fmt.Fprintln(w, "# Inspector の観測（判定しない）")
	fmt.Fprintf(w, "Root での %s の状態: %s\n", inspectorPolicyType, status)
	fmt.Fprintf(w, "読むリージョン: %d（%s）\n", len(world.regions), strings.Join(world.regions, "・"))

	if status == "ENABLED" {
		for _, a := range world.accounts {
			_, found, err := readInspectorEffective(o.orgAWS, a.ID, world.names[a.ID])
			if err != nil {
				return err
			}

			fmt.Fprintf(w, "実効の Inspector の policy: %s: %s\n", world.names[a.ID], map[bool]string{true: "在る", false: "無い"}[found])
		}
	}

	read := 0

	for _, region := range world.regions {
		auto, err := readAutoEnable(c, region)
		if err != nil {
			return err
		}

		members, err := readInspectorMembers(c, region)
		if err != nil {
			return err
		}

		states, err := readInspectorStates(c, region, world.ids(), nil)
		if err != nil {
			return err
		}

		fmt.Fprintf(w, "## %s（自動の有効化: %s）\n", region, auto)

		for _, a := range world.accounts {
			s := states[a.ID]

			relation := members[a.ID]
			if relation == "" {
				relation = "一覧に無い"
			}

			if s.failed != "" {
				fmt.Fprintf(w, "  %s: 関連づけ %s、状態を読めない（%s）\n", world.names[a.ID], relation, s.failed)

				continue
			}

			for _, scan := range d.scans {
				if s.status[scan.field] != "" {
					read++

					break
				}
			}

			fmt.Fprintf(w, "  %s: 関連づけ %s、%s\n", world.names[a.ID], relation, formatStatus(d, s))
		}
	}

	if read == 0 {
		return xerrors.Wrap(errAWSResponse, "inspector2 batch-get-account-status: どのリージョンのどのアカウントの scan type の状態も読めませんでした")
	}

	return nil
}

// formatStatus は、scan type の欄を宣言の順に、無い欄は「欄が無い」として並べる。
func formatStatus(d inspectorDecl, s inspectorAccountState) string {
	parts := make([]string, 0, len(d.scans))

	for _, scan := range d.scans {
		st := s.status[scan.field]
		if st == "" {
			st = "欄が無い"
		}

		parts = append(parts, scan.field+"="+st)
	}

	return strings.Join(parts, " ")
}

// readAutoEnable は、委任管理者の組織の設定のうち、新しいメンバーで自動で有効にする scan type の欄を、真のものだけ並べる。
func readAutoEnable(c *client, region string) (string, error) {
	var resp struct {
		AutoEnable *map[string]bool `json:"autoEnable"`
	}

	if err := c.readIn(region, &resp, "inspector2", "describe-organization-configuration"); err != nil {
		return "", quietAWS("inspector2 describe-organization-configuration（"+region+"）", err)
	}

	if resp.AutoEnable == nil {
		return "", xerrors.Wrap(errAWSResponse, "inspector2 describe-organization-configuration（"+region+"）: autoEnable がありません")
	}

	var on []string

	for k, v := range *resp.AutoEnable {
		if v {
			on = append(on, k)
		}
	}

	slices.Sort(on)

	if len(on) == 0 {
		return "すべて false", nil
	}

	return strings.Join(on, "・") + " が true", nil
}

// showInspectorMemberStatus は、メンバーの側の観測: 資格情報が ACTIVE の <project>-<env> のアカウントのものであることを
// 確かめてから、Inspector の service-linked role の有無と、宣言のリージョンのそれぞれの registry のスキャンの設定の種類と
// 規則（頻度と filter）を、判定せずに出す。リージョンの宣言が空なら errDeclShape、読み取りに失敗するか、規則の頻度か
// filter の値か種類が欠けていれば、その場で止まる。
func showInspectorMemberStatus(o options, c *client, w io.Writer) error {
	shape, err := readInspectorShape(o)
	if err != nil {
		return err
	}

	want := accountName(o.project, o.env)

	var caller struct {
		Arn string `json:"Arn"`
	}

	if err := c.read(&caller, "sts", "get-caller-identity"); err != nil {
		return quietAWS("sts get-caller-identity", err)
	}

	p := strings.Split(caller.Arn, ":")
	if len(p) < 6 || p[0] != "arn" || p[1] == "" {
		return xerrors.Wrap(errAWSResponse, "sts get-caller-identity: ARN の partition を読めません")
	}

	var account struct {
		Name  string `json:"AccountName"`
		State string `json:"AccountState"`
	}

	if err := c.read(&account, "account", "get-account-information"); err != nil {
		return quietAWS("account get-account-information", err)
	}

	if account.Name != want || account.State != "ACTIVE" {
		return xerrors.Wrap(errPrecondition, "資格情報のアカウントは ACTIVE の "+want+" ではありません。そのアカウントの read-only の profile を渡してください")
	}

	regions := shape.regions[p[1]]
	if len(regions) == 0 {
		return xerrors.Wrap(errDeclShape, "partition "+p[1]+" に、委任管理者の指定を置くリージョンの集合がありません")
	}

	hasRole, err := hasInspectorRole(c)
	if err != nil {
		return quietAWS("iam get-role", err)
	}

	fmt.Fprintf(w, "# %s の Inspector のメンバーの側の観測（判定しない）\n", want)
	fmt.Fprintf(w, "%s: %s\n", inspectorRole, map[bool]string{true: "在る", false: "無い"}[hasRole])

	for _, region := range regions {
		var resp struct {
			ScanningConfiguration *struct {
				ScanType string         `json:"scanType"`
				Rules    []scanningRule `json:"rules"`
			} `json:"scanningConfiguration"`
		}

		if err := c.readIn(region, &resp, "ecr", "get-registry-scanning-configuration"); err != nil {
			return quietAWS("ecr get-registry-scanning-configuration（"+region+"）", err)
		}

		if resp.ScanningConfiguration == nil || resp.ScanningConfiguration.ScanType == "" {
			return xerrors.Wrap(errAWSResponse, "ecr get-registry-scanning-configuration（"+region+"）: scanType がありません")
		}

		lines := make([]string, 0, len(resp.ScanningConfiguration.Rules))

		for i, rule := range resp.ScanningConfiguration.Rules {
			line, err := rule.describe()
			if err != nil {
				return xerrors.Wrap(err, "ecr get-registry-scanning-configuration（"+region+"）の規則 "+strconv.Itoa(i+1))
			}

			lines = append(lines, fmt.Sprintf("  規則 %d: %s\n", i+1, line))
		}

		fmt.Fprintf(w, "registry のスキャンの設定: %s: %s、規則 %d\n", region, resp.ScanningConfiguration.ScanType, len(lines))

		for _, l := range lines {
			fmt.Fprint(w, l)
		}
	}

	return nil
}

type scanningRule struct {
	ScanFrequency     string `json:"scanFrequency"`
	RepositoryFilters []struct {
		Filter     string `json:"filter"`
		FilterType string `json:"filterType"`
	} `json:"repositoryFilters"`
}

// describe は、規則を「頻度 <頻度>、filter <値> (<種類>)、…」の1行にする。filter の欄が空の配列なら「filter なし」。頻度が
// 空か、filter の欄が無いか null か、filter の値か種類が空なら errAWSResponse（読めなかったことを「filter なし」と区別する）。
func (r scanningRule) describe() (string, error) {
	if r.ScanFrequency == "" {
		return "", xerrors.Wrap(errAWSResponse, "scanFrequency がありません")
	}

	if r.RepositoryFilters == nil {
		return "", xerrors.Wrap(errAWSResponse, "repositoryFilters がありません")
	}

	filters := make([]string, 0, len(r.RepositoryFilters))

	for _, f := range r.RepositoryFilters {
		if f.Filter == "" || f.FilterType == "" {
			return "", xerrors.Wrap(errAWSResponse, "repositoryFilters の filter か filterType がありません")
		}

		filters = append(filters, f.Filter+" ("+f.FilterType+")")
	}

	if len(filters) == 0 {
		return "頻度 " + r.ScanFrequency + "、filter なし", nil
	}

	return "頻度 " + r.ScanFrequency + "、filter " + strings.Join(filters, "、"), nil
}
