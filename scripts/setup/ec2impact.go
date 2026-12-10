package main

import (
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

// organization-baseline の手順書 3.15 手順3（ec2-defaults を付けると変わって困る resource を、メンバーアカウントで読む）の入口。
// 項目は ec2Items の path で名指し、値は policy の値（policies.tf の字面）で比べる。
const (
	ec2SnapshotPath = "snapshot_block_public_access.state"
	ec2ImagePath    = "image_block_public_access.state"
	ec2EnforcedPath = "instance_metadata_defaults.http_tokens_enforced"
	ec2TokensPath   = "instance_metadata_defaults.http_tokens"
	// ec2NoTokenWindow は、MetadataNoToken を合計する期間。月に1回の job が IMDSv1 を使うことを拾うよう、1か月に余裕を足す。
	// CloudWatch は1時間の粒度の値を455日残すので、この期間はどれも読める。1時間の粒度で 35×24 = 840 点で、
	// GetMetricStatistics の1回の上限（1,440 点）に収まる。
	ec2NoTokenWindow = 35 * 24 * time.Hour
	ec2NoTokenPeriod = 3600
	ec2Optional      = "optional"
)

// ec2ImpactUnread は、値を課しても読まない項目と、その理由。ここに無い項目の読まない値は、付けても在る resource の使い方を
// 止めない値（公開を許す・IMDSv1 を許す）である。
var ec2ImpactUnread = map[string]string{
	"instance_metadata_defaults.http_put_response_hop_limit": "既定を変えるだけで、明示した設定は変わらない。hop limit が増えて止まる使い方は無い",
	"serial_console_access.status": "アカウントの設定そのもので、使っているかは resource から読めない。値が変わるかは手順2 の要約が出し、" +
		"変わるなら、復旧の手順が serial console に頼るかを所有者に確かめる（3.15 手順3）",
}

// ec2Imposes は、ec2-defaults が path の項目に、policy の値 value を課すか。
func ec2Imposes(want map[string]ec2Expectation, path, value string) bool {
	e, ok := want[path]
	v, known := ec2Items[path].values[value]

	return ok && known && e.value == v
}

// ec2PolicyValue は、期待値 e の、policy の字面の値。表の対応に無ければ JSON の値のまま。
func ec2PolicyValue(path string, e ec2Expectation) string {
	for k, v := range ec2Items[path].values {
		if v == e.value {
			return k
		}
	}

	return e.value
}

// ec2Found は、リージョンから、そこで見つけたものの ID への対応。
type ec2Found map[string][]string

func (f ec2Found) total() int {
	n := 0
	for _, ids := range f {
		n += len(ids)
	}

	return n
}

// describe は、見つけたものをリージョンごとに、showIDs なら ID で、そうでなければ件数で出す。何も無ければ空。
func (f ec2Found) describe(showIDs bool) string {
	parts := []string{}

	for _, region := range keysOf(f) {
		ids := f[region]
		if len(ids) == 0 {
			continue
		}

		if showIDs {
			parts = append(parts, region+": "+strings.Join(ids, "・"))
		} else {
			parts = append(parts, fmt.Sprintf("%s %d件", region, len(ids)))
		}
	}

	if len(parts) == 0 {
		return ""
	}

	return "（" + strings.Join(parts, "、") + "）"
}

// ec2ImpactPlan は、ec2-defaults が課す値のうち、この入口が読むもの。
type ec2ImpactPlan struct {
	snapshotAll, snapshotNew, imageNew, enforced, required bool
}

// readEc2ImpactPlan は、want から ec2ImpactPlan を決める。
func readEc2ImpactPlan(want map[string]ec2Expectation) ec2ImpactPlan {
	return ec2ImpactPlan{
		snapshotAll: ec2Imposes(want, ec2SnapshotPath, "block_all_sharing"),
		snapshotNew: ec2Imposes(want, ec2SnapshotPath, "block_new_sharing"),
		imageNew:    ec2Imposes(want, ec2ImagePath, "block_new_sharing"),
		enforced:    ec2Imposes(want, ec2EnforcedPath, "enabled"),
		required:    ec2Imposes(want, ec2TokensPath, "required"),
	}
}

// ec2Window は、MetadataNoToken を合計する期間。どちらの端も時の頭（ec2NoTokenPeriod の境）に揃う。
type ec2Window struct {
	start, end time.Time
}

// ec2NoTokenRange は、now を UTC の時の頭へ切り上げた終わりと、その ec2NoTokenWindow 前の始まり。端を揃えないと、
// CloudWatch が端を丸める分だけ期間がずれる。切り捨てると、now までの最後の時間に IMDSv1 を使った instance を読み落とす。
func ec2NoTokenRange(now time.Time) ec2Window {
	end := now.UTC().Truncate(time.Hour)
	if end.Before(now) {
		end = end.Add(time.Hour)
	}

	return ec2Window{start: end.Add(-ec2NoTokenWindow), end: end}
}

func (w ec2Window) String() string {
	return fmt.Sprintf("直近%d日（%s から %s）", int(ec2NoTokenWindow/(24*time.Hour)), w.start.Format(time.RFC3339), w.end.Format(time.RFC3339))
}

// ec2ImpactFound は、読んだもののうち、付けると変わるものと、注記に出すもの。templatesUnset は HttpTokens の指定の無い
// 起動テンプレートの版、launchConfigsUnset は launchConfigs のうち HttpTokens の指定の無いもの。imdsYoung は、期間の始まりより
// 後に起動し、IMDSv1 を使わなかったが観測しきれていない instance。
type ec2ImpactFound struct {
	snapshots, images, templates, templatesUnset, launchConfigs, launchConfigsUnset, imdsUsed, imdsUnused, imdsYoung, stopped ec2Found
}

func newEc2ImpactFound() ec2ImpactFound {
	return ec2ImpactFound{ec2Found{}, ec2Found{}, ec2Found{}, ec2Found{}, ec2Found{}, ec2Found{}, ec2Found{}, ec2Found{}, ec2Found{}, ec2Found{}}
}

// ec2ImpactRunInstances は、起動の要求が明示する HttpTokens を、この入口が読まないことと、人が引く手段。
const ec2ImpactRunInstances = "  HttpTokens を optional と明示する起動の要求（起動テンプレートを使い、RunInstances でその値を上書きするものを含む）: この入口は読まない。" +
	"直近90日の分は、同じ profile で CloudTrail の Event history をリージョンごとに引ける" +
	"（aws cloudtrail lookup-events --lookup-attributes AttributeKey=EventName,AttributeValue=RunInstances --region <region>）"

// checkEc2Impact は、3.15 手順3: -env のメンバーアカウントの、使えるリージョンのうち使うリージョンで、ec2-defaults が課す値を
// 付けると変わって困る resource を読む。使うリージョンの外は、SCP（deny-enable-region）が人の profile の要求を拒むので読まず、
// 名指して出す（管理アカウントの ec2-report-check の要約が覆う）。読むのは値を課す項目の分だけで、読み取りが拒まれるか応答を
// 読めなければ、範囲を縮めずにエラーで止める。
func checkEc2Impact(o options, c *client, w io.Writer, org organization) error {
	want, err := readEc2Expectations(o.readFile, o.usecase)
	if err != nil {
		return err
	}

	name, err := requireEc2ImpactAccount(o, c, w, org)
	if err != nil {
		return err
	}

	plan := readEc2ImpactPlan(want)
	window := ec2NoTokenRange(o.now())

	r := newReport(w, "env "+o.env+" のアカウントで、ec2-defaults を付けると変わって困る resource（3.15 手順3）")
	r.check(true, "資格情報のアカウントが、組織の "+name+" と同じ ID である")

	regions, err := ec2UsableRegions(c)
	if err != nil {
		return err
	}

	if len(regions) == 0 {
		r.ng("使えるリージョンが1つも無い")

		return r.result()
	}

	r.check(true, fmt.Sprintf("使えるリージョンを読んだ（%d: %s）", len(regions), strings.Join(regions, "・")))

	regions, skipped := splitEc2Regions(o.region, regions)
	printEc2Skipped(w, skipped, ec2SkippedResources)

	if len(regions) == 0 {
		r.ng("使えるリージョンのうち、読む使うリージョン（" + o.region + " と us-east-1）が1つも無い")

		return r.result()
	}

	if plan == (ec2ImpactPlan{}) {
		r.ng("ec2-defaults が、この入口が読む項目（" + strings.Join([]string{ec2SnapshotPath, ec2ImagePath, ec2EnforcedPath, ec2TokensPath}, "・") + "）に、読む値を課さない")
	}

	found := newEc2ImpactFound()

	for _, region := range regions {
		if err := readEc2Impact(c, region, window, plan, found); err != nil {
			return err
		}
	}

	judgeEc2Impact(r, w, o.showIDs, found, plan, window)

	fmt.Fprintln(w, "# 読まないもの")

	consumed := map[string]bool{ec2SnapshotPath: plan.snapshotAll || plan.snapshotNew, ec2ImagePath: plan.imageNew, ec2EnforcedPath: plan.enforced, ec2TokensPath: plan.required}

	for _, p := range keysOf(want) {
		if consumed[p] {
			continue
		}

		reason, ok := ec2ImpactUnread[p]
		if !ok {
			reason = "付けても在る resource の使い方を止めない値"
		}

		fmt.Fprintf(w, "  %s = %s: %s\n", p, ec2PolicyValue(p, want[p]), reason)
	}

	if plan.enforced || plan.required {
		fmt.Fprintln(w, ec2ImpactRunInstances)
	}

	return r.result()
}

// requireEc2ImpactAccount は、資格情報のアカウントが -env のメンバーアカウントであることを確かめ、その名前を返す。組織の
// 管理アカウントの report の role の資格情報（o.orgAWS）で、ec2-report と同じく -env を ACTIVE の <project>-<env> に解いて
// その ID を取り、資格情報（c）の sts get-caller-identity のアカウントと比べる。名前だけでは、別の組織の同じ名前の
// アカウントと区別できない。加えて、資格情報のアカウントの名前と状態も確かめる。どれかが違えば、resource を1つも読まずに
// 止める。ID は出力にもエラーの文にも出さない。
func requireEc2ImpactAccount(o options, c *client, w io.Writer, org organization) (string, error) {
	target, err := resolveEc2Target(o, o.orgAWS, org)
	if err != nil {
		return "", quietAWS("organizations list-accounts", err)
	}

	want := accountName(o.project, o.env)

	var caller struct {
		Account string `json:"Account"`
	}

	if err := c.read(&caller, "sts", "get-caller-identity"); err != nil {
		return "", quietAWS("sts get-caller-identity", err)
	}

	if !accountID.MatchString(caller.Account) {
		return "", xerrors.Wrap(errAWSResponse, "sts get-caller-identity: アカウント ID を読めません")
	}

	if caller.Account != target.id {
		return "", xerrors.Wrap(errPrecondition, "資格情報のアカウントは、組織の "+want+" と同じ ID ではありません。そのアカウントの read-only の profile を渡してください")
	}

	var account struct {
		Name  string `json:"AccountName"`
		State string `json:"AccountState"`
	}

	if err := c.read(&account, "account", "get-account-information"); err != nil {
		return "", quietAWS("account get-account-information", err)
	}

	if account.Name != want || account.State != "ACTIVE" {
		return "", xerrors.Wrap(errPrecondition, "資格情報のアカウントは ACTIVE の "+want+" ではありません。そのアカウントの read-only の profile を渡してください")
	}

	fmt.Fprintf(w, "# 読む先: アカウント %s の、使えるリージョンのうち使うリージョン（一覧は region %s で読む）\n", want, c.region)

	return want, nil
}

// splitEc2Regions は、使えるリージョンを、読む使うリージョン（-region と us-east-1。repository-wide/ADR-0209 決定8）と、
// 読まないリージョンに分ける。どちらも整列を保つ。
func splitEc2Regions(region string, usable []string) (read, skipped []string) {
	for _, r := range usable {
		if r == region || r == "us-east-1" {
			read = append(read, r)
		} else {
			skipped = append(skipped, r)
		}
	}

	return read, skipped
}

// ec2SkippedValues と ec2SkippedResources は、読まないリージョンについて、何が代わりに見るか。
const (
	ec2SkippedValues    = "declarative policy の値は、管理アカウントの ec2-report-check がリージョンごとの要約で見る"
	ec2SkippedResources = "そのリージョンの、付けると変わって困る resource は未判定で、下の判定に入らない。付け先を広げるかは所有者が判断する"
)

// printEc2Skipped は、読まないリージョンを名指し、その代わりに何が見るか（covered）を添えて出す。
func printEc2Skipped(w io.Writer, skipped []string, covered string) {
	if len(skipped) == 0 {
		return
	}

	fmt.Fprintf(w, "# 読まないリージョン（%d: %s）: 使うリージョンの外の要求は、SCP（deny-enable-region）が人の profile に拒む。%s\n",
		len(skipped), strings.Join(skipped, "・"), covered)
}

// ec2UsableRegions は、アカウントで使えるリージョン（opt-in が要らないものと、opt-in したもの）の名前を整列して返す。
// 応答が名前を欠くか、条件の外の状態のリージョンを返せば、条件が効いていないので errAWSResponse。
func ec2UsableRegions(c *client) ([]string, error) {
	var resp struct {
		Regions *[]struct {
			RegionName  string `json:"RegionName"`
			OptInStatus string `json:"OptInStatus"`
		} `json:"Regions"`
	}

	if err := c.read(&resp, "ec2", "describe-regions", "--all-regions", "--filters", "Name=opt-in-status,Values=opt-in-not-required,opted-in"); err != nil {
		return nil, quietAWS("ec2 describe-regions", err)
	}

	if resp.Regions == nil {
		return nil, xerrors.Wrap(errAWSResponse, "ec2 describe-regions: Regions がありません")
	}

	out := make([]string, 0, len(*resp.Regions))

	for _, g := range *resp.Regions {
		if g.RegionName == "" || g.OptInStatus != "opt-in-not-required" && g.OptInStatus != "opted-in" {
			return nil, xerrors.Wrap(errAWSResponse, "ec2 describe-regions: RegionName が空か、OptInStatus が opt-in-not-required・opted-in のどちらでもないリージョンがあります")
		}

		out = append(out, g.RegionName)
	}

	slices.Sort(out)

	return out, nil
}

// ec2ReadPages は、region で args の読み取りを、CLI の自動の続き読みを止めて（--no-paginate）1ページずつ起動し、応答の
// それぞれを page へ渡す。応答がサービスの続き（NextToken）を残す間は、--next-token で読み直す。CLI に続きを任せると、続きが
// 巡っても CLI の中で読み続けて止まらないので、続きをここで覚え、前に出たものに戻れば errAWSResponse。
func ec2ReadPages(c *client, region string, args []string, page func(body []byte) error) error {
	token := ""
	seen := map[string]bool{}

	for {
		a := append(slices.Clone(args), "--no-paginate")
		if token != "" {
			a = append(a, "--next-token", token)
		}

		var body json.RawMessage

		if err := c.readIn(region, &body, a...); err != nil {
			return quietAWS(op(args)+"（"+region+"）", err)
		}

		var next struct {
			NextToken string `json:"NextToken"`
		}

		if err := json.Unmarshal(body, &next); err != nil {
			return xerrors.Join(errAWSResponse, xerrors.Wrap(err, "aws "+op(args)))
		}

		if err := page(body); err != nil {
			return err
		}

		if next.NextToken == "" {
			return nil
		}

		if seen[next.NextToken] {
			return xerrors.Wrap(errAWSResponse, "aws "+op(args)+"（"+region+"）: 続き（NextToken）が前に出たものに戻りました")
		}

		seen[next.NextToken] = true
		token = next.NextToken
	}
}

// ec2ReadList は、ec2ReadPages の応答のそれぞれの key の配列を、T の並びとして読んで足す。key が無い応答は errAWSResponse。
func ec2ReadList[T any](c *client, region, key string, args ...string) ([]T, error) {
	var out []T

	err := ec2ReadPages(c, region, args, func(body []byte) error {
		var resp map[string]json.RawMessage

		if err := json.Unmarshal(body, &resp); err != nil {
			return xerrors.Join(errAWSResponse, xerrors.Wrap(err, "aws "+op(args)))
		}

		var items *[]T

		if raw, ok := resp[key]; ok {
			if err := json.Unmarshal(raw, &items); err != nil {
				return xerrors.Join(errAWSResponse, xerrors.Wrap(err, "aws "+op(args)))
			}
		}

		if items == nil {
			return xerrors.Wrap(errAWSResponse, "aws "+op(args)+"（"+region+"）: "+key+" がありません")
		}

		out = append(out, *items...)

		return nil
	})

	return out, err
}

// ec2MetadataOptions は、起動テンプレートの版・起動設定・instance の MetadataOptions。HTTPTokens の nil は指定が無いこと。
type ec2MetadataOptions struct {
	HTTPTokens *string `json:"HttpTokens"`
}

// tokens は、HttpTokens の値と、指定が在るか。o が nil でも指定が無いとする。値が optional・required のどちらでもなければ、
// 分けられないので errAWSResponse。
func (o *ec2MetadataOptions) tokens() (string, bool, error) {
	if o == nil || o.HTTPTokens == nil {
		return "", false, nil
	}

	if v := *o.HTTPTokens; v != ec2Optional && v != "required" {
		return "", false, xerrors.Wrap(errAWSResponse, "HttpTokens の値 "+strconv.Quote(v)+" は、optional・required のどちらでもありません")
	}

	return *o.HTTPTokens, true, nil
}

// readEc2Impact は、region で、課す値ごとに付けると変わるものを読み、found へ足す。
func readEc2Impact(c *client, region string, window ec2Window, plan ec2ImpactPlan, found ec2ImpactFound) error {
	if plan.snapshotAll || plan.snapshotNew {
		list, err := ec2ReadList[struct {
			SnapshotID string `json:"SnapshotId"`
		}](c, region, "Snapshots", "ec2", "describe-snapshots", "--owner-ids", "self", "--restorable-by-user-ids", "all")
		if err != nil {
			return err
		}

		for _, s := range list {
			if s.SnapshotID == "" {
				return xerrors.Wrap(errAWSResponse, "ec2 describe-snapshots（"+region+"）: SnapshotId が空です")
			}

			found.snapshots[region] = append(found.snapshots[region], s.SnapshotID)
		}
	}

	if plan.imageNew {
		list, err := ec2ReadList[struct {
			ImageID string `json:"ImageId"`
			Public  *bool  `json:"Public"`
		}](c, region, "Images", "ec2", "describe-images", "--owners", "self", "--filters", "Name=is-public,Values=true")
		if err != nil {
			return err
		}

		for _, i := range list {
			if i.ImageID == "" || i.Public == nil {
				return xerrors.Wrap(errAWSResponse, "ec2 describe-images（"+region+"）: ImageId か Public がありません")
			}

			if *i.Public {
				found.images[region] = append(found.images[region], i.ImageID)
			}
		}
	}

	if plan.enforced {
		if err := readEc2LaunchSettings(c, region, found); err != nil {
			return err
		}
	}

	if plan.required {
		if err := readEc2Instances(c, region, window, found); err != nil {
			return err
		}
	}

	return nil
}

// ec2TemplateVersion は、describe-launch-template-versions の版の1件。
type ec2TemplateVersion struct {
	LaunchTemplateID   string `json:"LaunchTemplateId"`
	VersionNumber      *int   `json:"VersionNumber"`
	LaunchTemplateData *struct {
		MetadataOptions *ec2MetadataOptions `json:"MetadataOptions"`
	} `json:"LaunchTemplateData"`
}

// ec2TemplateRef は、Auto Scaling group が名指す起動テンプレート。Version が空なら既定の版。
type ec2TemplateRef struct {
	LaunchTemplateID   string `json:"LaunchTemplateId"`
	LaunchTemplateName string `json:"LaunchTemplateName"`
	Version            string `json:"Version"`
}

// readEc2LaunchSettings は、region の起動テンプレートの版と Auto Scaling の起動設定のうち、付けると起動が失敗するもの
// （HttpTokens が optional）と、注記に出すものを found へ足す。読む版は、すべての起動テンプレートの既定と最新の版（起動
// テンプレートを名指さない $Default と $Latest。EC2 API Reference「DescribeLaunchTemplateVersions」）と、Auto Scaling group が
// 番号で名指す版である。managed resource は既定で一覧から隠れるので、含めて読む。
func readEc2LaunchSettings(c *client, region string, found ec2ImpactFound) error {
	versions, err := ec2ReadList[ec2TemplateVersion](c, region, "LaunchTemplateVersions",
		"ec2", "describe-launch-template-versions", "--versions", "$Default", "$Latest", "--include-managed-resources")
	if err != nil {
		return err
	}

	if err := addEc2TemplateVersions("ec2 describe-launch-template-versions（"+region+"）", region, versions, found); err != nil {
		return err
	}

	pinned, err := readEc2PinnedVersions(c, region)
	if err != nil {
		return err
	}

	for _, key := range keysOf(pinned) {
		kind, ref, _ := strings.Cut(key, " ")
		args := append([]string{"ec2", "describe-launch-template-versions", kind, ref, "--versions"}, pinned[key]...)

		versions, err := ec2ReadList[ec2TemplateVersion](c, region, "LaunchTemplateVersions", append(args, "--include-managed-resources")...)
		if err != nil {
			return err
		}

		what := "ec2 describe-launch-template-versions（" + region + "）"
		if err := addEc2TemplateVersions(what, region, versions, found); err != nil {
			return err
		}

		// 名指した版のすべてを、ちょうど1回ずつ読めたかを確かめる。欠けた版を黙って ✅ にしない。
		got := make([]int, 0, len(versions))
		for _, v := range versions {
			got = append(got, *v.VersionNumber)
		}

		slices.Sort(got)

		if fmt.Sprint(got) != fmt.Sprint(ec2Atois(pinned[key])) {
			return xerrors.Wrap(errAWSResponse, fmt.Sprintf("%s: %s の版 %v を名指したが、応答の版は %v", what, key, pinned[key], got))
		}
	}

	configs, err := ec2ReadList[struct {
		Name            string              `json:"LaunchConfigurationName"`
		MetadataOptions *ec2MetadataOptions `json:"MetadataOptions"`
	}](c, region, "LaunchConfigurations", "autoscaling", "describe-launch-configurations")
	if err != nil {
		return err
	}

	for _, lc := range configs {
		if lc.Name == "" {
			return xerrors.Wrap(errAWSResponse, "autoscaling describe-launch-configurations（"+region+"）: LaunchConfigurationName が空です")
		}

		// 起動設定は、HttpTokens の指定が無ければ optional になる（Amazon EC2 Auto Scaling API Reference「InstanceMetadataOptions」）。
		tokens, set, err := lc.MetadataOptions.tokens()
		if err != nil {
			return xerrors.Wrap(err, "autoscaling describe-launch-configurations（"+region+"）")
		}

		switch {
		case !set:
			found.launchConfigs[region] = append(found.launchConfigs[region], lc.Name)
			found.launchConfigsUnset[region] = append(found.launchConfigsUnset[region], lc.Name)
		case tokens == ec2Optional:
			found.launchConfigs[region] = append(found.launchConfigs[region], lc.Name)
		}
	}

	return nil
}

// addEc2TemplateVersions は、versions のうち HttpTokens が optional の版を found.templates へ、指定の無い版を
// found.templatesUnset へ、同じ版を重ねずに足す。指定の無い版はアカウントの既定に従う。
func addEc2TemplateVersions(what, region string, versions []ec2TemplateVersion, found ec2ImpactFound) error {
	for _, v := range versions {
		if v.LaunchTemplateID == "" || v.VersionNumber == nil || v.LaunchTemplateData == nil {
			return xerrors.Wrap(errAWSResponse, what+": LaunchTemplateId・VersionNumber・LaunchTemplateData のどれかがありません")
		}

		id := v.LaunchTemplateID + " 版 " + strconv.Itoa(*v.VersionNumber)
		tokens, set, err := v.LaunchTemplateData.MetadataOptions.tokens()
		if err != nil {
			return xerrors.Wrap(err, what)
		}

		var into ec2Found

		switch {
		case !set:
			into = found.templatesUnset
		case tokens == ec2Optional:
			into = found.templates
		default:
			continue
		}

		if !slices.Contains(into[region], id) {
			into[region] = append(into[region], id)
		}
	}

	return nil
}

// ec2Atois は、10進の整数の文字列の並びを、整数の並びにする（readEc2PinnedVersions が整えたものに限る）。
func ec2Atois(ss []string) []int {
	out := make([]int, len(ss))
	for i, s := range ss {
		out[i], _ = strconv.Atoi(s)
	}

	return out
}

// readEc2PinnedVersions は、region の Auto Scaling group（起動テンプレートと、MixedInstancesPolicy の起動テンプレートと
// その overrides）が番号で名指す起動テンプレートの版を、"<--launch-template-id か --launch-template-name> <ID か名前>" から
// 整列した版の番号への対応にする。$Default・$Latest・版の無い名指しは、既定と最新の版の読み取りが覆う。ID も名前も無いか、
// 版が番号・$Default・$Latest のどれでもなければ errAWSResponse。
func readEc2PinnedVersions(c *client, region string) (map[string][]string, error) {
	type spec struct {
		LaunchTemplateSpecification *ec2TemplateRef `json:"LaunchTemplateSpecification"`
	}

	groups, err := ec2ReadList[struct {
		Name                 string          `json:"AutoScalingGroupName"`
		LaunchTemplate       *ec2TemplateRef `json:"LaunchTemplate"`
		MixedInstancesPolicy *struct {
			LaunchTemplate *struct {
				spec
				Overrides []spec `json:"Overrides"`
			} `json:"LaunchTemplate"`
		} `json:"MixedInstancesPolicy"`
	}](c, region, "AutoScalingGroups", "autoscaling", "describe-auto-scaling-groups")
	if err != nil {
		return nil, err
	}

	what := "autoscaling describe-auto-scaling-groups（" + region + "）"
	pinned := map[string][]int{}

	for _, g := range groups {
		if g.Name == "" {
			return nil, xerrors.Wrap(errAWSResponse, what+": AutoScalingGroupName が空です")
		}

		refs := []*ec2TemplateRef{g.LaunchTemplate}

		if m := g.MixedInstancesPolicy; m != nil && m.LaunchTemplate != nil {
			refs = append(refs, m.LaunchTemplate.LaunchTemplateSpecification)
			for _, o := range m.LaunchTemplate.Overrides {
				refs = append(refs, o.LaunchTemplateSpecification)
			}
		}

		for _, ref := range refs {
			if ref == nil {
				continue
			}

			var key string

			switch {
			case ref.LaunchTemplateID != "":
				key = "--launch-template-id " + ref.LaunchTemplateID
			case ref.LaunchTemplateName != "":
				key = "--launch-template-name " + ref.LaunchTemplateName
			default:
				return nil, xerrors.Wrap(errAWSResponse, what+": LaunchTemplateId も LaunchTemplateName も無い起動テンプレートの名指しがあります")
			}

			if ref.Version == "" || ref.Version == "$Default" || ref.Version == "$Latest" {
				continue
			}

			n, err := strconv.Atoi(ref.Version)
			if err != nil || n < 1 || strconv.Itoa(n) != ref.Version {
				return nil, xerrors.Wrap(errAWSResponse, what+": 起動テンプレートの版 "+ref.Version+" が、番号・$Default・$Latest のどれでもありません")
			}

			if !slices.Contains(pinned[key], n) {
				pinned[key] = append(pinned[key], n)
			}
		}
	}

	out := map[string][]string{}

	for key, ns := range pinned {
		slices.Sort(ns)

		for _, n := range ns {
			out[key] = append(out[key], strconv.Itoa(n))
		}
	}

	return out, nil
}

// readEc2Instances は、region の、HttpTokens が optional の instance を、実行中か起動中で window に IMDSv1 を使ったもの・
// 使っていないもの・window の始まりより後に起動して観測しきれていないものと、止まっているか止まりかけのものに分けて
// found へ足す。managed resource は既定で一覧から隠れるので、
// 含めて読む。形の欠けた instance と、知らない状態の instance は、分けられないので errAWSResponse。
func readEc2Instances(c *client, region string, window ec2Window, found ec2ImpactFound) error {
	reservations, err := ec2ReadList[struct {
		Instances *[]struct {
			InstanceID string `json:"InstanceId"`
			State      *struct {
				Name string `json:"Name"`
			} `json:"State"`
			LaunchTime      string              `json:"LaunchTime"`
			MetadataOptions *ec2MetadataOptions `json:"MetadataOptions"`
		} `json:"Instances"`
	}](c, region, "Reservations", "ec2", "describe-instances",
		"--filters", "Name=instance-state-name,Values=running,pending,stopping,stopped", "Name=metadata-options.http-tokens,Values="+ec2Optional,
		"--include-managed-resources")
	if err != nil {
		return err
	}

	what := "ec2 describe-instances（" + region + "）"

	for _, res := range reservations {
		if res.Instances == nil {
			return xerrors.Wrap(errAWSResponse, what+": Instances の無い Reservation があります")
		}

		for _, i := range *res.Instances {
			tokens, set, err := i.MetadataOptions.tokens()
			if err != nil {
				return xerrors.Wrap(err, what)
			}

			if i.InstanceID == "" || i.State == nil || i.State.Name == "" || !set {
				return xerrors.Wrap(errAWSResponse, what+": InstanceId・State.Name・MetadataOptions.HttpTokens のどれかがありません")
			}

			launched, err := time.Parse(time.RFC3339, i.LaunchTime)
			if err != nil {
				return xerrors.Wrap(errAWSResponse, what+": LaunchTime が無いか、時刻として読めません")
			}

			state := i.State.Name
			if !slices.Contains([]string{"running", "pending", "stopping", "stopped"}, state) {
				return xerrors.Wrap(errAWSResponse, what+": instance の状態 "+state+" は、running・pending・stopping・stopped のどれでもありません")
			}

			if tokens != ec2Optional {
				continue
			}

			if state == "stopping" || state == "stopped" {
				found.stopped[region] = append(found.stopped[region], i.InstanceID)

				continue
			}

			sum, err := ec2NoTokenSum(c, region, i.InstanceID, window)
			if err != nil {
				return err
			}

			// 期間の始まりより後に起動したものは、期間のすべてを観測していないので、0 を「使っていない」と読まない。
			switch {
			case sum > 0:
				found.imdsUsed[region] = append(found.imdsUsed[region], i.InstanceID)
			case launched.After(window.start):
				found.imdsYoung[region] = append(found.imdsYoung[region], i.InstanceID)
			default:
				found.imdsUnused[region] = append(found.imdsUnused[region], i.InstanceID)
			}
		}
	}

	return nil
}

// ec2NoTokenSum は、instance id の CloudWatch の MetadataNoToken（IMDSv1 で読んだ回数）の、window の1時間ごとの点の合計。
// Datapoints が無いか、Sum を欠く点があれば errAWSResponse。
func ec2NoTokenSum(c *client, region, id string, window ec2Window) (float64, error) {
	var resp struct {
		Datapoints *[]struct {
			Sum *float64 `json:"Sum"`
		} `json:"Datapoints"`
	}

	if err := c.readIn(region, &resp, "cloudwatch", "get-metric-statistics", "--namespace", "AWS/EC2", "--metric-name", "MetadataNoToken",
		"--dimensions", "Name=InstanceId,Value="+id, "--start-time", window.start.Format(time.RFC3339), "--end-time", window.end.Format(time.RFC3339),
		"--period", strconv.Itoa(ec2NoTokenPeriod), "--statistics", "Sum"); err != nil {
		return 0, quietAWS("cloudwatch get-metric-statistics（"+region+"）", err)
	}

	if resp.Datapoints == nil {
		return 0, xerrors.Wrap(errAWSResponse, "cloudwatch get-metric-statistics（"+region+"）: Datapoints がありません")
	}

	sum := 0.0

	for _, p := range *resp.Datapoints {
		if p.Sum == nil {
			return 0, xerrors.Wrap(errAWSResponse, "cloudwatch get-metric-statistics（"+region+"）: Sum の無い点があります")
		}

		sum += *p.Sum
	}

	return sum, nil
}

// judgeEc2Impact は、found を、課す値ごとの ✅・❌ と注記にする。❌ は付けると困るもので、在るものが変わるか、起動が失敗する。
// 在るものが変わらない値（block_new_sharing）、アカウントの既定に従う起動テンプレートの版、IMDSv1 を使っていない・使うか
// 読めない instance は注記にする。
func judgeEc2Impact(r *report, w io.Writer, showIDs bool, f ec2ImpactFound, plan ec2ImpactPlan, window ec2Window) {
	note := func(format string, a ...any) {
		fmt.Fprintf(w, "  注記: "+format+"\n", a...)
	}

	if plan.snapshotAll {
		head := ec2SnapshotPath + " = block_all_sharing: "
		if n := f.snapshots.total(); n > 0 {
			r.ng(fmt.Sprintf("%s公開の snapshot が %d 件在り、付けると非公開になる%s", head, n, f.snapshots.describe(showIDs)))
		} else {
			r.check(true, head+"公開の snapshot が無い")
		}
	}

	if plan.snapshotNew {
		note("%s = block_new_sharing: 公開の snapshot が %d 件在る。在るものは公開のまま残り、新しく公開できなくなる%s", ec2SnapshotPath, f.snapshots.total(), f.snapshots.describe(showIDs))
	}

	if plan.imageNew {
		note("%s = block_new_sharing: 公開の AMI が %d 件在る。在るものは公開のまま残り、新しく公開できなくなる%s", ec2ImagePath, f.images.total(), f.images.describe(showIDs))
	}

	if plan.enforced {
		head := ec2EnforcedPath + " = enabled: "
		versions := "既定か最新の版か、Auto Scaling group が番号で名指す版で、"

		if n := f.templates.total(); n > 0 {
			r.ng(fmt.Sprintf("%s%sHttpTokens が optional の起動テンプレートの版が %d 件在り、付けるとその版での起動が失敗する%s", head, versions, n, f.templates.describe(showIDs)))
		} else {
			r.check(true, head+versions+"HttpTokens が optional の起動テンプレートの版が無い")
		}

		// 指定の無い版はアカウントの既定に従う。ec2-defaults が http_tokens に required を課さなければ、既定（とその AMI の
		// 既定）が optional でありうるので、起動が失敗しうる。
		unset := f.templatesUnset.total()

		switch {
		case plan.required:
			note("%s%sHttpTokens の指定が無い起動テンプレートの版が %d 件在る。アカウントの既定に従い、付けると required になるので起動は失敗しない%s", head, versions, unset, f.templatesUnset.describe(showIDs))
		case unset > 0:
			r.ng(fmt.Sprintf("%s%sHttpTokens の指定が無い起動テンプレートの版が %d 件在る。ec2-defaults が http_tokens に required を課さないので、アカウントか AMI の既定に従って optional になりえて、付けるとその版での起動が失敗しうる%s",
				head, versions, unset, f.templatesUnset.describe(showIDs)))
		default:
			r.check(true, head+versions+"HttpTokens の指定が無い起動テンプレートの版が無い（ec2-defaults が http_tokens に required を課さないので、在ればアカウントか AMI の既定に従う）")
		}

		if n := f.launchConfigs.total(); n > 0 {
			r.ng(fmt.Sprintf("%sHttpTokens が optional か指定の無い起動設定が %d 件在り（うち指定の無いもの %d 件。Auto Scaling は指定が無ければ optional にする）、付けるとそれでの起動が失敗する%s",
				head, n, f.launchConfigsUnset.total(), f.launchConfigs.describe(showIDs)))
		} else {
			r.check(true, head+"HttpTokens が optional か指定の無い起動設定が無い")
		}
	}

	if plan.required {
		head := ec2TokensPath + " = required: "
		running := "実行中か起動中で HttpTokens が optional の instance のうち、" + window.String()

		if n := f.imdsUsed.total(); n > 0 {
			r.ng(fmt.Sprintf("%s%sに IMDSv1 を使ったもの（MetadataNoToken の1時間ごとの合計が 0 より大きい）が %d 件在り、同じ設定で新しく起動する instance（Auto Scaling の置き換えなど）が IMDSv1 を使えなくなる%s",
				head, running, n, f.imdsUsed.describe(showIDs)))
		} else if f.imdsYoung.total() == 0 {
			r.check(true, fmt.Sprintf("%s%sに IMDSv1 を使ったもの（MetadataNoToken の1時間ごとの合計が 0 より大きい）が無い", head, running))
		}

		// 観測しきれていない instance は、使ったかを判定できないので ✅ に含めず ❌ にする。
		if n := f.imdsYoung.total(); n > 0 {
			r.ng(fmt.Sprintf("%s実行中か起動中で HttpTokens が optional の instance のうち、%sの始まりより後に起動したもの（停止と起動で起動の時刻が新しくなったものを含む）が %d 件在り、IMDSv1 を使うかを観測しきれていないので判定できない%s",
				head, window, n, f.imdsYoung.describe(showIDs)))
		}

		note("%s%sに IMDSv1 を使っていないものが %d 件在る%s", head, running, f.imdsUnused.total(), f.imdsUnused.describe(showIDs))
		note("%s止まっているか止まりかけで HttpTokens が optional の instance が %d 件在る。起動したときに IMDSv1 を使うかは読めない%s", head, f.stopped.total(), f.stopped.describe(showIDs))
	}
}
