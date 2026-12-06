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
	"serial_console_access.status":                           "アカウントの設定そのもので、使っているかは resource から読めない。値の違いは手順2 の report の要約が出す",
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

// ec2ImpactFound は、読んだもののうち、付けると変わるもの。
type ec2ImpactFound struct {
	snapshots, images, templates, launchConfigs, imdsUsed, imdsUnused, stopped ec2Found
}

// checkEc2Impact は、3.15 手順3: -env のメンバーアカウントの、使えるすべてのリージョンで、ec2-defaults が課す値を付けると
// 変わって困る resource を読む。declarative policy はすべてのリージョンに効くので、provider のリージョンに限らない。
// 読むのは値を課す項目の分だけで、読み取りが拒まれるか応答を読めなければ、範囲を縮めずにエラーで止める。
func checkEc2Impact(o options, c *client, w io.Writer, org organization) error {
	want, err := readEc2Expectations(o.readFile, o.usecase)
	if err != nil {
		return err
	}

	if err := requireEc2ImpactAccount(o, c, w, org); err != nil {
		return err
	}

	plan := readEc2ImpactPlan(want)

	regions, err := ec2UsableRegions(c)
	if err != nil {
		return err
	}

	r := newReport(w, "env "+o.env+" のアカウントで、ec2-defaults を付けると変わって困る resource（3.15 手順3）")

	if len(regions) == 0 {
		r.ng("使えるリージョンが1つも無い")

		return r.result()
	}

	r.check(true, fmt.Sprintf("使えるリージョンを読んだ（%d: %s）", len(regions), strings.Join(regions, "・")))

	if plan == (ec2ImpactPlan{}) {
		r.ng("ec2-defaults が、この入口が読む項目（" + strings.Join([]string{ec2SnapshotPath, ec2ImagePath, ec2EnforcedPath, ec2TokensPath}, "・") + "）に、読む値を課さない")
	}

	found := ec2ImpactFound{ec2Found{}, ec2Found{}, ec2Found{}, ec2Found{}, ec2Found{}, ec2Found{}, ec2Found{}}

	for _, region := range regions {
		if err := readEc2Impact(c, region, o.now(), plan, found); err != nil {
			return err
		}
	}

	judgeEc2Impact(r, w, o.showIDs, found, plan)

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
		fmt.Fprintln(w, "  起動テンプレートと起動設定を使わずに HttpTokens を optional と明示する起動（RunInstances の直接の呼び出し）: 読めない（CloudTrail の記録を読むには、組織の trail の保管先を読む権限が要る）")
	}

	return r.result()
}

// requireEc2ImpactAccount は、-env が対応表の env で、資格情報のアカウントが ACTIVE の <project>-<env> であることを、3.7 の
// sandbox の確かめと同じくアカウントの名前で確かめ、読む先を出す。違えば、resource を1つも読まずに止める。
func requireEc2ImpactAccount(o options, c *client, w io.Writer, org organization) error {
	if !slices.Contains(envs(org.members), o.env) {
		return xerrors.Wrap(errPrecondition, "env "+o.env+" は対応表に在りません")
	}

	var account struct {
		Name  string `json:"AccountName"`
		State string `json:"AccountState"`
	}

	if err := c.read(&account, "account", "get-account-information"); err != nil {
		return quietAWS("account get-account-information", err)
	}

	want := accountName(o.project, o.env)
	if account.Name != want || account.State != "ACTIVE" {
		return xerrors.Wrap(errPrecondition, "資格情報のアカウントは ACTIVE の "+want+" ではありません。そのアカウントの read-only の profile を渡してください")
	}

	fmt.Fprintf(w, "# 読む先: アカウント %s の、使えるすべてのリージョン（一覧は region %s で読む）\n", want, c.region)

	return nil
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

// ec2ReadPages は、region で args の読み取りを起動し、応答のそれぞれを page へ渡す。応答が続き（NextToken）を残す間は
// --starting-token で読み直す。続きが前と同じなら、読み終わらないので errAWSResponse。
func ec2ReadPages(c *client, region string, args []string, page func(body []byte) error) error {
	token := ""

	for {
		a := slices.Clone(args)
		if token != "" {
			a = append(a, "--starting-token", token)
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

		if next.NextToken == token {
			return xerrors.Wrap(errAWSResponse, "aws "+op(args)+"（"+region+"）: 続き（NextToken）が進みません")
		}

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

// ec2MetadataOptions は、起動テンプレートの版・起動設定・instance の MetadataOptions。
type ec2MetadataOptions struct {
	HTTPTokens string `json:"HttpTokens"`
}

// readEc2Impact は、region で、課す値ごとに付けると変わるものを読み、found へ足す。
func readEc2Impact(c *client, region string, now time.Time, plan ec2ImpactPlan, found ec2ImpactFound) error {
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
			Public  bool   `json:"Public"`
		}](c, region, "Images", "ec2", "describe-images", "--owners", "self", "--filters", "Name=is-public,Values=true")
		if err != nil {
			return err
		}

		for _, i := range list {
			if i.ImageID == "" {
				return xerrors.Wrap(errAWSResponse, "ec2 describe-images（"+region+"）: ImageId が空です")
			}

			if i.Public {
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
		if err := readEc2Instances(c, region, now, found); err != nil {
			return err
		}
	}

	return nil
}

// readEc2LaunchSettings は、region の、既定か最新の版の HttpTokens が optional の起動テンプレートの版と、HttpTokens が
// optional の Auto Scaling の起動設定を found へ足す。起動テンプレートを名指さない $Default と $Latest は、アカウントの
// すべての起動テンプレートのその版を返す（EC2 API Reference「DescribeLaunchTemplateVersions」）。
func readEc2LaunchSettings(c *client, region string, found ec2ImpactFound) error {
	versions, err := ec2ReadList[struct {
		LaunchTemplateID   string `json:"LaunchTemplateId"`
		VersionNumber      *int   `json:"VersionNumber"`
		LaunchTemplateData struct {
			MetadataOptions ec2MetadataOptions `json:"MetadataOptions"`
		} `json:"LaunchTemplateData"`
	}](c, region, "LaunchTemplateVersions", "ec2", "describe-launch-template-versions", "--versions", "$Default", "$Latest")
	if err != nil {
		return err
	}

	for _, v := range versions {
		if v.LaunchTemplateID == "" || v.VersionNumber == nil {
			return xerrors.Wrap(errAWSResponse, "ec2 describe-launch-template-versions（"+region+"）: LaunchTemplateId か VersionNumber がありません")
		}

		id := v.LaunchTemplateID + " 版 " + strconv.Itoa(*v.VersionNumber)
		if v.LaunchTemplateData.MetadataOptions.HTTPTokens == ec2Optional && !slices.Contains(found.templates[region], id) {
			found.templates[region] = append(found.templates[region], id)
		}
	}

	configs, err := ec2ReadList[struct {
		Name            string             `json:"LaunchConfigurationName"`
		MetadataOptions ec2MetadataOptions `json:"MetadataOptions"`
	}](c, region, "LaunchConfigurations", "autoscaling", "describe-launch-configurations")
	if err != nil {
		return err
	}

	for _, lc := range configs {
		if lc.Name == "" {
			return xerrors.Wrap(errAWSResponse, "autoscaling describe-launch-configurations（"+region+"）: LaunchConfigurationName が空です")
		}

		if lc.MetadataOptions.HTTPTokens == ec2Optional {
			found.launchConfigs[region] = append(found.launchConfigs[region], lc.Name)
		}
	}

	return nil
}

// readEc2Instances は、region の、HttpTokens が optional の instance を、実行中で直近 ec2NoTokenWindow に IMDSv1 を使ったもの・
// 使っていないものと、止まっているものに分けて found へ足す。
func readEc2Instances(c *client, region string, now time.Time, found ec2ImpactFound) error {
	reservations, err := ec2ReadList[struct {
		Instances []struct {
			InstanceID string `json:"InstanceId"`
			State      struct {
				Name string `json:"Name"`
			} `json:"State"`
			MetadataOptions ec2MetadataOptions `json:"MetadataOptions"`
		} `json:"Instances"`
	}](c, region, "Reservations", "ec2", "describe-instances",
		"--filters", "Name=instance-state-name,Values=running,stopped", "Name=metadata-options.http-tokens,Values="+ec2Optional)
	if err != nil {
		return err
	}

	for _, res := range reservations {
		for _, i := range res.Instances {
			if i.InstanceID == "" {
				return xerrors.Wrap(errAWSResponse, "ec2 describe-instances（"+region+"）: InstanceId が空です")
			}

			if i.MetadataOptions.HTTPTokens != ec2Optional {
				continue
			}

			switch i.State.Name {
			case "stopped":
				found.stopped[region] = append(found.stopped[region], i.InstanceID)
			case "running":
				sum, err := ec2NoTokenSum(c, region, i.InstanceID, now)
				if err != nil {
					return err
				}

				if sum > 0 {
					found.imdsUsed[region] = append(found.imdsUsed[region], i.InstanceID)
				} else {
					found.imdsUnused[region] = append(found.imdsUnused[region], i.InstanceID)
				}
			}
		}
	}

	return nil
}

// ec2NoTokenSum は、instance id の CloudWatch の MetadataNoToken（IMDSv1 で読んだ回数）の、now までの ec2NoTokenWindow の合計。
// Datapoints が無いか、Sum を欠く点があれば errAWSResponse。
func ec2NoTokenSum(c *client, region, id string, now time.Time) (float64, error) {
	var resp struct {
		Datapoints *[]struct {
			Sum *float64 `json:"Sum"`
		} `json:"Datapoints"`
	}

	end := now.UTC()

	if err := c.readIn(region, &resp, "cloudwatch", "get-metric-statistics", "--namespace", "AWS/EC2", "--metric-name", "MetadataNoToken",
		"--dimensions", "Name=InstanceId,Value="+id, "--start-time", end.Add(-ec2NoTokenWindow).Format(time.RFC3339), "--end-time", end.Format(time.RFC3339),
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
// 在るものが変わらない値（block_new_sharing）と、IMDSv1 を使っていない・使うか読めない instance は注記にする。
func judgeEc2Impact(r *report, w io.Writer, showIDs bool, f ec2ImpactFound, plan ec2ImpactPlan) {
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
		if n := f.templates.total(); n > 0 {
			r.ng(fmt.Sprintf("%s既定か最新の版の HttpTokens が optional の起動テンプレートの版が %d 件在り、付けるとその版での起動が失敗する%s", head, n, f.templates.describe(showIDs)))
		} else {
			r.check(true, head+"既定か最新の版の HttpTokens が optional の起動テンプレートが無い")
		}

		if n := f.launchConfigs.total(); n > 0 {
			r.ng(fmt.Sprintf("%sHttpTokens が optional の起動設定が %d 件在り、付けるとそれでの起動が失敗する%s", head, n, f.launchConfigs.describe(showIDs)))
		} else {
			r.check(true, head+"HttpTokens が optional の起動設定が無い")
		}
	}

	if plan.required {
		head := ec2TokensPath + " = required: "
		days := int(ec2NoTokenWindow / (24 * time.Hour))

		if n := f.imdsUsed.total(); n > 0 {
			r.ng(fmt.Sprintf("%s実行中で HttpTokens が optional の instance のうち、直近%d日に IMDSv1 を使ったもの（MetadataNoToken の合計が 0 より大きい）が %d 件在り、起動し直すと IMDSv1 を使えなくなる%s",
				head, days, n, f.imdsUsed.describe(showIDs)))
		} else {
			r.check(true, fmt.Sprintf("%s実行中で HttpTokens が optional の instance のうち、直近%d日に IMDSv1 を使ったもの（MetadataNoToken の合計が 0 より大きい）が無い", head, days))
		}

		note("%s実行中で HttpTokens が optional の instance のうち、直近%d日に IMDSv1 を使っていないものが %d 件在る%s", head, days, f.imdsUnused.total(), f.imdsUnused.describe(showIDs))
		note("%s止まっていて HttpTokens が optional の instance が %d 件在る。起動したときに IMDSv1 を使うかは読めない%s", head, f.stopped.total(), f.stopped.describe(showIDs))
	}
}
