package main

import (
	"encoding/json"
	"fmt"
	"io"
	"path"
	"slices"
	"strings"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/publicdiag"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

// defaultRegionsOutputs は、既定で有効なリージョンの集合を持つ module の outputs.tf（-usecase からの相対パス。
// repository-wide/ADR-0209 決定2）。
const defaultRegionsOutputs = "../../modules/default-regions/" + moduleOutputsFile

// hubNotEnabled は、Security Hub が有効でないリージョンで describe-hub が返す error code（AWS CLI がそのまま出す名前を仮定する。
// 外れていれば、読み取りの失敗として止まる）。
const hubNotEnabled = "InvalidAccessException"

// retiredRegion は、使うリージョンの外の1つのリージョンの、security のアカウントの検知の状態。
type retiredRegion struct {
	region    string
	detectors []string
	// findings は、detector ごとの finding の数（get-findings-statistics の COUNT_BY_SEVERITY の和）。
	findings map[string]int
	hub      bool
}

func (r retiredRegion) clean() bool { return len(r.detectors) == 0 && !r.hub }

// retiredRegions は、既定で有効なリージョン（modules/default-regions の by_partition の aws）から、使うリージョン
// （-region と us-east-1。repository-wide/ADR-0209 決定8）を除いた集合を、整列して返す。
func retiredRegions(o options) ([]string, error) {
	outputs, err := parseFile(o.readFile, path.Join(o.usecase, defaultRegionsOutputs))
	if err != nil {
		return nil, err
	}

	var found []string

	for _, b := range outputs.Blocks {
		if b.Type != "output" || len(b.Labels) != 1 || b.Labels[0] != "by_partition" {
			continue
		}

		attr, ok := b.Body.Attributes["value"]
		if !ok {
			return nil, xerrors.Wrap(errDeclShape, "output by_partition に value がありません")
		}

		sets, err := partitionRegionSets(attr.Expr)
		if err != nil {
			return nil, err
		}

		found = sets["aws"]
	}

	if len(found) == 0 {
		return nil, xerrors.Wrap(errDeclShape, "modules/default-regions の by_partition に aws の集合がありません")
	}

	if !slices.Contains(found, o.region) {
		return nil, xerrors.Wrap(errDeclShape, "-region "+o.region+" が、aws の既定で有効なリージョンではありません")
	}

	out := slices.DeleteFunc(slices.Clone(found), func(r string) bool { return r == o.region || r == "us-east-1" })
	slices.Sort(out)

	return out, nil
}

// readFindingCount は、detector の finding の数を読む。集計の欄が無い応答は、0 件と読まずに errAWSResponse。
func readFindingCount(c *client, region, id string) (int, error) {
	var stats struct {
		FindingStatistics *struct {
			CountBySeverity *map[string]int `json:"CountBySeverity"`
		} `json:"FindingStatistics"`
	}

	if err := c.readIn(region, &stats, "guardduty", "get-findings-statistics", "--detector-id", id, "--finding-statistic-types", "COUNT_BY_SEVERITY"); err != nil {
		return 0, err
	}

	if stats.FindingStatistics == nil || stats.FindingStatistics.CountBySeverity == nil {
		return 0, xerrors.Wrap(errAWSResponse, "guardduty get-findings-statistics（"+region+"）: FindingStatistics.CountBySeverity がありません")
	}

	total := 0
	for _, n := range *stats.FindingStatistics.CountBySeverity {
		total += n
	}

	return total, nil
}

// readHub は、region の Security Hub が有効か。error code が hubNotEnabled とちょうど一致する失敗だけを「有効でない」と読む。
func readHub(c *client, region string) (bool, error) {
	res, err := c.call(region, "securityhub", "describe-hub")
	if err == nil {
		var v map[string]any
		if json.Unmarshal(res.stdout, &v) != nil || v == nil {
			return false, xerrors.Wrap(errAWSResponse, "securityhub describe-hub（"+region+"）: JSON の object として読めません")
		}

		return true, nil
	}

	if !xerrors.Is(err, errAWSFailed) {
		return false, err
	}

	if fields, ok := publicdiag.CLI(res.stderr); ok {
		for _, f := range fields {
			if f.Name == "code" && f.Value == hubNotEnabled {
				return false, nil
			}
		}
	}

	return false, err
}

// readRetiredRegion は、region の GuardDuty の detector と finding の数と、Security Hub が有効かを読む。
func readRetiredRegion(c *client, region string) (retiredRegion, error) {
	r := retiredRegion{region: region, findings: map[string]int{}}

	var detectors struct {
		DetectorIDs *[]string `json:"DetectorIds"`
	}

	if err := c.readIn(region, &detectors, "guardduty", "list-detectors"); err != nil {
		return r, err
	}

	if detectors.DetectorIDs == nil {
		return r, xerrors.Wrap(errAWSResponse, "guardduty list-detectors（"+region+"）: DetectorIds がありません")
	}

	r.detectors = slices.Clone(*detectors.DetectorIDs)
	slices.Sort(r.detectors)

	for _, id := range r.detectors {
		n, err := readFindingCount(c, region, id)
		if err != nil {
			return r, err
		}

		r.findings[id] = n
	}

	hub, err := readHub(c, region)
	if err != nil {
		return r, err
	}

	r.hub = hub

	return r, nil
}

// describeRetired は、1つのリージョンの状態の行。
func describeRetired(r retiredRegion) string {
	if r.clean() {
		return r.region + ": GuardDuty の detector も Security Hub も無い"
	}

	var parts []string

	for _, id := range r.detectors {
		parts = append(parts, fmt.Sprintf("GuardDuty の detector（finding %d 件）", r.findings[id]))
	}

	if r.hub {
		parts = append(parts, "Security Hub が有効")
	}

	return r.region + ": " + strings.Join(parts, "、")
}

// readAllRetired は、すべてのリージョンを読む。1つでも読めなければ、その失敗を返す。
func readAllRetired(c *client, regions []string) ([]retiredRegion, error) {
	states := make([]retiredRegion, 0, len(regions))

	for _, region := range regions {
		s, err := readRetiredRegion(c, region)
		if err != nil {
			return nil, xerrors.Wrap(quietAWS("読み取り", err), region)
		}

		states = append(states, s)
	}

	return states, nil
}

// checkRetiredRegions は、security のアカウントで、使うリージョンの外の各リージョンに GuardDuty の detector と Security Hub が
// 無いことを、読み取りだけで確かめる。在れば、そのリージョンを ❌ で出す（#1024。repository-wide/ADR-0209 決定1）。
func checkRetiredRegions(o options, c *client, w io.Writer) error {
	regions, err := retiredRegions(o)
	if err != nil {
		return err
	}

	if err := requireSecurityAccount(o, c); err != nil {
		return err
	}

	r := newReport(w, "使うリージョンの外の GuardDuty と Security Hub（security のアカウント）")

	for _, region := range regions {
		s, err := readRetiredRegion(c, region)
		if err != nil {
			r.ng(region + ": 読めない（" + quietAWS("読み取り", err).Error() + "）")

			continue
		}

		r.check(s.clean(), describeRetired(s))
	}

	return r.result()
}

// stopDetector は、消す直前に finding の数を読み直し、0 件のときだけ detector を消す。読み直せないか 1 件以上なら消さない。
func stopDetector(c *client, r *report, region, id string) {
	n, err := readFindingCount(c, region, id)

	switch {
	case err != nil:
		r.ng(region + ": GuardDuty の detector を消していない（finding の数を読み直せない: " + quietAWS("読み取り", err).Error() + "）")
	case n > 0:
		r.ng(fmt.Sprintf("%s: GuardDuty の detector を消していない（finding %d 件。読んでから決める）", region, n))
	default:
		if err := c.writeIn(region, "guardduty", "delete-detector", "--detector-id", id); err != nil {
			r.ng(region + ": GuardDuty の detector を消せない（" + quietAWS("guardduty delete-detector", err).Error() + "）")

			return
		}

		r.check(true, region+": GuardDuty の detector を消した")
	}
}

// disableRetiredRegions は、security のアカウントで、使うリージョンの外の各リージョンの GuardDuty の detector と Security Hub を、
// project の名前の打ち込みを受けてから止める。すでにすべて止まっていれば、打ち込みも書き込みもせずに通す。detector は、消す
// 直前に finding の数を読み直し、1件でも在れば消さずに ❌ で出す（消すと finding は戻せない。GuardDuty User Guide）。書き込みの
// 後に止めたリージョンを読み直し、止まっていないリージョンを ❌ で出す（repository-wide/ADR-0702 決定27）。
func disableRetiredRegions(o options, c *client, t *terminal) error {
	regions, err := retiredRegions(o)
	if err != nil {
		return err
	}

	if err := requireSecurityAccount(o, c); err != nil {
		return err
	}

	states, err := readAllRetired(c, regions)
	if err != nil {
		return err
	}

	fmt.Fprintf(t.out, "使うリージョンの外の %d リージョンを読みました\n", len(regions))

	for _, s := range states {
		fmt.Fprintln(t.out, "  "+describeRetired(s))
	}

	// 消す候補は、確認の前に finding が 0 件だった detector だけ。確認の後に読み直して 0 件になっても、候補に足さない。
	for _, s := range states {
		for _, id := range s.detectors {
			if n := s.findings[id]; n > 0 {
				fmt.Fprintf(t.out, "  %s: detector の finding が %d 件あるので消しません（読んでから決める）\n", s.region, n)
			}
		}
	}

	pending := slices.DeleteFunc(slices.Clone(states), retiredRegion.clean)
	if len(pending) == 0 {
		fmt.Fprintln(t.out, "✅ どのリージョンにも GuardDuty の detector も Security Hub もありません。止めるものはありません")

		return nil
	}

	fmt.Fprintln(t.out, "finding の無い detector を消し（finding と設定は戻せません）、有効な Security Hub を無効にします。detector は消す直前に finding の数を読み直し、在れば消しません")

	if err := t.confirm(o.project); err != nil {
		return err
	}

	r := newReport(t.out, "使うリージョンの外の GuardDuty と Security Hub を止める")

	for _, s := range pending {
		for _, id := range s.detectors {
			if s.findings[id] > 0 {
				r.ng(fmt.Sprintf("%s: GuardDuty の detector を消していない（finding %d 件。読んでから決める）", s.region, s.findings[id]))

				continue
			}

			stopDetector(c, r, s.region, id)
		}

		if !s.hub {
			continue
		}

		if err := c.writeIn(s.region, "securityhub", "disable-security-hub"); err != nil {
			r.ng(s.region + ": Security Hub を無効にできない（" + quietAWS("securityhub disable-security-hub", err).Error() + "）")

			continue
		}

		r.check(true, s.region+": Security Hub を無効にした")
	}

	for _, s := range pending {
		after, err := readRetiredRegion(c, s.region)
		if err != nil {
			r.ng(s.region + ": 止めた後を読めない（" + quietAWS("読み取り", err).Error() + "）")

			continue
		}

		r.check(after.clean(), "止めた後: "+describeRetired(after))
	}

	return r.result()
}
