package main

import (
	"fmt"
	"io"
	"path"
	"slices"
	"strings"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

// defaultRegionsOutputs は、既定で有効なリージョンの集合を持つ module の outputs.tf（-usecase からの相対パス。
// repository-wide/ADR-0209 決定2）。
const defaultRegionsOutputs = "../../modules/default-regions/" + moduleOutputsFile

// hubNotEnabled は、Security Hub が有効でないリージョンで describe-hub が返す error code（AWS CLI がそのまま出す名前を仮定する）。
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
		var stats struct {
			FindingStatistics *struct {
				CountBySeverity map[string]int `json:"CountBySeverity"`
			} `json:"FindingStatistics"`
		}

		if err := c.readIn(region, &stats, "guardduty", "get-findings-statistics", "--detector-id", id, "--finding-statistic-types", "COUNT_BY_SEVERITY"); err != nil {
			return r, err
		}

		if stats.FindingStatistics == nil {
			return r, xerrors.Wrap(errAWSResponse, "guardduty get-findings-statistics（"+region+"）: FindingStatistics がありません")
		}

		total := 0
		for _, n := range stats.FindingStatistics.CountBySeverity {
			total += n
		}

		r.findings[id] = total
	}

	found, err := c.readOptionalIn(region, hubNotEnabled, &struct{}{}, "securityhub", "describe-hub")
	if err != nil {
		return r, err
	}

	r.hub = found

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

// disableRetiredRegions は、security のアカウントで、使うリージョンの外の各リージョンの GuardDuty の detector と Security Hub を、
// project の名前の打ち込みを受けてから止める。finding が1件でも在る detector は消さずに ❌ で出す（消すと finding は戻せない。
// GuardDuty User Guide）。消すか残すかは、人が finding を読んでから決める。
func disableRetiredRegions(o options, c *client, t *terminal) error {
	regions, err := retiredRegions(o)
	if err != nil {
		return err
	}

	if err := requireSecurityAccount(o, c); err != nil {
		return err
	}

	states := make([]retiredRegion, 0, len(regions))

	fmt.Fprintf(t.out, "使うリージョンの外の %d リージョンを読みました\n", len(regions))

	for _, region := range regions {
		s, err := readRetiredRegion(c, region)
		if err != nil {
			return xerrors.Wrap(quietAWS("読み取り", err), region)
		}

		fmt.Fprintln(t.out, "  "+describeRetired(s))
		states = append(states, s)
	}

	fmt.Fprintln(t.out, "finding の無い detector を消し（finding と設定は戻せません）、有効な Security Hub を無効にします。finding の在る detector は消しません")

	if err := t.confirm(o.project); err != nil {
		return err
	}

	r := newReport(t.out, "使うリージョンの外の GuardDuty と Security Hub を止める")

	for _, s := range states {
		for _, id := range s.detectors {
			if n := s.findings[id]; n > 0 {
				r.ng(fmt.Sprintf("%s: GuardDuty の detector を消していない（finding %d 件。読んでから決める）", s.region, n))

				continue
			}

			if err := c.writeIn(s.region, "guardduty", "delete-detector", "--detector-id", id); err != nil {
				r.ng(s.region + ": GuardDuty の detector を消せない（" + quietAWS("guardduty delete-detector", err).Error() + "）")

				continue
			}

			r.check(true, s.region+": GuardDuty の detector を消した")
		}

		if s.hub {
			if err := c.writeIn(s.region, "securityhub", "disable-security-hub"); err != nil {
				r.ng(s.region + ": Security Hub を無効にできない（" + quietAWS("securityhub disable-security-hub", err).Error() + "）")

				continue
			}

			r.check(true, s.region+": Security Hub を無効にした")
		}
	}

	return r.result()
}
