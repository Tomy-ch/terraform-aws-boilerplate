package main

import (
	"fmt"
	"io"
	"path"
	"slices"
	"strings"
	"time"

	"terraform-aws-boilerplate/scripts/lib/xerrors"
)

// publishingStatus は、書き出せている書き出し先の状態（GuardDuty API Reference の DescribePublishingDestination）。
const publishingStatus = "PUBLISHING"

const (
	// exportFile は、書き出し先の module を呼ぶ usecase の root のファイル（-usecase からの相対パス）。
	exportFile = "export.tf"
	// exportModule は、書き出し先を置く module の名前。exportResource をリージョンの集合の引数 exportRegionsVariable で置く。
	exportModule          = "finding_export"
	exportModuleMain      = "main.tf"
	exportResource        = "aws_guardduty_publishing_destination"
	exportRegionsVariable = "regions"
)

// readExportRegions は、-usecase の Terraform から、書き出し先を置くリージョンの集合（aws の partition）を、整列して読む。
// 書き出し先の for_each が var.regions でないか、region が each.key でなければ errDeclShape（置くリージョンが読んだ集合と
// 違う宣言を、読めたものとして進めない）。
func readExportRegions(o options) ([]string, error) {
	body, err := parseFile(o.readFile, path.Join(o.usecase, exportFile))
	if err != nil {
		return nil, err
	}

	module, err := singleModule(body, exportModule)
	if err != nil {
		return nil, err
	}

	// count や for_each を持つ module は、置かれないことがあり、読んだ集合が書き出し先を置くリージョンと限らない。
	for _, meta := range []string{"count", "for_each"} {
		if _, ok := module.Body.Attributes[meta]; ok {
			return nil, xerrors.Wrap(errDeclShape, "module "+exportModule+" が "+meta+" を持ちます")
		}
	}

	source, err := literalString(module.Body.Attributes["source"])
	if err != nil {
		return nil, err
	}

	main, err := parseFile(o.readFile, path.Join(o.usecase, source, exportModuleMain))
	if err != nil {
		return nil, err
	}

	res, err := singleResource(main, exportResource)
	if err != nil {
		return nil, err
	}

	if !isVariableRef(res.Body.Attributes["for_each"], exportRegionsVariable) || !isEachKey(res.Body.Attributes["region"]) {
		return nil, xerrors.Wrap(errDeclShape, exportResource+" の for_each が var."+exportRegionsVariable+" でないか、region が each.key ではありません")
	}

	regions, err := moduleRegions(o, body, module, exportRegionsVariable)
	if err != nil {
		return nil, err
	}

	out := slices.Clone(regions["aws"])
	if len(out) == 0 {
		return nil, xerrors.Wrap(errDeclShape, "module "+exportModule+" の "+exportRegionsVariable+" に aws の集合がありません")
	}

	slices.Sort(out)

	return out, nil
}

type publishingDestination struct {
	id             string
	status         string
	destinationARN string
	// failureStart は epoch ミリ秒。書き出せていれば 0。
	failureStart int64
}

// exportRegion は、security のアカウントの資格情報で読む。
type exportRegion struct {
	region       string
	detectors    []string
	destinations []publishingDestination
}

// destinationBucketARN は、書き出し先の宛先の、audit-evidence の GuardDuty の受けの Bucket の ARN（audit-evidence の README の
// 名前の規則 `<project>-log-archive-audit-gd-<account>-<region>-an`。env/security が書き出し先へ渡す値と同じ組み方）。
// partition は、書き出し先を置く partition（modules/default-regions の used_by_partition の aws）である。
func destinationBucketARN(project, logArchive, region string) string {
	return "arn:aws:s3:::" + project + "-log-archive-audit-gd-" + logArchive + "-" + region + "-an"
}

// healthy は、detector がちょうど1つで、書き出し先がちょうど1つ在り、それが dest へ書き出せている状態か。
func (r exportRegion) healthy(dest string) bool {
	return len(r.detectors) == 1 && len(r.destinations) == 1 &&
		r.destinations[0].status == publishingStatus && r.destinations[0].destinationARN == dest
}

// readDestination は、応答に Status が無ければ errAWSResponse を返す。
func readDestination(c *client, region, detector, id string) (publishingDestination, error) {
	var res struct {
		Status                          *string `json:"Status"`
		PublishingFailureStartTimestamp int64   `json:"PublishingFailureStartTimestamp"`
		DestinationProperties           struct {
			DestinationArn string `json:"DestinationArn"`
		} `json:"DestinationProperties"`
	}

	if err := c.readIn(region, &res, "guardduty", "describe-publishing-destination", "--detector-id", detector, "--destination-id", id); err != nil {
		return publishingDestination{}, err
	}

	if res.Status == nil {
		return publishingDestination{}, xerrors.Wrap(errAWSResponse, "guardduty describe-publishing-destination（"+region+"）: Status がありません")
	}

	return publishingDestination{id: id, status: *res.Status, destinationARN: res.DestinationProperties.DestinationArn, failureStart: res.PublishingFailureStartTimestamp}, nil
}

func readExportRegion(c *client, region string) (exportRegion, error) {
	r := exportRegion{region: region}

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

	for _, det := range r.detectors {
		var list struct {
			Destinations *[]struct {
				DestinationID string `json:"DestinationId"`
			} `json:"Destinations"`
		}

		if err := c.readIn(region, &list, "guardduty", "list-publishing-destinations", "--detector-id", det); err != nil {
			return r, err
		}

		if list.Destinations == nil {
			return r, xerrors.Wrap(errAWSResponse, "guardduty list-publishing-destinations（"+region+"）: Destinations がありません")
		}

		for _, d := range *list.Destinations {
			dest, err := readDestination(c, region, det, d.DestinationID)
			if err != nil {
				return r, err
			}

			r.destinations = append(r.destinations, dest)
		}
	}

	return r, nil
}

func describeExport(r exportRegion, dest string) string {
	switch {
	case len(r.detectors) != 1:
		return fmt.Sprintf("%s: GuardDuty の detector が %d 個（1つのはず）", r.region, len(r.detectors))
	case len(r.destinations) == 0:
		return r.region + ": 書き出し先が無い"
	case len(r.destinations) > 1:
		return fmt.Sprintf("%s: 書き出し先が %d 個（1つのはず）", r.region, len(r.destinations))
	}

	d := r.destinations[0]
	line := fmt.Sprintf("%s: 書き出し先 %s が %s", r.region, d.destinationARN, d.status)

	if d.destinationARN != dest {
		line += "（期待する GuardDuty の受けの Bucket の ARN と一致しない）"
	}

	if d.failureStart > 0 {
		line += "（書き出せなくなった時刻 " + time.UnixMilli(d.failureStart).UTC().Format(time.RFC3339) + "）"
	}

	return line
}

// checkFindingExport は、使うリージョンの各リージョンに detector と書き出し先が1つずつ在り、状態が PUBLISHING で、宛先の ARN が
// GuardDuty の受けの Bucket の ARN と一致することを、読み取りだけで確かめる（security-tooling/ADR-0104）。object は読まない。
func checkFindingExport(o options, c *client, w io.Writer) error {
	if err := requireSecurityAccount(o, c); err != nil {
		return err
	}

	org, err := readOrgIdentity(c)
	if err != nil {
		return err
	}

	ids, err := readAccountIDs(c, "aws", o.project, org.management)
	if err != nil {
		return err
	}

	logArchive, ok := ids[auditEnv]
	if !ok {
		return xerrors.Wrap(errAWSResponse, "ssm get-parameter: メンバーアカウントの ID の parameter に "+auditEnv+" がありません")
	}

	dest := destinationBucketARN(o.project, logArchive, o.region)

	regions, err := readExportRegions(o)
	if err != nil {
		return err
	}

	r := newReport(w, "GuardDuty の finding の書き出し先（security のアカウント、"+strings.Join(regions, "・")+"）")

	for _, region := range regions {
		s, err := readExportRegion(c, region)
		if err != nil {
			r.ng(region + ": 読めない（" + quietAWS("読み取り", err).Error() + "）")

			continue
		}

		r.check(s.healthy(dest), describeExport(s, dest))
	}

	return r.result()
}
