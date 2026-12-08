package main

import (
	"encoding/json"
	"path/filepath"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

const (
	probeFile = "probe.txt"
	// probeKey は、書き込みの拒否の確かめが指す key。trail の配信の prefix（AWSLogs/）の外に置く。
	probeKey = "replica-probe/probe.txt"

	// sandbox の保管庫の既定の保持（audit-evidence/ADR-0101）。
	defaultMode = "GOVERNANCE"
	defaultDays = 1

	noObjectLock = "ObjectLockConfigurationNotFoundError"
)

// retention は、配信を待たずに読める保管の設定と拒否を確かめます。保管庫の Object Lock の既定の保持が GOVERNANCE・1日で
// あること、受けの Bucket が Object Lock を持たないこと、2つの Bucket への TLS でない要求とサービスでない主体の書き込みが
// resource-based policy の明示の Deny で拒まれること。TLS の対照は https の同じ要求。書き込みは対照を置けない
// （サービスでない主体の書き込みは、どの key でも拒まれる）ので、拒否の種類を判定にする。
func retention(s *replica.Stage) error {
	rec, err := s.Record()
	if err != nil {
		return err
	}

	probe := filepath.Join(s.Args.Work, probeFile)
	if err := s.Env.WriteFile(probe, []byte("replica-test probe\n"), 0o600); err != nil {
		return xerrors.Wrap(replica.ErrPrecondition, "要求の本文を書けません")
	}

	vault, landing, region, aws := rec.Outputs["bucket_name"], rec.Outputs["landing_bucket_name"], rec.Region, s.Env.AWS

	if err := checkDefaultRetention(s, vault, region); err != nil {
		return err
	}

	if err := checkNoObjectLock(s, landing, region); err != nil {
		return err
	}

	for _, b := range []struct{ name, what string }{{vault, "保管庫への"}, {landing, "受けの Bucket への"}} {
		if err := s.Report.ExpectDenied(aws, b.what+" TLS でない（http の endpoint の）list-objects-v2 の要求", replica.ResourceDeny,
			replica.S3Args("list-objects-v2", b.name, region, "--max-keys", "1", "--endpoint-url", "http://s3."+region+".amazonaws.com")...); err != nil {
			return err
		}

		if _, _, err := s.Report.ExpectAllowed(aws, b.what+" https の list-objects-v2 の要求", replica.S3Args("list-objects-v2", b.name, region, "--max-keys", "1")...); err != nil {
			return err
		}
	}

	for _, b := range []struct{ name, what string }{{vault, "保管庫への"}, {landing, "受けの Bucket への"}} {
		if err := s.Report.ExpectDenied(aws, b.what+"、サービスでない主体の put-object の要求", replica.ResourceDeny,
			replica.S3Args("put-object", b.name, region, "--key", probeKey, "--body", probe)...); err != nil {
			return err
		}
	}

	return nil
}

// checkDefaultRetention は、保管庫の Object Lock が有効で、既定の保持が defaultMode・defaultDays であることを確かめます。
func checkDefaultRetention(s *replica.Stage, bucket, region string) error {
	out, ae, err := replica.Try(s.Env.AWS, replica.S3Args("get-object-lock-configuration", bucket, region)...)

	switch {
	case err != nil:
		return err
	case ae != nil:
		s.Report.Fail("保管庫の Object Lock の設定を読めない", ae.Fields...)

		return nil
	}

	var body struct {
		ObjectLockConfiguration *struct {
			ObjectLockEnabled string `json:"ObjectLockEnabled"`
			Rule              *struct {
				DefaultRetention *struct {
					Mode  string `json:"Mode"`
					Days  *int   `json:"Days"`
					Years *int   `json:"Years"`
				} `json:"DefaultRetention"`
			} `json:"Rule"`
		} `json:"ObjectLockConfiguration"`
	}
	if err := json.Unmarshal(out, &body); err != nil || body.ObjectLockConfiguration == nil {
		return xerrors.Wrap(replica.ErrResponse, "s3api get-object-lock-configuration")
	}

	c := body.ObjectLockConfiguration
	if c.ObjectLockEnabled == "Enabled" && c.Rule != nil && c.Rule.DefaultRetention != nil && c.Rule.DefaultRetention.Mode == defaultMode &&
		c.Rule.DefaultRetention.Days != nil && *c.Rule.DefaultRetention.Days == defaultDays && c.Rule.DefaultRetention.Years == nil {
		s.Report.OK("保管庫の Object Lock は有効で、既定の保持は GOVERNANCE・1日")
	} else {
		s.Report.Fail("保管庫の Object Lock の既定の保持が、GOVERNANCE・1日でない")
	}

	return nil
}

// checkNoObjectLock は、受けの Bucket が Object Lock の設定を持たないことを確かめます（複製元が Object Lock を持つと、
// replica が保持を運ぶ）。
func checkNoObjectLock(s *replica.Stage, bucket, region string) error {
	_, ae, err := replica.Try(s.Env.AWS, replica.S3Args("get-object-lock-configuration", bucket, region)...)

	switch {
	case err != nil:
		return err
	case ae == nil:
		s.Report.Fail("受けの Bucket が、Object Lock の設定を持つ")
	case replica.Field(ae.Fields, "code") == noObjectLock:
		s.Report.OK("受けの Bucket は、Object Lock の設定を持たない", ae.Fields...)
	default:
		s.Report.Fail("受けの Bucket の Object Lock の設定の読み取りが、設定が無いことでない理由で失敗した", ae.Fields...)
	}

	return nil
}
