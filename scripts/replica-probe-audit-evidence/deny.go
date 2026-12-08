package main

import "github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"

// residentProbe は、常駐の project の名前に続けて、常駐の構成物の名前の形（<常駐の project>-…）に当たる、実在を
// 前提にしない名前を作る語。
const residentProbe = "-sandbox-replica-probe"

// deny は、検証の role の常駐への Deny（deployment-identity/ADR-0201 決定23）が実際の要求で効くことを確かめます。
// 常駐の名前の形の Bucket・role・Log Group・metric alarm・trail への読み取りが identity-based policy の明示の Deny で
// 拒まれ、Log Group・metric alarm・trail は、対照としてこの run の複製への同じ要求が通ること。どの要求も読み取りで、
// 通っても何も変えない。
func deny(s *replica.Stage) error {
	rec, err := s.Record()
	if err != nil {
		return err
	}

	return denyResident(s, rec)
}

// denyResident は、記録 rec の複製を対照にして、deny の確かめを実行します。
func denyResident(s *replica.Stage, rec replica.Record) error {
	partition, account, err := arnPrefix(rec)
	if err != nil {
		return err
	}

	region, aws, resident := s.Args.Region, s.Env.AWS, s.Args.Resident
	arn := func(service, resource string) string {
		return "arn:" + partition + ":" + service + ":" + region + ":" + account + ":" + resource
	}

	if err := s.Report.ExpectDenied(aws, "常駐の state Bucket の s3:GetBucketTagging の要求", replica.IdentityDeny,
		replica.S3Args("get-bucket-tagging", resident+"-sandbox-tfstate-"+account+"-"+region+"-an", region)...); err != nil {
		return err
	}

	if err := s.Report.ExpectDenied(aws, "常駐の role の iam:GetRole の要求", replica.IdentityDeny, "iam", "get-role", "--role-name", resident+"-sandbox-ci-plan", "--output", "json"); err != nil {
		return err
	}

	for _, c := range []struct {
		what          string
		args          func(arn string) []string
		resident, own string
	}{
		{
			what: "Log Group の logs:ListTagsForResource の要求",
			args: func(a string) []string {
				return []string{"logs", "list-tags-for-resource", "--region", region, "--resource-arn", a, "--output", "json"}
			},
			resident: arn("logs", "log-group:"+resident+residentProbe), own: arn("logs", "log-group:"+rec.Outputs["log_group_name"]),
		},
		{
			what: "metric alarm の cloudwatch:ListTagsForResource の要求",
			args: func(a string) []string {
				return []string{"cloudwatch", "list-tags-for-resource", "--region", region, "--resource-arn", a, "--output", "json"}
			},
			resident: arn("cloudwatch", "alarm:"+resident+residentProbe), own: arn("cloudwatch", "alarm:"+rec.Outputs["delivery_stalled_alarm_name"]),
		},
		{
			what: "trail の cloudtrail:GetTrailStatus の要求",
			args: func(a string) []string {
				return []string{"cloudtrail", "get-trail-status", "--region", region, "--name", a, "--output", "json"}
			},
			resident: arn("cloudtrail", "trail/"+resident+residentProbe), own: arn("cloudtrail", "trail/"+rec.Outputs["trail_name"]),
		},
	} {
		if err := s.Report.ExpectDenied(aws, "常駐の名前の形の "+c.what, replica.IdentityDeny, c.args(c.resident)...); err != nil {
			return err
		}

		if _, _, err := s.Report.ExpectAllowed(aws, "この run の "+c.what, c.args(c.own)...); err != nil {
			return err
		}
	}

	return nil
}
