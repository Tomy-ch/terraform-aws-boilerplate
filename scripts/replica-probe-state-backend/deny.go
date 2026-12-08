package main

import (
	"encoding/json"
	"strings"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

// probeTagKey は、deny が鍵から外す tag の key。打つ前に、どちらの鍵もこの key を持たないことを読み取りで確かめる
// ので、要求は通っても拒まれても何も変えない（ADR-0702 決定27）。
const probeTagKey = "tabp:replica-test-probe"

// deny は、検証の role の常駐への Deny（deployment-identity/ADR-0201 決定23）が実際の要求で効くことを確かめます。
// 常駐の state の鍵への、その鍵が持たない tag の key の kms:UntagResource が identity-based policy の明示の Deny で
// 拒まれ、対照としてこの run の鍵への同じ要求が通ること、常駐の state Bucket の tag と常駐の role の読み取りが
// identity-based policy の明示の Deny で拒まれること。
func deny(s *replica.Stage) error {
	rec, err := s.Record()
	if err != nil {
		return err
	}

	region, aws := s.Args.Region, s.Env.AWS

	residentID, account, err := resolveAlias(aws, region, "alias/"+s.Args.Resident+"-sandbox-tfstate")
	if err != nil {
		return err
	}

	if residentID == rec.Outputs["state_key_id"] {
		return xerrors.Wrap(replica.ErrPrecondition, "常駐の alias がこの run の鍵を指す")
	}

	own, err := replica.DescribeKey(aws, region, rec.Outputs["state_key_id"])
	if err != nil {
		return err
	}

	if own.State != "Enabled" {
		// 削除待ちの鍵への UntagResource は KMSInvalidStateException で、対照にならない。
		return xerrors.Wrap(replica.ErrPrecondition, "この run の鍵が Enabled でない")
	}

	for _, id := range []string{residentID, rec.Outputs["state_key_id"]} {
		tags, err := replica.KeyTags(aws, region, id)
		if err != nil {
			return err
		}

		if _, ok := tags[probeTagKey]; ok {
			return xerrors.Wrap(replica.ErrPrecondition, "確かめに外す tag の key を既に持つ鍵がある")
		}
	}

	untag := func(id string) []string {
		return []string{"kms", "untag-resource", "--region", region, "--key-id", id, "--tag-keys", probeTagKey}
	}

	if err := s.Report.ExpectDenied(aws, "常駐の state の鍵への kms:UntagResource の要求", replica.IdentityDeny, untag(residentID)...); err != nil {
		return err
	}

	if _, _, err := s.Report.ExpectAllowed(aws, "この run の鍵への kms:UntagResource の要求", untag(rec.Outputs["state_key_id"])...); err != nil {
		return err
	}

	bucket := s.Args.Resident + "-sandbox-tfstate-" + account + "-" + region + "-an"
	if err := s.Report.ExpectDenied(aws, "常駐の state Bucket の s3:GetBucketTagging の要求", replica.IdentityDeny, replica.S3Args("get-bucket-tagging", bucket, region)...); err != nil {
		return err
	}

	return s.Report.ExpectDenied(aws, "常駐の role の iam:GetRole の要求", replica.IdentityDeny, "iam", "get-role", "--role-name", s.Args.Resident+"-sandbox-ci-plan", "--output", "json")
}

// resolveAlias は、alias が指す鍵の ID と、鍵のアカウントを返します。応答の鍵の ARN が region の鍵の形でなければ
// replica.ErrResponse にする。
func resolveAlias(aws replica.AWSFunc, region, alias string) (string, string, error) {
	raw, err := aws("kms", "describe-key", "--region", region, "--key-id", alias, "--output", "json")
	if err != nil {
		return "", "", err
	}

	var body struct {
		KeyMetadata *struct {
			KeyID string `json:"KeyId"`
			Arn   string `json:"Arn"`
		} `json:"KeyMetadata"`
	}
	if err := json.Unmarshal(raw, &body); err != nil || body.KeyMetadata == nil {
		return "", "", xerrors.Wrap(replica.ErrResponse, "kms describe-key")
	}

	m := body.KeyMetadata
	arn := strings.Split(m.Arn, ":")

	if !replica.KeyIDPattern.MatchString(m.KeyID) || len(arn) != 6 || arn[0] != "arn" || arn[2] != "kms" || arn[3] != region ||
		!replica.AccountPattern.MatchString(arn[4]) || arn[5] != "key/"+m.KeyID {
		return "", "", xerrors.Wrap(replica.ErrResponse, "kms describe-key")
	}

	return m.KeyID, arn[4], nil
}
