package main

import (
	"slices"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

// probeDigest は、存在しない image の digest。削除の要求が通っても何も消さない。
const probeDigest = "sha256:0000000000000000000000000000000000000000000000000000000000000000"

// probeTag は、壊れた manifest の push の要求に付ける tag。manifest は受理されないので、tag も付かない。
const probeTag = "replica-probe"

// authorizedCodes は、認可を通った後に ECR が返す失敗の code。この code で失敗したなら、要求は拒まれなかった。
var authorizedCodes = []string{"InvalidParameterException", "ImageNotFoundException", "ImageDigestDoesNotMatchException", "LayersNotFoundException"}

// policyDeny は、repository policy の2つの Deny が実際の要求で効くことを確かめます。この run の repository への
// ecr:PutImage（push の role でない主体の書き込み）と ecr:BatchDeleteImage（イメージの削除）が、resource-based policy の
// 明示の Deny で拒まれること。検証の role は identity-based policy でこの2つを許されているので、拒んだのは repository
// policy である。
func policyDeny(s *replica.Stage) error {
	r, err := replicaOf(s)
	if err != nil {
		return err
	}

	for _, repo := range r.repositories {
		if err := expectResourceDeny(s, "この run の repository への、push の role でない主体の ecr:PutImage の要求",
			"ecr", "put-image", "--repository-name", repo.name, "--image-manifest", "{}", "--image-tag", probeTag, "--region", r.region, "--output", "json"); err != nil {
			return err
		}

		if err := expectResourceDeny(s, "この run の repository への ecr:BatchDeleteImage の要求",
			"ecr", "batch-delete-image", "--repository-name", repo.name, "--image-ids", "imageDigest="+probeDigest, "--region", r.region, "--output", "json"); err != nil {
			return err
		}
	}

	return nil
}

// expectResourceDeny は、要求が resource-based policy の明示の Deny で拒まれることを確かめます。拒まれなかった（成功か、
// 認可を通った後の失敗）か、別の種類の policy の明示の Deny なら NG。拒否の理由の種類を取れない・明示でない・認可の
// 前後を読めない失敗は、判定できないので ErrResponse にする（Report.ExpectDenied は、これらを NG にする）。
func expectResourceDeny(s *replica.Stage, what string, args ...string) error {
	_, ae, err := replica.Try(s.Env.AWS, args...)

	switch {
	case err != nil:
		return err
	case ae == nil:
		s.Report.Fail(what + "が、拒まれなかった")
	case replica.ExplicitDeny(ae.Fields, replica.ResourceDeny):
		s.Report.OK(what+"が、resource-based policy の明示の Deny で拒まれた", ae.Fields...)
	case replica.ExplicitDeny(ae.Fields, "explicit:"):
		s.Report.Fail(what+"が、期待と違う種類の policy の明示の Deny で拒まれた", ae.Fields...)
	case slices.Contains(authorizedCodes, replica.Field(ae.Fields, "code")):
		s.Report.Fail(what+"が、認可を通った（拒まれなかった）", ae.Fields...)
	default:
		s.Report.Line(what+"の失敗の理由を読めない", ae.Fields)

		return xerrors.Wrap(replica.ErrResponse, "拒否の理由の種類")
	}

	return nil
}
