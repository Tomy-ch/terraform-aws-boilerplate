package main

import (
	"slices"
	"strings"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/publicdiag"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

// probeDigest は、存在しない image の digest。削除の要求が通っても何も消さない。
const probeDigest = "sha256:0000000000000000000000000000000000000000000000000000000000000000"

// probeTag は、壊れた manifest の push の要求に付ける tag。manifest は受理されないので、tag も付かない。
const probeTag = "replica-probe"

// authorizedCodes は、認可を通った後に ECR と IAM が返す失敗の code（入力の誤りと、対象が無いこと）。この code で失敗した
// なら、要求は拒まれなかった。
var authorizedCodes = []string{
	"InvalidParameterException", "ImageNotFoundException", "ImageDigestDoesNotMatchException", "LayersNotFoundException",
	"RepositoryNotFoundException", "LifecyclePolicyNotFoundException", "NoSuchEntity",
}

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
		if err := expectDenied(s, "この run の repository への、push の role でない主体の ecr:PutImage の要求", replica.ResourceDeny, false,
			"ecr", "put-image", "--repository-name", repo.name, "--image-manifest", "{}", "--image-tag", probeTag, "--region", r.region, "--output", "json"); err != nil {
			return err
		}

		if err := expectDenied(s, "この run の repository への ecr:BatchDeleteImage の要求", replica.ResourceDeny, false,
			"ecr", "batch-delete-image", "--repository-name", repo.name, "--image-ids", "imageDigest="+probeDigest, "--region", r.region, "--output", "json"); err != nil {
			return err
		}
	}

	return nil
}

// accessDenied は、失敗の欄の code が AccessDenied か AccessDeniedException かを返します。
func accessDenied(fields []publicdiag.Field) bool {
	code := replica.Field(fields, "code")

	return code == "AccessDenied" || code == "AccessDeniedException"
}

// expectDenied は、要求が reason（replica.IdentityDeny か ResourceDeny）の policy の明示の Deny で拒まれれば OK、成功・
// 認可後と分かる失敗・別種の明示の Deny なら NG とします。許す文が無い拒否は、implicitNG なら NG（Deny が効いていない）、
// そうでなければ判定できない。失敗をこれらに分類できなければ ErrResponse にし、Try の error はそのまま返す。
func expectDenied(s *replica.Stage, what, reason string, implicitNG bool, args ...string) error {
	_, ae, err := replica.Try(s.Env.AWS, args...)

	switch {
	case err != nil:
		return err
	case ae == nil:
		s.Report.Fail(what + "が、拒まれなかった")
	case replica.ExplicitDeny(ae.Fields, reason):
		s.Report.OK(what+"が、明示の Deny で拒まれた", ae.Fields...)
	case replica.ExplicitDeny(ae.Fields, "explicit:"):
		s.Report.Fail(what+"が、期待と違う種類の policy の明示の Deny で拒まれた", ae.Fields...)
	case slices.Contains(authorizedCodes, replica.Field(ae.Fields, "code")):
		s.Report.Fail(what+"が、認可を通った（拒まれなかった）", ae.Fields...)
	case implicitNG && accessDenied(ae.Fields) && strings.HasPrefix(replica.Field(ae.Fields, "reason"), "implicit:"):
		s.Report.Fail(what+"が、明示の Deny でなく、許す文が無いことで拒まれた", ae.Fields...)
	default:
		s.Report.Line(what+"の失敗の理由を読めない", ae.Fields)

		return xerrors.Wrap(replica.ErrResponse, "拒否の理由の種類")
	}

	return nil
}
