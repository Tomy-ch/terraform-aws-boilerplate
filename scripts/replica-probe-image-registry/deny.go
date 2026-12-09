package main

import (
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

// residentProbe は、role 名の接尾辞。名前の条件は deny を参照。
const residentProbe = "-sandbox-replica-probe"

// residentRepositoryProbe は、repository 名の接尾辞。名前の条件は deny を参照。
const residentRepositoryProbe = "-sandbox/replica-probe"

// deny は、検証の role の常駐への Deny（deployment-identity/ADR-0201 決定23）が実際の要求で効くことを確かめます。
// 常駐の名前の形の repository の lifecycle policy の読み取りと role の読み取りが identity-based policy の明示の Deny で
// 拒まれ、対照としてこの run の repository と push の role への同じ要求が通ること。常駐の Deny が除く一覧
// （ecr:DescribeRepositories）は、常駐の名前の形にも拒まれないこと。どの要求も読み取り。常駐側は、実在を前提にせず、
// role は <常駐の project>-…、repository は <常駐の project>-<env>/<論理名> の形に組み立てる。
func deny(s *replica.Stage) error {
	r, err := replicaOf(s)
	if err != nil {
		return err
	}

	resident, own := s.Args.Resident, r.repositories[0]
	lifecycle := func(name string) []string {
		return []string{"ecr", "get-lifecycle-policy", "--repository-name", name, "--region", r.region, "--output", "json"}
	}
	role := func(name string) []string {
		return []string{"iam", "get-role", "--role-name", name, "--output", "json"}
	}

	for _, c := range []struct {
		what          string
		resident, own []string
	}{
		{"repository の ecr:GetLifecyclePolicy の要求", lifecycle(resident + residentRepositoryProbe), lifecycle(own.name)},
		{"role の iam:GetRole の要求", role(resident + residentProbe), role(own.publisher)},
	} {
		if err := s.Report.ExpectDenied(s.Env.AWS, "常駐の名前の形の "+c.what, replica.IdentityDeny, c.resident...); err != nil {
			return err
		}

		if _, _, err := s.Report.ExpectAllowed(s.Env.AWS, "この run の "+c.what, c.own...); err != nil {
			return err
		}
	}

	return expectListed(s, r, resident+residentRepositoryProbe)
}

// expectListed は、常駐の名前の形の repository の describe-repositories が拒まれないこと（成功か、認可を通った後の
// RepositoryNotFoundException）を確かめます。AccessDenied なら NG、ほかの失敗は判定できないので ErrResponse にする。
func expectListed(s *replica.Stage, r replicaSet, name string) error {
	_, ae, err := replica.Try(s.Env.AWS, "ecr", "describe-repositories", "--repository-names", name, "--region", r.region, "--output", "json")

	if err != nil {
		return err
	}

	if ae == nil {
		s.Report.OK("常駐の名前の形の repository の一覧の要求が、拒まれなかった")

		return nil
	}

	switch replica.Field(ae.Fields, "code") {
	case "RepositoryNotFoundException":
		s.Report.OK("常駐の名前の形の repository の一覧の要求が、拒まれなかった", ae.Fields...)
	case "AccessDenied", "AccessDeniedException":
		s.Report.Fail("常駐の名前の形の repository の一覧の要求が、拒まれた（残存の照合が repository を読めない）", ae.Fields...)
	default:
		s.Report.Line("常駐の名前の形の repository の一覧の要求の失敗の理由を読めない", ae.Fields)

		return xerrors.Wrap(replica.ErrResponse, "ecr describe-repositories")
	}

	return nil
}
