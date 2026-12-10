package main

import (
	"encoding/json"
	"strconv"
	"time"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/publicdiag"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

// removedAttempts と removedInterval は、destroy の後に service-linked role が読めなくなるのを待つ回数と間隔（IAM の結果整合）。
const (
	removedAttempts = 6
	removedInterval = 10 * time.Second
)

// removed は、最後の destroy の後に、recorder を置いた region のそれぞれに retention configuration が無いことと、Config の
// service-linked role が無い（get-role が NoSuchEntity）ことを確かめます。どちらも名前に run を持たないので、期待残存の照合の
// 種類にせず、ここで見る。sandbox に常駐の Config（recorder と service-linked role）が無いことを前提にする（account-baseline/
// ADR-0102 決定6）。常駐の Config を置くと、この段は常駐のものを残りと数える。
func removed(c clock) func(*replica.Stage) error {
	return func(s *replica.Stage) error {
		rec, err := s.Record()
		if err != nil {
			return err
		}

		t, err := readTarget(rec, s.Decl)
		if err != nil {
			return err
		}

		for _, region := range t.regions {
			s.Report.Scope(publicdiag.Field{Name: "region", Value: region})

			err := checkNoRetention(s, region)

			s.Report.Scope()

			if err != nil {
				return err
			}
		}

		return awaitSLRGone(s, c)
	}
}

// checkNoRetention は、region に retention configuration が1つも無いことを確かめます。
func checkNoRetention(s *replica.Stage, region string) error {
	raw, err := s.Env.AWS("configservice", "describe-retention-configurations", "--region", region, "--output", "json")
	if err != nil {
		return err
	}

	var body struct {
		Configurations *[]json.RawMessage `json:"RetentionConfigurations"`
		NextToken      string             `json:"NextToken"`
	}

	switch {
	case json.Unmarshal(raw, &body) != nil || body.Configurations == nil:
		return xerrors.Wrap(replica.ErrResponse, "configservice describe-retention-configurations")
	case body.NextToken != "":
		return xerrors.Wrap(replica.ErrResponse, "configservice describe-retention-configurations: 続きの頁が在る")
	}

	if n := len(*body.Configurations); n == 0 {
		s.Report.OK("region に retention configuration が残っていない")
	} else {
		s.Report.Fail("region に retention configuration が destroy の後に残っている", publicdiag.Field{Name: "count", Value: strconv.Itoa(n)})
	}

	return nil
}

// awaitSLRGone は、Config の service-linked role の get-role が NoSuchEntity で拒まれるまで、removedAttempts 回まで待ちます。
// 最後まで読めれば NG。ほかの理由で拒まれれば、判定できないとして ErrResponse を返す。
func awaitSLRGone(s *replica.Stage, c clock) error {
	for i := range removedAttempts {
		if i > 0 {
			c.sleep(removedInterval)
		}

		_, ae, err := replica.Try(s.Env.AWS, "iam", "get-role", "--role-name", slrName, "--output", "json")

		switch {
		case err != nil:
			return err
		case ae == nil:
			continue
		case replica.Field(ae.Fields, "code") == "NoSuchEntity":
			s.Report.OK("Config の service-linked role が残っていない")

			return nil
		default:
			s.Report.Line("Config の service-linked role を読めない", ae.Fields)

			return xerrors.Wrap(replica.ErrResponse, "iam get-role")
		}
	}

	s.Report.Fail("Config の service-linked role が destroy の後に残っている")

	return nil
}
