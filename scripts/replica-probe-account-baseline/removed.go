package main

import (
	"time"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/publicdiag"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
)

// removedAttempts と removedInterval は、destroy の後に service-linked role が読めなくなるのを待つ回数と間隔（IAM の結果整合）。
const (
	removedAttempts = 6
	removedInterval = 10 * time.Second
)

// removed は、最後の destroy の後に、recorder を置いた region のそれぞれに retention configuration が無いことと、Config の
// service-linked role が無い（get-role が NoSuchEntity）ことを確かめます。どちらも名前に run を持たないので、期待残存の照合の
// 種類にせず、ここで見る。sandbox に常駐の Config（recorder と service-linked role）が無いことを前提にする（account-baseline/
// ADR-0102 決定6）。常駐の Config を置くと、この段は常駐のものを残りと数える。apply の記録には依らず、宣言の置き場と -region
// から region を決める（apply が途中で止まり記録が無い run でも、残りを見る）。
func removed(c clock) func(*replica.Stage) error {
	return func(s *replica.Stage) error {
		regions, err := recorderRegions(s.Decl, s.Args.Region)
		if err != nil {
			return err
		}

		for _, region := range regions {
			s.Report.Scope(publicdiag.Field{Name: "region", Value: region})

			err := checkAbsent(s, region, retentionAfter)

			s.Report.Scope()

			if err != nil {
				return err
			}
		}

		return awaitSLRGone(s, c)
	}
}

// awaitSLRGone は、Config の service-linked role が無い（slrAbsent）と読めるまで、removedAttempts 回まで待ちます。最後まで
// 在れば NG。
func awaitSLRGone(s *replica.Stage, c clock) error {
	for i := range removedAttempts {
		if i > 0 {
			c.sleep(removedInterval)
		}

		absent, err := slrAbsent(s)
		if err != nil {
			return err
		}

		if absent {
			s.Report.OK("Config の service-linked role が残っていない")

			return nil
		}
	}

	s.Report.Fail("Config の service-linked role が destroy の後に残っている")

	return nil
}
