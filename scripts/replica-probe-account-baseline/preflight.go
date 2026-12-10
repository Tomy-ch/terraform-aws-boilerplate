package main

import (
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/publicdiag"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
)

// preflight は、作る前の段（宣言の pre_probes）です。recorder を置く region のそれぞれに、利用者の recorder・delivery channel・
// retention configuration が無いことと、Config の service-linked role が無い（get-role が NoSuchEntity）ことを読み取りで確かめる。
// どれかが在れば NG にし、検証の入口は apply から後を起動しない（何も作らずに止まる。deployment-identity/ADR-0201 決定25）。
// 前の run の残りは人が消す。この段は何も書かない（検証の driver の書き込みの対象は、この run の複製に限る。ADR-0702 決定26）。
// apply の前に走るので記録は無く、宣言の置き場と -region から region を決める。sandbox に常駐の Config が無いことを前提にする。
func preflight(s *replica.Stage) error {
	regions, err := recorderRegions(s.Decl, s.Args.Region)
	if err != nil {
		return err
	}

	for _, region := range regions {
		s.Report.Scope(publicdiag.Field{Name: "region", Value: region})

		for _, a := range []absence{recordersBefore, channelsBefore, retentionBefore} {
			if err := checkAbsent(s, region, a); err != nil {
				s.Report.Scope()

				return err
			}
		}

		s.Report.Scope()
	}

	absent, err := slrAbsent(s)
	if err != nil {
		return err
	}

	if absent {
		s.Report.OK("Config の service-linked role が無い")
	} else {
		s.Report.Fail("Config の service-linked role が在る（前の run の残りか、tag の無い role）")
	}

	return nil
}
