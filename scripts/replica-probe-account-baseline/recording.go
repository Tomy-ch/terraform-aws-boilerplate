package main

import (
	"encoding/json"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/publicdiag"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

const (
	slrName = "AWSServiceRoleForConfig"
	usecase = "account-baseline"
	// retentionDays は、fixture が internal/config-recorder に渡す保持日数（API の下限）。
	retentionDays = 30
)

// recording は、Config の service-linked role がこの run の tag を持つことと、recorder を置いた region のそれぞれで、
// recorder・status・delivery channel・retention configuration が宣言どおりであることを確かめます。
func recording(s *replica.Stage) error {
	rec, err := s.Record()
	if err != nil {
		return err
	}

	t, err := readTarget(rec, s.Decl)
	if err != nil {
		return err
	}

	if err := checkSLR(s, t, rec.Project); err != nil {
		return err
	}

	for _, region := range t.regions {
		s.Report.Scope(publicdiag.Field{Name: "region", Value: region})

		err := checkRegion(s, t, region)

		s.Report.Scope()

		if err != nil {
			return err
		}
	}

	return nil
}

// checkSLR は、Config の service-linked role の ARN が t の partition とアカウントの形であることと、その role が複製の2つの
// tag（この run と usecase）を持つことを確かめます。tag は、Config の検証の role が service-linked role を消せる条件である
// （deployment-identity/ADR-0201 決定25）。
func checkSLR(s *replica.Stage, t target, run string) error {
	raw, err := s.Env.AWS("iam", "get-role", "--role-name", slrName, "--output", "json")
	if err != nil {
		return err
	}

	var body struct {
		Role *struct {
			Arn  string `json:"Arn"`
			Tags []struct {
				Key   string `json:"Key"`
				Value string `json:"Value"`
			} `json:"Tags"`
		} `json:"Role"`
	}
	if err := json.Unmarshal(raw, &body); err != nil || body.Role == nil {
		return xerrors.Wrap(replica.ErrResponse, "iam get-role")
	}

	if body.Role.Arn == t.slrARN() {
		s.Report.OK("Config の service-linked role が在る")
	} else {
		s.Report.Fail("Config の service-linked role の ARN が、この run のアカウントの形でない")
	}

	tags := map[string]string{}
	for _, tag := range body.Role.Tags {
		tags[tag.Key] = tag.Value
	}

	if tags[replica.RunTagKey] == run && tags[replica.UsecaseTagKey] == usecase {
		s.Report.OK("Config の service-linked role が、この run と usecase の tag を持つ")
	} else {
		s.Report.Fail("Config の service-linked role が、この run と usecase の tag を持たない")
	}

	return nil
}

// checkRegion は、region の recorder・delivery channel・retention configuration を確かめます。
func checkRegion(s *replica.Stage, t target, region string) error {
	if err := checkRecorder(s, t, region); err != nil {
		return err
	}

	if err := checkChannel(s, t, region); err != nil {
		return err
	}

	return checkRetention(s, region)
}

// checkRecorder は、region の利用者の recorder（service-linked でないもの）がこの run の recorder の1つだけで、その recorder が
// service-linked role を使い、すべての種類を記録し、グローバルな resource を home でだけ記録し、記録中であることを確かめます。
func checkRecorder(s *replica.Stage, t target, region string) error {
	raw, err := s.Env.AWS("configservice", "list-configuration-recorders", "--region", region, "--output", "json")
	if err != nil {
		return err
	}

	var list struct {
		Summaries *[]struct {
			Name             string `json:"name"`
			ServicePrincipal string `json:"servicePrincipal"`
		} `json:"ConfigurationRecorderSummaries"`
		NextToken string `json:"NextToken"`
	}

	switch {
	case json.Unmarshal(raw, &list) != nil || list.Summaries == nil:
		return xerrors.Wrap(replica.ErrResponse, "configservice list-configuration-recorders")
	case list.NextToken != "":
		return xerrors.Wrap(replica.ErrResponse, "configservice list-configuration-recorders: 続きの頁が在る")
	}

	var names []string

	for _, r := range *list.Summaries {
		if r.ServicePrincipal == "" {
			names = append(names, r.Name)
		}
	}

	if len(names) != 1 || names[0] != t.name {
		s.Report.Fail("region の利用者の recorder が、この run の recorder の1つだけでない")

		return nil
	}

	s.Report.OK("region の利用者の recorder は、この run の recorder の1つだけ")

	raw, err = s.Env.AWS("configservice", "describe-configuration-recorders", "--configuration-recorder-names", t.name, "--region", region, "--output", "json")
	if err != nil {
		return err
	}

	var recorders struct {
		Recorders []struct {
			Name    string `json:"name"`
			RoleARN string `json:"roleARN"`
			Group   *struct {
				AllSupported  *bool `json:"allSupported"`
				IncludeGlobal *bool `json:"includeGlobalResourceTypes"`
			} `json:"recordingGroup"`
		} `json:"ConfigurationRecorders"`
	}
	if err := json.Unmarshal(raw, &recorders); err != nil || len(recorders.Recorders) != 1 || recorders.Recorders[0].Name != t.name ||
		recorders.Recorders[0].Group == nil || recorders.Recorders[0].Group.AllSupported == nil || recorders.Recorders[0].Group.IncludeGlobal == nil {
		return xerrors.Wrap(replica.ErrResponse, "configservice describe-configuration-recorders")
	}

	r := recorders.Recorders[0]

	if r.RoleARN == t.slrARN() && *r.Group.AllSupported && *r.Group.IncludeGlobal == (region == t.home) {
		s.Report.OK("recorder は service-linked role を使い、すべての種類を記録し、グローバルな resource を home でだけ記録する")
	} else {
		s.Report.Fail("recorder の role・記録の範囲・グローバルな resource の記録が、宣言と違う")
	}

	raw, err = s.Env.AWS("configservice", "describe-configuration-recorder-status", "--configuration-recorder-names", t.name, "--region", region, "--output", "json")
	if err != nil {
		return err
	}

	var status struct {
		Statuses []struct {
			Name      string `json:"name"`
			Recording *bool  `json:"recording"`
		} `json:"ConfigurationRecordersStatus"`
	}
	if err := json.Unmarshal(raw, &status); err != nil || len(status.Statuses) != 1 || status.Statuses[0].Name != t.name || status.Statuses[0].Recording == nil {
		return xerrors.Wrap(replica.ErrResponse, "configservice describe-configuration-recorder-status")
	}

	if *status.Statuses[0].Recording {
		s.Report.OK("recorder は記録中")
	} else {
		s.Report.Fail("recorder が記録中でない")
	}

	return nil
}

// checkChannel は、region の delivery channel がこの run の1つだけで、配信先が t の Bucket と鍵であることを確かめます。
func checkChannel(s *replica.Stage, t target, region string) error {
	raw, err := s.Env.AWS("configservice", "describe-delivery-channels", "--region", region, "--output", "json")
	if err != nil {
		return err
	}

	var body struct {
		Channels *[]struct {
			Name   string `json:"name"`
			Bucket string `json:"s3BucketName"`
			KeyARN string `json:"s3KmsKeyArn"`
		} `json:"DeliveryChannels"`
	}
	if err := json.Unmarshal(raw, &body); err != nil || body.Channels == nil {
		return xerrors.Wrap(replica.ErrResponse, "configservice describe-delivery-channels")
	}

	c := *body.Channels

	if len(c) == 1 && c[0].Name == t.name && c[0].Bucket == t.bucket && c[0].KeyARN == t.keyARN {
		s.Report.OK("region の delivery channel は、この run の配信先の Bucket と鍵へ配信する1つだけ")
	} else {
		s.Report.Fail("region の delivery channel が、この run の配信先の Bucket と鍵へ配信する1つだけでない")
	}

	return nil
}

// checkRetention は、region の retention configuration が1つだけで、保持日数が retentionDays であることを確かめます。
func checkRetention(s *replica.Stage, region string) error {
	raw, err := s.Env.AWS("configservice", "describe-retention-configurations", "--region", region, "--output", "json")
	if err != nil {
		return err
	}

	var body struct {
		Configurations *[]struct {
			Days int `json:"RetentionPeriodInDays"`
		} `json:"RetentionConfigurations"`
		NextToken string `json:"NextToken"`
	}

	switch {
	case json.Unmarshal(raw, &body) != nil || body.Configurations == nil:
		return xerrors.Wrap(replica.ErrResponse, "configservice describe-retention-configurations")
	case body.NextToken != "":
		return xerrors.Wrap(replica.ErrResponse, "configservice describe-retention-configurations: 続きの頁が在る")
	}

	c := *body.Configurations

	if len(c) == 1 && c[0].Days == retentionDays {
		s.Report.OK("region の retention configuration は1つで、保持日数は30日")
	} else {
		s.Report.Fail("region の retention configuration が、保持日数30日の1つだけでない")
	}

	return nil
}
