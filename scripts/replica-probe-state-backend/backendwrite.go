package main

import "github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"

// backendWriteData は、backend-write の TF_DATA_DIR の、作業ディレクトリからの相対の名前。
const backendWriteData = "backend-write"

// backendWrite は、backend-write の構成を、複製の state Bucket の workload の key と複製の state の鍵と lock file で
// init・apply し、state と lock file を書きます。書いたものの暗号化は e2e が読み直す。
func backendWrite(s *replica.Stage) error {
	rec, err := s.Record()
	if err != nil {
		return err
	}

	init := []string{
		"init", "-input=false", "-lockfile=readonly", "-no-color", "-reconfigure",
		"-backend-config=bucket=" + rec.Outputs["state_bucket_name"], "-backend-config=key=" + workloadStateKey, "-backend-config=region=" + rec.Region,
		"-backend-config=kms_key_id=" + rec.Outputs["state_key_arn"], "-backend-config=use_lockfile=true", "-backend-config=encrypt=true",
	}
	if _, err := s.Terraform(s.Args.Fixture, backendWriteData, false, init...); err != nil {
		return err
	}

	if _, err := s.Terraform(s.Args.Fixture, backendWriteData, true, "apply", "-auto-approve", "-input=false", "-json"); err != nil {
		return err
	}

	s.Report.OK("backend-write の state を、複製の state Bucket の workload の key へ書いた")

	return nil
}
