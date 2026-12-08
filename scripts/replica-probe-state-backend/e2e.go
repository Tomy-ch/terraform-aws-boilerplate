package main

import (
	"encoding/json"
	"path/filepath"
	"slices"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

const (
	workloadStateKey = "workload/terraform.tfstate"
	identityStateKey = "identity/terraform.tfstate"
	workloadLockKey  = workloadStateKey + ".tflock"

	probeFile = "probe.txt"
	partFile  = "part.bin"

	// partSize は、multipart の part の大きさ。S3 の最後でない part の下限の 5MiB。
	partSize = 5 * 1024 * 1024
)

// e2e は、backend-write が書いた state と lock file の暗号化と、複製の state Bucket の Bucket Policy の拒否（席の外の
// key と TLS でない要求が resource-based policy の明示の Deny で拒まれること。どちらも対照を置く）と、5MiB の part の multipart を確かめます。
// TLS でない要求は KMS を伴わない list-objects-v2 で送る。SSE-KMS の object の put と get は、S3 が Bucket Policy を
// 評価する前に InvalidArgument で拒むので、Deny を観測できない。
func e2e(s *replica.Stage) error {
	rec, err := s.Record()
	if err != nil {
		return err
	}

	probe, part := filepath.Join(s.Args.Work, probeFile), filepath.Join(s.Args.Work, partFile)
	if err := s.Env.WriteFile(probe, []byte("replica-test probe\n"), 0o600); err != nil {
		return xerrors.Wrap(replica.ErrPrecondition, "要求の本文を書けません")
	}

	if err := s.Env.WriteFile(part, make([]byte, partSize), 0o600); err != nil {
		return xerrors.Wrap(replica.ErrPrecondition, "multipart の part を書けません")
	}

	b, region, aws := rec.Outputs["state_bucket_name"], rec.Region, s.Env.AWS

	steps := []func() error{
		func() error {
			return checkSSE(s, rec, "backend-write が書いた state の現在の版", workloadStateKey, "")
		},
		func() error { return checkLockVersions(s, rec) },
		func() error {
			return s.Report.ExpectDenied(aws, "席の外の key（identity）への put-object の要求", replica.ResourceDeny,
				replica.S3Args("put-object", b, region, "--key", identityStateKey, "--body", probe, "--server-side-encryption", "aws:kms", "--ssekms-key-id", rec.Outputs["state_key_arn"])...)
		},
		func() error {
			_, _, err := s.Report.ExpectAllowed(aws, "workload の key への put-object の要求",
				replica.S3Args("put-object", b, region, "--key", workloadStateKey, "--body", probe, "--server-side-encryption", "aws:kms", "--ssekms-key-id", rec.Outputs["state_key_arn"])...)

			return err
		},
		func() error {
			return s.Report.ExpectDenied(aws, "TLS でない（http の endpoint の）list-objects-v2 の要求", replica.ResourceDeny,
				replica.S3Args("list-objects-v2", b, region, "--max-keys", "1", "--endpoint-url", "http://s3."+region+".amazonaws.com")...)
		},
		func() error {
			_, _, err := s.Report.ExpectAllowed(aws, "https の list-objects-v2 の要求", replica.S3Args("list-objects-v2", b, region, "--max-keys", "1")...)

			return err
		},
		func() error { return multipart(s, rec, part) },
	}

	for _, step := range steps {
		if err := step(); err != nil {
			return err
		}
	}

	return nil
}

// checkSSE は、object（versionID があればその版）が複製の state の鍵の SSE-KMS で暗号化されていることを確かめます。
func checkSSE(s *replica.Stage, rec replica.Record, what, key, versionID string) error {
	extra := []string{"--key", key}
	if versionID != "" {
		extra = append(extra, "--version-id", versionID)
	}

	out, ae, err := replica.Try(s.Env.AWS, replica.S3Args("head-object", rec.Outputs["state_bucket_name"], rec.Region, extra...)...)

	switch {
	case err != nil:
		return err
	case ae != nil:
		s.Report.Fail(what+"を、head-object で読めない", ae.Fields...)

		return nil
	}

	var head struct {
		ServerSideEncryption string `json:"ServerSideEncryption"`
		SSEKMSKeyID          string `json:"SSEKMSKeyId"`
	}
	if err := json.Unmarshal(out, &head); err != nil {
		return xerrors.Wrap(replica.ErrResponse, "s3api head-object")
	}

	if head.ServerSideEncryption == "aws:kms" && head.SSEKMSKeyID == rec.Outputs["state_key_arn"] {
		s.Report.OK(what + "は、複製の state の鍵の SSE-KMS で暗号化されている")
	} else {
		s.Report.Fail(what + "が、複製の state の鍵の SSE-KMS で暗号化されていない")
	}

	return nil
}

// checkLockVersions は、backend-write が書いて消した lock file の版が在り、どの版も複製の state の鍵の SSE-KMS で
// 暗号化されていることを確かめます（lock file は apply の終わりに消えるので、版を読む）。
func checkLockVersions(s *replica.Stage, rec replica.Record) error {
	out, ae, err := replica.Try(s.Env.AWS, replica.S3Args("list-object-versions", rec.Outputs["state_bucket_name"], rec.Region, "--prefix", workloadLockKey)...)

	switch {
	case err != nil:
		return err
	case ae != nil:
		s.Report.Fail("lock file の版を列挙できない", ae.Fields...)

		return nil
	}

	versions, _, err := replica.ParseVersions(out, false)
	if err != nil {
		return err
	}

	n := 0

	for _, v := range versions {
		if v.Key != workloadLockKey {
			continue
		}

		n++

		if err := checkSSE(s, rec, "backend-write が書いた lock file の版", v.Key, v.VersionID); err != nil {
			return err
		}
	}

	if n == 0 {
		s.Report.Fail("lock file の版が無い（backend の use_lockfile が lock file を書いていない）")
	}

	return nil
}

// multipart は、workload の key へ 5MiB の part の multipart の upload を作り、送り、完了します。途中で失敗したら
// upload を中断する。
func multipart(s *replica.Stage, rec replica.Record, part string) error {
	b, region, aws := rec.Outputs["state_bucket_name"], rec.Region, s.Env.AWS

	out, ok, err := s.Report.ExpectAllowed(aws, "multipart の upload の作成",
		replica.S3Args("create-multipart-upload", b, region, "--key", workloadStateKey, "--server-side-encryption", "aws:kms", "--ssekms-key-id", rec.Outputs["state_key_arn"])...)
	if err != nil || !ok {
		return err
	}

	var created struct {
		UploadID string `json:"UploadId"`
	}
	if err := json.Unmarshal(out, &created); err != nil || created.UploadID == "" {
		return xerrors.Wrap(replica.ErrResponse, "s3api create-multipart-upload")
	}

	upload := []string{"--key", workloadStateKey, "--upload-id", created.UploadID}

	out, ok, err = s.Report.ExpectAllowed(aws, "5MiB の part の送信", replica.S3Args("upload-part", b, region, append(slices.Clone(upload), "--part-number", "1", "--body", part)...)...)
	if err != nil {
		return err
	}

	var uploaded struct {
		ETag string `json:"ETag"`
	}
	if ok && (json.Unmarshal(out, &uploaded) != nil || uploaded.ETag == "") {
		return xerrors.Wrap(replica.ErrResponse, "s3api upload-part")
	}

	if ok {
		parts, err := json.Marshal(map[string]any{"Parts": []map[string]any{{"ETag": uploaded.ETag, "PartNumber": 1}}})
		if err != nil {
			return xerrors.Wrap(replica.ErrResponse, "multipart の part の一覧")
		}

		_, ok, err = s.Report.ExpectAllowed(aws, "multipart の upload の完了", replica.S3Args("complete-multipart-upload", b, region, append(slices.Clone(upload), "--multipart-upload", string(parts))...)...)
		if err != nil || ok {
			return err
		}
	}

	_, ae, err := replica.Try(aws, replica.S3Args("abort-multipart-upload", b, region, upload...)...)
	if err != nil {
		return err
	}

	if ae != nil {
		s.Report.Fail("途中で失敗した multipart の upload を中断できない", ae.Fields...)
	}

	return nil
}
