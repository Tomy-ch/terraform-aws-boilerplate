package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/publicdiag"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

const (
	identityStateKey = "identity/terraform.tfstate"
	workloadLockKey  = workloadStateKey + ".tflock"

	// probeTagKey は、deny が鍵から外す tag の key。打つ前に、どちらの鍵もこの key を持たないことを読み取りで確かめる
	// ので、要求は通っても拒まれても何も変えない（ADR-0702 決定27）。
	probeTagKey = "tabp:replica-test-probe"

	probeFile = "probe.txt"
	partFile  = "part.bin"
	// identityDeny と resourceDeny は、publicdiag.CLI が明示の Deny を書いた policy の種類として取る reason。
	identityDeny = "explicit:identity-based"
	resourceDeny = "explicit:resource-based"

	// partSize は、multipart の part の大きさ。S3 の最後でない part の下限の 5MiB。
	partSize = 5 * 1024 * 1024
	// deleteBatch は、delete-objects の1回の要求の上限。
	deleteBatch = 1000
)

// rejection は、aws の要求の失敗。publicdiag.CLI が許可の文法で取った欄だけを持つ。
type rejection struct {
	fields []publicdiag.Field
}

// try は aws を起動します。要求の失敗は2つ目の値で返し、aws を起動できなかったことだけを error で返す。
func try(aws awsFunc, args ...string) ([]byte, *rejection, error) {
	out, err := aws(args...)

	var ae *awsError

	switch {
	case errors.As(err, &ae):
		return nil, &rejection{fields: ae.fields}, nil
	case err != nil:
		return nil, nil, err
	}

	return out, nil, nil
}

// explicitDeny は、要求の失敗の欄が、reason が接頭辞の明示の Deny による AccessDenied かを返します。reason は "explicit:"
// か、identityDeny・resourceDeny。
func explicitDeny(fields []publicdiag.Field, reason string) bool {
	code := field(fields, "code")

	return (code == "AccessDenied" || code == "AccessDeniedException") && strings.HasPrefix(field(fields, "reason"), reason)
}

// expectDenied は、要求が reason（identityDeny か resourceDeny）の policy の明示の Deny で拒まれることを確かめます。
// 別の種類の policy（SCP・boundary など）の明示の Deny は、確かめたい文が効いた証拠にならないので NG にする。
func expectDenied(r *report, aws awsFunc, what, reason string, args ...string) error {
	_, ae, err := try(aws, args...)

	switch {
	case err != nil:
		return err
	case ae == nil:
		r.fail(what + "が、拒まれなかった")
	case explicitDeny(ae.fields, reason):
		r.ok(what+"が、明示の Deny で拒まれた", ae.fields...)
	case explicitDeny(ae.fields, "explicit:"):
		r.fail(what+"が、期待と違う種類の policy の明示の Deny で拒まれた", ae.fields...)
	default:
		r.fail(what+"が、明示の Deny でない理由で失敗した", ae.fields...)
	}

	return nil
}

// expectAllowed は、対照の要求が通ることを確かめ、通れば stdout と true を返します。
func expectAllowed(r *report, aws awsFunc, what string, args ...string) ([]byte, bool, error) {
	out, ae, err := try(aws, args...)

	switch {
	case err != nil:
		return nil, false, err
	case ae != nil:
		r.fail(what+"が、通らなかった（対照）", ae.fields...)

		return nil, false, nil
	}

	r.ok(what + "が、通った（対照）")

	return out, true, nil
}

// s3args は、s3api の op の引数列を、Bucket・extra・region・出力の形の順に組みます。
func s3args(op, bucket, region string, extra ...string) []string {
	args := make([]string, 0, 8+len(extra))
	args = append(args, "s3api", op, "--bucket", bucket)
	args = append(args, extra...)

	return append(args, "--region", region, "--output", "json")
}

// e2e は、backend-write が書いた state と lock file の暗号化と、複製の state Bucket の Bucket Policy の拒否（席の外の
// key と TLS でない要求が resource-based policy の明示の Deny で拒まれること。どちらも対照を置く）と、5MiB の part の multipart を確かめます。
// TLS でない要求は KMS を伴わない list-objects-v2 で送る。SSE-KMS の object の put と get は、S3 が Bucket Policy を
// 評価する前に InvalidArgument で拒むので、Deny を観測できない。
func (j *job) e2e() error {
	rec, err := j.requireRecord()
	if err != nil {
		return err
	}

	probe, part := filepath.Join(j.o.work, probeFile), filepath.Join(j.o.work, partFile)
	if err := j.d.writeFile(probe, []byte("replica-test probe\n"), 0o600); err != nil {
		return xerrors.Wrap(errPrecondition, "要求の本文を書けません")
	}

	if err := j.d.writeFile(part, make([]byte, partSize), 0o600); err != nil {
		return xerrors.Wrap(errPrecondition, "multipart の part を書けません")
	}

	b, region, aws := rec.Outputs["state_bucket_name"], rec.Region, j.d.aws

	steps := []func() error{
		func() error {
			return j.checkSSE(rec, "backend-write が書いた state の現在の版", workloadStateKey, "")
		},
		func() error { return j.checkLockVersions(rec) },
		func() error {
			return expectDenied(j.r, aws, "席の外の key（identity）への put-object の要求", resourceDeny,
				s3args("put-object", b, region, "--key", identityStateKey, "--body", probe, "--server-side-encryption", "aws:kms", "--ssekms-key-id", rec.Outputs["state_key_arn"])...)
		},
		func() error {
			_, _, err := expectAllowed(j.r, aws, "workload の key への put-object の要求",
				s3args("put-object", b, region, "--key", workloadStateKey, "--body", probe, "--server-side-encryption", "aws:kms", "--ssekms-key-id", rec.Outputs["state_key_arn"])...)

			return err
		},
		func() error {
			return expectDenied(j.r, aws, "TLS でない（http の endpoint の）list-objects-v2 の要求", resourceDeny,
				s3args("list-objects-v2", b, region, "--max-keys", "1", "--endpoint-url", "http://s3."+region+".amazonaws.com")...)
		},
		func() error {
			_, _, err := expectAllowed(j.r, aws, "https の list-objects-v2 の要求", s3args("list-objects-v2", b, region, "--max-keys", "1")...)

			return err
		},
		func() error { return j.multipart(rec, part) },
	}

	for _, step := range steps {
		if err := step(); err != nil {
			return err
		}
	}

	return nil
}

// checkSSE は、object（versionID があればその版）が複製の state の鍵の SSE-KMS で暗号化されていることを確かめます。
func (j *job) checkSSE(rec record, what, key, versionID string) error {
	extra := []string{"--key", key}
	if versionID != "" {
		extra = append(extra, "--version-id", versionID)
	}

	out, ae, err := try(j.d.aws, s3args("head-object", rec.Outputs["state_bucket_name"], rec.Region, extra...)...)

	switch {
	case err != nil:
		return err
	case ae != nil:
		j.r.fail(what+"を、head-object で読めない", ae.fields...)

		return nil
	}

	var head struct {
		ServerSideEncryption string `json:"ServerSideEncryption"`
		SSEKMSKeyID          string `json:"SSEKMSKeyId"`
	}
	if err := json.Unmarshal(out, &head); err != nil {
		return xerrors.Wrap(errResponse, "s3api head-object")
	}

	if head.ServerSideEncryption == "aws:kms" && head.SSEKMSKeyID == rec.Outputs["state_key_arn"] {
		j.r.ok(what + "は、複製の state の鍵の SSE-KMS で暗号化されている")
	} else {
		j.r.fail(what + "が、複製の state の鍵の SSE-KMS で暗号化されていない")
	}

	return nil
}

// checkLockVersions は、backend-write が書いて消した lock file の版が在り、どの版も複製の state の鍵の SSE-KMS で
// 暗号化されていることを確かめます（lock file は apply の終わりに消えるので、版を読む）。
func (j *job) checkLockVersions(rec record) error {
	out, ae, err := try(j.d.aws, s3args("list-object-versions", rec.Outputs["state_bucket_name"], rec.Region, "--prefix", workloadLockKey)...)

	switch {
	case err != nil:
		return err
	case ae != nil:
		j.r.fail("lock file の版を列挙できない", ae.fields...)

		return nil
	}

	versions, _, err := parseVersions(out, false)
	if err != nil {
		return err
	}

	n := 0

	for _, v := range versions {
		if v.Key != workloadLockKey {
			continue
		}

		n++

		if err := j.checkSSE(rec, "backend-write が書いた lock file の版", v.Key, v.VersionID); err != nil {
			return err
		}
	}

	if n == 0 {
		j.r.fail("lock file の版が無い（backend の use_lockfile が lock file を書いていない）")
	}

	return nil
}

// multipart は、workload の key へ 5MiB の part の multipart の upload を作り、送り、完了します。途中で失敗したら
// upload を中断する。
func (j *job) multipart(rec record, part string) error {
	b, region, aws := rec.Outputs["state_bucket_name"], rec.Region, j.d.aws

	out, ok, err := expectAllowed(j.r, aws, "multipart の upload の作成",
		s3args("create-multipart-upload", b, region, "--key", workloadStateKey, "--server-side-encryption", "aws:kms", "--ssekms-key-id", rec.Outputs["state_key_arn"])...)
	if err != nil || !ok {
		return err
	}

	var created struct {
		UploadID string `json:"UploadId"`
	}
	if err := json.Unmarshal(out, &created); err != nil || created.UploadID == "" {
		return xerrors.Wrap(errResponse, "s3api create-multipart-upload")
	}

	upload := []string{"--key", workloadStateKey, "--upload-id", created.UploadID}

	out, ok, err = expectAllowed(j.r, aws, "5MiB の part の送信", s3args("upload-part", b, region, append(slices.Clone(upload), "--part-number", "1", "--body", part)...)...)
	if err != nil {
		return err
	}

	var uploaded struct {
		ETag string `json:"ETag"`
	}
	if ok && (json.Unmarshal(out, &uploaded) != nil || uploaded.ETag == "") {
		return xerrors.Wrap(errResponse, "s3api upload-part")
	}

	if ok {
		parts, err := json.Marshal(map[string]any{"Parts": []map[string]any{{"ETag": uploaded.ETag, "PartNumber": 1}}})
		if err != nil {
			return xerrors.Wrap(errResponse, "multipart の part の一覧")
		}

		_, ok, err = expectAllowed(j.r, aws, "multipart の upload の完了", s3args("complete-multipart-upload", b, region, append(slices.Clone(upload), "--multipart-upload", string(parts))...)...)
		if err != nil || ok {
			return err
		}
	}

	_, ae, err := try(aws, s3args("abort-multipart-upload", b, region, upload...)...)
	if err != nil {
		return err
	}

	if ae != nil {
		j.r.fail("途中で失敗した multipart の upload を中断できない", ae.fields...)
	}

	return nil
}

// deny は、検証の role の常駐への Deny（deployment-identity/ADR-0201 決定23）が実際の要求で効くことを確かめます。
// 常駐の state の鍵への、その鍵が持たない tag の key の kms:UntagResource が identity-based policy の明示の Deny で
// 拒まれ、対照としてこの run の鍵への同じ要求が通ること、常駐の state Bucket の tag と常駐の role の読み取りが
// identity-based policy の明示の Deny で拒まれること。
func (j *job) deny() error {
	rec, err := j.requireRecord()
	if err != nil {
		return err
	}

	region, aws := j.o.region, j.d.aws

	residentID, account, err := resolveAlias(aws, region, "alias/"+j.o.resident+"-sandbox-tfstate")
	if err != nil {
		return err
	}

	if residentID == rec.Outputs["state_key_id"] {
		return xerrors.Wrap(errPrecondition, "常駐の alias がこの run の鍵を指す")
	}

	own, err := describeKey(aws, region, rec.Outputs["state_key_id"])
	if err != nil {
		return err
	}

	if own.state != "Enabled" {
		// 削除待ちの鍵への UntagResource は KMSInvalidStateException で、対照にならない。
		return xerrors.Wrap(errPrecondition, "この run の鍵が Enabled でない")
	}

	for _, id := range []string{residentID, rec.Outputs["state_key_id"]} {
		tags, err := readKeyTags(aws, region, id)
		if err != nil {
			return err
		}

		if _, ok := tags[probeTagKey]; ok {
			return xerrors.Wrap(errPrecondition, "確かめに外す tag の key を既に持つ鍵がある")
		}
	}

	untag := func(id string) []string {
		return []string{"kms", "untag-resource", "--region", region, "--key-id", id, "--tag-keys", probeTagKey}
	}

	if err := expectDenied(j.r, aws, "常駐の state の鍵への kms:UntagResource の要求", identityDeny, untag(residentID)...); err != nil {
		return err
	}

	if _, _, err := expectAllowed(j.r, aws, "この run の鍵への kms:UntagResource の要求", untag(rec.Outputs["state_key_id"])...); err != nil {
		return err
	}

	bucket := j.o.resident + "-sandbox-tfstate-" + account + "-" + region + "-an"
	if err := expectDenied(j.r, aws, "常駐の state Bucket の s3:GetBucketTagging の要求", identityDeny, s3args("get-bucket-tagging", bucket, region)...); err != nil {
		return err
	}

	return expectDenied(j.r, aws, "常駐の role の iam:GetRole の要求", identityDeny, "iam", "get-role", "--role-name", j.o.resident+"-sandbox-ci-plan", "--output", "json")
}

// resolveAlias は、alias が指す鍵の ID と、鍵のアカウントを返します。応答の鍵の ARN が region の鍵の形でなければ
// errResponse にする。
func resolveAlias(aws awsFunc, region, alias string) (string, string, error) {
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
		return "", "", xerrors.Wrap(errResponse, "kms describe-key")
	}

	m := body.KeyMetadata
	arn := strings.Split(m.Arn, ":")

	if !keyIDPattern.MatchString(m.KeyID) || len(arn) != 6 || arn[0] != "arn" || arn[2] != "kms" || arn[3] != region ||
		!accountPattern.MatchString(arn[4]) || arn[5] != "key/"+m.KeyID {
		return "", "", xerrors.Wrap(errResponse, "kms describe-key")
	}

	return m.KeyID, arn[4], nil
}

// objectVersion は、list-object-versions の版か delete marker の1つ。
type objectVersion struct {
	Key       string `json:"Key"`
	VersionID string `json:"VersionId"`
}

// parseVersions は、list-object-versions の応答の版と delete marker を返します。欄の無い応答は空とし、Key か VersionId
// の無い要素は errResponse にする。空の stdout は、allowEmpty なら空とし、そうでなければ errResponse にする。aws が
// 該当の無い列挙を何も出さずに終えるかは確かめていないので、空を許すのは、空になりうる Bucket を消す側の列挙
// （emptyBucket）に限り、在るはずの版を読む側（checkLockVersions）は読めない応答として落とす。
func parseVersions(raw []byte, allowEmpty bool) ([]objectVersion, []objectVersion, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		if allowEmpty {
			return nil, nil, nil
		}

		return nil, nil, xerrors.Wrap(errResponse, "s3api list-object-versions: 空の応答")
	}

	var body struct {
		Versions      []objectVersion `json:"Versions"`
		DeleteMarkers []objectVersion `json:"DeleteMarkers"`
	}
	if err := json.Unmarshal(raw, &body); err != nil {
		return nil, nil, xerrors.Wrap(errResponse, "s3api list-object-versions")
	}

	for _, v := range slices.Concat(body.Versions, body.DeleteMarkers) {
		if v.Key == "" || v.VersionID == "" {
			return nil, nil, xerrors.Wrap(errResponse, "s3api list-object-versions: Key か VersionId がありません")
		}
	}

	return body.Versions, body.DeleteMarkers, nil
}

// emptyVersions は、この run の複製の Bucket の版と delete marker と、途中の multipart の upload を消します。Bucket は
// 記録から、記録が無ければ -run の接頭辞の Bucket の列挙から取り、宣言の接頭辞と -run で始まらない名前を消さない。
func (j *job) emptyVersions() error {
	rec, found, err := j.optionalRecord()
	if err != nil {
		return err
	}

	buckets := rec.buckets()

	if !found {
		j.r.note("apply の記録が無いので、-run の接頭辞の Bucket を列挙して消す")

		if buckets, err = listNames(j.d.aws, "Buckets", "Name", j.o.run+"-", "s3api", "list-buckets", "--output", "json"); err != nil {
			return err
		}
	}

	for _, b := range buckets {
		if !strings.HasPrefix(b, j.decl.NamePrefix) || !strings.HasPrefix(b, j.o.run+"-") {
			return xerrors.Wrap(errRecord, "宣言の接頭辞とこの run で始まらない Bucket は消しません")
		}
	}

	if len(buckets) == 0 {
		j.r.ok("消す Bucket が無い", residueFields("s3-bucket", "", 0)...)
	}

	for _, b := range buckets {
		if err := j.emptyBucket(b); err != nil {
			return err
		}
	}

	return nil
}

// emptyBucket は、1つの Bucket の途中の multipart の upload を中断し、版と delete marker を消し、読み直して残って
// いないことを確かめます。Bucket が既に無ければ何もしない。
func (j *job) emptyBucket(b string) error {
	region, aws := j.o.region, j.d.aws

	out, ae, err := try(aws, s3args("list-object-versions", b, region)...)

	switch {
	case err != nil:
		return err
	case ae != nil && field(ae.fields, "code") == "NoSuchBucket":
		j.r.ok("Bucket は既に無い", residueFields("s3-bucket", "", 0)...)

		return nil
	case ae != nil:
		j.r.fail("Bucket の版を列挙できない", ae.fields...)

		return nil
	}

	versions, markers, err := parseVersions(out, true)
	if err != nil {
		return err
	}

	if err := j.abortUploads(b); err != nil {
		return err
	}

	all := slices.Concat(versions, markers)

	for start := 0; start < len(all); start += deleteBatch {
		if err := j.deleteVersions(b, all[start:min(start+deleteBatch, len(all))]); err != nil {
			return err
		}
	}

	out, ae, err = try(aws, s3args("list-object-versions", b, region)...)

	switch {
	case err != nil:
		return err
	case ae != nil:
		j.r.fail("消した後の Bucket の版を列挙できない", ae.fields...)

		return nil
	}

	versions, markers, err = parseVersions(out, true)
	if err != nil {
		return err
	}

	if left := len(versions) + len(markers); left > 0 {
		j.r.fail("消した後も、Bucket に版か delete marker が残っている", residueFields("s3-bucket", "", left)...)

		return nil
	}

	j.r.ok("Bucket の版と delete marker を消し、残っていないことを読み直した", residueFields("s3-bucket", "", len(all))...)

	return nil
}

// deleteVersions は、版と delete marker を1回の delete-objects で消し、応答の消えた数が渡した数と同じで、error が
// 無いことを確かめます。
func (j *job) deleteVersions(b string, batch []objectVersion) error {
	objects := make([]map[string]string, 0, len(batch))
	for _, v := range batch {
		objects = append(objects, map[string]string{"Key": v.Key, "VersionId": v.VersionID})
	}

	req, err := json.Marshal(map[string]any{"Objects": objects, "Quiet": false})
	if err != nil {
		return xerrors.Wrap(errResponse, "delete-objects の要求")
	}

	out, ae, err := try(j.d.aws, s3args("delete-objects", b, j.o.region, "--delete", string(req))...)

	switch {
	case err != nil:
		return err
	case ae != nil:
		j.r.fail("版と delete marker を消せない", ae.fields...)

		return nil
	}

	var body struct {
		Deleted []json.RawMessage `json:"Deleted"`
		Errors  []json.RawMessage `json:"Errors"`
	}
	if err := json.Unmarshal(out, &body); err != nil {
		return xerrors.Wrap(errResponse, "s3api delete-objects")
	}

	if len(body.Errors) > 0 || len(body.Deleted) != len(batch) {
		j.r.fail("delete-objects が、渡した版と delete marker の一部を消していない",
			publicdiag.Field{Name: "kind", Value: "residue"}, publicdiag.Field{Name: "resource", Value: "s3-bucket"},
			publicdiag.Field{Name: "count", Value: strconv.Itoa(len(batch) - len(body.Deleted))})
	}

	return nil
}

// abortUploads は、Bucket の途中の multipart の upload を中断します（残ると Bucket を消せない）。列挙の空の stdout は、
// emptyBucket の列挙と同じく upload が無いと読む（parseVersions の allowEmpty）。
func (j *job) abortUploads(b string) error {
	out, ae, err := try(j.d.aws, s3args("list-multipart-uploads", b, j.o.region)...)

	switch {
	case err != nil:
		return err
	case ae != nil:
		j.r.fail("途中の multipart の upload を列挙できない", ae.fields...)

		return nil
	}

	if len(bytes.TrimSpace(out)) == 0 {
		return nil
	}

	var body struct {
		Uploads []struct {
			Key      string `json:"Key"`
			UploadID string `json:"UploadId"`
		} `json:"Uploads"`
	}
	if err := json.Unmarshal(out, &body); err != nil {
		return xerrors.Wrap(errResponse, "s3api list-multipart-uploads")
	}

	for _, u := range body.Uploads {
		if u.Key == "" || u.UploadID == "" {
			return xerrors.Wrap(errResponse, "s3api list-multipart-uploads: Key か UploadId がありません")
		}

		_, ae, err := try(j.d.aws, s3args("abort-multipart-upload", b, j.o.region, "--key", u.Key, "--upload-id", u.UploadID)...)
		if err != nil {
			return err
		}

		if ae != nil {
			j.r.fail("途中の multipart の upload を中断できない", ae.fields...)
		}
	}

	return nil
}
