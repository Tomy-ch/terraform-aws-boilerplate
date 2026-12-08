package main

import (
	"bytes"
	"encoding/json"
	"slices"
	"strconv"
	"strings"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/publicdiag"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

// deleteBatch は、delete-objects の1回の要求の上限。
const deleteBatch = 1000

// emptyVersions は、この run の複製の Bucket の版と delete marker と、途中の multipart の upload を消します。Bucket は
// 記録から、記録が無ければ -run の接頭辞の Bucket の列挙から取り、宣言の接頭辞と -run で始まらない名前を消さない。
func (j *job) emptyVersions() error {
	rec, found, err := j.optionalRecord()
	if err != nil {
		return err
	}

	buckets := rec.Buckets()

	if !found {
		j.r.Note("apply の記録が無いので、-run の接頭辞の Bucket を列挙して消す")

		if buckets, err = listNames(j.d.aws, "Buckets", "Name", j.o.run+"-", false, "s3api", "list-buckets", "--output", "json"); err != nil {
			return err
		}
	}

	for _, b := range buckets {
		if !strings.HasPrefix(b, j.decl.NamePrefix) || !strings.HasPrefix(b, j.o.run+"-") {
			return xerrors.Wrap(replica.ErrRecord, "宣言の接頭辞とこの run で始まらない Bucket は消しません")
		}
	}

	if len(buckets) == 0 {
		j.r.OK("消す Bucket が無い", residueFields("s3-bucket", "", 0)...)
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

	out, ae, err := replica.Try(aws, replica.S3Args("list-object-versions", b, region)...)

	switch {
	case err != nil:
		return err
	case ae != nil && replica.Field(ae.Fields, "code") == "NoSuchBucket":
		j.r.OK("Bucket は既に無い", residueFields("s3-bucket", "", 0)...)

		return nil
	case ae != nil:
		j.r.Fail("Bucket の版を列挙できない", ae.Fields...)

		return nil
	}

	versions, markers, err := replica.ParseVersions(out, true)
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

	out, ae, err = replica.Try(aws, replica.S3Args("list-object-versions", b, region)...)

	switch {
	case err != nil:
		return err
	case ae != nil:
		j.r.Fail("消した後の Bucket の版を列挙できない", ae.Fields...)

		return nil
	}

	versions, markers, err = replica.ParseVersions(out, true)
	if err != nil {
		return err
	}

	if left := len(versions) + len(markers); left > 0 {
		j.r.Fail("消した後も、Bucket に版か delete marker が残っている", residueFields("s3-bucket", "", left)...)

		return nil
	}

	j.r.OK("Bucket の版と delete marker を消し、残っていないことを読み直した", residueFields("s3-bucket", "", len(all))...)

	return nil
}

// deleteVersions は、版と delete marker を1回の delete-objects で消し、応答の消えた数が渡した数と同じで、error が
// 無いことを確かめます。
func (j *job) deleteVersions(b string, batch []replica.ObjectVersion) error {
	objects := make([]map[string]string, 0, len(batch))
	for _, v := range batch {
		objects = append(objects, map[string]string{"Key": v.Key, "VersionId": v.VersionID})
	}

	req, err := json.Marshal(map[string]any{"Objects": objects, "Quiet": false})
	if err != nil {
		return xerrors.Wrap(replica.ErrResponse, "delete-objects の要求")
	}

	out, ae, err := replica.Try(j.d.aws, replica.S3Args("delete-objects", b, j.o.region, "--delete", string(req))...)

	switch {
	case err != nil:
		return err
	case ae != nil:
		j.r.Fail("版と delete marker を消せない", ae.Fields...)

		return nil
	}

	var body struct {
		Deleted []json.RawMessage `json:"Deleted"`
		Errors  []json.RawMessage `json:"Errors"`
	}
	if err := json.Unmarshal(out, &body); err != nil {
		return xerrors.Wrap(replica.ErrResponse, "s3api delete-objects")
	}

	if len(body.Errors) > 0 || len(body.Deleted) != len(batch) {
		j.r.Fail("delete-objects が、渡した版と delete marker の一部を消していない",
			publicdiag.Field{Name: "kind", Value: "residue"}, publicdiag.Field{Name: "resource", Value: "s3-bucket"},
			publicdiag.Field{Name: "count", Value: strconv.Itoa(len(batch) - len(body.Deleted))})
	}

	return nil
}

// abortUploads は、Bucket の途中の multipart の upload を中断します（残ると Bucket を消せない）。列挙の空の stdout は、
// emptyBucket の列挙（replica.ParseVersions の空を許す呼び方）と同じく upload が無いと読む。
func (j *job) abortUploads(b string) error {
	out, ae, err := replica.Try(j.d.aws, replica.S3Args("list-multipart-uploads", b, j.o.region)...)

	switch {
	case err != nil:
		return err
	case ae != nil:
		j.r.Fail("途中の multipart の upload を列挙できない", ae.Fields...)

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
		return xerrors.Wrap(replica.ErrResponse, "s3api list-multipart-uploads")
	}

	for _, u := range body.Uploads {
		if u.Key == "" || u.UploadID == "" {
			return xerrors.Wrap(replica.ErrResponse, "s3api list-multipart-uploads: Key か UploadId がありません")
		}

		_, ae, err := replica.Try(j.d.aws, replica.S3Args("abort-multipart-upload", b, j.o.region, "--key", u.Key, "--upload-id", u.UploadID)...)
		if err != nil {
			return err
		}

		if ae != nil {
			j.r.Fail("途中の multipart の upload を中断できない", ae.Fields...)
		}
	}

	return nil
}
