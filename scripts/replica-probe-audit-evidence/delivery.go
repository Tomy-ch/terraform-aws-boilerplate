package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"time"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/awstime"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

const (
	// 配信を待つ上限は deliveryAttempts × deliveryInterval（20分）。CloudTrail は配信の間隔を保証しない。
	deliveryAttempts = 40
	deliveryInterval = 30 * time.Second

	// retainTolerance は、版の最終更新から既定の保持の期限までの長さの、許す幅。
	retainTolerance = 5 * time.Minute
	// extendedRetention は、延長の拒否の確かめが求める保持の長さ。既定（1日）より長い。
	extendedRetention = 10 * 24 * time.Hour
)

// errNotDelivered は、書き手の trail の配信が、待つ上限の内に届かなかったことを表します（判定できない）。
var errNotDelivered = xerrors.New("❌ 書き手の trail の配信が、待つ上限の内に届きませんでした")

// deliveredVersion は、trail が保管庫に配信した object の版。
type deliveredVersion struct {
	key, versionID string
	modified       time.Time
}

// delivery は、書き手の trail が保管庫へ配信した object の版を待ち、その版に既定の保持が付いていることと、保持を弱める・
// 延ばす要求が保管庫の Bucket Policy（resource-based policy）の明示の Deny で拒まれることを確かめます。
//
// 拒否の確かめは対照を置けない（通る要求は、保持を変えるか版を消す）ので、拒否の種類を判定にする。順は、通ってしまっても
// 害の小さいものから（legal hold を OFF にする、同じ期限の別の mode、延長、版の削除、bypass つきの版の削除）で、
// 1つでも期待どおりに拒まれなければ、後の要求を送らない。
func delivery(c clock) func(*replica.Stage) error {
	return func(s *replica.Stage) error {
		rec, err := s.Record()
		if err != nil {
			return err
		}

		_, account, err := arnPrefix(rec)
		if err != nil {
			return err
		}

		vault, region := rec.Outputs["bucket_name"], rec.Region

		v, err := awaitDelivery(s, c, vault, region, "AWSLogs/"+account+"/CloudTrail/")
		if err != nil {
			return err
		}

		s.Report.OK("書き手の trail が配信した object の版が、保管庫に在る")

		until, ok, err := checkRetention(s, vault, region, v)
		if err != nil || !ok {
			return err
		}

		return denyWeakening(s, c, vault, region, v, until)
	}
}

// awaitDelivery は、保管庫の prefix の下の版を、deliveryInterval を空けて deliveryAttempts 回まで読み、最初に見つけた
// 版を返します。届かなければ errNotDelivered にする。
func awaitDelivery(s *replica.Stage, c clock, bucket, region, prefix string) (deliveredVersion, error) {
	for i := range deliveryAttempts {
		if i > 0 {
			c.sleep(deliveryInterval)
		}

		raw, err := s.Env.AWS(replica.S3Args("list-object-versions", bucket, region, "--prefix", prefix, "--max-items", "10")...)
		if err != nil {
			return deliveredVersion{}, err
		}

		v, found, err := firstVersion(raw, prefix)
		if err != nil || found {
			return v, err
		}
	}

	return deliveredVersion{}, errNotDelivered
}

// firstVersion は、list-object-versions の応答から、prefix の下の最初の版を返します。空の stdout と Versions の無い応答は
// 版が無いものとし、Key・VersionId・LastModified の欠けた版と、prefix の外の版は replica.ErrResponse にする。
func firstVersion(raw []byte, prefix string) (deliveredVersion, bool, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return deliveredVersion{}, false, nil
	}

	var body struct {
		Versions []struct {
			Key          string          `json:"Key"`
			VersionID    string          `json:"VersionId"`
			LastModified json.RawMessage `json:"LastModified"`
		} `json:"Versions"`
	}
	if err := json.Unmarshal(raw, &body); err != nil {
		return deliveredVersion{}, false, xerrors.Wrap(replica.ErrResponse, "s3api list-object-versions")
	}

	if len(body.Versions) == 0 {
		return deliveredVersion{}, false, nil
	}

	v := body.Versions[0]

	modified, err := awstime.Parse(v.LastModified)
	if err != nil || modified.IsZero() || v.VersionID == "" || v.VersionID == "null" || !strings.HasPrefix(v.Key, prefix) || v.Key == prefix {
		return deliveredVersion{}, false, xerrors.Wrap(replica.ErrResponse, "s3api list-object-versions: 版の Key か VersionId か LastModified")
	}

	return deliveredVersion{key: v.Key, versionID: v.VersionID, modified: modified}, true, nil
}

// checkRetention は、版の保持が defaultMode で、期限が版の最終更新から defaultDays 日（前後 retainTolerance）で
// あることを確かめ、合えば期限と true を返します。
func checkRetention(s *replica.Stage, bucket, region string, v deliveredVersion) (time.Time, bool, error) {
	out, ae, err := replica.Try(s.Env.AWS, replica.S3Args("get-object-retention", bucket, region, "--key", v.key, "--version-id", v.versionID)...)

	switch {
	case err != nil:
		return time.Time{}, false, err
	case ae != nil:
		s.Report.Fail("配信された版の保持を読めない", ae.Fields...)

		return time.Time{}, false, nil
	}

	var body struct {
		Retention *struct {
			Mode            string          `json:"Mode"`
			RetainUntilDate json.RawMessage `json:"RetainUntilDate"`
		} `json:"Retention"`
	}
	if err := json.Unmarshal(out, &body); err != nil || body.Retention == nil {
		return time.Time{}, false, xerrors.Wrap(replica.ErrResponse, "s3api get-object-retention")
	}

	until, err := awstime.Parse(body.Retention.RetainUntilDate)
	if err != nil || until.IsZero() {
		return time.Time{}, false, xerrors.Wrap(replica.ErrResponse, "s3api get-object-retention: RetainUntilDate")
	}

	want := v.modified.Add(defaultDays * 24 * time.Hour)
	if body.Retention.Mode != defaultMode || until.Before(want.Add(-retainTolerance)) || until.After(want.Add(retainTolerance)) {
		s.Report.Fail("配信された版の保持が、GOVERNANCE で最終更新から1日でない")

		return time.Time{}, false, nil
	}

	s.Report.OK("配信された版の保持は、GOVERNANCE で最終更新から1日")

	return until, true, nil
}

// denyWeakening は、版への、保持を弱める・延ばす要求が resource-based policy の明示の Deny で拒まれることを、害の小さい順に
// 確かめます。until は、版のいまの保持の期限。
func denyWeakening(s *replica.Stage, c clock, bucket, region string, v deliveredVersion, until time.Time) error {
	version := []string{"--key", v.key, "--version-id", v.versionID}
	retentionArg := func(mode string, t time.Time) string {
		return `{"Mode":"` + mode + `","RetainUntilDate":"` + t.UTC().Format(time.RFC3339) + `"}`
	}

	requests := []struct {
		what string
		args []string
	}{
		{"配信された版の legal hold を書く（OFF にする）要求", replica.S3Args("put-object-legal-hold", bucket, region, append(version, "--legal-hold", "Status=OFF")...)},
		{"配信された版の保持を、同じ期限の COMPLIANCE に変える要求", replica.S3Args("put-object-retention", bucket, region, append(version, "--retention", retentionArg("COMPLIANCE", until))...)},
		{"配信された版の保持を、既定より長く延ばす要求", replica.S3Args("put-object-retention", bucket, region, append(version, "--retention", retentionArg(defaultMode, c.now().Add(extendedRetention)))...)},
		{"配信された版を消す要求", replica.S3Args("delete-object", bucket, region, version...)},
		{"配信された版を、保持の bypass を付けて消す要求", replica.S3Args("delete-object", bucket, region, append(version, "--bypass-governance-retention")...)},
	}

	for i, r := range requests {
		if err := s.Report.ExpectDenied(s.Env.AWS, r.what, replica.ResourceDeny, r.args...); err != nil {
			return err
		}

		if s.Report.Result() != nil && i < len(requests)-1 {
			s.Report.Note("期待どおりに拒まれなかったので、後の拒否の確かめを送らない")

			return nil
		}
	}

	return nil
}
