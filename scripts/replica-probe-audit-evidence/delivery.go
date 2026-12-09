package main

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/awstime"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

const (
	// 配信は、deliveryInterval を空けて deliveryAttempts 回まで読む（待ちは合わせて19分30秒。読み取りの時間は含まない）。
	// CloudTrail は配信の間隔を保証しない。
	deliveryAttempts = 40
	deliveryInterval = 30 * time.Second

	// retainTolerance は、版の最終更新から既定の保持の期限までの長さの、許す幅。
	retainTolerance = 5 * time.Minute
	// extendedRetention は、延長の拒否の確かめが求める保持の長さ。既定（1日）より長く、通ってしまったときの害を小さくする
	// ために短く置く。
	extendedRetention = 3 * 24 * time.Hour

	retentionStep = "retention"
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
// 拒否の確かめは対照を置けない（通る要求は、保持を変えるか版を消す）ので、拒否の種類を判定にする。保持を書く・版を消す
// 要求は、retention の段が合格（保管庫の Bucket Policy の拒否が効いている）のときだけ送る。順と、通ってしまったときの害は
// denyWeakening が持つ。
func delivery(c clock) func(*replica.Stage) error {
	return func(s *replica.Stage) error {
		rec, err := s.Record()
		if err != nil {
			return err
		}

		return deliverTo(s, c, rec)
	}
}

// deliverTo は、記録 rec の保管庫について、delivery の確かめを実行します。
func deliverTo(s *replica.Stage, c clock, rec replica.Record) error {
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

	if !passed(s, retentionStep) {
		s.Report.Note("retention の段が合格でないので、保持を書く要求と版を消す要求を送らない")

		return nil
	}

	return denyWeakening(s, c, vault, region, v, until)
}

// passed は、同じ run の段 step の結果が 0（合う）かを返します。結果が無いか、読めないか、0 でなければ false を返す。
// 読み方は、検証の driver の verdict と同じ（前後の空白を除いた整数）にする。違えば、verdict が合格と読む結果を、ここが
// 不合格と読んで、確かめを省いたまま全体が合格になる。
func passed(s *replica.Stage, step string) bool {
	raw, err := s.Env.ReadFile(filepath.Join(s.Args.Work, replica.ResultsDir, step))
	if err != nil {
		return false
	}

	code, err := strconv.Atoi(strings.TrimSpace(string(raw)))

	return err == nil && code == 0
}

// awaitDelivery は、保管庫の prefix の下の版を、deliveryInterval を空けて deliveryAttempts 回まで読み、最初に見つけた
// ログの版を返します。届かなければ errNotDelivered にする。ログの形でない版を初めて飛ばしたときに、そのことを固定の文で
// 1回出す（飛ばした版しか無いまま上限に達しても、合格にはしない）。
func awaitDelivery(s *replica.Stage, c clock, bucket, region, prefix string) (deliveredVersion, error) {
	noted := false

	for i := range deliveryAttempts {
		if i > 0 {
			c.sleep(deliveryInterval)
		}

		raw, err := s.Env.AWS(replica.S3Args("list-object-versions", bucket, region, "--prefix", prefix, "--max-items", "10")...)
		if err != nil {
			return deliveredVersion{}, err
		}

		v, skipped, found, err := logVersion(raw, prefix)
		if skipped > 0 && !noted {
			s.Report.Note(skippedNote)

			noted = true
		}

		if err != nil || found {
			return v, err
		}
	}

	return deliveredVersion{}, errNotDelivered
}

// skippedNote は、ログの形でない版を飛ばしたことの文。key の全文とアカウントは出さない。
const skippedNote = "保管庫の配信の prefix の下に、ログの形（prefix より深く、.json.gz で終わる key）でない版が在り、飛ばした"

// logSuffix は、CloudTrail が配信するログの object の key の末尾。
const logSuffix = ".json.gz"

// logVersion は、list-object-versions の応答から、prefix の下の最初のログの版と、それより前に飛ばしたログの形でない
// 版の数を返します。空の stdout と、Versions の欄が無いか空の配列の object は版が無いものとする。key が prefix と同じか
// logSuffix で終わらない版は、ほかの欄を読まずに飛ばす。object でない応答、配列でない Versions、object でない版、
// 文字列でないか prefix の外の key、VersionId・LastModified の欠けたログの版は replica.ErrResponse にし、どれに
// 当たったかを固定の文で添える。
func logVersion(raw []byte, prefix string) (deliveredVersion, int, bool, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return deliveredVersion{}, 0, false, nil
	}

	var body map[string]json.RawMessage
	if err := json.Unmarshal(raw, &body); err != nil || body == nil {
		return deliveredVersion{}, 0, false, xerrors.Wrap(replica.ErrResponse, "s3api list-object-versions")
	}

	list, ok := body["Versions"]
	if !ok {
		return deliveredVersion{}, 0, false, nil
	}

	var versions []json.RawMessage
	if err := json.Unmarshal(list, &versions); err != nil || versions == nil {
		return deliveredVersion{}, 0, false, xerrors.Wrap(replica.ErrResponse, "s3api list-object-versions: Versions が版の配列でない")
	}

	skipped := 0

	for _, item := range versions {
		var v map[string]json.RawMessage
		if err := json.Unmarshal(item, &v); err != nil {
			return deliveredVersion{}, skipped, false, xerrors.Wrap(replica.ErrResponse, "s3api list-object-versions: Versions が版の配列でない")
		}

		var key string
		if v == nil || json.Unmarshal(v["Key"], &key) != nil || !strings.HasPrefix(key, prefix) {
			return deliveredVersion{}, skipped, false, xerrors.Wrap(replica.ErrResponse, "s3api list-object-versions: 版の Key が無いか prefix の外")
		}

		if key == prefix || !strings.HasSuffix(key, logSuffix) {
			skipped++

			continue
		}

		var id string
		if json.Unmarshal(v["VersionId"], &id) != nil || id == "" || id == "null" {
			return deliveredVersion{}, skipped, false, xerrors.Wrap(replica.ErrResponse, "s3api list-object-versions: ログの版の VersionId が無いか null")
		}

		modified, err := awstime.Parse(v["LastModified"])
		if err != nil || modified.IsZero() {
			return deliveredVersion{}, skipped, false, xerrors.Wrap(replica.ErrResponse, "s3api list-object-versions: ログの版の LastModified を読めない")
		}

		return deliveredVersion{key: key, versionID: id, modified: modified}, skipped, true, nil
	}

	return deliveredVersion{}, skipped, false, nil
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

	// 秒の数で書かれた期限は浮動小数で読むので、ミリ秒より下に誤差が乗る。S3 の時刻の刻み（ミリ秒）に丸める。文字列の期限は
	// 読んだまま返す。
	if !bytes.HasPrefix(bytes.TrimSpace(body.Retention.RetainUntilDate), []byte(`"`)) {
		until = until.Round(time.Millisecond)
	}

	return until, true, nil
}

// denyWeakening は、版への、保持を弱める・延ばす要求が resource-based policy の明示の Deny で拒まれることを確かめます。
// until は、版のいまの保持の期限。
//
// 順は、通ってしまったときに破棄を妨げないものから。legal hold を OFF にする（何も変えない）、保持の延長（bypass で消せる）、
// 版の削除、bypass を付けた版の削除（版が消える）、同じ期限の COMPLIANCE（期限まで誰も消せず、この run の destroy が
// 落ちて複製が残る）。1つでも期待どおりに拒まれなければ、後の要求を送らないので、COMPLIANCE の要求は、ほかの4つの拒否が
// 効いているときだけ送る。
func denyWeakening(s *replica.Stage, c clock, bucket, region string, v deliveredVersion, until time.Time) error {
	version := []string{"--key", v.key, "--version-id", v.versionID}
	retentionArg := func(mode string, t time.Time) string {
		return `{"Mode":"` + mode + `","RetainUntilDate":"` + t.UTC().Format(time.RFC3339Nano) + `"}`
	}

	requests := []struct {
		what string
		args []string
	}{
		{"配信された版の legal hold を書く（OFF にする）要求", replica.S3Args("put-object-legal-hold", bucket, region, append(version, "--legal-hold", "Status=OFF")...)},
		{"配信された版の保持を、既定より長く延ばす要求", replica.S3Args("put-object-retention", bucket, region, append(version, "--retention", retentionArg(defaultMode, c.now().Add(extendedRetention)))...)},
		{"配信された版を消す要求", replica.S3Args("delete-object", bucket, region, version...)},
		{"配信された版を、保持の bypass を付けて消す要求", replica.S3Args("delete-object", bucket, region, append(version, "--bypass-governance-retention")...)},
		{"配信された版の保持を、同じ期限の COMPLIANCE に変える要求", replica.S3Args("put-object-retention", bucket, region, append(version, "--retention", retentionArg("COMPLIANCE", until))...)},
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
