package main

import (
	"encoding/json"
	"slices"
	"time"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

const (
	// 確かめの object は、deliveryInterval を空けて deliveryAttempts 回まで読む（待ちは合わせて9分30秒。読み取りの時間は含まない）。
	deliveryAttempts = 20
	deliveryInterval = 30 * time.Second

	// checkFile は、Config が delivery channel を作ると、配信先へ書けることを確かめるために置く object の名前。構成の履歴と
	// スナップショットの配信は、この段では確かめない。
	checkFile = "ConfigWritabilityCheckFile"
)

// listedObject は、list-objects-v2 の応答の object の1つ。
type listedObject struct {
	Key string `json:"Key"`
}

// errNotDelivered は、確かめの object が、待つ上限の内に配信先へ届かなかったことを表します（判定できない）。
var errNotDelivered = xerrors.New("❌ Config の書き込みの確かめの object が、待つ上限の内に配信先へ届きませんでした")

// delivery は、配信先の Bucket への TLS でない要求が Bucket Policy の明示の Deny で拒まれることと、Config が配信先へ書いた
// 書き込みの確かめの object が、この run の鍵で暗号化されていることを確かめます。TLS の対照は https の同じ要求。
func delivery(c clock) func(*replica.Stage) error {
	return func(s *replica.Stage) error {
		rec, err := s.Record()
		if err != nil {
			return err
		}

		t, err := readTarget(rec, s.Decl)
		if err != nil {
			return err
		}

		return deliverTo(s, c, t)
	}
}

// deliverTo は、t の配信先について、delivery の確かめを実行します。確かめの object が届かなければ、TLS の確かめの行を残して
// errNotDelivered を返す。
func deliverTo(s *replica.Stage, c clock, t target) error {
	if err := s.Report.ExpectDenied(s.Env.AWS, "配信先の Bucket への TLS でない（http の endpoint の）list-objects-v2 の要求", replica.ResourceDeny,
		replica.S3Args("list-objects-v2", t.bucket, t.home, "--max-keys", "1", "--endpoint-url", "http://s3."+t.home+".amazonaws.com")...); err != nil {
		return err
	}

	if _, _, err := s.Report.ExpectAllowed(s.Env.AWS, "配信先の Bucket への https の list-objects-v2 の要求",
		replica.S3Args("list-objects-v2", t.bucket, t.home, "--max-keys", "1")...); err != nil {
		return err
	}

	key, err := awaitCheckFile(s, c, t)
	if err != nil {
		return err
	}

	s.Report.OK("Config の書き込みの確かめの object が、配信先に在る")

	head, err := s.Env.AWS(replica.S3Args("head-object", t.bucket, t.home, "--key", key)...)
	if err != nil {
		return err
	}

	return checkEncryption(s, t, head)
}

// awaitCheckFile は、配信先の確かめの object を、その key を prefix にした1頁の一覧で、deliveryInterval を空けて deliveryAttempts
// 回まで探し、見つけたらその key を返します。届かなければ errNotDelivered にする。Contents の欄の無い応答（object が無い）は
// 届いていないと読み、応答や Contents の null、2件以上、Key の無い要素は読めない応答にする。
func awaitCheckFile(s *replica.Stage, c clock, t target) (string, error) {
	key := "AWSLogs/" + t.account + "/Config/" + checkFile

	for i := range deliveryAttempts {
		if i > 0 {
			c.sleep(deliveryInterval)
		}

		raw, err := s.Env.AWS(replica.S3Args("list-objects-v2", t.bucket, t.home, "--prefix", key, "--max-keys", "1", "--no-paginate")...)
		if err != nil {
			return "", err
		}

		var (
			body    map[string]json.RawMessage
			objects []listedObject
		)
		if err := json.Unmarshal(raw, &body); err != nil || body == nil {
			return "", xerrors.Wrap(replica.ErrResponse, "s3api list-objects-v2")
		}

		if contents, ok := body["Contents"]; ok {
			if string(contents) == "null" || json.Unmarshal(contents, &objects) != nil || len(objects) > 1 ||
				slices.ContainsFunc(objects, func(o listedObject) bool { return o.Key == "" }) {
				return "", xerrors.Wrap(replica.ErrResponse, "s3api list-objects-v2: Contents")
			}
		}

		if len(objects) == 1 && objects[0].Key == key {
			return key, nil
		}
	}

	return "", errNotDelivered
}

// checkEncryption は、確かめの object の head-object の応答 head が、t の鍵の SSE-KMS を示すことを確かめます。
func checkEncryption(s *replica.Stage, t target, head []byte) error {
	var body struct {
		SSE   string `json:"ServerSideEncryption"`
		KeyID string `json:"SSEKMSKeyId"`
	}
	if err := json.Unmarshal(head, &body); err != nil {
		return xerrors.Wrap(replica.ErrResponse, "s3api head-object")
	}

	if body.SSE == "aws:kms" && body.KeyID == t.keyARN {
		s.Report.OK("Config の書き込みの確かめの object は、この run の配信先の鍵で暗号化されている")
	} else {
		s.Report.Fail("Config の書き込みの確かめの object が、この run の配信先の鍵で暗号化されていない")
	}

	return nil
}
