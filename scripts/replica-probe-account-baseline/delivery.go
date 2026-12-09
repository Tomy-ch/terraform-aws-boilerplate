package main

import (
	"encoding/json"
	"time"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

const (
	// 配信は、deliveryInterval を空けて deliveryAttempts 回まで読む（待ちは合わせて9分30秒。読み取りの時間は含まない）。
	// Config は delivery channel を作ると、配信先へ書けることを確かめる object を書く。
	deliveryAttempts = 20
	deliveryInterval = 30 * time.Second
)

// errNotDelivered は、Config の object が、待つ上限の内に配信先へ届かなかったことを表します（判定できない）。
var errNotDelivered = xerrors.New("❌ Config の object が、待つ上限の内に配信先へ届きませんでした")

// delivery は、配信先の Bucket への TLS でない要求が Bucket Policy の明示の Deny で拒まれることと、Config が配信先へ書いた
// object が、この run の鍵で暗号化されていることを確かめます。TLS の対照は https の同じ要求。
func delivery(c clock) func(*replica.Stage) error {
	return func(s *replica.Stage) error {
		rec, err := s.Record()
		if err != nil {
			return err
		}

		t, err := readTarget(rec)
		if err != nil {
			return err
		}

		return deliverTo(s, c, t)
	}
}

// deliverTo は、t の配信先について、delivery の確かめを実行します。
func deliverTo(s *replica.Stage, c clock, t target) error {
	if err := s.Report.ExpectDenied(s.Env.AWS, "配信先の Bucket への TLS でない（http の endpoint の）list-objects-v2 の要求", replica.ResourceDeny,
		replica.S3Args("list-objects-v2", t.bucket, t.home, "--max-keys", "1", "--endpoint-url", "http://s3."+t.home+".amazonaws.com")...); err != nil {
		return err
	}

	if _, _, err := s.Report.ExpectAllowed(s.Env.AWS, "配信先の Bucket への https の list-objects-v2 の要求",
		replica.S3Args("list-objects-v2", t.bucket, t.home, "--max-keys", "1")...); err != nil {
		return err
	}

	key, err := awaitObject(s, c, t)
	if err != nil {
		return err
	}

	s.Report.OK("Config が書いた object が、配信先に在る")

	return checkEncryption(s, t, key)
}

// awaitObject は、配信先の Config の prefix の下の object を、deliveryInterval を空けて deliveryAttempts 回まで読み、最初に
// 見つけた object の key を返します。届かなければ errNotDelivered にする。
func awaitObject(s *replica.Stage, c clock, t target) (string, error) {
	prefix := "AWSLogs/" + t.account + "/Config/"

	for i := range deliveryAttempts {
		if i > 0 {
			c.sleep(deliveryInterval)
		}

		raw, err := s.Env.AWS(replica.S3Args("list-objects-v2", t.bucket, t.home, "--prefix", prefix, "--max-keys", "1")...)
		if err != nil {
			return "", err
		}

		var body struct {
			Contents []struct {
				Key string `json:"Key"`
			} `json:"Contents"`
		}
		if err := json.Unmarshal(raw, &body); err != nil {
			return "", xerrors.Wrap(replica.ErrResponse, "s3api list-objects-v2")
		}

		if len(body.Contents) > 0 {
			if body.Contents[0].Key == "" {
				return "", xerrors.Wrap(replica.ErrResponse, "s3api list-objects-v2: Key がありません")
			}

			return body.Contents[0].Key, nil
		}
	}

	return "", errNotDelivered
}

// checkEncryption は、配信先の object key が、t の鍵の SSE-KMS で暗号化されていることを確かめます。
func checkEncryption(s *replica.Stage, t target, key string) error {
	raw, err := s.Env.AWS(replica.S3Args("head-object", t.bucket, t.home, "--key", key)...)
	if err != nil {
		return err
	}

	var body struct {
		SSE   string `json:"ServerSideEncryption"`
		KeyID string `json:"SSEKMSKeyId"`
	}
	if err := json.Unmarshal(raw, &body); err != nil {
		return xerrors.Wrap(replica.ErrResponse, "s3api head-object")
	}

	if body.SSE == "aws:kms" && body.KeyID == t.keyARN {
		s.Report.OK("Config が書いた object は、この run の配信先の鍵で暗号化されている")
	} else {
		s.Report.Fail("Config が書いた object が、この run の配信先の鍵で暗号化されていない")
	}

	return nil
}
