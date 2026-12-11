package main

import (
	"bytes"
	"encoding/json"
	"regexp"
	"slices"
	"strings"

	"terraform-aws-boilerplate/scripts/lib/replica"
	"terraform-aws-boilerplate/scripts/lib/xerrors"
)

// queueURLPattern は、Queue URL の形（`https://sqs.<region>.amazonaws.com/<アカウントの ID>/<名前>`）。名前は英数字・`-`・`_` の
// 1 から 80 文字（FIFO の queue は末尾の `.fifo` を含めて 80 文字まで）。
var queueURLPattern = regexp.MustCompile(`^https://sqs\.([a-z0-9-]+)\.amazonaws\.com/([0-9]{12})/([A-Za-z0-9_-]{1,80}|[A-Za-z0-9_-]{1,75}\.fifo)$`)

// listQueues は、region の queue の名前（Queue URL の最後の `/` の後ろ）のうち、prefix で始まるものを返します。queue が1つも
// 無ければ、SQS は QueueUrls を返さず、aws CLI は何も出さない。その空の出力は空の一覧と読む（sqs-queue は空の一覧を受ける
// 種類で、空を「残っていない」と数えるのは、同じ run の正の対照が通ったときだけ）。どの object でも同じ key の重なり、
// QueueUrls の欄が無いか null の object、続きの頁の欄（在って null のものも）、Queue URL が queueURLPattern に当たらないか、
// region が違うか、1つの応答の中でアカウントが揃っていない要素、同じ Queue URL の重なりは（prefix で絞る前に見る）
// replica.ErrResponse に、aws の失敗はそのまま返す。
func listQueues(aws replica.AWSFunc, prefix, region string) ([]string, error) {
	const call = "sqs list-queues"

	raw, err := aws("sqs", "list-queues", "--queue-name-prefix", prefix, "--region", region, "--output", "json")
	if err != nil {
		return nil, err
	}

	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, nil
	}

	var body map[string]json.RawMessage
	if err := json.Unmarshal(raw, &body); err != nil {
		return nil, xerrors.Wrap(replica.ErrResponse, call)
	}

	if replica.DuplicateKey(raw) {
		return nil, xerrors.Wrap(replica.ErrResponse, call+": 同じ object に、同じ key が2回在る")
	}

	if truncated(body, true) {
		return nil, xerrors.Wrap(replica.ErrResponse, call+": 続きの頁が在るか、頁の欄を読めない")
	}

	var urls []*string
	if err := json.Unmarshal(body["QueueUrls"], &urls); err != nil || urls == nil {
		return nil, xerrors.Wrap(replica.ErrResponse, call+": QueueUrls がありません")
	}

	var (
		names   []string
		account string
	)

	for _, u := range urls {
		var m []string
		if u != nil {
			m = queueURLPattern.FindStringSubmatch(*u)
		}

		switch {
		case m == nil || m[1] != region:
			return nil, xerrors.Wrap(replica.ErrResponse, call+": Queue URL が、この region の queue の URL の形でない")
		case account != "" && m[2] != account:
			return nil, xerrors.Wrap(replica.ErrResponse, call+": Queue URL のアカウントが揃っていない")
		case slices.Contains(names, m[3]):
			return nil, xerrors.Wrap(replica.ErrResponse, call+": 同じ Queue URL が重なっている")
		}

		account = m[2]
		names = append(names, m[3])
	}

	return slices.DeleteFunc(names, func(n string) bool { return !strings.HasPrefix(n, prefix) }), nil
}
