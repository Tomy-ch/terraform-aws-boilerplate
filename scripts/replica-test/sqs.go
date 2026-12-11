package main

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"

	"terraform-aws-boilerplate/scripts/lib/replica"
	"terraform-aws-boilerplate/scripts/lib/xerrors"
)

var queueURLPattern = regexp.MustCompile(`^https://sqs\.([a-z0-9-]+)\.amazonaws\.com/([0-9]{12})/([A-Za-z0-9_-]{1,80}|[A-Za-z0-9_-]{1,75}\.fifo)$`)

// queuesQuery は、queue が無い応答（SQS は QueueUrls を返さず、aws CLI は何も出さない）でも、aws CLI に空の配列と
// null の NextToken を出させる。空の stdout は、該当が無いとは読まない。
const queuesQuery = "{QueueUrls: QueueUrls || `[]`, NextToken: NextToken}"

// queuesPageSize は、1回の要求の MaxResults。SQS は MaxResults の無い要求には 1000 件までを NextToken なしで返すので、
// 渡して aws CLI に頁を繋がせる。
const queuesPageSize = "1000"

// listQueues は、region の queue の名前（Queue URL の最後の `/` の後ろ）を返します。応答は、すべての要素が prefix で始まる、
// この region の1つのアカウントの queue でなければならず、外れた要素と、null でない NextToken は replica.ErrResponse に、
// aws の失敗はそのまま返す。
func listQueues(aws replica.AWSFunc, prefix, region string) ([]string, error) {
	const call = "sqs list-queues"

	raw, err := aws("sqs", "list-queues", "--queue-name-prefix", prefix, "--page-size", queuesPageSize, "--query", queuesQuery,
		"--region", region, "--output", "json")
	if err != nil {
		return nil, err
	}

	var body map[string]json.RawMessage
	if err := json.Unmarshal(raw, &body); err != nil {
		return nil, xerrors.Wrap(replica.ErrResponse, call)
	}

	if replica.DuplicateKey(raw) {
		return nil, xerrors.Wrap(replica.ErrResponse, call+": 同じ object に、同じ key が2回在る")
	}

	if token, ok := body["NextToken"]; !ok || string(token) != "null" {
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
		case !strings.HasPrefix(m[3], prefix):
			return nil, xerrors.Wrap(replica.ErrResponse, call+": 要求した接頭辞の外の queue が在る")
		case slices.Contains(names, m[3]):
			return nil, xerrors.Wrap(replica.ErrResponse, call+": 同じ Queue URL が重なっている")
		}

		account = m[2]
		names = append(names, m[3])
	}

	return names, nil
}
