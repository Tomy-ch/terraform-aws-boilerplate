package main

import (
	"encoding/json"
	"fmt"
	"io"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

const (
	topicNotFound = "(NotFound)"
	// monitorManaged・monitorCustom は、anomaly monitor の MonitorType の値のすべて。
	monitorManaged = "DIMENSIONAL"
	monitorCustom  = "CUSTOM"
)

// anomalyItems は、Cost Explorer の anomaly の一覧（operation の応答の field）を、続きの頁まで読んで返す。field が無い・
// null・配列でない応答と、既に渡した値へ戻る続きの token は errAWSResponse（空の一覧と、読めなかった一覧を分ける）。
func anomalyItems(c *client, operation, field string) ([]json.RawMessage, error) {
	var (
		items []json.RawMessage
		token string
	)

	seen := map[string]bool{}

	for {
		args := []string{"ce", operation}
		if token != "" {
			args = append(args, "--next-page-token", token)
		}

		var resp map[string]json.RawMessage

		if err := c.readIn(costRegion, &resp, args...); err != nil {
			return nil, quietAWS("ce "+operation, err)
		}

		var page []json.RawMessage

		raw, ok := resp[field]
		if !ok || json.Unmarshal(raw, &page) != nil || page == nil {
			return nil, xerrors.Wrapf(errAWSResponse, "ce %s: %s の一覧がありません", operation, field)
		}

		items = append(items, page...)

		var next string

		if raw, ok := resp["NextPageToken"]; ok && json.Unmarshal(raw, &next) != nil {
			return nil, xerrors.Wrapf(errAWSResponse, "ce %s: NextPageToken を読めません", operation)
		}

		if next == "" {
			return items, nil
		}

		if seen[next] {
			return nil, xerrors.Wrapf(errAWSResponse, "ce %s: 続きの token が進みません", operation)
		}

		seen[next] = true
		token = next
	}
}

// anomalyMonitorCounts は、anomaly monitor の数を MonitorType ごとに返す。
func anomalyMonitorCounts(c *client) (int, int, error) {
	var managed, custom int

	items, err := anomalyItems(c, "get-anomaly-monitors", "AnomalyMonitors")
	if err != nil {
		return 0, 0, err
	}

	for _, raw := range items {
		var m struct {
			MonitorArn  string `json:"MonitorArn"`
			MonitorType string `json:"MonitorType"`
		}

		if json.Unmarshal(raw, &m) != nil || m.MonitorArn == "" {
			return 0, 0, xerrors.Wrap(errAWSResponse, "ce get-anomaly-monitors: MonitorArn の欠けた項目があります")
		}

		switch m.MonitorType {
		case monitorManaged:
			managed++
		case monitorCustom:
			custom++
		default:
			return 0, 0, xerrors.Wrap(errAWSResponse, "ce get-anomaly-monitors: MonitorType が "+monitorManaged+" でも "+monitorCustom+" でもない項目があります")
		}
	}

	return managed, custom, nil
}

// anomalySubscriptionCount は、anomaly subscription の数を返す。
func anomalySubscriptionCount(c *client) (int, error) {
	items, err := anomalyItems(c, "get-anomaly-subscriptions", "AnomalySubscriptions")
	if err != nil {
		return 0, err
	}

	for _, raw := range items {
		var s struct {
			SubscriptionArn string `json:"SubscriptionArn"`
		}

		if json.Unmarshal(raw, &s) != nil || s.SubscriptionArn == "" {
			return 0, xerrors.Wrap(errAWSResponse, "ce get-anomaly-subscriptions: SubscriptionArn の欠けた項目があります")
		}
	}

	return len(items), nil
}

// hasOpsTopic は、資格情報のアカウントに、-env の ops-notification の Topic（provider の region）が在るか。
// 空の anomaly の一覧はどのアカウントでも返るので、env の名前を持つ Topic で、見ているアカウントを確かめる。
func hasOpsTopic(o options, c *client, shape opsShape) (bool, error) {
	caller, err := readCaller(c)
	if err != nil {
		return false, quietAWS("sts get-caller-identity", err)
	}

	arn := "arn:" + caller.partition + ":sns:" + o.region + ":" + caller.account + ":" + shape.topics[0].name

	var resp struct {
		Attributes struct {
			TopicArn string `json:"TopicArn"`
		} `json:"Attributes"`
	}

	found, err := c.readOptional(topicNotFound, &resp, "sns", "get-topic-attributes", "--topic-arn", arn)
	if err != nil {
		return false, quietAWS("sns get-topic-attributes", err)
	}

	if found && resp.Attributes.TopicArn != arn {
		return false, xerrors.Wrap(errAWSResponse, "sns get-topic-attributes: TopicArn が、求めた Topic のものではありません")
	}

	return found, nil
}

// checkFinopsAnomalyPreflight は、メンバーアカウントへ finops を配線する前の確認: anomaly monitor と subscription が無い。
// メンバーアカウントの AWS managed monitor は1つまでで、在れば finops の apply の作成が落ちる。確認の行は、アカウントの
// 確かめと2つの一覧の読みがすべて済んでから出す。
func checkFinopsAnomalyPreflight(o options, c *client, w io.Writer) error {
	shape, err := readOpsShape(o)
	if err != nil {
		return err
	}

	if o.env == managementEnv {
		return xerrors.Wrapf(errPrecondition, "env %s は対象の外です（管理アカウントは bootstrap の monitor と subscription を持つ）", o.env)
	}

	title := "env " + o.env + " のアカウントの、finops を配線する前の anomaly monitor と subscription の確認"
	topic := "資格情報のアカウントに env " + o.env + " の ops-notification の Topic が在る（無ければ、別のアカウントを見ている）"

	found, err := hasOpsTopic(o, c, shape)
	if err != nil {
		return err
	}

	if !found {
		r := newReport(w, title)
		r.ng(topic)

		return r.result()
	}

	managed, custom, err := anomalyMonitorCounts(c)
	if err != nil {
		return err
	}

	subscriptions, err := anomalySubscriptionCount(c)
	if err != nil {
		return err
	}

	now := "今: 0 件"
	if n := managed + custom; n > 0 {
		now = fmt.Sprintf("今: %d 件。%s %d・%s %d", n, monitorManaged, managed, monitorCustom, custom)
	}

	r := newReport(w, title)
	r.check(true, topic)
	r.check(managed+custom == 0, "anomaly monitor が無い（"+now+"）")
	r.check(subscriptions == 0, fmt.Sprintf("anomaly subscription が無い（今: %d 件）", subscriptions))

	return r.result()
}
