package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

const (
	topicNotFound = "(NotFound)"
	// monitorManaged・monitorCustom は、anomaly monitor の MonitorType の値のすべて。
	monitorManaged = "DIMENSIONAL"
	monitorCustom  = "CUSTOM"
)

// pagedList は、続きの頁を token で読む一覧の読み方。nullable は、field と続きの token の null を、空の頁と最終の頁として
// 読む（aws CLI の --query の射影が、応答に無い field を null で出す一覧のためのもの）。
type pagedList struct {
	args      []string
	field     string
	nextFlag  string
	nextField string
	nullable  bool
}

// pagedItems は、一覧（応答の field）を、続きの頁まで読んで返す。null・配列でない field と、文字列でない・既に渡した値へ
// 戻る続きの token は errAWSResponse（空の一覧と、読めなかった一覧を分ける）。field の無い応答も errAWSResponse。
// nullable の一覧だけは、field の null を空の頁、続きの token の null を最終の頁として読む。
func pagedItems(c *client, l pagedList) ([]json.RawMessage, error) {
	var (
		items []json.RawMessage
		token string
	)

	name := strings.Join(l.args[:2], " ")
	seen := map[string]bool{}

	for {
		args := append([]string{}, l.args...)
		if token != "" {
			args = append(args, l.nextFlag, token)
		}

		var resp map[string]json.RawMessage

		if err := c.readIn(costRegion, &resp, args...); err != nil {
			return nil, quietAWS(name, err)
		}

		rawNext, hasNext := resp[l.nextField]

		var page []json.RawMessage

		raw, ok := resp[l.field]

		switch {
		case ok && l.nullable && isJSONNull(raw):
		case !ok || json.Unmarshal(raw, &page) != nil || page == nil:
			return nil, xerrors.Wrapf(errAWSResponse, "%s: %s の一覧がありません", name, l.field)
		}

		items = append(items, page...)

		var next *string

		if hasNext && l.nullable && isJSONNull(rawNext) {
			hasNext = false
		}

		if hasNext && (json.Unmarshal(rawNext, &next) != nil || next == nil) {
			return nil, xerrors.Wrapf(errAWSResponse, "%s: %s を読めません", name, l.nextField)
		}

		if !hasNext || *next == "" {
			return items, nil
		}

		if seen[*next] {
			return nil, xerrors.Wrapf(errAWSResponse, "%s: 続きの token が進みません", name)
		}

		seen[*next] = true
		token = *next
	}
}

// anomalyItems は、Cost Explorer の anomaly の一覧（operation の応答の field）を返す。
func anomalyItems(c *client, operation, field string) ([]json.RawMessage, error) {
	return pagedItems(c, pagedList{args: []string{"ce", operation}, field: field, nextFlag: "--next-page-token", nextField: "NextPageToken"})
}

// isJSONNull は、raw が JSON の null か。
func isJSONNull(raw json.RawMessage) bool {
	return string(bytes.TrimSpace(raw)) == "null"
}

// budgetsQuery は、describe-budgets の応答から、一覧と続きの token を値を変えずに取り出す aws CLI の --query。
// 予算の無いアカウントでは、aws CLI は --query が無いと何も出力しない（終了コード 0）。--query を渡すと、aws CLI は
// 射影まで済んだときに2つの key を持つ object を出し、応答に無い field は null になる。入口は、この null を0件として
// 読み、何も出力されなかったときは失敗にする。aws CLI は、知らない field だけの応答と JSON として読めない本文でも
// 同じ null を出すので、それらを予算が無い応答から分けることは、aws CLI の出力からはできない。
const budgetsQuery = "{Budgets: Budgets, NextToken: NextToken}"

// budgetCount は、account の予算の数を返す。aws CLI の続き読みは止め、続きの頁は token で読む。
func budgetCount(c *client, account string) (int, error) {
	items, err := pagedItems(c, pagedList{
		args:  []string{"budgets", "describe-budgets", "--account-id", account, "--no-paginate", "--query", budgetsQuery},
		field: "Budgets", nextFlag: "--next-token", nextField: "NextToken", nullable: true,
	})
	if err != nil {
		return 0, err
	}

	for _, raw := range items {
		var b struct {
			BudgetName string `json:"BudgetName"`
		}

		if json.Unmarshal(raw, &b) != nil || b.BudgetName == "" {
			return 0, xerrors.Wrap(errAWSResponse, "budgets describe-budgets: BudgetName の欠けた項目があります")
		}
	}

	return len(items), nil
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

// hasOpsTopic は、caller のアカウントに、-env の ops-notification の Topic（provider の region）が在るか。
// 空の anomaly の一覧はどのアカウントでも返るので、env の名前を持つ Topic で、見ているアカウントを確かめる。
func hasOpsTopic(o options, c *client, caller auditCaller, shape opsShape) (bool, error) {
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

// checkFinopsPreflight は、メンバーアカウントへ finops を配線する前の確認: 予算と anomaly monitor と subscription が無い。
// メンバーアカウントの AWS managed monitor は1つまでで、在れば finops の apply の作成が落ちる。予算は、同じ名前のものが
// 在れば作成が落ちる。確認の行は、アカウントの確かめと3つの一覧の読みがすべて済んでから出す。
func checkFinopsPreflight(o options, c *client, w io.Writer) error {
	shape, err := readOpsShape(o)
	if err != nil {
		return err
	}

	if o.env == managementEnv {
		return xerrors.Wrapf(errPrecondition, "env %s は対象の外です（管理アカウントは bootstrap の monitor と subscription を持つ）", o.env)
	}

	title := "env " + o.env + " のアカウントの、finops を配線する前の予算と anomaly monitor と subscription の確認"
	topic := "資格情報のアカウントに env " + o.env + " の ops-notification の Topic が在る（無ければ、別のアカウントを見ている）"

	caller, err := readCaller(c)
	if err != nil {
		return quietAWS("sts get-caller-identity", err)
	}

	found, err := hasOpsTopic(o, c, caller, shape)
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

	budgets, err := budgetCount(c, caller.account)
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
	r.check(budgets == 0, fmt.Sprintf("予算が無い（今: %d 件）", budgets))

	return r.result()
}
