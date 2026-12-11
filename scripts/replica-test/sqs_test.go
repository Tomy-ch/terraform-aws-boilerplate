package main

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"terraform-aws-boilerplate/scripts/lib/replica"
	"terraform-aws-boilerplate/scripts/lib/replica/replicatest"
)

func Test_listQueues(t *testing.T) {
	t.Parallel()

	list := func(t *testing.T, out string) ([]string, error) {
		t.Helper()

		return listQueues(replicatest.NewFakeAWS(t, map[string]replicatest.Result{queuesCall: {Out: out}}).Run, "itst", region)
	}

	urls := func(list ...string) string {
		return `{"QueueUrls":["` + strings.Join(list, `","`) + `"],"NextToken":null}`
	}
	own := queueURL(region, "111111111111", ownQueue)

	t.Run("Queue URL から名前を、過去の run のものも返し、頁の大きさと出力の形を引数で決める", func(t *testing.T) {
		t.Parallel()

		f := replicatest.NewFakeAWS(t, map[string]replicatest.Result{queuesCall: queuesOut(t, ownQueue, pastQueue)})

		got, err := listQueues(f.Run, "itst", region)
		require.NoError(t, err)
		assert.Equal(t, []string{ownQueue, pastQueue}, got)
		require.Len(t, f.CallArgs, 1)
		assert.Equal(t, []string{
			"sqs", "list-queues", "--queue-name-prefix", "itst", "--page-size", "1000",
			"--query", "{QueueUrls: QueueUrls || `[]`, NextToken: NextToken}", "--region", region, "--output", "json",
		}, f.CallArgs[0])
	})

	t.Run("queue が無い応答（空の配列と null の NextToken）は、空の一覧と読む", func(t *testing.T) {
		t.Parallel()

		got, err := list(t, `{"QueueUrls":[],"NextToken":null}`)
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	for name, n := range map[string]string{
		"80 文字":            "itst" + strings.Repeat("a", 76),
		"FIFO で本体が 75 文字":  "itst" + strings.Repeat("a", 71) + ".fifo",
		"FIFO で本体が 1 文字以上": ownQueue + ".fifo",
	} {
		t.Run("名前が"+name+"の queue を受ける", func(t *testing.T) {
			t.Parallel()

			got, err := list(t, urls(queueURL(region, "111111111111", n)))
			require.NoError(t, err)
			assert.Equal(t, []string{n}, got)
		})
	}

	for name, out := range map[string]string{
		"空の出力":                      "",
		"改行だけの出力":                   "\n",
		"JSON でない":                  `<html>`,
		"NextToken の欄が無い":           `{"QueueUrls":[]}`,
		"QueueUrls も NextToken も無い": `{}`,
		"QueueUrls が null":          `{"QueueUrls":null,"NextToken":null}`,
		"QueueUrls が配列でない":          `{"QueueUrls":{},"NextToken":null}`,
		"要素が null":                  `{"QueueUrls":[null],"NextToken":null}`,
		"続きの頁":                      `{"QueueUrls":[],"NextToken":"t"}`,
		"続きの頁の欄が空文字":                `{"QueueUrls":[],"NextToken":""}`,
		"別の region の Queue URL":     urls(queueURL("us-east-1", "111111111111", ownQueue)),
		"アカウントの形の外の Queue URL":      urls(queueURL(region, "1111", ownQueue)),
		"アカウントが揃っていない Queue URL":    urls(own, queueURL(region, "222222222222", pastQueue)),
		"要求した接頭辞の外の常駐の queue":       urls(queueURL(region, "111111111111", "tabp-security-sec-guardduty-dlq"), own),
		"http の Queue URL":          urls(strings.Replace(own, "https://", "http://", 1)),
		"旧い形の Queue URL":            urls("https://" + region + ".queue.amazonaws.com/111111111111/" + ownQueue),
		"名前の後ろに path が続く":           urls(own + "/x"),
		"名前が文法の外":                   urls(queueURL(region, "111111111111", "itst.b")),
		"名前が 81 文字":                 urls(queueURL(region, "111111111111", "itst"+strings.Repeat("a", 77))),
		"FIFO で本体が 76 文字":           urls(queueURL(region, "111111111111", "itst"+strings.Repeat("a", 72)+".fifo")),
		"同じ Queue URL の要素が2つ":       urls(own, own),
		"同じ key が2回":                `{"QueueUrls":[],"QueueUrls":["` + own + `"],"NextToken":null}`,
	} {
		t.Run(name+"応答は replica.ErrResponse", func(t *testing.T) {
			t.Parallel()

			_, err := list(t, out)
			require.ErrorIs(t, err, replica.ErrResponse)
		})
	}

	t.Run("aws の失敗は、空と読まずにそのまま返す", func(t *testing.T) {
		t.Parallel()

		f := replicatest.NewFakeAWS(t, map[string]replicatest.Result{queuesCall: rejected("AccessDenied", "ListQueues")})

		got, err := listQueues(f.Run, "itst", region)
		require.ErrorIs(t, err, replica.ErrAWS)
		assert.Nil(t, got)
	})
}
