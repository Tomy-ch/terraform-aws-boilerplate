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

	listRaw := func(t *testing.T, out string) ([]string, error) {
		t.Helper()

		return listQueues(replicatest.NewFakeAWS(t, map[string]replicatest.Result{queuesCall: {Out: out}}).Run, "itst", region)
	}

	list := func(t *testing.T, out string) ([]string, error) {
		t.Helper()

		return listRaw(t, wrapped(out))
	}

	urls := func(list ...string) string {
		return `{"QueueUrls":["` + strings.Join(list, `","`) + `"]}`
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
			"--query", "{Response: @}", "--region", region, "--output", "json",
		}, f.CallArgs[0])
	})

	// queue が無ければ、SQS は QueueUrls を返さない。
	for name, out := range map[string]string{"QueueUrls の欄が無い": `{}`, "空の配列": `{"QueueUrls":[]}`, "空の配列と null の NextToken": `{"QueueUrls":[],"NextToken":null}`} {
		t.Run("queue が無い応答（"+name+"）は、空の一覧と読む", func(t *testing.T) {
			t.Parallel()

			got, err := list(t, out)
			require.NoError(t, err)
			assert.Empty(t, got)
		})
	}

	for name, out := range map[string]string{"空の出力": "", "改行だけの出力": "\n", "JSON でない": `<html>`, "包んでいない応答": `{"QueueUrls":[]}`} {
		t.Run(name+"は replica.ErrResponse", func(t *testing.T) {
			t.Parallel()

			_, err := listRaw(t, out)
			require.ErrorIs(t, err, replica.ErrResponse)
		})
	}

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
		"Response の値が JSON でない":  `<html>`,
		"QueueUrls が null":       `{"QueueUrls":null}`,
		"QueueUrls が object":     `{"QueueUrls":{}}`,
		"QueueUrls が false":      `{"QueueUrls":false}`,
		"QueueUrls が空文字":         `{"QueueUrls":""}`,
		"要素が null":               `{"QueueUrls":[null]}`,
		"続きの頁":                   `{"QueueUrls":[],"NextToken":"t"}`,
		"続きの頁の欄が空文字":             `{"QueueUrls":[],"NextToken":""}`,
		"IsTruncated が true":     `{"QueueUrls":[],"NextToken":null,"IsTruncated":true}`,
		"一覧の欄の無い、IsTruncated":    `{"IsTruncated":true}`,
		"一覧の欄の無い、続きの頁":           `{"NextToken":"t"}`,
		"一覧の欄が queueUrls":        `{"queueUrls":["` + own + `"]}`,
		"正しい一覧のほかに知らない欄":         `{"QueueUrls":[],"x":1}`,
		"別の region の Queue URL":  urls(queueURL("us-east-1", "111111111111", ownQueue)),
		"アカウントの形の外の Queue URL":   urls(queueURL(region, "1111", ownQueue)),
		"アカウントが揃っていない Queue URL": urls(own, queueURL(region, "222222222222", pastQueue)),
		"要求した接頭辞の外の常駐の queue":    urls(queueURL(region, "111111111111", "tabp-security-sec-guardduty-dlq"), own),
		"http の Queue URL":       urls(strings.Replace(own, "https://", "http://", 1)),
		"旧い形の Queue URL":         urls("https://" + region + ".queue.amazonaws.com/111111111111/" + ownQueue),
		"名前の後ろに path が続く":        urls(own + "/x"),
		"名前が文法の外":                urls(queueURL(region, "111111111111", "itst.b")),
		"名前が 81 文字":              urls(queueURL(region, "111111111111", "itst"+strings.Repeat("a", 77))),
		"FIFO で本体が 76 文字":        urls(queueURL(region, "111111111111", "itst"+strings.Repeat("a", 72)+".fifo")),
		"同じ Queue URL の要素が2つ":    urls(own, own),
		"同じ key が2回":             `{"QueueUrls":[],"QueueUrls":["` + own + `"]}`,
	} {
		t.Run(name+"応答は replica.ErrResponse", func(t *testing.T) {
			t.Parallel()

			_, err := list(t, out)
			require.ErrorIs(t, err, replica.ErrResponse)
		})
	}

	t.Run("読める要素の後に型の違う要素が在れば、読めた要素も返さずに replica.ErrResponse", func(t *testing.T) {
		t.Parallel()

		got, err := list(t, `{"QueueUrls":["`+own+`",false]}`)
		require.ErrorIs(t, err, replica.ErrResponse)
		assert.Nil(t, got)
	})

	t.Run("aws の失敗は、空と読まずにそのまま返す", func(t *testing.T) {
		t.Parallel()

		f := replicatest.NewFakeAWS(t, map[string]replicatest.Result{queuesCall: rejected("AccessDenied", "ListQueues")})

		got, err := listQueues(f.Run, "itst", region)
		require.ErrorIs(t, err, replica.ErrAWS)
		assert.Nil(t, got)
	})
}
