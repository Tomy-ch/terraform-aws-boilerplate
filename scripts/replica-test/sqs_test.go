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

	urls := func(list ...string) string { return `{"QueueUrls":["` + strings.Join(list, `","`) + `"]}` }
	own := queueURL(region, "111111111111", ownQueue)

	t.Run("Queue URL から、接頭辞で始まる名前を、過去の run のものも返す", func(t *testing.T) {
		t.Parallel()

		f := replicatest.NewFakeAWS(t, map[string]replicatest.Result{queuesCall: queuesOut(t, ownQueue, eventsPast+"-security-sec-guardduty-dlq")})

		got, err := listQueues(f.Run, "itst", region)
		require.NoError(t, err)
		assert.Equal(t, []string{ownQueue, eventsPast + "-security-sec-guardduty-dlq"}, got)
		assert.Equal(t, []string{queuesCall}, f.Calls)
	})

	t.Run("常駐の名前の queue は返さない", func(t *testing.T) {
		t.Parallel()

		got, err := list(t, urls(queueURL(region, "111111111111", "tabp-security-sec-guardduty-dlq"), own))
		require.NoError(t, err)
		assert.Equal(t, []string{ownQueue}, got)
	})

	t.Run("FIFO の queue の名前も返す", func(t *testing.T) {
		t.Parallel()

		got, err := list(t, urls(queueURL(region, "111111111111", ownQueue+".fifo")))
		require.NoError(t, err)
		assert.Equal(t, []string{ownQueue + ".fifo"}, got)
	})

	// queue が1つも無ければ、SQS は QueueUrls を返さず、aws CLI は何も出さない。
	for name, out := range map[string]string{"空の出力": "", "改行だけの出力": "\n"} {
		t.Run(name+"は、空の一覧と読む", func(t *testing.T) {
			t.Parallel()

			got, err := list(t, out)
			require.NoError(t, err)
			assert.Empty(t, got)
		})
	}

	t.Run("空の配列は、空の一覧と読む", func(t *testing.T) {
		t.Parallel()

		got, err := list(t, `{"QueueUrls":[]}`)
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	for name, out := range map[string]string{
		"JSON でない":               `<html>`,
		"QueueUrls が無い object":   `{}`,
		"QueueUrls が null":       `{"QueueUrls":null}`,
		"QueueUrls が配列でない":       `{"QueueUrls":{}}`,
		"要素が null":               `{"QueueUrls":[null]}`,
		"続きの頁":                   `{"QueueUrls":[],"NextToken":"t"}`,
		"続きの頁の欄が null":           `{"QueueUrls":[],"NextToken":null}`,
		"別の region の Queue URL":  urls(queueURL("us-east-1", "111111111111", ownQueue)),
		"アカウントの形の外の Queue URL":   urls(queueURL(region, "1111", ownQueue)),
		"アカウントが揃っていない Queue URL": urls(own, queueURL(region, "222222222222", eventsPast+"-security-sec-guardduty-dlq")),
		"接頭辞の外の、アカウントが揃っていない要素": urls(own, queueURL(region, "222222222222", "tabp-x")),
		"http の Queue URL":    urls(strings.Replace(own, "https://", "http://", 1)),
		"旧い形の Queue URL":      urls("https://" + region + ".queue.amazonaws.com/111111111111/" + ownQueue),
		"名前の後ろに path が続く":     urls(own + "/x"),
		"名前が文法の外":             urls(queueURL(region, "111111111111", "a.b")),
		"名前が 81 文字":           urls(queueURL(region, "111111111111", strings.Repeat("a", 81))),
		"同じ Queue URL の要素が2つ": urls(own, own),
		"同じ key が2回":          `{"QueueUrls":[],"QueueUrls":["` + own + `"]}`,
	} {
		t.Run(name+"応答は replica.ErrResponse", func(t *testing.T) {
			t.Parallel()

			_, err := list(t, out)
			require.ErrorIs(t, err, replica.ErrResponse)
		})
	}

	t.Run("名前は 80 文字まで受ける", func(t *testing.T) {
		t.Parallel()

		name := "itst" + strings.Repeat("a", 76)

		got, err := list(t, urls(queueURL(region, "111111111111", name)))
		require.NoError(t, err)
		assert.Equal(t, []string{name}, got)
	})

	t.Run("aws の失敗は、空と読まずにそのまま返す", func(t *testing.T) {
		t.Parallel()

		f := replicatest.NewFakeAWS(t, map[string]replicatest.Result{queuesCall: rejected("AccessDenied", "ListQueues")})

		got, err := listQueues(f.Run, "itst", region)
		require.ErrorIs(t, err, replica.ErrAWS)
		assert.Nil(t, got)
	})
}
