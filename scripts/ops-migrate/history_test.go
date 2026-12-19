package main

import (
	"bytes"
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func putRecords(t *testing.T, records map[string]string) ledger {
	t.Helper()

	l := ledger{api: &fakeLedger{}, bucket: testBucket}
	for k, v := range records {
		_, err := l.put(context.Background(), k, []byte(v))
		require.NoError(t, err)
	}

	return l
}

func Test_readHistory(t *testing.T) {
	t.Parallel()

	t.Run("試行の記録を試行の番号の順に読み、ほかの実行 ID の記録を読まない", func(t *testing.T) {
		t.Parallel()

		l := putRecords(t, map[string]string{
			"stg/e-1/manifest.json":                `{}`,
			"stg/e-1/attempt-1/start.json":         `{"attempt":1,"manifest_digest":"d","run_id":"1","session_arn":"s","access_key_id":"AK1","started":"t","credential_expiry":"x"}`,
			"stg/e-1/attempt-1/line-1/intent.json": `{"attempt":1,"line":1,"argv":["a","b"],"written":"t"}`,
			"stg/e-1/attempt-2/start.json":         `{"attempt":2,"manifest_digest":"d","run_id":"2","session_arn":"s","access_key_id":"AK2","started":"t","credential_expiry":"x"}`,
			"stg/e-1/attempt-2/line-1/intent.json": `{"attempt":2,"line":1,"argv":["a","b"],"written":"t"}`,
			"stg/e-1/attempt-2/line-1/result.json": `{"attempt":2,"line":1,"requests":1,"request_ids":["r"],"written":"t"}`,
			"stg/e-1/attempt-2/end.json":           `{"attempt":2,"ended":"t"}`,
			"stg/e-10/attempt-1/start.json":        `{"attempt":9}`,
		})
		got, err := readHistory(context.Background(), l, "stg", "e-1")
		require.NoError(t, err)
		require.Len(t, got, 2)
		assert.Equal(t, "AK1", got[0].Start.AccessKeyID)
		assert.Nil(t, got[0].End)
		assert.Equal(t, []string{"a", "b"}, got[0].Intents[1].Argv)
		assert.Empty(t, got[0].Results)
		assert.Equal(t, &attemptEndRecord{Attempt: 2, Ended: "t"}, got[1].End)
		assert.Equal(t, []string{"r"}, got[1].Results[1].RequestIDs)
	})

	start := func(k int) string { return fmt.Sprintf(`{"attempt":%d}`, k) }
	t.Run("前の試行の意図に結び付いた解決を、送信の結果と分けて読む", func(t *testing.T) {
		t.Parallel()

		l := putRecords(t, map[string]string{
			"stg/e-1/attempt-1/start.json":             start(1),
			"stg/e-1/attempt-1/line-1/intent.json":     `{"attempt":1,"line":1}`,
			"stg/e-1/attempt-2/start.json":             start(2),
			"stg/e-1/attempt-2/line-1/resolution.json": `{"attempt":2,"line":1,"intent_attempt":1,"observed":"absent","written":"t"}`,
		})
		got, err := readHistory(context.Background(), l, "stg", "e-1")
		require.NoError(t, err)
		assert.Equal(t, resolutionRecord{Attempt: 2, Line: 1, IntentAttempt: 1, Observed: "absent", Written: "t"}, got[1].Resolutions[1])
		assert.Empty(t, got[1].Results)
	})

	t.Run("解決の結び付きが誤っていれば、記録を返さずに errRecord", func(t *testing.T) {
		t.Parallel()

		got, err := readHistory(context.Background(), putRecords(t, map[string]string{
			"stg/e-1/attempt-1/start.json": start(1), "stg/e-1/attempt-1/line-1/intent.json": `{"attempt":1,"line":1}`,
			"stg/e-1/attempt-1/line-1/resolution.json": `{"attempt":1,"line":1,"intent_attempt":1}`,
		}), "stg", "e-1")
		require.ErrorIs(t, err, errRecord)
		assert.Nil(t, got)
	})

	for name, records := range map[string]map[string]string{
		"同じ試行の意図を名指す解決": {
			"stg/e-1/attempt-1/start.json": start(1), "stg/e-1/attempt-1/line-1/intent.json": `{"attempt":1,"line":1}`,
			"stg/e-1/attempt-1/line-1/resolution.json": `{"attempt":1,"line":1,"intent_attempt":1}`,
		},
		"後の試行を名指す解決": {
			"stg/e-1/attempt-1/start.json": start(1), "stg/e-1/attempt-1/line-1/resolution.json": `{"attempt":1,"line":1,"intent_attempt":2}`,
			"stg/e-1/attempt-2/start.json": start(2), "stg/e-1/attempt-2/line-1/intent.json": `{"attempt":2,"line":1}`,
		},
		"意図の無い試行を名指す解決": {
			"stg/e-1/attempt-1/start.json": start(1),
			"stg/e-1/attempt-2/start.json": start(2), "stg/e-1/attempt-2/line-1/resolution.json": `{"attempt":2,"line":1,"intent_attempt":1}`,
		},
		"結果の在る意図を名指す解決": {
			"stg/e-1/attempt-1/start.json": start(1), "stg/e-1/attempt-1/line-1/intent.json": `{"attempt":1,"line":1}`,
			"stg/e-1/attempt-1/line-1/result.json":     `{"attempt":1,"line":1}`,
			"stg/e-1/attempt-2/start.json":             start(2),
			"stg/e-1/attempt-2/line-1/resolution.json": `{"attempt":2,"line":1,"intent_attempt":1}`,
		},
	} {
		t.Run(name+"は errRecord", func(t *testing.T) {
			t.Parallel()

			_, err := readHistory(context.Background(), putRecords(t, records), "stg", "e-1")
			require.ErrorIs(t, err, errRecord)
		})
	}

	t.Run("記録が無ければ空", func(t *testing.T) {
		t.Parallel()

		got, err := readHistory(context.Background(), putRecords(t, nil), "stg", "e-1")
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	for name, records := range map[string]map[string]string{
		"知らない形の key":     {"stg/e-1/attempt-1/other.json": `{}`},
		"開始の記録の無い試行":     {"stg/e-1/attempt-1/line-1/intent.json": `{"attempt":1,"line":1}`},
		"飛んだ試行の番号":       {"stg/e-1/attempt-2/start.json": `{"attempt":2}`},
		"中身の試行が key と違う": {"stg/e-1/attempt-1/start.json": `{"attempt":2}`},
		"中身の行が key と違う":  {"stg/e-1/attempt-1/start.json": `{"attempt":1}`, "stg/e-1/attempt-1/line-1/intent.json": `{"attempt":1,"line":2}`},
		"意図の無い結果":        {"stg/e-1/attempt-1/start.json": `{"attempt":1}`, "stg/e-1/attempt-1/line-1/result.json": `{"attempt":1,"line":1}`},
		"未知の鍵を持つ記録":      {"stg/e-1/attempt-1/start.json": `{"attempt":1,"x":1}`},
	} {
		t.Run(name+"は errRecord", func(t *testing.T) {
			t.Parallel()

			_, err := readHistory(context.Background(), putRecords(t, records), "stg", "e-1")
			require.ErrorIs(t, err, errRecord)
		})
	}

	t.Run("形の誤った env は errRecordKey", func(t *testing.T) {
		t.Parallel()

		_, err := readHistory(context.Background(), putRecords(t, nil), "Dev", "e-1")
		require.ErrorIs(t, err, errRecordKey)
	})
}

func Test_attemptLog_add(t *testing.T) {
	t.Parallel()

	fresh := newAttemptLog

	for name, c := range map[string]struct {
		kind    string
		k, line int
		body    string
	}{
		"開始":   {"start", 1, 0, `{"attempt":1}`},
		"終了":   {"end", 1, 0, `{"attempt":1,"ended":"t"}`},
		"意図":   {"intent", 1, 2, `{"attempt":1,"line":2}`},
		"結果":   {"result", 1, 2, `{"attempt":1,"line":2}`},
		"解決":   {"resolution", 2, 2, `{"attempt":2,"line":2,"intent_attempt":1}`},
		"承認":   {"approval", 1, 0, `{"manifest_digest":"d"}`},
		"読み取り": {"read-1", 1, 2, `{"attempt":1,"line":2,"index":1}`},
	} {
		t.Run(name+"の記録を足す", func(t *testing.T) {
			t.Parallel()

			a := fresh()
			require.NoError(t, a.add(c.kind, c.k, c.line, []byte(c.body)))
			if c.kind == "approval" {
				assert.Equal(t, digestOf([]byte(c.body)), a.ApprovalDigest)
			}
		})
	}

	for name, c := range map[string]struct {
		kind    string
		k, line int
		body    string
	}{
		"開始の試行の違い":         {"start", 1, 0, `{"attempt":2}`},
		"終了の試行の違い":         {"end", 1, 0, `{"attempt":2}`},
		"意図の行の違い":          {"intent", 1, 2, `{"attempt":1,"line":3}`},
		"結果の試行の違い":         {"result", 1, 2, `{"attempt":2,"line":2}`},
		"読めない終了":           {"end", 1, 0, `x`},
		"読めない意図":           {"intent", 1, 2, `x`},
		"読めない結果":           {"result", 1, 2, `x`},
		"読めない解決":           {"resolution", 1, 2, `x`},
		"解決の行の違い":          {"resolution", 1, 2, `{"attempt":1,"line":3}`},
		"読めない承認":           {"approval", 1, 0, `x`},
		"読めない読み取り":         {"read-1", 1, 2, `x`},
		"読み取りの番号が key と違う": {"read-2", 1, 2, `{"attempt":1,"line":2,"index":1}`},
		"読み取りの行の違い":        {"read-1", 1, 2, `{"attempt":1,"line":3,"index":1}`},
	} {
		t.Run(name+"は errRecord", func(t *testing.T) {
			t.Parallel()

			require.ErrorIs(t, fresh().add(c.kind, c.k, c.line, []byte(c.body)), errRecord)
		})
	}
}

func Test_strictJSON(t *testing.T) {
	t.Parallel()

	t.Run("宣言の鍵だけの記録を読む", func(t *testing.T) {
		t.Parallel()

		var e attemptEndRecord
		require.NoError(t, strictJSON([]byte(`{"attempt":1,"ended":"t"}`), &e))
		assert.Equal(t, attemptEndRecord{Attempt: 1, Ended: "t"}, e)
	})

	for name, body := range map[string]string{
		"未知の鍵":      `{"attempt":1,"x":1}`,
		"値の後の余分な内容": `{"attempt":1} {}`,
		"JSON でない":  `x`,
	} {
		t.Run(name+"は errRecord", func(t *testing.T) {
			t.Parallel()

			var e attemptEndRecord
			require.ErrorIs(t, strictJSON([]byte(body), &e), errRecord)
		})
	}
}

func Test_newAttemptLog(t *testing.T) {
	t.Parallel()

	t.Run("記録の表を空で持つ", func(t *testing.T) {
		t.Parallel()

		a := newAttemptLog()
		assert.NotNil(t, a.Intents)
		assert.NotNil(t, a.Results)
		assert.NotNil(t, a.Resolutions)
		assert.NotNil(t, a.Reads)
		assert.Nil(t, a.Approval)
	})
}

func Test_validateHistory(t *testing.T) {
	t.Parallel()

	w := newWorld(t)
	digest, version := w.plan(t)
	require.NoError(t, runApply(context.Background(), w.applyFlags(digest, version), w.dir, &bytes.Buffer{}, w.deps()))
	m := w.manifest(t)
	hist := func(t *testing.T) []attemptLog {
		t.Helper()
		h, err := readHistory(context.Background(), ledger{api: w.ledger, bucket: testBucket}, "stg", "e-1")
		require.NoError(t, err)
		require.Len(t, h, 1)

		return h
	}

	t.Run("apply が置いた記録は通る", func(t *testing.T) {
		t.Parallel()

		require.NoError(t, validateHistory(hist(t), m, digest, version, "stg", ""))
	})

	t.Run("dev の apply が置いた記録は通る", func(t *testing.T) {
		t.Parallel()

		w := newWorldIn(t, "dev")
		digest, version := w.plan(t)
		require.NoError(t, runApply(context.Background(), w.applyFlags(digest, version), w.dir, &bytes.Buffer{}, w.deps()))
		h, err := readHistory(context.Background(), ledger{api: w.ledger, bucket: testBucket}, "dev", testExecution)
		require.NoError(t, err)
		require.Len(t, h, 1)
		require.NoError(t, validateHistory(h, w.manifest(t), digest, version, "dev", testDeployRef))
	})

	// 根拠の種類の無い記録は、組み直さずに、置かれた字面のまま読む。字面の空白と鍵の順は canonicalJSON と違えてある。
	for _, env := range []string{"dev", "stg"} {
		t.Run(env+"の、根拠の種類の無い旧い形の記録を、置かれた字面の digest で照らして通す", func(t *testing.T) {
			t.Parallel()

			w := newWorldIn(t, env)
			digest, version := w.plan(t)
			m := w.manifest(t)
			reconfirmations := ``
			for _, l := range m.Lines {
				if l.Action == actionApprove {
					ld, err := lineDigest(l)
					require.NoError(t, err)
					reconfirmations = fmt.Sprintf(`{"approver":"owner","run_id":"%s","line_digest":"%s","line":%d}`, approveRun, ld, l.N)
				}
			}
			body := fmt.Sprintf(`{ "run_id": "%s", "approver": "owner", "reconfirmations": [%s], "environment": "%s-ops-apply", "version_id": "%s", "manifest_digest": "%s" }`,
				applyRun, reconfirmations, env, version, digest)
			w.putAttemptBody(t, []byte(body), digest, applyRun)
			h, err := readHistory(context.Background(), ledger{api: w.ledger, bucket: testBucket}, env, testExecution)
			require.NoError(t, err)
			require.Len(t, h, 1)
			assert.Equal(t, digestOf([]byte(body)), h[0].ApprovalDigest)
			assert.Empty(t, h[0].Approval.Basis)
			require.NoError(t, validateHistory(h, m, digest, version, env, refFor(env)))
		})
	}

	for name, body := range map[string]string{
		"basis が空文字":   `{"manifest_digest":"d","version_id":"v","environment":"stg-ops-apply","basis":"","run_id":"1","approver":"owner","reconfirmations":[]}`,
		"basis が null": `{"manifest_digest":"d","version_id":"v","environment":"stg-ops-apply","basis":null,"run_id":"1","approver":"owner","reconfirmations":[]}`,
		"basis を知らない":  `{"manifest_digest":"d","version_id":"v","environment":"stg-ops-apply","basis":"merge","run_id":"1","approver":"owner","reconfirmations":[]}`,
		"両方の形の項目を混ぜる":  `{"manifest_digest":"d","version_id":"v","environment":"stg-ops-apply","basis":"environment","run_id":"1","approver":"owner","reconfirmations":[],"ref":"refs/heads/staging"}`,
	} {
		t.Run(name+"の承認の記録は、履歴を読む段で errRecord", func(t *testing.T) {
			t.Parallel()

			w := newWorld(t)
			w.putAttemptBody(t, []byte(body), "d", "1")
			_, err := readHistory(context.Background(), ledger{api: w.ledger, bucket: testBucket}, "stg", testExecution)
			require.ErrorIs(t, err, errRecord)
		})
	}

	t.Run("記録が無ければ通る", func(t *testing.T) {
		t.Parallel()

		require.NoError(t, validateHistory(nil, m, digest, version, "stg", ""))
	})

	for name, c := range map[string]struct {
		mutate func(*attemptLog)
		want   error
	}{
		"開始の時刻が無い":          {func(a *attemptLog) { a.Start.Started = "" }, errRecord},
		"失効が開始より前":          {func(a *attemptLog) { a.Start.CredentialExpiry = "2026-12-14T00:00:00Z" }, errRecord},
		"session の ARN が無い": {func(a *attemptLog) { a.Start.SessionARN = "" }, errRecord},
		"run が無い":           {func(a *attemptLog) { a.Start.RunID = "" }, errRecord},
		"承認の digest が無い":    {func(a *attemptLog) { a.Start.ApprovalDigest = "" }, errRecord},
		"別の manifest を名指す":  {func(a *attemptLog) { a.Start.ManifestDigest = strings.Repeat("0", 64) }, errMismatch},
		"終了の時刻が無い":          {func(a *attemptLog) { a.End.Ended = "" }, errRecord},
		"終了が失効の後":           {func(a *attemptLog) { a.End.Ended = "2026-12-15T02:00:00Z" }, errRecord},
		"承認の記録が無い":          {func(a *attemptLog) { a.Approval = nil }, errNotApproved},
		"承認の記録が開始の名指すものと違う": {func(a *attemptLog) { a.ApprovalDigest = strings.Repeat("1", 64) }, errNotApproved},
		"承認の記録が別の版 ID の承認":  {func(a *attemptLog) { a.Approval.VersionID = "v9" }, errNotApproved},
		"承認の記録の run が試行と違う": {func(a *attemptLog) { a.Approval.RunID = "303" }, errNotApproved},
		"意図の argv が行と違う": {func(a *attemptLog) {
			a.Intents[1] = intentRecord{Attempt: 1, Line: 1, Argv: []string{"x"}, Written: a.Intents[1].Written}
		}, errMismatch},
		"意図の時刻が無い":            {func(a *attemptLog) { i := a.Intents[1]; i.Written = ""; a.Intents[1] = i }, errMismatch},
		"意図が manifest に無い行":   {func(a *attemptLog) { a.Intents[9] = intentRecord{} }, errMismatch},
		"要求の数の無い結果":           {func(a *attemptLog) { r := a.Results[1]; r.Requests = 0; a.Results[1] = r }, errRecord},
		"時刻の無い結果":             {func(a *attemptLog) { r := a.Results[1]; r.Written = ""; a.Results[1] = r }, errRecord},
		"知らない送らなかった理由":        {func(a *attemptLog) { a.Results[1] = resultRecord{NotSent: "other", Written: a.Results[1].Written} }, errRecord},
		"読み取りの番号が飛ぶ":          {func(a *attemptLog) { a.Reads[1][0].Index = 2 }, errRecord},
		"読み取りの argv が前提と違う":   {func(a *attemptLog) { a.Reads[1][0].Argv = []string{"x"} }, errRecord},
		"読み取りが manifest に無い行": {func(a *attemptLog) { a.Reads[9] = nil }, errMismatch},
		"同じ行の2つ目の読み取り": {func(a *attemptLog) {
			a.Reads[1] = append(a.Reads[1], readRecord{Attempt: 1, Line: 1, Index: 2, Argv: a.Reads[1][0].Argv, Written: a.Reads[1][0].Written})
		}, errRecord},
		"要求 ID も送らなかった理由も無い読み取りの結果": {func(a *attemptLog) { r := a.ReadResults[1]; r.RequestID = ""; a.ReadResults[1] = r }, errRecord},
		"読み取りの意図の無い読み取りの結果":         {func(a *attemptLog) { delete(a.Reads, 1) }, errRecord},
		"同じ試行で AWS のエラーの行の後の行の記録":   {func(a *attemptLog) { r := a.Results[1]; r.ErrorCode = "X"; a.Results[1] = r }, errRecord},
		"同じ試行で結果の無い意図の後の行の記録":       {func(a *attemptLog) { delete(a.Results, 1) }, errRecord},
		"書き込みの意図の前の前提の読み取りの意図と結果が無い": {func(a *attemptLog) {
			delete(a.Reads, 1)
			delete(a.ReadResults, 1)
		}, errRecord},
		"記録の無い行を飛ばした後の行の記録": {func(a *attemptLog) {
			delete(a.Intents, 1)
			delete(a.Results, 1)
			delete(a.Reads, 1)
			delete(a.ReadResults, 1)
		}, errRecord},
	} {
		t.Run(name+"なら、照らし合わせを止める", func(t *testing.T) {
			t.Parallel()

			h := hist(t)
			c.mutate(&h[0])
			require.ErrorIs(t, validateHistory(h, m, digest, version, "stg", ""), c.want)
		})
	}

	t.Run("済んだ行の記録を後の試行が持てば errRecord", func(t *testing.T) {
		t.Parallel()

		h := hist(t)
		next := *newAttemptLog()
		next.Start = h[0].Start
		next.Start.Attempt = 2
		next.Approval, next.ApprovalDigest = h[0].Approval, h[0].ApprovalDigest
		next.Intents[1] = h[0].Intents[1]
		require.ErrorIs(t, validateHistory(append(h, next), m, digest, version, "stg", ""), errRecord)
	})

	t.Run("AWS のエラーで終わった後の試行が行を処理すれば errRecord", func(t *testing.T) {
		t.Parallel()

		h := hist(t)
		r := h[0].Results[1]
		r.ErrorCode = "X"
		h[0].Results[1] = r
		delete(h[0].Intents, 2)
		delete(h[0].Results, 2)
		delete(h[0].Reads, 2)
		delete(h[0].ReadResults, 2)
		require.NoError(t, validateHistory(h, m, digest, version, "stg", ""), "AWS のエラーで止まった試行1だけなら通る")
		next := *newAttemptLog()
		next.Start = h[0].Start
		next.Start.Attempt = 2
		next.Approval, next.ApprovalDigest = h[0].Approval, h[0].ApprovalDigest
		next.Reads[2] = []readRecord{{Attempt: 2, Line: 2, Index: 1, Argv: m.Lines[1].Preconditions[0].Argv, Written: h[0].Start.Started}}
		require.ErrorIs(t, validateHistory(append(h, next), m, digest, version, "stg", ""), errRecord)
	})
}

func Test_validResolution(t *testing.T) {
	t.Parallel()

	w := newWorld(t)
	digest, version := w.plan(t)
	w.ledger.failPut = func(key string) error {
		if strings.HasSuffix(key, "line-1/result.json") {
			return errNoResponse
		}

		return nil
	}
	require.ErrorIs(t, runApply(context.Background(), w.applyFlags(digest, version), w.dir, &bytes.Buffer{}, w.deps()), errResultUnknown)
	w.ledger.failPut = nil
	require.NoError(t, runApply(context.Background(), w.applyFlags(digest, version), w.dir, &bytes.Buffer{}, w.deps()))
	m := w.manifest(t)
	hist := func(t *testing.T) []attemptLog {
		t.Helper()
		h, err := readHistory(context.Background(), ledger{api: w.ledger, bucket: testBucket}, "stg", "e-1")
		require.NoError(t, err)
		require.Len(t, h, 2)

		return h
	}
	check := func(h []attemptLog) bool {
		a := &h[1]
		_, last, _ := attemptWindow(a)
		started, _, _ := attemptWindow(a)
		within := func(s string) bool { t, ok := parseTime(s); return ok && !t.Before(started) && !t.After(last) }
		rr, hasRR := a.ReadResults[1]

		return validResolution(h[:1], a.Resolutions[1], m.Lines[0], 1, a.Reads[1], rr, hasRR, within)
	}

	t.Run("事後の読み取りの応答と達成の条件を満たす解決は通り、履歴の検査も通る", func(t *testing.T) {
		t.Parallel()

		h := hist(t)
		assert.True(t, check(h))
		require.NoError(t, validateHistory(h, m, digest, version, "stg", ""))
	})

	for name, mutate := range map[string]func([]attemptLog){
		"観測が達成の条件を満たさない": func(h []attemptLog) {
			r := h[1].Resolutions[1]
			r.Observed = "key-id=k1;key-state=Enabled"
			h[1].Resolutions[1] = r
		},
		"観測を読めない": func(h []attemptLog) { r := h[1].Resolutions[1]; r.Observed = "x"; h[1].Resolutions[1] = r },
		"観測の鍵 ID だけが承認した前提の鍵と違う": func(h []attemptLog) {
			r := h[1].Resolutions[1]
			r.Observed = strings.Replace(r.Observed, "key-id=k1;", "key-id=k2;", 1)
			h[1].Resolutions[1] = r
		},
		"事後の読み取りの結果が無い": func(h []attemptLog) { delete(h[1].ReadResults, 1) },
		"事後の読み取りを送らなかった": func(h []attemptLog) {
			h[1].ReadResults[1] = readResultRecord{Attempt: 2, Line: 1, Index: 1, NotSent: "expired", Written: h[1].ReadResults[1].Written}
		},
		"事後の読み取りがエラー応答": func(h []attemptLog) {
			rr := h[1].ReadResults[1]
			rr.ErrorCode = "AccessDeniedException"
			h[1].ReadResults[1] = rr
		},
		"名指す意図の試行が無い":    func(h []attemptLog) { r := h[1].Resolutions[1]; r.IntentAttempt = 2; h[1].Resolutions[1] = r },
		"名指す試行の意図に結果が在る": func(h []attemptLog) { h[0].Results[1] = resultRecord{Requests: 1} },
		"解決の時刻が試行の窓の外": func(h []attemptLog) {
			r := h[1].Resolutions[1]
			r.Written = "2000-01-01T00:00:00Z"
			h[1].Resolutions[1] = r
		},
	} {
		t.Run(name+"なら偽", func(t *testing.T) {
			t.Parallel()

			h := hist(t)
			mutate(h)
			assert.False(t, check(h))
		})
	}

	t.Run("達成の条件を満たさない解決の履歴は errRecord で、再開は行を飛ばさない", func(t *testing.T) {
		t.Parallel()

		h := hist(t)
		r := h[1].Resolutions[1]
		r.Observed = "key-id=k1;key-state=Enabled"
		h[1].Resolutions[1] = r
		require.ErrorIs(t, validateHistory(h, m, digest, version, "stg", ""), errRecord)
	})
}

func Test_validateAttempt(t *testing.T) {
	t.Parallel()

	t.Run("開始の記録だけの試行は承認の記録が無くても通る（承認を置く前に止まった試行）", func(t *testing.T) {
		t.Parallel()

		a := newAttemptLog()
		a.Start = attemptStartRecord{Attempt: 1, ManifestDigest: "d", RunID: "1", ApprovalDigest: strings.Repeat("a", 64), SessionARN: "s", AccessKeyID: "k",
			Started: "2026-12-15T00:00:00Z", CredentialExpiry: "2026-12-15T01:00:00Z"}
		require.NoError(t, validateAttempt(nil, a, manifest{}, "d", "v1", "stg", "", map[int]bool{}, false))
	})
}

func Test_parseTime(t *testing.T) {
	t.Parallel()

	t.Run("RFC 3339 の時刻を読み、読めなければ偽", func(t *testing.T) {
		t.Parallel()

		got, ok := parseTime("2026-12-15T00:00:00.5Z")
		assert.True(t, ok)
		assert.Equal(t, testNow.Add(500*time.Millisecond), got)
		_, ok = parseTime("")
		assert.False(t, ok)
	})
}

func Test_attemptWindow(t *testing.T) {
	t.Parallel()

	start := attemptStartRecord{Started: "2026-12-15T00:00:00Z", CredentialExpiry: "2026-12-15T01:00:00Z"}
	for name, c := range map[string]struct {
		end    *attemptEndRecord
		to     time.Time
		wantOK bool
	}{
		"終了が無ければ失効まで": {nil, testNow.Add(time.Hour), true},
		"終了が在れば終了まで":  {&attemptEndRecord{Ended: "2026-12-15T00:10:00Z"}, testNow.Add(10 * time.Minute), true},
		"終了が開始の前":     {&attemptEndRecord{Ended: "2026-12-14T00:00:00Z"}, time.Time{}, false},
		"終了が失効の後":     {&attemptEndRecord{Ended: "2026-12-15T02:00:00Z"}, time.Time{}, false},
		"終了の時刻を読めない":  {&attemptEndRecord{Ended: ""}, time.Time{}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, to, ok := attemptWindow(&attemptLog{Start: start, End: c.end})
			assert.Equal(t, c.wantOK, ok)
			assert.Equal(t, c.to, to)
		})
	}

	t.Run("失効が開始の前なら偽", func(t *testing.T) {
		t.Parallel()

		_, _, ok := attemptWindow(&attemptLog{Start: attemptStartRecord{Started: "2026-12-15T01:00:00Z", CredentialExpiry: "2026-12-15T00:00:00Z"}})
		assert.False(t, ok)
	})
}

func Test_keysOf(t *testing.T) {
	t.Parallel()

	t.Run("key の集合", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, map[int]bool{1: true, 3: true}, keysOf(map[int]string{1: "a", 3: "b"}))
		assert.Empty(t, keysOf(map[int]string{}))
	})
}

func Test_resendsToken(t *testing.T) {
	t.Parallel()

	prior := []attemptLog{{Intents: map[int]intentRecord{1: {}}}}
	for name, c := range map[string]struct {
		resume string
		n      int
		want   bool
	}{
		"token の型で前の試行に意図が在る": {resumeToken, 1, true},
		"token の型で前の試行に意図が無い": {resumeToken, 2, false},
		"postcondition の型":    {resumePostcondition, 1, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, c.want, resendsToken(prior, manifestLine{Resume: c.resume}, c.n))
		})
	}
}

// appliedHistory は、plan と apply で2行を送った場の、manifest・digest・版 ID と試行の記録です。
func appliedHistory(t *testing.T) (manifest, string, string, []attemptLog) {
	t.Helper()

	w := newWorld(t)
	digest, version := w.plan(t)
	require.NoError(t, runApply(context.Background(), w.applyFlags(digest, version), w.dir, &bytes.Buffer{}, w.deps()))
	h, err := readHistory(context.Background(), ledger{api: w.ledger, bucket: testBucket}, "stg", "e-1")
	require.NoError(t, err)

	return w.manifest(t), digest, version, h
}

func Test_loadAttempts(t *testing.T) {
	t.Parallel()

	t.Run("key の順に読み、試行の番号ごとにまとめる", func(t *testing.T) {
		t.Parallel()

		l := putRecords(t, map[string]string{"p/attempt-2/start.json": `{"attempt":2}`, "p/attempt-1/start.json": `{"attempt":1}`})
		vs, err := l.versions(context.Background(), "p/attempt-")
		require.NoError(t, err)
		got, err := loadAttempts(context.Background(), l, "p/", vs)
		require.NoError(t, err)
		assert.Equal(t, 1, got[1].Start.Attempt)
		assert.Equal(t, 2, got[2].Start.Attempt)
	})

	t.Run("知らない形の key は errRecord", func(t *testing.T) {
		t.Parallel()

		l := putRecords(t, map[string]string{"p/attempt-1/x.json": `{}`})
		vs, err := l.versions(context.Background(), "p/attempt-")
		require.NoError(t, err)
		_, err = loadAttempts(context.Background(), l, "p/", vs)
		require.ErrorIs(t, err, errRecord)
	})
}

func Test_orderAttempts(t *testing.T) {
	t.Parallel()

	at := func(k int) *attemptLog { a := newAttemptLog(); a.Start.Attempt = k; return a }
	t.Run("番号の順に並べる", func(t *testing.T) {
		t.Parallel()

		got, err := orderAttempts(map[int]*attemptLog{2: at(2), 1: at(1)})
		require.NoError(t, err)
		assert.Equal(t, []int{1, 2}, []int{got[0].Start.Attempt, got[1].Start.Attempt})
	})

	t.Run("飛んだ番号は errRecord", func(t *testing.T) {
		t.Parallel()

		_, err := orderAttempts(map[int]*attemptLog{2: at(2)})
		require.ErrorIs(t, err, errRecord)
	})

	t.Run("意図の無い結果は errRecord", func(t *testing.T) {
		t.Parallel()

		a := at(1)
		a.Results[1] = resultRecord{}
		_, err := orderAttempts(map[int]*attemptLog{1: a})
		require.ErrorIs(t, err, errRecord)
	})
}

func Test_checkResolutionLinks(t *testing.T) {
	t.Parallel()

	pair := func() []attemptLog {
		a1, a2 := newAttemptLog(), newAttemptLog()
		a1.Start.Attempt, a2.Start.Attempt = 1, 2
		a1.Intents[1] = intentRecord{}
		a2.Resolutions[1] = resolutionRecord{IntentAttempt: 1}

		return []attemptLog{*a1, *a2}
	}

	t.Run("前の試行の結果の無い意図を名指す解決は通る", func(t *testing.T) {
		t.Parallel()

		require.NoError(t, checkResolutionLinks(pair()))
	})

	for name, mutate := range map[string]func([]attemptLog){
		"同じ試行を名指す":    func(h []attemptLog) { h[1].Resolutions[1] = resolutionRecord{IntentAttempt: 2} },
		"名指す意図に結果が在る": func(h []attemptLog) { h[0].Results[1] = resultRecord{} },
		"同じ試行に意図も在る":  func(h []attemptLog) { h[1].Intents[1] = intentRecord{} },
	} {
		t.Run(name+"なら errRecord", func(t *testing.T) {
			t.Parallel()

			h := pair()
			mutate(h)
			require.ErrorIs(t, checkResolutionLinks(h), errRecord)
		})
	}
}

func Test_attemptLog_addRead(t *testing.T) {
	t.Parallel()

	t.Run("読み取りと結果の記録を行に足す", func(t *testing.T) {
		t.Parallel()

		a := newAttemptLog()
		require.NoError(t, a.addRead("1", 1, 2, []byte(`{"attempt":1,"line":2,"index":1}`)))
		require.NoError(t, a.addRead("1.result", 1, 2, []byte(`{"attempt":1,"line":2,"index":1,"request_id":"r"}`)))
		assert.Len(t, a.Reads[2], 1)
		assert.Equal(t, "r", a.ReadResults[2].RequestID)
	})

	for name, c := range map[string]struct{ idx, body, msg string }{
		"読み取りの番号が key と違う": {"2", `{"attempt":1,"line":2,"index":1}`, "読み取りの記録の番号が key と合いません"},
		"読み取りの試行が key と違う": {"1", `{"attempt":2,"line":2,"index":1}`, "中身の試行 2・行 2 が key の試行 1・行 2 と合いません"},
		"結果の番号が key と違う":   {"2.result", `{"attempt":1,"line":2,"index":1}`, "読み取りの結果の記録の番号が key と合いません"},
		"結果の試行が key と違う":   {"1.result", `{"attempt":2,"line":2,"index":1}`, "読み取りの結果の記録の試行か行が key と合いません"},
		"読めない":             {"1", `x`, "読めません"},
	} {
		t.Run(name+"なら errRecord で、元の診断の文を持ち、記録を変えない", func(t *testing.T) {
			t.Parallel()

			a := newAttemptLog()
			require.NoError(t, a.addRead("1", 1, 2, []byte(`{"attempt":1,"line":2,"index":1,"written":"t"}`)))
			require.NoError(t, a.addRead("1.result", 1, 2, []byte(`{"attempt":1,"line":2,"index":1,"request_id":"old"}`)))
			before := *a
			beforeReads := slices.Clone(a.Reads[2])
			err := a.addRead(c.idx, 1, 2, []byte(c.body))
			require.ErrorIs(t, err, errRecord)
			assert.Contains(t, err.Error(), c.msg)
			assert.Equal(t, beforeReads, a.Reads[2])
			assert.Equal(t, before.ReadResults[2], a.ReadResults[2])
		})
	}
}

func Test_attemptLog_decode(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		kind          string
		body          string
		attempt, line int
	}{
		"承認は試行の番号を key から取る": {"approval", `{"manifest_digest":"d"}`, 3, 0},
		"開始": {"start", `{"attempt":1}`, 1, 0},
		"終了": {"end", `{"attempt":1}`, 1, 0},
		"意図": {"intent", `{"attempt":1,"line":2}`, 1, 2},
		"結果": {"result", `{"attempt":1,"line":2}`, 1, 2},
		"解決": {"resolution", `{"attempt":1,"line":2}`, 1, 2},
	} {
		t.Run(name+"の中身の試行と行を返す", func(t *testing.T) {
			t.Parallel()

			gotAttempt, gotLine, err := newAttemptLog().decode(c.kind, 3, 2, []byte(c.body))
			require.NoError(t, err)
			assert.Equal(t, [2]int{c.attempt, c.line}, [2]int{gotAttempt, gotLine})
		})
	}

	for _, kind := range []string{"approval", "start", "end", "intent", "result", "resolution"} {
		t.Run("読めない "+kind+" の記録は errRecord で、記録を変えない", func(t *testing.T) {
			t.Parallel()

			a := newAttemptLog()
			a.Start = attemptStartRecord{Attempt: 1, RunID: "1"}
			a.End = &attemptEndRecord{Attempt: 1, Ended: "t"}
			a.Approval, a.ApprovalDigest = &approvalRecord{RunID: "1"}, "d"
			a.Intents[1] = intentRecord{Line: 1, Written: "t"}
			a.Results[1] = resultRecord{Line: 1, Requests: 1}
			a.Resolutions[1] = resolutionRecord{Line: 1, Observed: "absent"}
			before := *a
			beforeEnd, beforeApproval := *a.End, *a.Approval
			intents, results, resolutions := maps.Clone(a.Intents), maps.Clone(a.Results), maps.Clone(a.Resolutions)
			_, _, err := a.decode(kind, 1, 1, []byte(`{"attempt":"x"}`))
			require.ErrorIs(t, err, errRecord)
			assert.Equal(t, before.Start, a.Start)
			assert.Equal(t, beforeEnd, *a.End)
			assert.Equal(t, beforeApproval, *a.Approval)
			assert.Equal(t, "d", a.ApprovalDigest)
			assert.Equal(t, intents, a.Intents)
			assert.Equal(t, results, a.Results)
			assert.Equal(t, resolutions, a.Resolutions)
		})
	}
}

func Test_checkAttemptHead(t *testing.T) {
	t.Parallel()

	_, digest, _, hist := appliedHistory(t)
	t.Run("値の揃った開始の記録は、窓の判定を返す", func(t *testing.T) {
		t.Parallel()

		a := hist[0]
		within, err := checkAttemptHead(&a, digest)
		require.NoError(t, err)
		assert.True(t, within(a.Start.Started))
		assert.False(t, within("2000-01-01T00:00:00Z"))
	})

	t.Run("値の欠けた開始の記録は errRecord、別の manifest は errMismatch", func(t *testing.T) {
		t.Parallel()

		a := hist[0]
		a.Start.AccessKeyID = ""
		_, err := checkAttemptHead(&a, digest)
		require.ErrorIs(t, err, errRecord)
		b := hist[0]
		_, err = checkAttemptHead(&b, strings.Repeat("0", 64))
		require.ErrorIs(t, err, errMismatch)
	})
}

func Test_checkLineRange(t *testing.T) {
	t.Parallel()

	t.Run("manifest の行の範囲の外を名指せば errMismatch", func(t *testing.T) {
		t.Parallel()

		a := newAttemptLog()
		a.Intents[2] = intentRecord{}
		require.NoError(t, checkLineRange(a, 2))
		a.ReadResults[3] = readResultRecord{}
		require.ErrorIs(t, checkLineRange(a, 2), errMismatch)
	})
}

func Test_checkAttemptApproval(t *testing.T) {
	t.Parallel()

	m, digest, version, hist := appliedHistory(t)
	t.Run("開始の記録の名指す承認の記録は通る", func(t *testing.T) {
		t.Parallel()

		a := hist[0]
		require.NoError(t, checkAttemptApproval(&a, m, digest, version, "stg", ""))
	})

	for name, mutate := range map[string]func(*attemptLog){
		"承認の記録が無い":         func(a *attemptLog) { a.Approval = nil },
		"digest が開始の記録と違う": func(a *attemptLog) { a.ApprovalDigest = "x" },
		"run が試行と違う":       func(a *attemptLog) { a.Start.RunID = "303" },
	} {
		t.Run(name+"なら errNotApproved", func(t *testing.T) {
			t.Parallel()

			a := hist[0]
			mutate(&a)
			require.ErrorIs(t, checkAttemptApproval(&a, m, digest, version, "stg", ""), errNotApproved)
		})
	}

	// withApproval は、試行の承認の記録を、字面 body から読んだものに差し替えます（開始の記録の名指す digest も合わせる）。
	withApproval := func(t *testing.T, a attemptLog, body string) attemptLog {
		t.Helper()
		var r approvalRecord
		require.NoError(t, strictJSON([]byte(body), &r))
		a.Approval, a.ApprovalDigest, a.Start.ApprovalDigest = &r, digestOf([]byte(body)), digestOf([]byte(body))

		return a
	}
	ld, err := lineDigest(m.Lines[1])
	require.NoError(t, err)
	legacy := func(env string) string {
		return `{"manifest_digest":"` + digest + `","version_id":"` + version + `","environment":"` + env + `-ops-apply","run_id":"` + applyRun +
			`","approver":"owner","reconfirmations":[{"line":2,"line_digest":"` + ld + `","run_id":"` + approveRun + `","approver":"owner"}]}`
	}
	deploy := func(env string) string {
		return `{"manifest_digest":"` + digest + `","version_id":"` + version + `","environment":"` + env + `-ops-apply","basis":"deploy-branch","run_id":"` + applyRun +
			`","ref":"` + testDeployRef + `","sha":"` + testRunSHA + `","actor":"` + testActor + `"}`
	}
	allowOnly := m
	allowOnly.Lines = m.Lines[:1]

	for _, env := range []string{"dev", "stg"} {
		t.Run(env+"の、根拠の種類の無い旧い形の記録は、承認者と approve の行の再確認があれば通る", func(t *testing.T) {
			t.Parallel()

			a := withApproval(t, hist[0], legacy(env))
			require.NoError(t, checkAttemptApproval(&a, m, digest, version, env, refFor(env)))
		})

		t.Run(env+"の、根拠の種類の無い旧い形の記録で、再確認が欠ければ errNotApproved", func(t *testing.T) {
			t.Parallel()

			head, _, ok := strings.Cut(legacy(env), `"reconfirmations"`)
			require.True(t, ok)
			a := withApproval(t, hist[0], head+`"reconfirmations":[]}`)
			require.ErrorIs(t, checkAttemptApproval(&a, m, digest, version, env, refFor(env)), errNotApproved)
		})

		t.Run(env+"の、根拠の種類の無い旧い形の記録で、承認者が無ければ errNotApproved", func(t *testing.T) {
			t.Parallel()

			a := withApproval(t, hist[0], strings.Replace(legacy(env), `"approver":"owner","reconfirmations"`, `"approver":"","reconfirmations"`, 1))
			require.ErrorIs(t, checkAttemptApproval(&a, m, digest, version, env, refFor(env)), errNotApproved)
		})
	}

	t.Run("dev の、デプロイブランチの形の記録は通る", func(t *testing.T) {
		t.Parallel()

		a := withApproval(t, hist[0], deploy("dev"))
		require.NoError(t, checkAttemptApproval(&a, allowOnly, digest, version, "dev", testDeployRef))
	})

	t.Run("dev の、別のデプロイブランチの ref の記録は errNotApproved", func(t *testing.T) {
		t.Parallel()

		a := withApproval(t, hist[0], strings.Replace(deploy("dev"), testDeployRef, "refs/heads/staging", 1))
		require.ErrorIs(t, checkAttemptApproval(&a, allowOnly, digest, version, "dev", testDeployRef), errNotApproved)
	})

	for _, env := range []string{"stg", "prd"} {
		t.Run(env+"の、デプロイブランチの形の記録は、approve の行が無くても errNotApproved", func(t *testing.T) {
			t.Parallel()

			a := withApproval(t, hist[0], deploy(env))
			require.ErrorIs(t, checkAttemptApproval(&a, allowOnly, digest, version, env, testDeployRef), errNotApproved, "ref を合わせ、根拠の種類だけが違う")
		})
	}

	t.Run("dev の、environment の形の記録は errNotApproved", func(t *testing.T) {
		t.Parallel()

		body := strings.Replace(legacy("dev"), `"run_id"`, `"basis":"environment","run_id"`, 1)
		a := withApproval(t, hist[0], body)
		require.ErrorIs(t, checkAttemptApproval(&a, m, digest, version, "dev", testDeployRef), errNotApproved)
	})
}

func Test_attemptLog_lineRecords(t *testing.T) {
	t.Parallel()

	t.Run("行の記録を集める", func(t *testing.T) {
		t.Parallel()

		a := newAttemptLog()
		a.Intents[1] = intentRecord{Line: 1}
		a.Reads[1] = []readRecord{{Index: 1}}
		r := a.lineRecords(1)
		assert.True(t, r.hasIntent)
		assert.False(t, r.hasRes)
		assert.Len(t, r.reads, 1)
		assert.False(t, a.lineRecords(2).active())
	})
}

func Test_lineRecords_active(t *testing.T) {
	t.Parallel()

	t.Run("記録が1つでも在れば真", func(t *testing.T) {
		t.Parallel()

		assert.False(t, lineRecords{}.active())
		assert.True(t, lineRecords{hasRR: true}.active())
		assert.True(t, lineRecords{reads: []readRecord{{}}}.active())
	})
}

func Test_lineRecords_completed(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		r    lineRecords
		want bool
	}{
		"成功の結果":    {lineRecords{hasRes: true}, true},
		"AWS のエラー": {lineRecords{hasRes: true, res: resultRecord{ErrorCode: "X"}}, false},
		"送らなかった":   {lineRecords{hasRes: true, res: resultRecord{NotSent: "expired"}}, false},
		"解決":       {lineRecords{hasRsl: true}, true},
		"意図だけ":     {lineRecords{hasIntent: true}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, c.want, c.r.completed())
		})
	}
}

func Test_checkLineRecords(t *testing.T) {
	t.Parallel()

	m, _, _, hist := appliedHistory(t)
	a := hist[0]
	within, err := checkAttemptHead(&a, a.Start.ManifestDigest)
	require.NoError(t, err)

	t.Run("apply が置いた行の記録は通る", func(t *testing.T) {
		t.Parallel()

		require.NoError(t, checkLineRecords(nil, m.Lines[0], 1, 1, a.lineRecords(1), within))
	})

	for name, c := range map[string]struct {
		mutate func(*lineRecords)
		msg    string
	}{
		"意図の無い結果":   {func(r *lineRecords) { r.hasIntent = false }, "試行 1 の行 1 は意図の無い結果です"},
		"要求の数の無い結果": {func(r *lineRecords) { r.res.Requests = 0 }, "試行 1 の行 1 の結果の値が欠けるか誤っています"},
		"結果の値と解決の両方が誤っていれば、解決を先に挙げる": {func(r *lineRecords) {
			r.res.Requests = 0
			r.hasRsl = true
		}, "試行 1 の行 1 の解決が、事後の読み取りと達成の条件に合いません"},
		"読み取りの番号が違う":    {func(r *lineRecords) { r.reads = []readRecord{{Index: 2}} }, "試行 1 の行 1 の読み取りの記録が番号・argv・窓と合いません"},
		"読み取りの結果の値が欠ける": {func(r *lineRecords) { r.rr.RequestID = "" }, "試行 1 の行 1 の読み取りの結果の記録が欠けるか誤っています"},
		"エラー応答の読み取りの後の書き込みの意図": {
			func(r *lineRecords) { r.rr.ErrorCode = "AccessDeniedException" },
			"試行 1 の行 1 の書き込みの意図の前に、応答を得た前提の読み取りがありません",
		},
	} {
		t.Run(name+"は errRecord で、元の診断の文を持つ", func(t *testing.T) {
			t.Parallel()

			r := a.lineRecords(1)
			c.mutate(&r)
			err := checkLineRecords(nil, m.Lines[0], 1, 1, r, within)
			require.ErrorIs(t, err, errRecord)
			assert.Contains(t, err.Error(), c.msg)
		})
	}

	anyTime := func(string) bool { return true }
	const t0, t1, t2 = "2026-12-15T00:00:00Z", "2026-12-15T00:00:01Z", "2026-12-15T00:00:02Z"
	for name, c := range map[string]struct {
		read, result, intent string
		ok                   bool
	}{
		"読み取り・結果・意図の順":    {t0, t1, t2, true},
		"同じ時刻":            {t0, t0, t0, true},
		"意図が読み取りの結果より前":   {t0, t2, t1, false},
		"読み取りの結果が読み取りより前": {t1, t0, t2, false},
		"意図が読み取りより前":      {t1, t2, t0, false},
	} {
		t.Run("初回の書き込みの時刻が"+name, func(t *testing.T) {
			t.Parallel()

			r := a.lineRecords(1)
			r.reads = []readRecord{r.reads[0]}
			r.reads[0].Written, r.rr.Written, r.intent.Written, r.res.Written = c.read, c.result, c.intent, t2
			err := checkLineRecords(nil, m.Lines[0], 1, 1, r, anyTime)
			if c.ok {
				require.NoError(t, err)

				return
			}
			require.ErrorIs(t, err, errRecord)
			assert.Contains(t, err.Error(), "試行 1 の行 1 の前提の読み取り・その結果・書き込みの意図の時刻が順に並びません")
		})
	}
}

func Test_validReads(t *testing.T) {
	t.Parallel()

	l := manifestLine{Preconditions: []precondition{{Argv: []string{"a"}}}}
	in := func(string) bool { return true }
	for name, c := range map[string]struct {
		reads []readRecord
		want  bool
	}{
		"無い":       {nil, true},
		"番号 1 の前提": {[]readRecord{{Index: 1, Argv: []string{"a"}}}, true},
		"番号 2":     {[]readRecord{{Index: 2, Argv: []string{"a"}}}, false},
		"argv が違う": {[]readRecord{{Index: 1, Argv: []string{"b"}}}, false},
		"2つ":       {[]readRecord{{Index: 1, Argv: []string{"a"}}, {Index: 1, Argv: []string{"a"}}}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, c.want, validReads(l, c.reads, in))
		})
	}
}

func Test_validReadResult(t *testing.T) {
	t.Parallel()

	in := func(string) bool { return true }
	read := []readRecord{{Index: 1}}
	for name, c := range map[string]struct {
		r    lineRecords
		want bool
	}{
		"要求 ID":              {lineRecords{reads: read, rr: readResultRecord{Index: 1, RequestID: "r"}}, true},
		"要求 ID とエラーの code":   {lineRecords{reads: read, rr: readResultRecord{Index: 1, RequestID: "r", ErrorCode: "AccessDeniedException"}}, true},
		"エラーの code だけ":       {lineRecords{reads: read, rr: readResultRecord{Index: 1, ErrorCode: "AccessDeniedException"}}, false},
		"送らなかった理由とエラーの code": {lineRecords{reads: read, rr: readResultRecord{Index: 1, NotSent: "denied", ErrorCode: "AccessDeniedException"}}, false},
		"送らなかった理由":           {lineRecords{reads: read, rr: readResultRecord{Index: 1, NotSent: "denied"}}, true},
		"両方":                 {lineRecords{reads: read, rr: readResultRecord{Index: 1, RequestID: "r", NotSent: "denied"}}, false},
		"どちらも無い":             {lineRecords{reads: read, rr: readResultRecord{Index: 1}}, false},
		"知らない理由":             {lineRecords{reads: read, rr: readResultRecord{Index: 1, NotSent: "x"}}, false},
		"読み取りの意図が無い":         {lineRecords{rr: readResultRecord{Index: 1, RequestID: "r"}}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, c.want, validReadResult(c.r, in))
		})
	}
}

func Test_validResult(t *testing.T) {
	t.Parallel()

	in := func(string) bool { return true }
	for name, c := range map[string]struct {
		res  resultRecord
		want bool
	}{
		"送った1要求":        {resultRecord{Requests: 1, RequestIDs: []string{"r"}}, true},
		"送らなかった0要求":     {resultRecord{NotSent: "expired"}, true},
		"送った0要求":        {resultRecord{}, false},
		"送らなかったのに要求 ID": {resultRecord{NotSent: "denied", RequestIDs: []string{"r"}}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, c.want, validResult(c.res, in))
		})
	}

	t.Run("窓の外の結果は偽", func(t *testing.T) {
		t.Parallel()

		assert.False(t, validResult(resultRecord{Requests: 1}, func(string) bool { return false }))
	})
}

func Test_attemptLog_decodeLine(t *testing.T) {
	t.Parallel()

	t.Run("行の記録を足し、中身の試行と行を返す", func(t *testing.T) {
		t.Parallel()

		a := newAttemptLog()
		gotAttempt, gotLine, err := a.decodeLine("result", 2, []byte(`{"attempt":1,"line":2,"requests":1}`))
		require.NoError(t, err)
		assert.Equal(t, [2]int{1, 2}, [2]int{gotAttempt, gotLine})
		assert.Equal(t, 1, a.Results[2].Requests)
	})

	t.Run("読めない記録は足さずに errRecord", func(t *testing.T) {
		t.Parallel()

		a := newAttemptLog()
		_, _, err := a.decodeLine("resolution", 2, []byte(`x`))
		require.ErrorIs(t, err, errRecord)
		assert.Empty(t, a.Resolutions)
	})
}

func Test_lineRecords_answeredRead(t *testing.T) {
	t.Parallel()

	read := []readRecord{{Index: 1}}
	for name, c := range map[string]struct {
		r    lineRecords
		want bool
	}{
		"成功の応答の要求 ID":          {lineRecords{reads: read, hasRR: true, rr: readResultRecord{RequestID: "r"}}, true},
		"エラー応答の要求 ID":          {lineRecords{reads: read, hasRR: true, rr: readResultRecord{RequestID: "r", ErrorCode: "AccessDeniedException"}}, false},
		"対象の無いことを正常に観測した要求 ID": {lineRecords{reads: read, hasRR: true, rr: readResultRecord{RequestID: "rN"}}, true},
		"送らなかった":               {lineRecords{reads: read, hasRR: true, rr: readResultRecord{NotSent: "denied"}}, false},
		"結果の記録が無い":             {lineRecords{reads: read}, false},
		"読み取りの意図が無い":           {lineRecords{hasRR: true, rr: readResultRecord{RequestID: "r"}}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, c.want, c.r.answeredRead())
		})
	}
}

func Test_lineRecords_readsBeforeIntent(t *testing.T) {
	t.Parallel()

	const t0, t1, t2 = "2026-12-15T00:00:00Z", "2026-12-15T00:00:01Z", "2026-12-15T00:00:02Z"
	of := func(read, result, intent string) lineRecords {
		return lineRecords{reads: []readRecord{{Written: read}}, rr: readResultRecord{Written: result}, intent: intentRecord{Written: intent}}
	}
	for name, c := range map[string]struct {
		r    lineRecords
		want bool
	}{
		"順に並ぶ":       {of(t0, t1, t2), true},
		"同じ時刻":       {of(t1, t1, t1), true},
		"結果が読み取りより前": {of(t1, t0, t2), false},
		"意図が結果より前":   {of(t0, t2, t1), false},
		"読めない時刻":     {of(t0, "x", t2), false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, c.want, c.r.readsBeforeIntent())
		})
	}
}
