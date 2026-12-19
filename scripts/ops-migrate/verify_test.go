package main

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var (
	delArgv   = []string{"sns", "delete-topic", "--topic-arn", "t"}
	delOther  = []string{"sns", "delete-topic", "--topic-arn", "u"}
	readArgv  = []string{"sns", "get-topic-attributes", "--topic-arn", "t"}
	aliasA    = []string{"kms", "delete-alias", "--alias-name", "alias/a"}
	aliasB    = []string{"kms", "delete-alias", "--alias-name", "alias/b"}
	verifyLag = 15 * time.Minute

	planSession = trailSession{Phase: phasePlan, AccessKeyID: "AKPLAN", Start: testNow, End: testNow.Add(10 * time.Minute)}
	attempt1    = trailSession{Phase: phaseApply, Attempt: 1, AccessKeyID: "AK1", Start: testNow.Add(time.Hour), CredentialExpiry: testNow.Add(2 * time.Hour)}
	attempt2    = trailSession{Phase: phaseApply, Attempt: 2, AccessKeyID: "AK2", Start: testNow.Add(3 * time.Hour), End: testNow.Add(4 * time.Hour)}
)

// 既定の照合時刻は、CloudTrail の配信猶予が過ぎた時刻に置く。
func verifyIn(t *testing.T, lines []sentLine, events ...trailEvent) verifyInput {
	t.Helper()

	return verifyInput{
		Sessions:  []trailSession{planSession, attempt1, attempt2},
		Lines:     lines,
		Events:    events,
		PlanRules: compiled(t, okRule("read", "sns", "get-topic-attributes", "--topic-arn", "*")),
		Env:       "stg",
		Now:       testNow.Add(24 * time.Hour),
		Lag:       verifyLag,
	}
}

func ev(id, key string, at time.Time, requestID string, argv []string) trailEvent {
	return trailEvent{EventID: id, AccessKeyID: key, Time: at, RequestID: requestID, Argv: argv}
}

func sent(attempt, line int, argv []string, ids ...string) sentLine {
	return sentLine{Attempt: attempt, Line: line, Argv: argv, RequestIDs: ids, Requests: len(ids)}
}

func Test_verify(t *testing.T) {
	t.Parallel()

	in1 := attempt1.Start.Add(time.Minute)
	in2 := attempt2.Start.Add(time.Minute)

	for name, c := range map[string]struct {
		line   sentLine
		events []trailEvent
		now    time.Time
		want   lineVerdict
		unapp  []string
	}{
		"要求 ID の event がちょうど1つなら一致": {
			sent(1, 1, delArgv, "r1"), []trailEvent{ev("e1", "AK1", in1, "r1", delArgv)},
			time.Time{}, lineVerdict{1, 1, stateMatched, []string{"e1"}}, nil,
		},
		"再開の試行の session の event とも一致する": {
			sent(2, 1, delArgv, "r1"), []trailEvent{ev("e1", "AK2", in2, "r1", delArgv)},
			time.Time{}, lineVerdict{2, 1, stateMatched, []string{"e1"}}, nil,
		},
		"同じ要求 ID の event が2つなら候補が複数": {
			sent(1, 1, delArgv, "r1"), []trailEvent{ev("e1", "AK1", in1, "r1", delArgv), ev("e2", "AK1", in1, "r1", delArgv)},
			time.Time{}, lineVerdict{1, 1, stateMultiple, []string{"e1", "e2"}}, []string{"e1", "e2"},
		},
		"要求 ID の event が無く、配信を待つ間は照合待ち": {
			sent(1, 1, delArgv, "r1"), nil,
			attempt1.CredentialExpiry.Add(verifyLag - time.Nanosecond), lineVerdict{1, 1, statePending, nil}, nil,
		},
		"要求 ID の event が無く、配信を待ち終えたら要求IDの欠け": {
			sent(1, 1, delArgv, "r1"), nil,
			attempt1.CredentialExpiry.Add(verifyLag), lineVerdict{1, 1, stateMissingID, nil}, nil,
		},
		"要求 ID の一部だけが見つかり、配信を待ち終えたら要求IDの欠け": {
			sent(1, 1, delArgv, "r1", "r2"), []trailEvent{ev("e1", "AK1", in1, "r1", delArgv)},
			time.Time{}, lineVerdict{1, 1, stateMissingID, []string{"e1"}}, nil,
		},
		"重複した要求 ID の行は、1つの event で2要求分の一致にしない": {
			sentLine{Attempt: 1, Line: 1, Argv: delArgv, RequestIDs: []string{"r1", "r1"}, Requests: 2}, []trailEvent{ev("e1", "AK1", in1, "r1", delArgv)},
			time.Time{}, lineVerdict{1, 1, stateMissingID, []string{"e1"}}, nil,
		},
		"要求 ID の一部だけが見つかり、配信を待つ間は照合待ち": {
			sent(1, 1, delArgv, "r1", "r2"), []trailEvent{ev("e1", "AK1", in1, "r1", delArgv)},
			attempt1.CredentialExpiry, lineVerdict{1, 1, statePending, []string{"e1"}}, nil,
		},
		"要求 ID がすべて見つかっても、要求の数に届かなければ要求IDの欠け": {
			sentLine{Attempt: 1, Line: 1, Argv: delArgv, RequestIDs: []string{"r1"}, Requests: 2}, []trailEvent{ev("e1", "AK1", in1, "r1", delArgv)},
			attempt1.CredentialExpiry, lineVerdict{1, 1, stateMissingID, []string{"e1"}}, nil,
		},
		"要求の数が要求 ID の数に届けば一致": {
			sentLine{Attempt: 1, Line: 1, Argv: delArgv, RequestIDs: []string{"r1", "r2"}, Requests: 2},
			[]trailEvent{ev("e1", "AK1", in1, "r1", delArgv), ev("e2", "AK1", in1, "r2", delArgv)},
			time.Time{}, lineVerdict{1, 1, stateMatched, []string{"e1", "e2"}}, nil,
		},
		"同じ要求 ID でも操作が違う event は結び付けない": {
			sent(1, 1, delArgv, "r1"), []trailEvent{ev("e1", "AK1", in1, "r1", readArgv)},
			time.Time{}, lineVerdict{1, 1, stateMissingID, nil}, []string{"e1"},
		},
		"同じ要求 ID・同じ操作でも対象が違う event は結び付けない": {
			sent(1, 1, delArgv, "r1"), []trailEvent{ev("e1", "AK1", in1, "r1", delOther)},
			time.Time{}, lineVerdict{1, 1, stateMissingID, nil}, []string{"e1"},
		},
		"同じ要求 ID でも別の試行の event は結び付けない": {
			sent(2, 1, delArgv, "r1"), []trailEvent{ev("e1", "AK1", in1, "r1", delArgv)},
			time.Time{}, lineVerdict{2, 1, stateMissingID, nil}, []string{"e1"},
		},
		"要求 ID の無い行は、同じ対象の event が1つでも一致にしない": {
			sent(1, 1, delArgv), []trailEvent{ev("e1", "AK1", in1, "r1", delArgv)},
			time.Time{}, lineVerdict{1, 1, stateMissingID, []string{"e1"}}, nil,
		},
		"要求 ID の無い1要求の行に同じ対象の event が2つなら候補が複数で、どちらも承認行の無い要求": {
			sentLine{Attempt: 1, Line: 1, Argv: delArgv, Requests: 1}, []trailEvent{ev("e1", "AK1", in1, "r1", delArgv), ev("e2", "AK1", in1, "r2", delArgv)},
			time.Time{}, lineVerdict{1, 1, stateMultiple, []string{"e1", "e2"}}, []string{"e1", "e2"},
		},
		"要求 ID の無い行は、同じ操作でも対象の違う event を候補にせず、承認行の無い要求とする": {
			sent(1, 1, aliasA), []trailEvent{ev("e1", "AK1", in1, "r1", aliasB)},
			time.Time{}, lineVerdict{1, 1, stateMissingID, nil}, []string{"e1"},
		},
		"要求 ID の無い行は、event が無く配信を待つ間は照合待ち": {
			sent(1, 1, delArgv), nil,
			attempt1.CredentialExpiry, lineVerdict{1, 1, statePending, nil}, nil,
		},
		"要求 ID の無い行は、event が無く配信を待ち終えたら要求IDの欠け": {
			sent(1, 1, delArgv), nil,
			time.Time{}, lineVerdict{1, 1, stateMissingID, nil}, nil,
		},
		"session の記録の無い試行の行は要求IDの欠け": {
			sent(3, 1, delArgv, "r1"), nil,
			testNow, lineVerdict{3, 1, stateMissingID, nil}, nil,
		},
		"apply の session の、行の候補にならない event は承認行の無い要求": {
			sent(1, 1, delArgv, "r1"),
			[]trailEvent{ev("e1", "AK1", in1, "r1", delArgv), ev("x", "AK1", in1, "r9", []string{"kms", "schedule-key-deletion", "--key-id", "k"})},
			time.Time{}, lineVerdict{1, 1, stateMatched, []string{"e1"}}, []string{"x"},
		},
		"組めない argv の event は承認行の無い要求": {
			sent(1, 1, delArgv, "r1"), []trailEvent{ev("e1", "AK1", in1, "r1", delArgv), ev("x", "AK1", in1, "r9", nil)},
			time.Time{}, lineVerdict{1, 1, stateMatched, []string{"e1"}}, []string{"x"},
		},
		"記録の無い session の event は除く": {
			sent(1, 1, delArgv, "r1"), []trailEvent{ev("e1", "AK1", in1, "r1", delArgv), ev("x", "AKOTHER", in1, "r9", delArgv)},
			time.Time{}, lineVerdict{1, 1, stateMatched, []string{"e1"}}, nil,
		},
		"窓の外の event は除く": {
			sent(2, 1, delArgv, "r1"), []trailEvent{ev("e1", "AK2", in2, "r1", delArgv), ev("x", "AK2", attempt2.End.Add(time.Nanosecond), "r9", delArgv)},
			time.Time{}, lineVerdict{2, 1, stateMatched, []string{"e1"}}, nil,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			in := verifyIn(t, []sentLine{c.line}, c.events...)
			if !c.now.IsZero() {
				in.Now = c.now
			}
			got := verify(in)
			require.Len(t, got.Lines, 1)
			assert.Equal(t, c.want, got.Lines[0])
			assert.Equal(t, c.unapp, got.Unapproved)
			assert.Equal(t, 1, got.Counts[c.want.State])
			assert.Equal(t, len(c.unapp), got.Counts[stateUnapproved])
		})
	}

	t.Run("plan の session の event は、phase: plan のルールが許す読み取りだけを除き、承認行の無い要求とする", func(t *testing.T) {
		t.Parallel()

		at := planSession.Start.Add(time.Minute)
		got := verify(verifyIn(t, nil,
			ev("read", "AKPLAN", at, "r1", readArgv),
			ev("write", "AKPLAN", at, "r2", delArgv),
			ev("other", "AKPLAN", at, "r3", []string{"kms", "describe-key", "--key-id", "k"}),
			ev("unparsed", "AKPLAN", at, "r4", nil),
		))
		assert.Empty(t, got.Lines)
		assert.Equal(t, []string{"write", "other", "unparsed"}, got.Unapproved)
		assert.Equal(t, 3, got.Counts[stateUnapproved])
	})

	t.Run("plan の段のルールの expires は event の時刻で照らす（1ナノ秒前は許し、その瞬間は許さない）", func(t *testing.T) {
		t.Parallel()

		in := verifyIn(t, nil,
			ev("before", "AKPLAN", testNow.Add(5*time.Minute-time.Nanosecond), "r1", readArgv),
			ev("at", "AKPLAN", testNow.Add(5*time.Minute), "r2", readArgv),
		)
		r := okRule("read", "sns", "get-topic-attributes", "--topic-arn", "*")
		r.Expires = "2026-12-15T00:05:00Z"
		in.PlanRules = compiled(t, r)
		assert.Equal(t, []string{"at"}, verify(in).Unapproved)
	})

	t.Run("plan の session の event は、承認行の候補にしない", func(t *testing.T) {
		t.Parallel()

		got := verify(verifyIn(t, []sentLine{sent(1, 1, delArgv, "r1")}, ev("plan", "AKPLAN", planSession.Start, "r1", delArgv)))
		assert.Equal(t, stateMissingID, got.Lines[0].State)
		assert.Equal(t, []string{"plan"}, got.Unapproved)
	})

	t.Run("ほかの行の要求 ID の event は、要求 ID の無い行の候補にしない", func(t *testing.T) {
		t.Parallel()

		got := verify(verifyIn(t,
			[]sentLine{sent(1, 1, delArgv), sent(1, 2, delArgv, "r2")},
			ev("e1", "AK1", in1, "r1", delArgv), ev("e2", "AK1", in1, "r2", delArgv),
		))
		assert.Equal(t, []lineVerdict{
			{1, 1, stateMissingID, []string{"e1"}},
			{1, 2, stateMatched, []string{"e2"}},
		}, got.Lines)
		assert.Empty(t, got.Unapproved)
	})

	t.Run("要求 ID が行と合い対象が違う event は、要求 ID の無い別の行の候補にせず、承認行の無い要求とする", func(t *testing.T) {
		t.Parallel()

		topicA := []string{"sns", "delete-topic", "--topic-arn", "a"}
		topicB := []string{"sns", "delete-topic", "--topic-arn", "b"}
		got := verify(verifyIn(t,
			[]sentLine{sent(1, 1, topicA, "r1"), sent(1, 2, topicB)},
			ev("e1", "AK1", in1, "r1", topicB),
		))
		assert.Equal(t, []lineVerdict{
			{1, 1, stateMissingID, nil},
			{1, 2, stateMissingID, nil},
		}, got.Lines)
		assert.Equal(t, []string{"e1"}, got.Unapproved)
	})

	t.Run("同じ event を候補にする2つの行は、どちらも候補が複数（先の行が独占しない）", func(t *testing.T) {
		t.Parallel()

		got := verify(verifyIn(t,
			[]sentLine{sent(1, 1, delArgv), sent(1, 2, delArgv)},
			ev("e1", "AK1", in1, "r1", delArgv),
		))
		assert.Equal(t, []lineVerdict{
			{1, 1, stateMultiple, []string{"e1"}},
			{1, 2, stateMultiple, []string{"e1"}},
		}, got.Lines)
		assert.Equal(t, 2, got.Counts[stateMultiple])
		assert.Equal(t, []string{"e1"}, got.Unapproved, "どちらに対応するか決められない event は対応付けない")
	})

	t.Run("要求 ID の無い行は、明示の引数が行の argv と違う同じ対象の event を候補にせず、承認行の無い要求とする", func(t *testing.T) {
		t.Parallel()

		week := []string{"kms", "schedule-key-deletion", "--key-id", "k", "--pending-window-in-days", "7"}
		month := []string{"kms", "schedule-key-deletion", "--key-id", "k", "--pending-window-in-days", "30"}
		got := verify(verifyIn(t,
			[]sentLine{{Attempt: 1, Line: 1, Argv: week, Requests: 2}},
			ev("e1", "AK1", in1, "r1", week), ev("e2", "AK1", in1, "r2", month),
		))
		assert.Equal(t, []lineVerdict{{1, 1, stateMissingID, []string{"e1"}}}, got.Lines)
		assert.Equal(t, []string{"e2"}, got.Unapproved)
	})

	t.Run("一部の候補だけを分け合う行は候補が複数とし、その行だけの候補は対応付ける", func(t *testing.T) {
		t.Parallel()

		lines := []sentLine{{Attempt: 1, Line: 1, Argv: delArgv, RequestIDs: []string{"r1", "r2"}, Requests: 2}, {Attempt: 1, Line: 2, Argv: delArgv, RequestIDs: []string{"r2"}, Requests: 1}}
		got := verify(verifyIn(t, lines, ev("unique", "AK1", in1, "r1", delArgv), ev("both", "AK1", in1, "r2", delArgv)))
		assert.Equal(t, stateMultiple, got.Lines[0].State)
		assert.Equal(t, stateMultiple, got.Lines[1].State)
		assert.Equal(t, []string{"both"}, got.Unapproved, "その行だけの候補 unique は対応付け、承認行の無い要求にしない")
	})

	t.Run("同じ EventID の event は1つに数える", func(t *testing.T) {
		t.Parallel()

		got := verify(verifyIn(t, []sentLine{sent(1, 1, delArgv, "r1")},
			ev("e1", "AK1", in1, "r1", delArgv), ev("e1", "AK1", in1, "r1", delArgv),
		))
		assert.Equal(t, []lineVerdict{{1, 1, stateMatched, []string{"e1"}}}, got.Lines)
		assert.Empty(t, got.Unapproved)
	})

	t.Run("apply の session の manifest の読み取りは、その試行に許した回数までだけ承認行の無い要求にしない", func(t *testing.T) {
		t.Parallel()

		in := verifyIn(t, []sentLine{sent(1, 1, delArgv, "r1")},
			ev("e1", "AK1", in1, "r1", delArgv), ev("read", "AK1", in1, "r2", readArgv), ev("again", "AK1", in1, "r4", readArgv),
			ev("other", "AK1", in1, "r3", []string{"kms", "describe-key", "--key-id", "k"}), ev("later", "AK2", in2, "r5", readArgv),
		)
		in.Reads = []allowedRead{{Attempt: 1, Argv: readArgv, RequestID: "r2"}}
		got := verify(in)
		assert.Equal(t, []string{"again", "other", "later"}, got.Unapproved)
	})

	t.Run("応答を得た読み取りは、その要求 ID の event だけに当てる", func(t *testing.T) {
		t.Parallel()

		in := verifyIn(t, nil, ev("wrong", "AK1", in1, "rX", readArgv), ev("right", "AK1", in1, "rR", readArgv))
		in.Reads = []allowedRead{{Attempt: 1, Argv: readArgv, RequestID: "rR"}}
		got := verify(in)
		assert.Equal(t, []string{"wrong"}, got.Unapproved)
		assert.Zero(t, got.Counts[stateMissingID])
	})

	t.Run("意図だけの読み取りは、同じ試行・argv の event にも当てない", func(t *testing.T) {
		t.Parallel()

		in := verifyIn(t, nil, ev("same", "AK1", in1, "r2", readArgv))
		in.Reads = []allowedRead{{Attempt: 1, Argv: readArgv}}
		got := verify(in)
		assert.Equal(t, []string{"same"}, got.Unapproved)
		assert.Equal(t, 1, got.Counts[stateMissingID])
	})

	t.Run("当たらない応答を得た読み取りは、配信を待つ間は照合待ち、待ち終えたら要求IDの欠け", func(t *testing.T) {
		t.Parallel()

		in := verifyIn(t, nil)
		in.Reads = []allowedRead{{Attempt: 1, Argv: readArgv, RequestID: "rR"}}
		assert.Equal(t, 1, verify(in).Counts[stateMissingID])
		in.Now = attempt1.CredentialExpiry
		assert.Equal(t, 1, verify(in).Counts[statePending])
	})

	t.Run("意図だけの読み取りは、配信を待つ間は照合待ち、待ち終えたら要求IDの欠け", func(t *testing.T) {
		t.Parallel()

		in := verifyIn(t, nil)
		in.Reads = []allowedRead{{Attempt: 1, Argv: readArgv}}
		assert.Equal(t, 1, verify(in).Counts[stateMissingID])
		in.Now = attempt1.CredentialExpiry
		assert.Equal(t, 1, verify(in).Counts[statePending])
	})

	t.Run("manifest のリージョンの外の event は、行にも読み取りにも plan の許しにも当てない", func(t *testing.T) {
		t.Parallel()

		far := func(e trailEvent) trailEvent { e.Region = "us-east-1"; return e }
		in := verifyIn(t, []sentLine{sent(1, 1, delArgv, "r1")},
			far(ev("e1", "AK1", in1, "r1", delArgv)), far(ev("read", "AK1", in1, "r2", readArgv)), far(ev("p", "AKPLAN", planSession.Start, "r3", readArgv)))
		in.Reads = []allowedRead{{Attempt: 1, Argv: readArgv, RequestID: "r2"}}
		got := verify(in)
		assert.Equal(t, []string{"e1", "read", "p"}, got.Unapproved)
		assert.Equal(t, stateMissingID, got.Lines[0].State)
	})

	t.Run("同じ EventID は窓で選んだ後に1つに数え、窓の外の先の event が窓の中の event を消さない", func(t *testing.T) {
		t.Parallel()

		got := verify(verifyIn(t, []sentLine{sent(1, 1, delArgv, "r1")},
			ev("e1", "AK1", attempt1.Start.Add(-time.Hour), "r1", delArgv), ev("e1", "AK1", in1, "r1", delArgv),
		))
		assert.Equal(t, []lineVerdict{{1, 1, stateMatched, []string{"e1"}}}, got.Lines)
	})

	t.Run("plan の session の event は、manifest の読み取りでも plan の段のルールで照らす", func(t *testing.T) {
		t.Parallel()

		other := []string{"kms", "describe-key", "--key-id", "k"}
		in := verifyIn(t, nil, ev("p", "AKPLAN", planSession.Start, "r1", other))
		in.Reads = []allowedRead{{Attempt: 0, Argv: other}}
		assert.Equal(t, []string{"p"}, verify(in).Unapproved)
	})

	t.Run("行を試行と行の番号の順に返す", func(t *testing.T) {
		t.Parallel()

		got := verify(verifyIn(t, []sentLine{sent(2, 1, delArgv), sent(1, 2, aliasA), sent(1, 1, aliasB)}))
		require.Len(t, got.Lines, 3)
		assert.Equal(t, [][2]int{{1, 1}, {1, 2}, {2, 1}}, [][2]int{
			{got.Lines[0].Attempt, got.Lines[0].Line}, {got.Lines[1].Attempt, got.Lines[1].Line}, {got.Lines[2].Attempt, got.Lines[2].Line},
		})
		assert.Equal(t, 3, got.Counts[stateMissingID])
	})
}

func Test_lineState(t *testing.T) {
	t.Parallel()

	c := func(ids ...string) []*placedEvent {
		out := make([]*placedEvent, 0, len(ids))
		for _, id := range ids {
			out = append(out, &placedEvent{ev: trailEvent{EventID: "e-" + id, RequestID: id}, owners: 1})
		}

		return out
	}
	shared := c("r1")
	shared[0].owners = 2
	for name, tc := range map[string]struct {
		l        sentLine
		cands    []*placedEvent
		pending  bool
		want     verifyState
		assigned int
	}{
		"ほかの行と分け合う候補は候補が複数で、対応付けない":          {sent(1, 1, delArgv, "r1"), shared, false, stateMultiple, 0},
		"分け合う候補とこの行だけの候補を持てば、この行だけの候補を対応付ける": {sentLine{Requests: 2}, append(c("r9"), shared...), false, stateMultiple, 1},
		"要求 ID が揃えば一致":                              {sent(1, 1, delArgv, "r1", "r2"), c("r1", "r2"), false, stateMatched, 2},
		"重複した要求 ID を1つの event で2要求分に数えない":           {sentLine{RequestIDs: []string{"r1", "r1"}, Requests: 2}, c("r1"), false, stateMissingID, 1},
		"要求 ID の無い要求が在れば、配信を待つ間でも要求IDの欠け":           {sentLine{RequestIDs: []string{"r1"}, Requests: 3}, c("r1"), true, stateMissingID, 1},
		"要求の数が要求 ID の数より小さければ要求 ID の数で見る（待つ間は照合待ち）": {sentLine{RequestIDs: []string{"r1", "r2"}, Requests: 1}, c("r1"), true, statePending, 1},
		"要求 ID の一部が見つからず、待ち終えたら要求IDの欠け":             {sent(1, 1, delArgv, "r1", "r2"), c("r1"), false, stateMissingID, 1},
		"同じ要求 ID の候補が2つなら候補が複数で、対応付けない":             {sent(1, 1, delArgv, "r1"), c("r1", "r1"), false, stateMultiple, 0},
		"要求 ID の候補が無く、待つ間は照合待ち":                     {sent(1, 1, delArgv, "r1"), nil, true, statePending, 0},
		"要求 ID の候補が無く、待ち終えたら要求IDの欠け":                {sent(1, 1, delArgv, "r1"), nil, false, stateMissingID, 0},
		"要求 ID の無い行の候補が要求の数以内なら対応付けて要求IDの欠け":        {sentLine{Requests: 2}, c("r1", "r2"), false, stateMissingID, 2},
		"記録の無い要求 ID の無い行は1要求として、候補が2つなら候補が複数":       {sent(1, 1, delArgv), c("r1", "r2"), false, stateMultiple, 0},
		"要求 ID の無い行の候補が無く、待つ間は照合待ち":                 {sent(1, 1, delArgv), nil, true, statePending, 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			state, assigned := lineState(tc.l, tc.cands, tc.pending)
			assert.Equal(t, tc.want, state)
			assert.Len(t, assigned, tc.assigned)
		})
	}
}

func Test_targetOf(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		argv []string
		want string
	}{
		"対象の引数だけを取り、ほかの引数を見ない": {[]string{"kms", "schedule-key-deletion", "--key-id", "k", "--pending-window-in-days", "7"}, `["kms","schedule-key-deletion","--key-id","k"]`},
		"対象の引数が複数の操作":          {[]string{"s3api", "list-object-versions", "--bucket", "b", "--prefix", "p/"}, `["s3api","list-object-versions","--bucket","b","--prefix","p/"]`},
		"省いた対象の引数は入れない":        {[]string{"kms", "list-aliases"}, `["kms","list-aliases"]`},
		"値の無い対象の option は入れない": {[]string{"kms", "delete-alias", "--alias-name"}, `["kms","delete-alias"]`},
		"一覧に無い操作は argv の全体":    {[]string{"ssm", "get-parameter", "--name", "n"}, `["ssm","get-parameter","--name","n"]`},
		"2要素に満たなければ空":          {[]string{"kms"}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, tc.want, targetOf(tc.argv))
		})
	}

	t.Run("対象の値が違えば別の字面", func(t *testing.T) {
		t.Parallel()

		assert.NotEqual(t, targetOf(aliasA), targetOf(aliasB))
	})
}

func Test_sessionOf(t *testing.T) {
	t.Parallel()

	fractional := trailSession{Phase: phaseApply, Attempt: 3, AccessKeyID: "AKF", Start: testNow.Add(5*time.Hour + 300*time.Millisecond), End: testNow.Add(6*time.Hour + 300*time.Millisecond)}
	sessions := []trailSession{planSession, attempt1, attempt2, fractional}
	for name, c := range map[string]struct {
		key     string
		at      time.Time
		want    trailSession
		matched bool
	}{
		"開始の瞬間は窓の中":                         {"AK2", attempt2.Start, attempt2, true},
		"開始の1ナノ秒前は窓の外":                      {"AK2", attempt2.Start.Add(-time.Nanosecond), trailSession{}, false},
		"終了の瞬間は窓の中":                         {"AK2", attempt2.End, attempt2, true},
		"終了の1ナノ秒後は窓の外":                      {"AK2", attempt2.End.Add(time.Nanosecond), trailSession{}, false},
		"終了の無い試行は失効の瞬間まで窓の中":                {"AK1", attempt1.CredentialExpiry, attempt1, true},
		"終了の無い試行の失効の1ナノ秒後は窓の外":              {"AK1", attempt1.CredentialExpiry.Add(time.Nanosecond), trailSession{}, false},
		"記録の無い access key":                  {"AKX", attempt2.Start, trailSession{}, false},
		"端数の在る開始と同じ秒の event は窓の中":           {"AKF", testNow.Add(5 * time.Hour), fractional, true},
		"端数の在る開始の前の秒の event は窓の外":           {"AKF", testNow.Add(5*time.Hour - time.Second), trailSession{}, false},
		"端数の在る終わりと同じ秒（切り下げた時刻）の event は窓の中": {"AKF", testNow.Add(6 * time.Hour), fractional, true},
		"端数の在る終わりの次の秒の event は窓の外":          {"AKF", testNow.Add(6*time.Hour + time.Second), trailSession{}, false},
		"窓の中でも別の session の key":             {"AK1", attempt2.Start, trailSession{}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got, ok := sessionOf(sessions, trailEvent{AccessKeyID: c.key, Time: c.at})
			assert.Equal(t, c.matched, ok)
			assert.Equal(t, c.want, got)
		})
	}
}

func Test_windowEnd(t *testing.T) {
	t.Parallel()

	t.Run("終了の記録が在ればその時刻、無ければ資格情報の失効の時刻", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, attempt2.End, windowEnd(attempt2))
		assert.Equal(t, attempt1.CredentialExpiry, windowEnd(attempt1))
	})
}

func Test_matchReads(t *testing.T) {
	t.Parallel()

	place := func(e trailEvent, s trailSession) *placedEvent { return &placedEvent{ev: e, session: s} }
	in1, in2 := attempt1.Start.Add(time.Minute), attempt2.Start.Add(time.Minute)

	t.Run("要求 ID の許しをその要求 ID の event に当て、意図だけの許しは event に当てずに要求IDの欠けにする", func(t *testing.T) {
		t.Parallel()

		in := verifyIn(t, nil)
		in.Reads = []allowedRead{{Attempt: 1, Argv: readArgv}, {Attempt: 1, Argv: readArgv, RequestID: "rR"}}
		events := []*placedEvent{place(ev("x", "AK1", in1, "rR", readArgv), attempt1), place(ev("y", "AK1", in1, "rY", readArgv), attempt1)}
		assert.Equal(t, []verifyState{stateMissingID}, matchReads(in, events))
		assert.True(t, events[0].assigned)
		assert.False(t, events[1].assigned)
	})

	t.Run("当たらない要求 ID の許しは、窓の終わりと猶予の境で照合待ちと要求IDの欠けに分ける", func(t *testing.T) {
		t.Parallel()

		in := verifyIn(t, nil)
		in.Reads = []allowedRead{{Attempt: 1, Argv: readArgv, RequestID: "rR"}}
		in.Now = attempt1.CredentialExpiry.Add(verifyLag - time.Nanosecond)
		assert.Equal(t, []verifyState{statePending}, matchReads(in, nil))
		in.Now = attempt1.CredentialExpiry.Add(verifyLag)
		assert.Equal(t, []verifyState{stateMissingID}, matchReads(in, nil))
	})

	t.Run("plan の session の event と、別の試行の event には当てない", func(t *testing.T) {
		t.Parallel()

		in := verifyIn(t, nil)
		in.Reads = []allowedRead{{Attempt: 1, Argv: readArgv, RequestID: "r"}}
		events := []*placedEvent{place(ev("p", "AKPLAN", in1, "r", readArgv), planSession), place(ev("a2", "AK2", in2, "r", readArgv), attempt2)}
		assert.Equal(t, []verifyState{stateMissingID}, matchReads(in, events))
		assert.False(t, events[0].assigned)
		assert.False(t, events[1].assigned)
	})
}

func Test_placeEvents(t *testing.T) {
	t.Parallel()

	t.Run("記録した session の窓の中の event だけを、session と対象と共に置く", func(t *testing.T) {
		t.Parallel()

		got := placeEvents([]trailSession{attempt1}, []trailEvent{
			ev("in", "AK1", attempt1.Start, "r1", delArgv),
			ev("out", "AK1", attempt1.Start.Add(-time.Nanosecond), "r2", delArgv),
			ev("other", "AKX", attempt1.Start, "r3", delArgv),
		})
		require.Len(t, got, 1)
		assert.Equal(t, "in", got[0].ev.EventID)
		assert.Equal(t, attempt1, got[0].session)
		assert.Equal(t, targetOf(delArgv), got[0].target)
	})
}

func Test_lineCandidates(t *testing.T) {
	t.Parallel()

	place := func(evs ...trailEvent) []*placedEvent { return placeEvents([]trailSession{attempt1}, evs) }
	in1 := attempt1.Start.Add(time.Minute)

	t.Run("要求 ID の行は自分の要求 ID の event を、要求 ID の無い行はどの行の要求 ID でもない event を候補にする", func(t *testing.T) {
		t.Parallel()

		events := place(ev("e1", "AK1", in1, "r1", delArgv), ev("e2", "AK1", in1, "r2", delArgv))
		got := lineCandidates([]sentLine{sent(1, 1, delArgv, "r1"), sent(1, 2, delArgv)}, events, "")
		assert.Equal(t, []*placedEvent{events[0]}, got[0])
		assert.Equal(t, []*placedEvent{events[1]}, got[1])
		assert.Equal(t, []int{1, 1}, []int{events[0].owners, events[1].owners})
	})

	t.Run("2つの行の候補になった event は owners が2", func(t *testing.T) {
		t.Parallel()

		events := place(ev("e1", "AK1", in1, "r1", delArgv))
		lineCandidates([]sentLine{sent(1, 1, delArgv), sent(1, 2, delArgv)}, events, "")
		assert.Equal(t, 2, events[0].owners)
	})

	t.Run("要求 ID が合い対象の違う event は、どの行の候補にもしない", func(t *testing.T) {
		t.Parallel()

		events := place(ev("e1", "AK1", in1, "r1", delOther))
		got := lineCandidates([]sentLine{sent(1, 1, delArgv, "r1"), sent(1, 2, delOther)}, events, "")
		assert.Empty(t, got[0])
		assert.Empty(t, got[1])
		assert.Zero(t, events[0].owners)
	})
}

func Test_inAttempt(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		s    trailSession
		want bool
	}{
		"同じ試行の apply の session": {attempt1, true},
		"別の試行の session":         {attempt2, false},
		"plan の session":        {planSession, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, c.want, inAttempt(&placedEvent{session: c.s}, sent(1, 1, delArgv), ""))
		})
	}

	t.Run("manifest のリージョンの外の event は同じ試行でも偽", func(t *testing.T) {
		t.Parallel()

		assert.False(t, inAttempt(&placedEvent{session: attempt1, ev: trailEvent{Region: "us-east-1"}}, sent(1, 1, delArgv), testRegion))
		assert.True(t, inAttempt(&placedEvent{session: attempt1, ev: trailEvent{Region: testRegion}}, sent(1, 1, delArgv), testRegion))
	})
}

func Test_sameTarget(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		target string
		want   bool
	}{
		"同じ対象":          {targetOf(delArgv), true},
		"違う対象":          {targetOf(delOther), false},
		"対象を組めない event": {"", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, c.want, sameTarget(&placedEvent{target: c.target}, sent(1, 1, delArgv)))
		})
	}
}

func Test_unapprovedEvents(t *testing.T) {
	t.Parallel()

	t.Run("対応付いた event と、plan の段のルールが allow する plan の event を除く", func(t *testing.T) {
		t.Parallel()

		at := planSession.Start.Add(time.Minute)
		events := []*placedEvent{
			{ev: ev("assigned", "AK1", at, "r1", delArgv), session: attempt1, assigned: true},
			{ev: ev("apply", "AK1", at, "r2", readArgv), session: attempt1},
			{ev: ev("plan-read", "AKPLAN", at, "r3", readArgv), session: planSession},
			{ev: ev("plan-write", "AKPLAN", at, "r4", delArgv), session: planSession},
		}
		rules := compiled(t, okRule("read", "sns", "get-topic-attributes", "--topic-arn", "*"))
		assert.Equal(t, []string{"apply", "plan-write"}, unapprovedEvents(events, rules, "stg", ""))
	})

	t.Run("event が無ければ空", func(t *testing.T) {
		t.Parallel()

		assert.Empty(t, unapprovedEvents(nil, nil, "stg", ""))
	})
}

func Test_candidateOf(t *testing.T) {
	t.Parallel()

	listed := func(*placedEvent) bool { return true }
	unlisted := func(*placedEvent) bool { return false }
	for name, c := range map[string]struct {
		p      *placedEvent
		l      sentLine
		listed func(*placedEvent) bool
		want   bool
	}{
		"要求 ID の行は、その要求 ID の event":            {&placedEvent{ev: trailEvent{RequestID: "r1"}}, sent(1, 1, delArgv, "r1"), unlisted, true},
		"要求 ID の行は、別の要求 ID の event を取らない":      {&placedEvent{ev: trailEvent{RequestID: "r2"}}, sent(1, 1, delArgv, "r1"), unlisted, false},
		"要求 ID の無い行は、argv の同じ event":           {&placedEvent{ev: trailEvent{Argv: delArgv}}, sent(1, 1, delArgv), unlisted, true},
		"要求 ID の無い行は、argv の違う event を取らない":     {&placedEvent{ev: trailEvent{Argv: delOther}}, sent(1, 1, delArgv), unlisted, false},
		"要求 ID の無い行は、ほかの行の要求 ID の event を取らない": {&placedEvent{ev: trailEvent{Argv: delArgv}}, sent(1, 1, delArgv), listed, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, c.want, candidateOf(c.p, c.l, c.listed))
		})
	}
}

func Test_deliveryPending(t *testing.T) {
	t.Parallel()

	in := verifyIn(t, nil)
	for name, c := range map[string]struct {
		now     time.Time
		attempt int
		want    bool
	}{
		"窓の終わりに猶予を足した1ナノ秒前は待つ": {attempt1.CredentialExpiry.Add(verifyLag - time.Nanosecond), 1, true},
		"窓の終わりに猶予を足した瞬間は待たない":  {attempt1.CredentialExpiry.Add(verifyLag), 1, false},
		"記録の無い試行は待たない":         {testNow, 9, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			in := in
			in.Now = c.now
			assert.Equal(t, c.want, deliveryPending(in, c.attempt))
		})
	}
}

func Test_matchRead(t *testing.T) {
	t.Parallel()

	in1 := attempt1.Start.Add(time.Minute)
	place := func(e trailEvent, s trailSession) *placedEvent { return &placedEvent{ev: e, session: s} }

	t.Run("要求 ID の許しは、その要求 ID の event に当てて対応付ける", func(t *testing.T) {
		t.Parallel()

		events := []*placedEvent{place(ev("a", "AK1", in1, "rX", readArgv), attempt1), place(ev("b", "AK1", in1, "rR", readArgv), attempt1)}
		assert.True(t, matchRead(allowedRead{Attempt: 1, Argv: readArgv, RequestID: "rR"}, events, ""))
		assert.Equal(t, []bool{false, true}, []bool{events[0].assigned, events[1].assigned})
	})

	t.Run("意図だけの許しは、argv の同じ event にも、要求 ID の無い event にも当てない", func(t *testing.T) {
		t.Parallel()

		events := []*placedEvent{place(ev("a", "AK1", in1, "r", readArgv), attempt1), place(ev("b", "AK1", in1, "", readArgv), attempt1)}
		assert.False(t, matchRead(allowedRead{Attempt: 1, Argv: readArgv}, events, ""))
		assert.Equal(t, []bool{false, false}, []bool{events[0].assigned, events[1].assigned}, "要求 ID の無い event にも当てない")
	})

	for name, e := range map[string]*placedEvent{
		"対応付けた event":     {ev: ev("a", "AK1", in1, "r", readArgv), session: attempt1, assigned: true},
		"別のリージョンの event":  {ev: trailEvent{EventID: "a", Time: in1, RequestID: "r", Argv: readArgv, Region: "us-east-1"}, session: attempt1},
		"argv の違う event":  {ev: ev("a", "AK1", in1, "r", delArgv), session: attempt1},
		"要求 ID の違う event": {ev: ev("a", "AK1", in1, "rX", readArgv), session: attempt1},
	} {
		t.Run(name+"には当てない", func(t *testing.T) {
			t.Parallel()

			assert.False(t, matchRead(allowedRead{Attempt: 1, Argv: readArgv, RequestID: "r"}, []*placedEvent{e}, ""))
		})
	}
}

func Test_unlistedState(t *testing.T) {
	t.Parallel()

	two := []*placedEvent{{}, {}}
	for name, c := range map[string]struct {
		l        sentLine
		cands    []*placedEvent
		pending  bool
		want     verifyState
		assigned int
	}{
		"記録の無い行は1要求として、候補が2つなら候補が複数": {sentLine{}, two, false, stateMultiple, 0},
		"候補が要求の数以内なら要求IDの欠けで対応付ける":   {sentLine{Requests: 2}, two, false, stateMissingID, 2},
		"候補が無く、待つ間は照合待ち":             {sentLine{}, nil, true, statePending, 0},
		"候補が無く、待ち終えたら要求IDの欠け":        {sentLine{}, nil, false, stateMissingID, 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			state, assigned := unlistedState(c.l, c.cands, c.pending)
			assert.Equal(t, c.want, state)
			assert.Len(t, assigned, c.assigned)
		})
	}
}
