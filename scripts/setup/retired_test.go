package main

import (
	"bytes"
	"io"
	"maps"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	// retiredRegionsTF は、使うリージョン（ap-northeast-1 と us-east-1）のほかに eu-west-1 だけを持つ、既定のリージョンの fixture。
	retiredRegionsTF = `output "by_partition" {
	value = {
		aws = toset(["ap-northeast-1", "eu-west-1", "us-east-1"])
	}
}
`
	listRetiredDetectors = "guardduty list-detectors"
	retiredStats         = "guardduty get-findings-statistics --detector-id d1 --finding-statistic-types COUNT_BY_SEVERITY"
	describeRetiredHub   = "securityhub describe-hub"
	deleteRetiredDet     = "guardduty delete-detector --detector-id d1"
	disableRetiredHub    = "securityhub disable-security-hub"
)

func retiredFiles() map[string]string {
	files := sectoolFiles()
	files[path.Join(testUsecase, defaultRegionsOutputs)] = retiredRegionsTF

	return files
}

func retiredOptions() options {
	o := sectoolOptions()
	o.readFile = readFiles(retiredFiles())

	return o
}

func hubMissing(t *testing.T) awsResult {
	t.Helper()

	return fail(t, "An error occurred (InvalidAccessException) when calling the DescribeHub operation: x")
}

// retiredWorld は、security のアカウントの資格情報で、eu-west-1 に detector d1（finding が findings 件）と、hub（hub が nil なら無い）
// が在る世界。
func retiredWorld(t *testing.T, findings string, hub *awsResult) *fakeAWS {
	t.Helper()

	m := map[string]awsResult{
		getAccountInfo:       ok(okSecurityInfo),
		listRetiredDetectors: ok(`{"DetectorIds":["d1"]}`),
		retiredStats:         ok(`{"FindingStatistics":{"CountBySeverity":` + findings + `}}`),
		describeRetiredHub:   hubMissing(t),
		deleteRetiredDet:     ok(`{}`),
		disableRetiredHub:    ok(`{}`),
	}
	if hub != nil {
		m[describeRetiredHub] = *hub
	}

	f := newFakeAWS(t, m)
	maps.Copy(f.responses, callerResult("111111111111", roleCaller))
	// 止めた後の読み直しは、止めたものが無くなった応答を返す。
	f.onWrite(deleteRetiredDet, map[string]awsResult{listRetiredDetectors: ok(`{"DetectorIds":[]}`)})
	f.onWrite(disableRetiredHub, map[string]awsResult{describeRetiredHub: hubMissing(t)})

	return f
}

// calledRegionsOf は、op の呼び出しが渡した --region の値を、呼ばれた順に返す。
func calledRegionsOf(f *fakeAWS, operation string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()

	var out []string

	for _, c := range f.calls {
		if strings.Join(stripCommon(c), " ") == operation {
			out = append(out, c[len(c)-1])
		}
	}

	return out
}

// markedReader は、最初に読まれた時点の f の呼び出しの数を at に記録する入力。
type markedReader struct {
	f  *fakeAWS
	r  io.Reader
	at int
}

func (m *markedReader) Read(p []byte) (int, error) {
	if m.at < 0 {
		m.f.mu.Lock()
		m.at = len(m.f.calls)
		m.f.mu.Unlock()
	}

	return m.r.Read(p)
}

// threeRegionsTF は、使うリージョンのほかに eu-west-1・eu-west-2・eu-west-3 を持つ fixture。
const threeRegionsTF = `output "by_partition" {
	value = {
		aws = toset(["ap-northeast-1", "eu-west-1", "eu-west-2", "eu-west-3", "us-east-1"])
	}
}
`

func threeRegionOptions() options {
	files := retiredFiles()
	files[path.Join(testUsecase, defaultRegionsOutputs)] = threeRegionsTF
	o := retiredOptions()
	o.readFile = readFiles(files)

	return o
}

func Test_retiredRegions(t *testing.T) {
	t.Parallel()

	t.Run("既定のリージョンから -region と us-east-1 を除いて整列する", func(t *testing.T) {
		t.Parallel()

		got, err := retiredRegions(retiredOptions())
		require.NoError(t, err)
		assert.Equal(t, []string{"eu-west-1"}, got)
	})

	t.Run("実際の modules/default-regions から、東京の provider で 15 リージョンを読む", func(t *testing.T) {
		t.Parallel()

		_, self, _, ok := runtime.Caller(0)
		require.True(t, ok)

		o := testOptions()
		o.usecase = filepath.Join(filepath.Dir(self), "..", "..", "usecases", "security-tooling")
		o.readFile = os.ReadFile
		o.region = "ap-northeast-1"

		got, err := retiredRegions(o)
		require.NoError(t, err)
		assert.Len(t, got, 15)
		assert.NotContains(t, got, "ap-northeast-1")
		assert.NotContains(t, got, "us-east-1")
	})

	t.Run("-region が既定のリージョンに無ければ errDeclShape", func(t *testing.T) {
		t.Parallel()

		o := retiredOptions()
		o.region = "af-south-1"
		_, err := retiredRegions(o)
		require.ErrorIs(t, err, errDeclShape)
	})

	for name, src := range map[string]string{
		"by_partition が無い":         "output \"other\" {\n\tvalue = {}\n}\n",
		"by_partition の value が無い": "output \"by_partition\" {\n\tdescription = \"x\"\n}\n",
		"aws の集合が無い":               "output \"by_partition\" {\n\tvalue = {\n\t\taws-cn = toset([\"cn-north-1\"])\n\t}\n}\n",
	} {
		t.Run(name+"なら errDeclShape", func(t *testing.T) {
			t.Parallel()

			files := retiredFiles()
			files[path.Join(testUsecase, defaultRegionsOutputs)] = src
			o := retiredOptions()
			o.readFile = readFiles(files)
			_, err := retiredRegions(o)
			require.ErrorIs(t, err, errDeclShape)
		})
	}
}

func Test_retiredRegion_clean(t *testing.T) {
	t.Parallel()

	assert.True(t, retiredRegion{}.clean())
	assert.False(t, retiredRegion{detectors: []string{"d"}}.clean())
	assert.False(t, retiredRegion{hub: true}.clean())
}

func Test_readRetiredRegion(t *testing.T) {
	t.Parallel()

	t.Run("detector と finding の数と hub を読む", func(t *testing.T) {
		t.Parallel()

		hub := ok(`{"HubArn":"x"}`)
		got, err := readRetiredRegion(testClient(retiredWorld(t, `{"HIGH":2,"LOW":1}`, &hub)), "eu-west-1")
		require.NoError(t, err)
		assert.Equal(t, retiredRegion{region: "eu-west-1", detectors: []string{"d1"}, findings: map[string]int{"d1": 3}, hub: true}, got)
	})

	t.Run("hub が有効でなければ hub は false", func(t *testing.T) {
		t.Parallel()

		got, err := readRetiredRegion(testClient(retiredWorld(t, `{}`, nil)), "eu-west-1")
		require.NoError(t, err)
		assert.False(t, got.hub)
	})

	t.Run("読む要求を、そのリージョンへ打つ", func(t *testing.T) {
		t.Parallel()

		f := retiredWorld(t, `{}`, nil)
		_, err := readRetiredRegion(testClient(f), "eu-west-1")
		require.NoError(t, err)

		for _, c := range f.calls {
			assert.Equal(t, "eu-west-1", c[len(c)-1], strings.Join(c, " "))
		}
	})

	degenerate := map[string]map[string]awsResult{
		"DetectorIds の無い応答":            {listRetiredDetectors: ok(`{}`)},
		"FindingStatistics の無い応答":      {retiredStats: ok(`{}`)},
		"CountBySeverity の無い応答":        {retiredStats: ok(`{"FindingStatistics":{}}`)},
		"CountBySeverity が null の応答":   {retiredStats: ok(`{"FindingStatistics":{"CountBySeverity":null}}`)},
		"describe-hub の成功が object でない": {describeRetiredHub: ok(`[]`)},
		"describe-hub の成功が null":       {describeRetiredHub: ok(`null`)},
	}

	for name, over := range degenerate {
		t.Run(name+"は errAWSResponse", func(t *testing.T) {
			t.Parallel()

			f := retiredWorld(t, `{}`, nil)
			maps.Copy(f.responses, over)
			_, err := readRetiredRegion(testClient(f), "eu-west-1")
			require.ErrorIs(t, err, errAWSResponse)
		})
	}

	// code が完全に一致しない失敗は「有効でない」と読まない。
	t.Run("message に InvalidAccessException を含む別の code の失敗は、その失敗を返す", func(t *testing.T) {
		t.Parallel()

		other := fail(t, "An error occurred (AccessDeniedException) when calling the DescribeHub operation: not InvalidAccessException")
		_, err := readRetiredRegion(testClient(retiredWorld(t, `{}`, &other)), "eu-west-1")
		require.ErrorIs(t, err, errAWSFailed)
	})

	t.Run("hub の読み取りが拒まれれば、その失敗を返す", func(t *testing.T) {
		t.Parallel()

		denied := fail(t, "An error occurred (AccessDeniedException) when calling the DescribeHub operation: x")
		_, err := readRetiredRegion(testClient(retiredWorld(t, `{}`, &denied)), "eu-west-1")
		require.ErrorIs(t, err, errAWSFailed)
	})
}

func Test_describeRetired(t *testing.T) {
	t.Parallel()

	assert.Equal(t, "eu-west-1: GuardDuty の detector も Security Hub も無い", describeRetired(retiredRegion{region: "eu-west-1"}))
	assert.Equal(t, "eu-west-1: GuardDuty の detector（finding 2 件）、Security Hub が有効",
		describeRetired(retiredRegion{region: "eu-west-1", detectors: []string{"d1"}, findings: map[string]int{"d1": 2}, hub: true}))
}

func Test_checkRetiredRegions(t *testing.T) {
	t.Parallel()

	t.Run("detector も hub も無ければ通す", func(t *testing.T) {
		t.Parallel()

		f := retiredWorld(t, `{}`, nil)
		f.responses[listRetiredDetectors] = ok(`{"DetectorIds":[]}`)

		var out bytes.Buffer

		require.NoError(t, checkRetiredRegions(retiredOptions(), testClient(f), &out))
		assert.Contains(t, out.String(), "✅ eu-west-1: GuardDuty の detector も Security Hub も無い")
		assert.Empty(t, f.writes())
	})

	t.Run("detector か hub が在れば errNG で、書き込まない", func(t *testing.T) {
		t.Parallel()

		f := retiredWorld(t, `{}`, nil)

		var out bytes.Buffer

		require.ErrorIs(t, checkRetiredRegions(retiredOptions(), testClient(f), &out), errNG)
		assert.Contains(t, out.String(), "❌ eu-west-1: GuardDuty の detector（finding 0 件）")
		assert.Empty(t, f.writes())
	})

	t.Run("security のアカウントでなければ読まない", func(t *testing.T) {
		t.Parallel()

		f := retiredWorld(t, `{}`, nil)
		f.responses[getAccountInfo] = ok(`{"AccountName":"tabp-dev","AccountState":"ACTIVE"}`)

		var out bytes.Buffer

		require.ErrorIs(t, checkRetiredRegions(retiredOptions(), testClient(f), &out), errPrecondition)
	})
}

func Test_disableRetiredRegions(t *testing.T) {
	t.Parallel()

	run := func(t *testing.T, f *fakeAWS, input string) (string, error) {
		t.Helper()

		term, out := tty(input)
		err := disableRetiredRegions(retiredOptions(), testClient(f, "guardduty delete-detector", "securityhub disable-security-hub"), term)

		return out.String(), err
	}

	t.Run("finding の無い detector を消し、hub を無効にする", func(t *testing.T) {
		t.Parallel()

		hub := ok(`{"HubArn":"x"}`)
		f := retiredWorld(t, `{}`, &hub)
		out, err := run(t, f, "tabp\n")
		require.NoError(t, err)
		assert.ElementsMatch(t, []string{deleteRetiredDet, disableRetiredHub}, f.writes())
		assert.Contains(t, out, "✅ eu-west-1: GuardDuty の detector を消した")
		assert.Contains(t, out, "✅ eu-west-1: Security Hub を無効にした")
	})

	t.Run("書き込みを、使うリージョンの外の各リージョンへ打つ", func(t *testing.T) {
		t.Parallel()

		f := retiredWorld(t, `{}`, nil)
		f.after = nil
		term, _ := tty("tabp\n")
		err := disableRetiredRegions(threeRegionOptions(), testClient(f, "guardduty delete-detector", "securityhub disable-security-hub"), term)
		require.ErrorIs(t, err, errNG)
		assert.Equal(t, []string{"eu-west-1", "eu-west-2", "eu-west-3"}, calledRegionsOf(f, deleteRetiredDet))
	})

	t.Run("後のリージョンが読めなければ、先のリージョンが読めていても何も書かない", func(t *testing.T) {
		t.Parallel()

		f := retiredWorld(t, `{}`, nil)
		f.seq = map[string][]awsResult{listRetiredDetectors: {
			ok(`{"DetectorIds":["d1"]}`), ok(`{"DetectorIds":["d1"]}`),
			fail(t, "An error occurred (AccessDeniedException) when calling the ListDetectors operation: x"),
		}}
		term, _ := tty("tabp\n")
		err := disableRetiredRegions(threeRegionOptions(), testClient(f, "guardduty delete-detector", "securityhub disable-security-hub"), term)
		require.ErrorIs(t, err, errAWSFailed)
		assert.Empty(t, f.writes())
	})

	t.Run("消す直前に finding が増えていれば消さない", func(t *testing.T) {
		t.Parallel()

		f := retiredWorld(t, `{}`, nil)
		f.seq = map[string][]awsResult{retiredStats: {ok(`{"FindingStatistics":{"CountBySeverity":{}}}`), ok(`{"FindingStatistics":{"CountBySeverity":{"LOW":1}}}`)}}
		out, err := run(t, f, "tabp\n")
		require.ErrorIs(t, err, errNG)
		assert.Empty(t, f.writes())
		assert.Contains(t, out, "❌ eu-west-1: GuardDuty の detector を消していない（finding 1 件")
	})

	t.Run("すでにすべて止まっていれば、確認も書き込みもせずに通す", func(t *testing.T) {
		t.Parallel()

		f := retiredWorld(t, `{}`, nil)
		f.responses[listRetiredDetectors] = ok(`{"DetectorIds":[]}`)
		out, err := run(t, f, "")
		require.NoError(t, err)
		assert.Empty(t, f.writes())
		assert.Contains(t, out, "止めるものはありません")
	})

	t.Run("止めた後に読み直して残っていれば errNG", func(t *testing.T) {
		t.Parallel()

		f := retiredWorld(t, `{}`, nil)
		f.after = nil
		out, err := run(t, f, "tabp\n")
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "❌ 止めた後: eu-west-1: GuardDuty の detector（finding 0 件）")
	})

	// 確認の前に finding が在った detector は、確認の後に 0 件と読めても消さない（人が見た差分の外へ広げない）。
	t.Run("確認の前に finding が在った detector は、後で 0 件になっても消さない", func(t *testing.T) {
		t.Parallel()

		f := retiredWorld(t, `{}`, nil)
		f.seq = map[string][]awsResult{retiredStats: {ok(`{"FindingStatistics":{"CountBySeverity":{"LOW":1}}}`)}}
		out, err := run(t, f, "tabp\n")
		require.ErrorIs(t, err, errNG)
		assert.Empty(t, f.writes())
		assert.Contains(t, out, "finding が 1 件あるので消しません")
	})

	// 読み直しは確認の入力の後で、消すのはその後。入力を読んだ時点の AWS の呼び出しの数を記録して、順を比べる。
	t.Run("finding の読み直しは確認の入力の後で、消すのはその後", func(t *testing.T) {
		t.Parallel()

		f := retiredWorld(t, `{}`, nil)
		in := &markedReader{f: f, r: strings.NewReader("tabp\n"), at: -1}

		var out bytes.Buffer

		require.NoError(t, disableRetiredRegions(retiredOptions(), testClient(f, "guardduty delete-detector", "securityhub disable-security-hub"), newTerminal(in, &out, true)))
		require.GreaterOrEqual(t, in.at, 0)

		var order []string
		for i, c := range f.calls {
			if i == in.at {
				order = append(order, "confirm")
			}

			switch strings.Join(stripCommon(c), " ") {
			case retiredStats, deleteRetiredDet:
				order = append(order, strings.Join(stripCommon(c), " "))
			}
		}

		// 確認の前に1回、確認の後の読み直しに1回、消して、止めた後の読み直しでは detector が無いので読まない。
		assert.Equal(t, []string{retiredStats, "confirm", retiredStats, deleteRetiredDet}, order)
	})

	t.Run("hub の無効化を、そのリージョンへ打ち、後のリージョンの残りも読み直す", func(t *testing.T) {
		t.Parallel()

		hub := ok(`{"HubArn":"x"}`)
		f := retiredWorld(t, `{}`, &hub)
		f.responses[listRetiredDetectors] = ok(`{"DetectorIds":[]}`)
		f.after = nil
		// 止めた後の読み直しで、最初のリージョンは止まり、後の2つは hub が残る。
		f.seq = map[string][]awsResult{describeRetiredHub: {hub, hub, hub, hubMissing(t), hub, hub}}
		term, out := tty("tabp\n")
		err := disableRetiredRegions(threeRegionOptions(), testClient(f, "guardduty delete-detector", "securityhub disable-security-hub"), term)
		require.ErrorIs(t, err, errNG)
		assert.Equal(t, []string{"eu-west-1", "eu-west-2", "eu-west-3"}, calledRegionsOf(f, disableRetiredHub))
		assert.Equal(t, []string{"eu-west-1", "eu-west-2", "eu-west-3", "eu-west-1", "eu-west-2", "eu-west-3"}, calledRegionsOf(f, describeRetiredHub))
		assert.Contains(t, out.String(), "✅ 止めた後: eu-west-1: GuardDuty の detector も Security Hub も無い")
		assert.Contains(t, out.String(), "❌ 止めた後: eu-west-2: Security Hub が有効")
		assert.Contains(t, out.String(), "❌ 止めた後: eu-west-3: Security Hub が有効")
	})

	t.Run("finding の在る detector は消さずに errNG", func(t *testing.T) {
		t.Parallel()

		f := retiredWorld(t, `{"HIGH":1}`, nil)
		out, err := run(t, f, "tabp\n")
		require.ErrorIs(t, err, errNG)
		assert.Empty(t, f.writes())
		assert.Contains(t, out, "❌ eu-west-1: GuardDuty の detector を消していない（finding 1 件")
	})

	t.Run("確認の入力が一致しなければ書き込まない", func(t *testing.T) {
		t.Parallel()

		f := retiredWorld(t, `{}`, nil)
		_, err := run(t, f, "other\n")
		require.Error(t, err)
		assert.Empty(t, f.writes())
	})

	t.Run("書き込みが拒まれれば errNG で、ほかのリージョンへ進む", func(t *testing.T) {
		t.Parallel()

		hub := ok(`{"HubArn":"x"}`)
		f := retiredWorld(t, `{}`, &hub)
		f.responses[disableRetiredHub] = fail(t, "An error occurred (InvalidInputException) when calling the DisableSecurityHub operation: x")
		out, err := run(t, f, "tabp\n")
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "❌ eu-west-1: Security Hub を無効にできない")
		assert.Contains(t, out, "✅ eu-west-1: GuardDuty の detector を消した")
	})

	t.Run("読み取りが落ちれば、何も書かずに止まる", func(t *testing.T) {
		t.Parallel()

		f := retiredWorld(t, `{}`, nil)
		f.responses[listRetiredDetectors] = fail(t, "An error occurred (AccessDeniedException) when calling the ListDetectors operation: x")
		_, err := run(t, f, "tabp\n")
		require.ErrorIs(t, err, errAWSFailed)
		assert.Empty(t, f.writes())
	})
}

func Test_readFindingCount(t *testing.T) {
	t.Parallel()

	t.Run("severity ごとの数を足す", func(t *testing.T) {
		t.Parallel()

		got, err := readFindingCount(testClient(retiredWorld(t, `{"HIGH":2,"MEDIUM":3}`, nil)), "eu-west-1", "d1")
		require.NoError(t, err)
		assert.Equal(t, 5, got)
	})

	t.Run("空の集計は 0 件", func(t *testing.T) {
		t.Parallel()

		got, err := readFindingCount(testClient(retiredWorld(t, `{}`, nil)), "eu-west-1", "d1")
		require.NoError(t, err)
		assert.Zero(t, got)
	})

	t.Run("集計の欄が無ければ 0 件と読まずに errAWSResponse", func(t *testing.T) {
		t.Parallel()

		f := retiredWorld(t, `{}`, nil)
		f.responses[retiredStats] = ok(`{"FindingStatistics":{}}`)
		_, err := readFindingCount(testClient(f), "eu-west-1", "d1")
		require.ErrorIs(t, err, errAWSResponse)
	})
}

func Test_readHub(t *testing.T) {
	t.Parallel()

	t.Run("describe-hub が object を返せば有効", func(t *testing.T) {
		t.Parallel()

		hub := ok(`{"HubArn":"x"}`)
		got, err := readHub(testClient(retiredWorld(t, `{}`, &hub)), "eu-west-1")
		require.NoError(t, err)
		assert.True(t, got)
	})

	t.Run("code が InvalidAccessException なら有効でない", func(t *testing.T) {
		t.Parallel()

		got, err := readHub(testClient(retiredWorld(t, `{}`, nil)), "eu-west-1")
		require.NoError(t, err)
		assert.False(t, got)
	})

	t.Run("ほかの code の失敗は、その失敗を返す", func(t *testing.T) {
		t.Parallel()

		other := fail(t, "An error occurred (ThrottlingException) when calling the DescribeHub operation: InvalidAccessException")
		_, err := readHub(testClient(retiredWorld(t, `{}`, &other)), "eu-west-1")
		require.ErrorIs(t, err, errAWSFailed)
	})
}

func Test_readAllRetired(t *testing.T) {
	t.Parallel()

	t.Run("すべてのリージョンを順に読む", func(t *testing.T) {
		t.Parallel()

		f := retiredWorld(t, `{}`, nil)
		got, err := readAllRetired(testClient(f), []string{"eu-west-1", "eu-west-2"})
		require.NoError(t, err)
		assert.Len(t, got, 2)
		assert.Equal(t, []string{"eu-west-1", "eu-west-2"}, calledRegionsOf(f, listRetiredDetectors))
	})

	t.Run("1つでも読めなければ、その失敗を返す", func(t *testing.T) {
		t.Parallel()

		f := retiredWorld(t, `{}`, nil)
		f.seq = map[string][]awsResult{listRetiredDetectors: {ok(`{"DetectorIds":[]}`), fail(t, "An error occurred (AccessDeniedException) when calling the ListDetectors operation: x")}}
		_, err := readAllRetired(testClient(f), []string{"eu-west-1", "eu-west-2"})
		require.ErrorIs(t, err, errAWSFailed)
	})
}

func Test_stopDetector(t *testing.T) {
	t.Parallel()

	stop := func(t *testing.T, f *fakeAWS) string {
		t.Helper()

		var out bytes.Buffer

		r := newReport(&out, "t")
		stopDetector(testClient(f, "guardduty delete-detector"), r, "eu-west-1", "d1")

		return out.String()
	}

	t.Run("finding が 0 件なら、そのリージョンで消す", func(t *testing.T) {
		t.Parallel()

		f := retiredWorld(t, `{}`, nil)
		assert.Contains(t, stop(t, f), "✅ eu-west-1: GuardDuty の detector を消した")
		assert.Equal(t, []string{"eu-west-1"}, calledRegionsOf(f, deleteRetiredDet))
	})

	t.Run("finding が在れば消さない", func(t *testing.T) {
		t.Parallel()

		f := retiredWorld(t, `{"LOW":1}`, nil)
		assert.Contains(t, stop(t, f), "finding 1 件")
		assert.Empty(t, f.writes())
	})

	t.Run("finding の数を読み直せなければ消さない", func(t *testing.T) {
		t.Parallel()

		f := retiredWorld(t, `{}`, nil)
		f.responses[retiredStats] = ok(`{}`)
		assert.Contains(t, stop(t, f), "finding の数を読み直せない")
		assert.Empty(t, f.writes())
	})
}
