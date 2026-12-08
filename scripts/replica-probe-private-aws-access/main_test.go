package main

import (
	"bytes"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica/replicatest"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

// stepOrder は、make の行（CI_TEST_PROBES_private-aws-access）が段を呼ぶ順。
var stepOrder = []string{"endpoints", "policy", "alarm", "deny", "oob-inject", "oob-plan", "oob-restore", "oob-verify"}

// probeLine は、CI_TEST_PROBES_<use case> の、段を1つ呼ぶ行。1つ目は段の名前、2つ目は $$common の後ろ。
var probeLine = regexp.MustCompile(`^\t?\$\$pb ([a-z-]+) \$\$common(.*) \|\| true;(?: \\)?$`)

// probeRest は、段の行の $$common の後ろの全体。flag と、その値（"$$変数" か、make の $(…) の1語）の対だけを並べる。
var probeRest = regexp.MustCompile(`^(?: -[a-z]+ (?:"\$\$[a-z]+"|\$\((?:[^()]|\(\d\))*\)))*$`)

// probeFlag は、段の行の、値を取る flag の名前。
var probeFlag = regexp.MustCompile(`(?:^| )-([a-z]+) `)

var errProbeLine = xerrors.New("段を1つ呼び、flag と値の対だけを渡す行の形でない")

// probeLines は、CI_TEST_PROBES_<use case> の define の本体 body から、段を呼ぶ順と、段ごとに渡す flag の名前を読む。段を1つ
// 呼ぶ形でない行と、$$common の後ろに flag と値の対のほかのもの（余分な位置引数、値の無い flag）を持つ行は errProbeLine。
func probeLines(body string) ([]string, map[string][]string, error) {
	var order []string

	flags := map[string][]string{}

	for line := range strings.SplitSeq(body, "\n") {
		m := probeLine.FindStringSubmatch(line)
		if m == nil || !probeRest.MatchString(m[2]) {
			return nil, nil, errProbeLine
		}

		order = append(order, m[1])

		for _, f := range probeFlag.FindAllStringSubmatch(m[2], -1) {
			flags[m[1]] = append(flags[m[1]], f[1])
		}
	}

	return order, flags, nil
}

// argv は、make の行が段へ渡す引数。
func argv(step string) []string {
	common := []string{step, "-decl", "decl.json", "-run", thisRun, "-work", work}

	switch step {
	case "deny":
		return append(common, "-region", region, "-resident", residentName)
	case "oob-plan", "oob-restore":
		return append(common, "-fixture", fixtureDir)
	}

	return append(common, "-region", region)
}

func Test_steps(t *testing.T) {
	t.Parallel()

	t.Run("段の集合と順は、実物の private-aws-access の宣言の probes と同じ", func(t *testing.T) {
		t.Parallel()

		decl, err := replica.ReadDeclaration(os.ReadFile, filepath.Join("..", "replica-test", "expected", "private-aws-access.json"))
		require.NoError(t, err)

		assert.Equal(t, stepOrder, decl.Probes)
		assert.ElementsMatch(t, decl.Probes, slices.Collect(maps.Keys(steps())))
	})

	t.Run("テストの宣言は、実物の宣言と同じ中身", func(t *testing.T) {
		t.Parallel()

		actual, err := replica.ReadDeclaration(os.ReadFile, filepath.Join("..", "replica-test", "expected", "private-aws-access.json"))
		require.NoError(t, err)

		fake, err := replica.ReadDeclaration(func(string) ([]byte, error) { return []byte(declJSON), nil }, "decl.json")
		require.NoError(t, err)

		assert.Equal(t, actual, fake)
	})

	t.Run("実物の make の CI_TEST_PROBES_private-aws-access の行は、段を宣言の順に呼び、段ごとに、登録した flag の全部を渡す", func(t *testing.T) {
		t.Parallel()

		raw, err := os.ReadFile(filepath.Join("..", "..", ".makefiles", "terraform", "operation", "ci.mk"))
		require.NoError(t, err)

		_, body, found := strings.Cut(string(raw), "\ndefine CI_TEST_PROBES_private-aws-access\n")
		require.True(t, found, "define が無い")

		body, _, found = strings.Cut(body, "\nendef\n")
		require.True(t, found, "endef が無い")

		order, passed, err := probeLines(body)
		require.NoError(t, err)

		want := map[string][]string{}
		for name, s := range steps() {
			want[name] = s.Flags
		}

		assert.Equal(t, stepOrder, order)
		assert.Equal(t, want, passed)
	})

	t.Run("make の行の読みは、段の順と flag を返し、余分な位置引数と、値の無い flag を持つ行で落ちる", func(t *testing.T) {
		t.Parallel()

		const (
			first = "$$pb deny $$common -region \"$$region\" -resident $(TF_LOCAL_PROJECT) || true; \\"
			last  = "\t$$pb oob-plan $$common -fixture $(abspath usecases/$(2)/tests/integration/replica) || true;"
		)

		order, flags, err := probeLines(first + "\n" + last)
		require.NoError(t, err)
		assert.Equal(t, []string{"deny", "oob-plan"}, order)
		assert.Equal(t, map[string][]string{"deny": {"region", "resident"}, "oob-plan": {"fixture"}}, flags)

		order, flags, err = probeLines("$$pb clean $$common || true;")
		require.NoError(t, err)
		assert.Equal(t, []string{"clean"}, order)
		assert.Empty(t, flags)

		for name, line := range map[string]string{
			"flag の値の後ろの、余分な位置引数": "$$pb deny $$common -region \"$$region\" extra || true;",
			"flag の前の、余分な位置引数":    "$$pb deny $$common extra -region \"$$region\" || true;",
			"値の無い末尾の flag":        "$$pb deny $$common -region \"$$region\" -resident || true;",
			"値の無い途中の flag":        "$$pb deny $$common -resident -region \"$$region\" || true;",
			"値が2語":                "$$pb deny $$common -region \"$$region\" \"$$region\" || true;",
			"字面の値":                "$$pb deny $$common -region ap-northeast-1 || true;",
			"段を呼ばない行":             "echo done;",
			"失敗を受けない行":            "$$pb deny $$common -region \"$$region\";",
			"空の行":                 "",
		} {
			_, _, err := probeLines(first + "\n" + line)
			require.ErrorIs(t, err, errProbeLine, name)
		}
	})

	t.Run("テストの argv は、段ごとに、登録した flag の全部を渡す", func(t *testing.T) {
		t.Parallel()

		for name, s := range steps() {
			var got []string

			for _, a := range argv(name)[7:] {
				if strings.HasPrefix(a, "-") {
					got = append(got, strings.TrimPrefix(a, "-"))
				}
			}

			assert.Equal(t, s.Flags, got, name)
		}
	})

	t.Run("段ごとの flag を固定する", func(t *testing.T) {
		t.Parallel()

		got := map[string][]string{}
		for name, s := range steps() {
			got[name] = s.Flags
		}

		assert.Equal(t, map[string][]string{
			"endpoints": {"region"}, "policy": {"region"}, "alarm": {"region"}, "deny": {"region", "resident"},
			"oob-inject": {"region"}, "oob-plan": {"fixture"}, "oob-restore": {"fixture"}, "oob-verify": {"region"},
		}, got)
	})

	t.Run("段ごとの道具は、段が起動するものと同じ（oob-plan と oob-restore は terraform、ほかは aws）", func(t *testing.T) {
		t.Parallel()

		got := map[string]replica.Tool{}
		for name, s := range steps() {
			got[name] = s.Tool
		}

		assert.Equal(t, map[string]replica.Tool{
			"endpoints": replica.ToolAWS, "policy": replica.ToolAWS, "alarm": replica.ToolAWS, "deny": replica.ToolAWS,
			"oob-inject": replica.ToolAWS, "oob-plan": replica.ToolTerraform, "oob-restore": replica.ToolTerraform, "oob-verify": replica.ToolAWS,
		}, got)
	})

	t.Run("枠を通して、宣言どおりの複製なら、どの段も 0 で終える（塞いだ道具の口を呼ばない）", func(t *testing.T) {
		t.Parallel()

		for _, name := range stepOrder {
			r := denyResponses(t)
			r[kModifyLogs], r[kModifyS3] = replicatest.Result{Out: `{}`}, replicatest.Result{Out: `{}`}

			var tf []replicatest.TFStep

			switch name {
			case "oob-plan":
				tf = []replicatest.TFStep{tfPlan(planPath, 2), tfShow(planPath, restorePlan(t))}
			case "oob-restore":
				tf = []replicatest.TFStep{tfPlan(restorePath, 2), tfShow(restorePath, restorePlan(t)), tfApply(restorePath, 0), tfPlan("", 0)}
			}

			h := newHarness(t, r, tf...).withRecord(t, testRecord())

			switch name {
			case "oob-inject":
				h.aws.Queue[kEndpoints] = []replicatest.Result{r[kEndpoints]}
				h.aws.Responses[kEndpoints] = endpointList(t, injectedEps(t))
			case "oob-plan", "oob-restore":
				h.withResult("oob-inject", "0\n").withTargets()
			case "oob-verify":
				h.withResult("oob-restore", "0\n")
			}

			var out bytes.Buffer

			h.env.Stdout = &out

			assert.Equal(t, 0, replica.Main(tool, steps(), argv(name), h.env), name+": "+out.String())
			assert.Equal(t, "0\n", string(h.fs.Files[filepath.Join(work, replica.ResultsDir, name)]), name)
			assertPublic(t, out.String())
		}
	})

	t.Run("枠を通して段を呼ぶと、段ごとの最初の起動へ進み、その失敗は 2", func(t *testing.T) {
		t.Parallel()

		first := map[string]string{"endpoints": kEndpoints, "policy": kCaller, "alarm": kCaller, "deny": kCaller, "oob-inject": kEndpoints, "oob-verify": kEndpoints}

		for _, name := range stepOrder {
			var tf []replicatest.TFStep

			want := replica.ErrAWS

			if _, aws := first[name]; !aws {
				want = replica.ErrTerraform
				path := map[string]string{"oob-plan": planPath, "oob-restore": restorePath}[name]
				tf = []replicatest.TFStep{{Dir: fixtureDir, DataDir: dataDir, Args: planArgs(path), Err: replica.ErrTerraform}}
			}

			h := newHarness(t, nil, tf...).withRecord(t, testRecord()).withResult("oob-inject", "0\n").withTargets().withResult("oob-restore", "0\n")
			if key, aws := first[name]; aws {
				h.aws.Responses[key] = replicatest.Result{Err: replica.ErrAWS}
			}

			var out bytes.Buffer

			h.env.Stdout = &out

			assert.Equal(t, 2, replica.Main(tool, steps(), argv(name), h.env), name)
			assert.Contains(t, out.String(), want.Error(), name)
			assert.Equal(t, "2\n", string(h.fs.Files[filepath.Join(work, replica.ResultsDir, name)]), name)

			if key, aws := first[name]; aws {
				assert.Equal(t, []string{key}, h.aws.Calls, name)
			}
		}
	})

	t.Run("枠を通して段を呼ぶと、記録の無い段は何も起動せず、結果に 2 を置く", func(t *testing.T) {
		t.Parallel()

		for _, name := range stepOrder {
			h := newHarness(t, nil).withResult("oob-inject", "0\n").withTargets().withResult("oob-restore", "0\n")

			var out bytes.Buffer

			h.env.Stdout = &out

			assert.Equal(t, 2, replica.Main(tool, steps(), argv(name), h.env), name)
			assert.Contains(t, out.String(), replica.ErrPrecondition.Error(), name)
			assert.Equal(t, "2\n", string(h.fs.Files[filepath.Join(work, replica.ResultsDir, name)]), name)
			assert.Empty(t, h.aws.Calls, name)
		}
	})

	t.Run("同じ余分な ingress の応答で、登録名 endpoints は 1、oob-verify は 0（規則を確かめるのは endpoints だけ）", func(t *testing.T) {
		t.Parallel()

		for name, want := range map[string]int{"endpoints": 1, "oob-verify": 0} {
			r := responses(t)
			r[kRules(secretReadSG)] = ruleList(t, ingress("5", secretReadSG, appSG), ingress("9", secretReadSG, batchSG))

			h := newHarness(t, r).withRecord(t, testRecord()).withResult("oob-restore", "0\n")

			var out bytes.Buffer

			h.env.Stdout = &out

			assert.Equal(t, want, replica.Main(tool, steps(), argv(name), h.env), name+": "+out.String())
			assertPublic(t, out.String())
		}
	})

	// 実在の形の値。壊れた応答の中にだけ在り、公開の出力に出てはならない。
	const (
		strayAccount  = "222222222222"
		strayEndpoint = "vpce-0f00000000000000f"
		strayARN      = "arn:aws:sts::" + strayAccount + ":assumed-role/tabp-sandbox-ci-integration/x"
	)

	strayEps := func(t *testing.T) replicatest.Result {
		t.Helper()

		m := eps(t)
		m["logs"]["VpcEndpointId"], m["logs"]["VpcId"] = strayEndpoint, otherVPC

		return endpointList(t, m)
	}
	strayCaller := replicatest.Result{Out: `{"Account":"` + account + `","Arn":"` + strayARN + `"}`}
	strayPlan := func(t *testing.T) string {
		t.Helper()

		l := logsChange()
		beforeOf(l)["id"] = map[string]string{"id": strayEndpoint, "arn": strayARN}
		afterOf(l)["id"] = beforeOf(l)["id"]

		return planJSON(t, l, s3Change())
	}

	for name, c := range map[string]struct {
		step string
		prep func(t *testing.T, h *harness)
		tf   func(t *testing.T) []replicatest.TFStep
		// calls は、段が、仕込んだ応答を読むまでに起動する aws の要求。want は、段が返す固定の文のセンチネル。
		calls []string
		want  error
	}{
		"endpoints: 別の VPC の endpoint": {"endpoints", func(t *testing.T, h *harness) { h.aws.Responses[kEndpoints] = strayEps(t) }, nil, []string{kEndpoints}, replica.ErrResponse},
		"endpoints: 別の Security Group の規則": {"endpoints", func(t *testing.T, h *harness) {
			h.aws.Responses[kRules(imagePullSG)] = ruleList(t, ingress("1", imagePullSG, appSG), ingress("9", defaultSG, batchSG))
		}, nil, []string{kEndpoints, kRules(imagePullSG)}, replica.ErrResponse},
		"policy: Arn のアカウントが違う呼び手": {"policy", func(_ *testing.T, h *harness) { h.aws.Responses[kCaller] = strayCaller }, nil, []string{kCaller}, replica.ErrResponse},
		"policy: 壊れた PolicyDocument": {"policy", func(t *testing.T, h *harness) {
			h.aws.Responses[kEndpoints] = endpointList(t, func() map[string]map[string]any {
				m := eps(t)
				m["s3"]["PolicyDocument"] = `{"Statement":[{"Resource":{"` + strayARN + `":"` + thisRun + `"}}]}`

				return m
			}())
		}, nil, []string{kCaller, kEndpoints}, replica.ErrResponse},
		"alarm: 名指していない名前の alarm": {"alarm", func(t *testing.T, h *harness) {
			m := alarms()
			m["logs"]["AlarmName"] = pastRun + "-sandbox-vpce-logs-packets-dropped"
			h.aws.Responses[kAlarms()] = alarmList(t, m)
		}, nil, []string{kCaller, kEndpoints, kAlarms()}, replica.ErrResponse},
		"deny: Arn のアカウントが違う呼び手":        {"deny", func(_ *testing.T, h *harness) { h.aws.Responses[kCaller] = strayCaller }, nil, []string{kCaller}, replica.ErrResponse},
		"oob-inject: 別の VPC の endpoint": {"oob-inject", func(t *testing.T, h *harness) { h.aws.Responses[kEndpoints] = strayEps(t) }, nil, []string{kEndpoints}, replica.ErrResponse},
		"oob-plan: ID の形の外の値を持つ ID の file（terraform を起動しない）": {"oob-plan", func(_ *testing.T, h *harness) {
			h.fs.Files[targetsPath] = []byte(`{"run":"` + thisRun + `","interface":"` + strayARN + `","gateway":"` + strayEndpoint + `"}`)
		}, nil, nil, replica.ErrPrecondition},
		"oob-restore: 前の run の名前を持つ ID の file（terraform を起動しない）": {"oob-restore", func(_ *testing.T, h *harness) {
			h.fs.Files[targetsPath] = []byte(strings.Replace(targetsJSON, thisRun, pastRun, 1))
		}, nil, nil, replica.ErrPrecondition},
		"oob-plan: 変更の前の id が文字列でない show": {"oob-plan", nil, func(t *testing.T) []replicatest.TFStep {
			t.Helper()

			return []replicatest.TFStep{tfPlan(planPath, 2), tfShow(planPath, strayPlan(t))}
		}, nil, replica.ErrResponse},
		"oob-restore: 変更の前の id が文字列でない show": {"oob-restore", nil, func(t *testing.T) []replicatest.TFStep {
			t.Helper()

			return []replicatest.TFStep{tfPlan(restorePath, 2), tfShow(restorePath, strayPlan(t))}
		}, nil, replica.ErrResponse},
		"oob-verify: 別の VPC の endpoint": {"oob-verify", func(t *testing.T, h *harness) { h.aws.Responses[kEndpoints] = strayEps(t) }, nil, []string{kEndpoints}, replica.ErrResponse},
	} {
		t.Run("枠を通して、壊れた応答（"+name+"）まで読み、結果は 2 で、公開の出力に、応答の ID・ARN・アカウント・run の名前を含まない", func(t *testing.T) {
			t.Parallel()

			var tf []replicatest.TFStep
			if c.tf != nil {
				tf = c.tf(t)
			}

			h := newHarness(t, denyResponses(t), tf...).withRecord(t, testRecord()).withResult("oob-inject", "0\n").withTargets().withResult("oob-restore", "0\n")
			if c.prep != nil {
				c.prep(t, h)
			}

			var out bytes.Buffer

			h.env.Stdout = &out

			assert.Equal(t, 2, replica.Main(tool, steps(), argv(c.step), h.env), out.String())
			assert.Equal(t, "2\n", string(h.fs.Files[filepath.Join(work, replica.ResultsDir, c.step)]))
			assert.Equal(t, c.calls, h.aws.Calls)
			assert.Equal(t, len(tf), h.tf.Used())
			assert.True(t, strings.HasSuffix(out.String(), ": "+c.want.Error()+"\n"), out.String())
			assert.Equal(t, 1, strings.Count(out.String(), "\n")-strings.Count(out.String(), "✅ "), "先に出た OK の行のほかは、固定の文の1行だけ")
			replicatest.AssertPublic(t, out.String(), append([]string{strayAccount, "vpce-0f", "assumed-role"}, forbidden...)...)
		})
	}
}
