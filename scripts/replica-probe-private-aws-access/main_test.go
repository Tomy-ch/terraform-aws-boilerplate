package main

import (
	"bytes"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica/replicatest"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

// stepOrder は、宣言の probes の段の順（検証の入口が段を起動する順）。
var stepOrder = []string{"endpoints", "policy", "alarm", "deny", "oob-inject", "oob-plan", "oob-restore", "oob-verify"}

var (
	errOutside = xerrors.New("テストが、許した根の外の実物の file に触ろうとした")
	// outsideCalls は、テストの間に、hostFiles が、一時ディレクトリの外の path で呼ばれた回数。
	outsideCalls atomic.Int64
)

// insideRoot は、path を整えた字面（filepath.Clean）と、その親 directory の実体の path（symlink を辿った先）が、root か、その下に
// 在るかを返す。root は実体の path で渡す。相対の path と、親を辿れない path（無い、読めない）は、外と同じに扱う。root
// そのものを指す path は、親が外なので外。
func insideRoot(root, path string) (string, bool) {
	clean := filepath.Clean(path)

	parent, err := filepath.EvalSymlinks(filepath.Dir(clean))
	if err != nil || !filepath.IsAbs(path) {
		return clean, false
	}

	rel, err := filepath.Rel(root, parent)

	return clean, err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// guarded は、host の操作を、insideRoot が root の内と言う path に限って通す fileOps を返す。host へは、insideRoot が判定に
// 使った、整えた字面を渡す（`link/..` を、OS に link の先から辿らせない）。外の path では、host を呼ばずに errOutside を返し、
// outside を1つ増やす。テストの path の取り違えを止めるもので、確かめと操作の間の、並行の差し替えは見ない。
func guarded(root string, host fileOps, outside *atomic.Int64) fileOps {
	admit := func(path string) (string, error) {
		clean, ok := insideRoot(root, path)
		if !ok {
			outside.Add(1)

			return "", errOutside
		}

		return clean, nil
	}

	return fileOps{
		Lstat: func(path string) (fs.FileInfo, error) {
			clean, err := admit(path)
			if err != nil {
				return nil, err
			}

			return host.Lstat(clean)
		},
		Unlink: func(path string) error {
			clean, err := admit(path)
			if err != nil {
				return err
			}

			return host.Unlink(clean)
		},
		Create: func(path string, data []byte) error {
			clean, err := admit(path)
			if err != nil {
				return err
			}

			return host.Create(clean, data)
		},
	}
}

// TestMain は、実物の file の操作（hostFiles）を、一時ディレクトリの実体の path の下に限って通す囲い（guarded）に替えてから、
// テストを走らせる。外の path で呼ばれれば、実物に触らずに errOutside を返し、1回でも在ればテストを失敗で終える。
func TestMain(m *testing.M) {
	root, err := filepath.EvalSymlinks(os.TempDir())
	if err != nil {
		fmt.Fprintln(os.Stderr, "❌ 一時ディレクトリの実体の path を読めない")
		os.Exit(2)
	}

	hostFiles = guarded(root, hostFiles, &outsideCalls)

	code := m.Run()

	if n := outsideCalls.Load(); n != 0 {
		fmt.Fprintf(os.Stderr, "❌ %v: %d 回\n", errOutside, n)

		code = 1
	}

	os.Exit(code)
}

// workOf は、段 step を枠（replica.Main）で通すテストの作業ディレクトリ。実物の file の操作に届く oob-inject は、ケースごとの
// t.TempDir() にする。
func workOf(t *testing.T, step string) string {
	t.Helper()

	if step == "oob-inject" {
		return t.TempDir()
	}

	return work
}

// argv は、make の行が段へ渡す引数。作業ディレクトリは w。
func argv(step, w string) []string {
	common := []string{step, "-decl", "decl.json", "-run", thisRun, "-work", w}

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

	t.Run("fixture を受ける段は、driver が複製を作った構成（replica）を受ける", func(t *testing.T) {
		t.Parallel()

		for name, s := range steps() {
			if slices.Contains(s.Flags, "fixture") {
				assert.Equal(t, "replica", s.Fixture, name)
			} else {
				assert.Empty(t, s.Fixture, name)
			}
		}
	})

	t.Run("テストの argv は、段ごとに、登録した flag の全部を渡す", func(t *testing.T) {
		t.Parallel()

		for name, s := range steps() {
			var got []string

			for _, a := range argv(name, work)[7:] {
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

			h := newHarness(t, r, tf...).in(workOf(t, name)).withRecord(t, testRecord())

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

			assert.Equal(t, 0, replica.Main(tool, steps(), argv(name, h.work), h.env), name+": "+out.String())
			assert.Equal(t, "0\n", string(h.fs.Files[filepath.Join(h.work, replica.ResultsDir, name)]), name)

			if name == "oob-inject" {
				written, err := os.ReadFile(h.targets())
				require.NoError(t, err)
				assert.JSONEq(t, targetsJSON, string(written))
				assert.True(t, strings.HasPrefix(h.work, filepath.Clean(os.TempDir())), "oob-inject の作業ディレクトリは、一時ディレクトリの下")
			}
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

			h := newHarness(t, nil, tf...).in(workOf(t, name)).withRecord(t, testRecord()).withResult("oob-inject", "0\n").withTargets().withResult("oob-restore", "0\n")
			if key, aws := first[name]; aws {
				h.aws.Responses[key] = replicatest.Result{Err: replica.ErrAWS}
			}

			var out bytes.Buffer

			h.env.Stdout = &out

			assert.Equal(t, 2, replica.Main(tool, steps(), argv(name, h.work), h.env), name)
			assert.Contains(t, out.String(), want.Error(), name)
			assert.Equal(t, "2\n", string(h.fs.Files[filepath.Join(h.work, replica.ResultsDir, name)]), name)

			if key, aws := first[name]; aws {
				assert.Equal(t, []string{key}, h.aws.Calls, name)
			}
		}
	})

	t.Run("枠を通して段を呼ぶと、記録の無い段は何も起動せず、結果に 2 を置く", func(t *testing.T) {
		t.Parallel()

		for _, name := range stepOrder {
			h := newHarness(t, nil).in(workOf(t, name)).withResult("oob-inject", "0\n").withTargets().withResult("oob-restore", "0\n")

			var out bytes.Buffer

			h.env.Stdout = &out

			assert.Equal(t, 2, replica.Main(tool, steps(), argv(name, h.work), h.env), name)
			assert.Contains(t, out.String(), replica.ErrPrecondition.Error(), name)
			assert.Equal(t, "2\n", string(h.fs.Files[filepath.Join(h.work, replica.ResultsDir, name)]), name)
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

			assert.Equal(t, want, replica.Main(tool, steps(), argv(name, h.work), h.env), name+": "+out.String())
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
	straySubnet := func(t *testing.T) replicatest.Result {
		t.Helper()

		m := spareSubnetItem()
		m["VpcId"], m["SubnetArn"] = otherVPC, strayARN

		return subnetList(t, m)
	}
	strayRoute := func(t *testing.T) replicatest.Result {
		t.Helper()

		m := spareRouteItem()
		m["VpcId"], m["OwnerId"] = otherVPC, strayAccount

		return routeTableList(t, m)
	}
	strayService := func(t *testing.T) replicatest.Result {
		t.Helper()

		m := serviceDetail("Interface", spareZone)
		m["ServiceName"], m["ServiceId"], m["Owner"] = "com.amazonaws.vpce.ap-northeast-1.vpce-svc-0f00000000000000f", strayEndpoint, strayAccount

		return serviceList(t, m)
	}
	strayCaller := replicatest.Result{Out: `{"Account":"` + account + `","Arn":"` + strayARN + `"}`}
	strayPlan := func(t *testing.T) string {
		t.Helper()

		l := logsChange()
		beforeOf(l)["id"] = map[string]string{"id": strayEndpoint, "arn": strayARN}
		afterOf(l)["id"] = beforeOf(l)["id"]

		return planJSON(t, l, s3Change())
	}

	const (
		wrongVPC    = "ec2 describe-vpc-endpoints: VpcId が、filter に使った VPC と違う: ❌ aws の応答を読めません\n"
		wrongCaller = "sts get-caller-identity: ❌ aws の応答を読めません\n"
		noTargets   = "oob-inject が書き換えた endpoint の ID を読めない: ❌ 前提が無いので、この目的の道具を起動しません\n"
		noPlanID    = "terraform show -json: endpoint の id か、関連付けの欄を読めない: ❌ aws の応答を読めません\n"
		wrongSubnet = "ec2 describe-subnets: ❌ aws の応答を読めません\n"
		wrongRoute  = "ec2 describe-route-tables: ❌ aws の応答を読めません\n"
		wrongZones  = "ec2 describe-vpc-endpoint-services: 名指した service でない要素か、型を読めない要素が在るか、interface 型の要素がちょうど1つでないか、AvailabilityZones を読めない: ❌ aws の応答を読めません\n"
	)

	// wantOut は、ケースごとの、公開の出力の全文（先に出る確かめの行と、最後の固定の文の行）。
	wantOut := map[string]string{
		"endpoints: 別の VPC の endpoint": wrongVPC,
		"endpoints: 別の Security Group の規則": "✅ ecr.api の endpoint は available で、関連付けは宣言とちょうど同じ\n" +
			"✅ ecr.dkr の endpoint は available で、関連付けは宣言とちょうど同じ\n" +
			"✅ logs の endpoint は available で、関連付けは宣言とちょうど同じ\n" +
			"✅ secretsmanager の endpoint は available で、関連付けは宣言とちょうど同じ\n" +
			"✅ s3 の endpoint は available で、関連付けは宣言とちょうど同じ\n" +
			"ec2 describe-security-group-rules: SecurityGroupRuleId か IsEgress が無いか、GroupId が filter と違う: ❌ aws の応答を読めません\n",
		"policy: Arn のアカウントが違う呼び手": wrongCaller,
		"policy: 壊れた PolicyDocument": "✅ ecr.api の endpoint policy は、宣言の文ちょうど1つ\n" +
			"✅ ecr.dkr の endpoint policy は、宣言の文ちょうど1つ\n" +
			"✅ logs の endpoint policy は、宣言の文ちょうど1つ\n" +
			"✅ secretsmanager の endpoint policy は、宣言の文ちょうど1つ\n" +
			"PolicyDocument: Resource が、文字列でも文字列の配列でもない: ❌ aws の応答を読めません\n",
		"alarm: 名指していない名前の alarm":                                "cloudwatch describe-alarms: AlarmName が、名指した名前でないか、重なっている: ❌ aws の応答を読めません\n",
		"deny: Arn のアカウントが違う呼び手":                                 wrongCaller,
		"oob-inject: 別の VPC の endpoint":                          wrongVPC,
		"oob-inject: 別の VPC の予備の subnet":                         wrongSubnet,
		"oob-inject: 別の VPC の予備の Route Table":                    wrongRoute,
		"oob-inject: 名指していない endpoint service":                   wrongZones,
		"oob-plan: ID の形の外の値を持つ ID の file（terraform を起動しない）":     noTargets,
		"oob-restore: 前の run の名前を持つ ID の file（terraform を起動しない）": noTargets,
		"oob-plan: 変更の前の id が文字列でない show":                        noPlanID,
		"oob-restore: 変更の前の id が文字列でない show":                     noPlanID,
		"oob-verify: 別の VPC の endpoint":                          wrongVPC,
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
		"deny: Arn のアカウントが違う呼び手":               {"deny", func(_ *testing.T, h *harness) { h.aws.Responses[kCaller] = strayCaller }, nil, []string{kCaller}, replica.ErrResponse},
		"oob-inject: 別の VPC の endpoint":        {"oob-inject", func(t *testing.T, h *harness) { h.aws.Responses[kEndpoints] = strayEps(t) }, nil, []string{kEndpoints}, replica.ErrResponse},
		"oob-inject: 別の VPC の予備の subnet":       {"oob-inject", func(t *testing.T, h *harness) { h.aws.Responses[kSpareSubnet] = straySubnet(t) }, nil, []string{kEndpoints, kSpareSubnet}, replica.ErrResponse},
		"oob-inject: 別の VPC の予備の Route Table":  {"oob-inject", func(t *testing.T, h *harness) { h.aws.Responses[kSpareRoute] = strayRoute(t) }, nil, []string{kEndpoints, kSpareSubnet, kSpareRoute}, replica.ErrResponse},
		"oob-inject: 名指していない endpoint service": {"oob-inject", func(t *testing.T, h *harness) { h.aws.Responses[kLogsService] = strayService(t) }, nil, []string{kEndpoints, kSpareSubnet, kSpareRoute, kLogsService}, replica.ErrResponse},
		"oob-plan: ID の形の外の値を持つ ID の file（terraform を起動しない）": {"oob-plan", func(_ *testing.T, h *harness) {
			h.fs.Files[h.targets()] = []byte(`{"run":"` + thisRun + `","interface":"` + strayARN + `","gateway":"` + strayEndpoint + `"}`)
		}, nil, nil, replica.ErrPrecondition},
		"oob-restore: 前の run の名前を持つ ID の file（terraform を起動しない）": {"oob-restore", func(_ *testing.T, h *harness) {
			h.fs.Files[h.targets()] = []byte(strings.Replace(targetsJSON, thisRun, pastRun, 1))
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

			h := newHarness(t, denyResponses(t), tf...).in(workOf(t, c.step)).withRecord(t, testRecord()).withResult("oob-inject", "0\n").withTargets().withResult("oob-restore", "0\n")
			if c.prep != nil {
				c.prep(t, h)
			}

			var out bytes.Buffer

			h.env.Stdout = &out

			assert.Equal(t, 2, replica.Main(tool, steps(), argv(c.step, h.work), h.env), out.String())
			assert.Equal(t, "2\n", string(h.fs.Files[filepath.Join(h.work, replica.ResultsDir, c.step)]))
			assert.Equal(t, c.calls, h.aws.Calls)
			assert.Equal(t, len(tf), h.tf.Used())
			assert.True(t, strings.HasSuffix(out.String(), ": "+c.want.Error()+"\n"), out.String())
			assert.Equal(t, wantOut[name], out.String(), "公開の出力の全文")
			replicatest.AssertPublic(t, out.String(), append([]string{strayAccount, "vpce-0f", "assumed-role"}, forbidden...)...)
		})
	}
}
