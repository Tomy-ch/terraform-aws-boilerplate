package main

import (
	"bytes"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica/replicatest"
)

// stepOrder は、make の行（CI_TEST_PROBES_private-aws-access）が段を呼ぶ順。
var stepOrder = []string{"endpoints", "policy", "alarm", "deny", "oob-inject", "oob-plan", "oob-restore", "oob-verify"}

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

	// 写しと正本のずれの検査なので、実物の宣言を読む（ADR-0702 決定17 の但し書き）。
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

	t.Run("段ごとの flag は、make の行が渡すものと同じ", func(t *testing.T) {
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
				h.withResult("oob-inject", "0\n")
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

			h := newHarness(t, nil, tf...).withRecord(t, testRecord()).withResult("oob-inject", "0\n")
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
			h := newHarness(t, nil).withResult("oob-inject", "0\n")

			var out bytes.Buffer

			h.env.Stdout = &out

			assert.Equal(t, 2, replica.Main(tool, steps(), argv(name), h.env), name)
			assert.Contains(t, out.String(), replica.ErrPrecondition.Error(), name)
			assert.Equal(t, "2\n", string(h.fs.Files[filepath.Join(work, replica.ResultsDir, name)]), name)
			assert.Empty(t, h.aws.Calls, name)
		}
	})
}
