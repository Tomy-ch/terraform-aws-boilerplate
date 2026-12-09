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

func Test_steps(t *testing.T) {
	t.Parallel()

	// 写しと正本のずれの検査なので、実物の宣言を読む（ADR-0702 決定17 の但し書き）。
	t.Run("段の集合は、実物の state-backend の宣言の probes と同じ", func(t *testing.T) {
		t.Parallel()

		decl, err := replica.ReadDeclaration(os.ReadFile, filepath.Join("..", "replica-test", "expected", "state-backend.json"))
		require.NoError(t, err)
		require.NotEmpty(t, decl.Probes)

		assert.ElementsMatch(t, decl.Probes, slices.Collect(maps.Keys(steps())))
	})

	t.Run("backend-write は、backend を書く構成（backend-write）を受け、ほかの段は fixture を受けない", func(t *testing.T) {
		t.Parallel()

		for name, s := range steps() {
			want := ""
			if name == "backend-write" {
				want = "backend-write"
			}

			assert.Equal(t, want, s.Fixture, name)
		}
	})

	t.Run("テストの宣言の probes も、同じ集合", func(t *testing.T) {
		t.Parallel()

		decl, err := replica.ReadDeclaration(func(string) ([]byte, error) { return []byte(declJSON), nil }, "decl.json")
		require.NoError(t, err)

		assert.ElementsMatch(t, decl.Probes, slices.Collect(maps.Keys(steps())))
	})

	t.Run("段ごとの flag は、make の行が渡すものと同じ", func(t *testing.T) {
		t.Parallel()

		got := map[string][]string{}
		for name, s := range steps() {
			got[name] = s.Flags
		}

		assert.Equal(t, map[string][]string{"backend-write": {"fixture"}, "e2e": {"region"}, "deny": {"region", "resident"}}, got)
	})

	t.Run("段ごとの道具は、段が起動するものと同じ（backend-write は terraform、e2e と deny は aws）", func(t *testing.T) {
		t.Parallel()

		got := map[string]replica.Tool{}
		for name, s := range steps() {
			got[name] = s.Tool
		}

		assert.Equal(t, map[string]replica.Tool{"backend-write": replica.ToolTerraform, "e2e": replica.ToolAWS, "deny": replica.ToolAWS}, got)
	})

	t.Run("枠を通して段を呼ぶと、段ごとの最初の起動へ進む", func(t *testing.T) {
		t.Parallel()

		bw := replicatest.TFStep{Dir: bwFixture, DataDir: bwDataDir, Err: replica.ErrTerraform, Args: []string{
			"init", "-input=false", "-lockfile=readonly", "-no-color", "-reconfigure",
			"-backend-config=bucket=" + stateBucket, "-backend-config=key=" + workloadStateKey, "-backend-config=region=" + region,
			"-backend-config=kms_key_id=" + ownKeyARN, "-backend-config=use_lockfile=true", "-backend-config=encrypt=true",
		}}

		for name, c := range map[string]struct {
			argv   []string
			tf     []replicatest.TFStep
			awsKey string
			aws    string
		}{
			"backend-write": {argv: []string{"backend-write", "-decl", "decl.json", "-run", thisRun, "-work", work, "-fixture", bwFixture}, tf: []replicatest.TFStep{bw}},
			"e2e": {
				argv:   []string{"e2e", "-decl", "decl.json", "-run", thisRun, "-work", work, "-region", region},
				awsKey: "s3api head-object " + stateBucket + " " + workloadStateKey,
				aws:    "s3api head-object --bucket " + stateBucket + " --key " + workloadStateKey + tail,
			},
			"deny": {
				argv:   []string{"deny", "-decl", "decl.json", "-run", thisRun, "-work", work, "-region", region, "-resident", residentName},
				awsKey: "kms describe-key alias/" + residentName + "-sandbox-tfstate",
				aws:    "kms describe-key --region " + region + " --key-id alias/" + residentName + "-sandbox-tfstate --output json",
			},
		} {
			h := newHarness(t, nil, c.tf...).withRecord(t, testRecord())
			want := replica.ErrTerraform

			if c.aws != "" {
				h.aws.Responses[c.awsKey] = replicatest.Result{Err: replica.ErrAWS}
				want = replica.ErrAWS
			}

			var out bytes.Buffer

			h.env.Stdout = &out

			assert.Equal(t, 2, replica.Main(tool, steps(), c.argv, h.env), name)
			assert.Contains(t, out.String(), want.Error(), name)
			assert.Equal(t, "2\n", string(h.fs.Files[filepath.Join(work, replica.ResultsDir, name)]), name)

			if c.aws != "" {
				assert.Equal(t, []string{c.aws}, h.aws.Calls, name)
			}
		}
	})

	t.Run("枠を通して段を呼ぶと、段の失敗の固定の文を、伏せずに出す", func(t *testing.T) {
		t.Parallel()

		for name, c := range map[string]struct {
			argv []string
			set  func(t *testing.T) *harness
			want string
		}{
			"e2e": {
				argv: []string{"e2e", "-decl", "decl.json", "-run", thisRun, "-work", work, "-region", region},
				set: func(t *testing.T) *harness {
					t.Helper()

					h := newHarness(t, e2eResponses(t)).withRecord(t, testRecord())
					h.fs.FailWrite[probePath] = true

					return h
				},
				want: "要求の本文を書けません",
			},
			"deny": {
				argv: []string{"deny", "-decl", "decl.json", "-run", thisRun, "-work", work, "-region", region, "-resident", residentName},
				set: func(t *testing.T) *harness {
					t.Helper()

					r := denyResponses(t)
					r["kms describe-key alias/tabp-sandbox-tfstate"] = replicatest.Result{Out: toJSON(t, map[string]any{"KeyMetadata": map[string]string{"KeyId": ownKey, "Arn": ownKeyARN}})}

					return newHarness(t, r).withRecord(t, testRecord())
				},
				want: "常駐の alias がこの run の鍵を指す",
			},
		} {
			h := c.set(t)

			var out bytes.Buffer

			h.env.Stdout = &out

			assert.Equal(t, 2, replica.Main(tool, steps(), c.argv, h.env), name)
			assert.Contains(t, out.String(), c.want+": "+replica.ErrPrecondition.Error()+"\n", name)
			assert.NotContains(t, out.String(), replica.Withheld, name)
			assert.Equal(t, "2\n", string(h.fs.Files[filepath.Join(work, replica.ResultsDir, name)]), name)
		}
	})

	t.Run("枠を通して段を呼ぶと、前提の無い段は何も起動せず、結果に 2 を置く", func(t *testing.T) {
		t.Parallel()

		for name, argv := range map[string][]string{
			"backend-write": {"backend-write", "-decl", "decl.json", "-run", thisRun, "-work", work, "-fixture", bwFixture},
			"e2e":           {"e2e", "-decl", "decl.json", "-run", thisRun, "-work", work, "-region", region},
			"deny":          {"deny", "-decl", "decl.json", "-run", thisRun, "-work", work, "-region", region, "-resident", residentName},
		} {
			h := newHarness(t, nil)

			var out bytes.Buffer

			h.env.Stdout = &out

			assert.Equal(t, 2, replica.Main(tool, steps(), argv, h.env), name)
			assert.Contains(t, out.String(), replica.ErrPrecondition.Error(), name)
			assert.Equal(t, "2\n", string(h.fs.Files[filepath.Join(work, replica.ResultsDir, name)]), name)
			assert.Empty(t, h.aws.Calls, name)
		}
	})
}
