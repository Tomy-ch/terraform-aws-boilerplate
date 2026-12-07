package main

import (
	"bytes"
	"maps"
	"path/filepath"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
)

func Test_steps(t *testing.T) {
	t.Parallel()

	t.Run("段の集合は、state-backend の宣言の probes と同じ", func(t *testing.T) {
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
