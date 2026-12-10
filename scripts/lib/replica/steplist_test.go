package replica_test

import (
	"bytes"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
)

func Test_listSteps(t *testing.T) {
	t.Parallel()

	steps := map[string]replica.Step{
		"oob-plan": {Flags: []string{"fixture"}, Fixture: "replica", Tool: replica.ToolTerraform, Run: ok},
		"deny":     {Flags: []string{"region", "resident"}, Tool: replica.ToolAWS, Run: ok},
		"e2e":      {Flags: []string{"region"}, Tool: replica.ToolAWS, Run: ok},
	}

	t.Run("段の登録を、名前の順の JSON で出して 0 で終える。結果の file は書かない", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		wrote := false
		env := replica.Env{Stdout: &out, WriteFile: func(string, []byte, os.FileMode) error { wrote = true; return nil }}

		require.Equal(t, 0, replica.Main(tool, steps, []string{replica.ListCommand}, env))
		assert.JSONEq(t, `{"steps":[`+
			`{"name":"deny","flags":["region","resident"]},`+
			`{"name":"e2e","flags":["region"]},`+
			`{"name":"oob-plan","flags":["fixture"],"fixture":"replica"}]}`, out.String())
		assert.False(t, wrote)
	})

	t.Run("出した JSON を ParseSteps が同じ登録に読み戻す", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		require.Equal(t, 0, replica.Main(tool, steps, []string{replica.ListCommand}, replica.Env{Stdout: &out}))

		got, err := replica.ParseSteps(out.Bytes())
		require.NoError(t, err)
		assert.Equal(t, []replica.StepSpec{
			{Name: "deny", Flags: []string{"region", "resident"}},
			{Name: "e2e", Flags: []string{"region"}},
			{Name: "oob-plan", Flags: []string{"fixture"}, Fixture: "replica"},
		}, got)
	})

	t.Run("登録の区分（前・欄なし・後）を JSON に出し、ParseSteps が同じ区分に読み戻す", func(t *testing.T) {
		t.Parallel()

		phased := map[string]replica.Step{
			"before": {When: replica.WhenPre, Flags: []string{"region"}, Tool: replica.ToolAWS, Run: ok},
			"e2e":    {Flags: []string{"region"}, Tool: replica.ToolAWS, Run: ok},
			"after":  {When: replica.WhenPost, Flags: []string{"region"}, Tool: replica.ToolAWS, Run: ok},
		}

		var out bytes.Buffer

		require.Equal(t, 0, replica.Main(tool, phased, []string{replica.ListCommand}, replica.Env{Stdout: &out}))
		assert.JSONEq(t, `{"steps":[`+
			`{"name":"after","when":"post","flags":["region"]},`+
			`{"name":"before","when":"pre","flags":["region"]},`+
			`{"name":"e2e","flags":["region"]}]}`, out.String())

		got, err := replica.ParseSteps(out.Bytes())
		require.NoError(t, err)
		assert.Equal(t, []string{replica.WhenPost, replica.WhenPre, replica.WhenProbe}, []string{got[0].When, got[1].When, got[2].When})
	})

	t.Run("区分が形の外の登録は、何も出さずに 2", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		bad := map[string]replica.Step{"e2e": {When: "before", Flags: []string{"region"}, Tool: replica.ToolAWS, Run: ok}}
		assert.Equal(t, 2, replica.Main(tool, bad, []string{replica.ListCommand}, replica.Env{Stdout: &out}))
		assert.NotContains(t, out.String(), `"steps"`)
	})

	t.Run("引数が続けば、何も出さずに 2", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		assert.Equal(t, 2, replica.Main(tool, steps, []string{replica.ListCommand, "-decl", "x"}, replica.Env{Stdout: &out}))
		assert.NotContains(t, out.String(), `"steps"`)
	})

	t.Run("登録が形に当たらなければ、何も出さずに 2", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		bad := map[string]replica.Step{"oob-plan": {Flags: []string{"fixture"}, Tool: replica.ToolTerraform, Run: ok}}
		assert.Equal(t, 2, replica.Main(tool, bad, []string{replica.ListCommand}, replica.Env{Stdout: &out}))
		assert.NotContains(t, out.String(), `"steps"`)
	})

	t.Run("出力を書けなければ 2", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, 2, replica.Main(tool, steps, []string{replica.ListCommand}, replica.Env{Stdout: failingWriter{}}))
	})
}

func TestParseSteps(t *testing.T) {
	t.Parallel()

	t.Run("出力の順のまま返す", func(t *testing.T) {
		t.Parallel()

		got, err := replica.ParseSteps([]byte(`{"steps":[{"name":"e2e","flags":[]},{"name":"backend-write","flags":["fixture"],"fixture":"backend-write"}]}`))
		require.NoError(t, err)
		assert.Equal(t, []replica.StepSpec{
			{Name: "e2e", Flags: []string{}},
			{Name: "backend-write", Flags: []string{"fixture"}, Fixture: "backend-write"},
		}, got)
	})

	for name, raw := range map[string]string{
		"空":           ``,
		"JSON でない":    `steps`,
		"段が0件":        `{"steps":[]}`,
		"steps の欄が無い": `{}`,
		"知らない欄":       `{"steps":[{"name":"e2e","flags":[],"tool":"aws"}]}`,
		"JSON の後ろに続き": `{"steps":[{"name":"e2e","flags":[]}]} {}`,
		"JSON の後ろに閉じ括弧が1つ余る":             `{"steps":[{"name":"e2e","flags":[]}]}}`,
		"大文字の STEPS の鍵が並ぶ":               `{"steps":[{"name":"x","flags":[]}],"STEPS":[{"name":"e2e","flags":[]}]}`,
		"段の flags と FLAGS が並ぶ":           `{"steps":[{"name":"e2e","flags":["region"],"FLAGS":[]}]}`,
		"長い s（U+017F）で綴った steps の鍵が並ぶ":   `{"steps":[{"name":"x","flags":[]}],"\u017fteps":[{"name":"e2e","flags":[]}]}`,
		"steps の鍵が2つ":                    `{"steps":[{"name":"x","flags":[]}],"steps":[{"name":"e2e","flags":[]}]}`,
		"名前の重なり":                         `{"steps":[{"name":"e2e","flags":[]},{"name":"e2e","flags":["region"]}]}`,
		"名前が形の外":                         `{"steps":[{"name":"E2E","flags":[]}]}`,
		"区分が形の外":                         `{"steps":[{"name":"e2e","when":"before","flags":[]}]}`,
		"区分が文字列でない":                      `{"steps":[{"name":"e2e","when":1,"flags":[]}]}`,
		"区分を null で書く":                   `{"steps":[{"name":"e2e","when":null,"flags":[]}]}`,
		"区分を空文字で書く":                      `{"steps":[{"name":"e2e","when":"","flags":[]}]}`,
		"名前が driver の段":                  `{"steps":[{"name":"residue","flags":[]}]}`,
		"名前が段の登録を出す目的":                   `{"steps":[{"name":"steps","flags":[]}]}`,
		"知らない flag":                      `{"steps":[{"name":"e2e","flags":["zone"]}]}`,
		"flag の重なり":                      `{"steps":[{"name":"e2e","flags":["region","region"]}]}`,
		"fixture の flag に directory が無い": `{"steps":[{"name":"oob","flags":["fixture"]}]}`,
		"fixture の flag が無いのに directory": `{"steps":[{"name":"oob","flags":[],"fixture":"replica"}]}`,
		"fixture の directory が path を含む": `{"steps":[{"name":"oob","flags":["fixture"],"fixture":"../replica"}]}`,
	} {
		t.Run(name+"は ErrSteps", func(t *testing.T) {
			t.Parallel()

			_, err := replica.ParseSteps([]byte(raw))
			require.ErrorIs(t, err, replica.ErrSteps)
		})
	}
}

func Test_reservedStep(t *testing.T) {
	t.Parallel()

	for name, want := range map[string]bool{
		"apply": true, "present": true, "drift": true, "destroy-not-empty": true, "empty-versions": true, "destroy-clean": true,
		"residue": true, "steps": true, "e2e": false, "steps-x": false, "": false,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, want, replica.ReservedStep(name))
		})
	}
}

func TestStepSpec_invalid(t *testing.T) {
	t.Parallel()

	for name, s := range map[string]replica.StepSpec{
		"flag の無い段":              {Name: "e2e"},
		"region と resident を持つ段": {Name: "deny", Flags: []string{"region", "resident"}},
		"fixture を持つ段":           {Name: "oob-plan", Flags: []string{"fixture"}, Fixture: "replica"},
		"作る前の段":                  {Name: "preflight", When: replica.WhenPre},
		"destroy の後の段":           {Name: "removed", When: replica.WhenPost},
	} {
		t.Run(name+"は空文字", func(t *testing.T) {
			t.Parallel()

			assert.Empty(t, s.Invalid())
		})
	}

	for name, c := range map[string]struct {
		spec replica.StepSpec
		want string
	}{
		"名前が形の外":               {replica.StepSpec{Name: "E2E"}, "段の名前"},
		"名前が driver の段":        {replica.StepSpec{Name: "drift"}, "段の名前"},
		"名前が段の登録を出す目的":         {replica.StepSpec{Name: "steps"}, "段の名前"},
		"知らない flag":            {replica.StepSpec{Name: "e2e", Flags: []string{"work"}}, "e2e の flags"},
		"flag の重なり":            {replica.StepSpec{Name: "e2e", Flags: []string{"region", "region"}}, "e2e の flags"},
		"fixture の flag だけ":    {replica.StepSpec{Name: "oob", Flags: []string{"fixture"}}, "oob の fixture は"},
		"directory だけ":         {replica.StepSpec{Name: "oob", Fixture: "replica"}, "oob の fixture は"},
		"directory が path を含む": {replica.StepSpec{Name: "oob", Flags: []string{"fixture"}, Fixture: "a/b"}, "directory の名前の形の外"},
		"区分が形の外":               {replica.StepSpec{Name: "e2e", When: "before"}, "e2e の when"},
	} {
		t.Run(name+"は理由を返す", func(t *testing.T) {
			t.Parallel()

			assert.Contains(t, c.spec.Invalid(), c.want)
		})
	}
}

func Test_specs(t *testing.T) {
	t.Parallel()

	t.Run("名前の順に、flag と fixture の写しを返す", func(t *testing.T) {
		t.Parallel()

		flags := []string{"fixture"}
		steps := map[string]replica.Step{
			"z": {Tool: replica.ToolAWS, Run: ok},
			"a": {Flags: flags, Fixture: "replica", Tool: replica.ToolTerraform, Run: ok},
		}

		got := replica.Specs(steps)
		assert.Equal(t, []replica.StepSpec{{Name: "a", Flags: []string{"fixture"}, Fixture: "replica"}, {Name: "z"}}, got)

		got[0].Flags[0] = "region"
		assert.Equal(t, []string{"fixture"}, flags)
	})

	t.Run("登録が空なら空", func(t *testing.T) {
		t.Parallel()

		assert.Empty(t, replica.Specs(nil))
	})
}
