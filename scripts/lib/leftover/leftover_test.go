package leftover

import (
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	keyID = "1234abcd-12ab-34cd-56ef-1234567890ab"
	at    = `"generated_at":"2026-12-06T00:00:00Z",`
	kd    = `"kinds":{"s3-bucket":"nuke","kms-key":"schedule","kms-alias":"nuke","iam-role":"nuke"},`
	tg    = `,"tags":{"run_key":"tabp:run","run_prefix":"itsb","run_max_length":16,"usecase_key":"tabp:usecase","usecase":"state-backend"}`
)

func validTags() Tags {
	return Tags{RunKey: "tabp:run", RunPrefix: "itsb", RunMaxLength: 16, UsecaseKey: "tabp:usecase", Usecase: "state-backend"}
}

func validKinds() map[string]string {
	return map[string]string{"s3-bucket": "nuke", "kms-key": "schedule", "kms-alias": "nuke", "iam-role": "nuke"}
}

func empty() map[string][]string {
	return map[string][]string{"s3-bucket": {}, "kms-key": {}, "kms-alias": {}, "iam-role": {}}
}

var generatedAt = time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)

func valid() Set {
	return Set{
		GeneratedAt: generatedAt,
		Region:      "ap-northeast-1",
		Kinds:       validKinds(),
		Deletable: map[string][]string{
			"s3-bucket": {"itsbabc1-sandbox-tfstate-111111111111-ap-northeast-1-an"},
			"iam-role":  {"itsbabc1-sandbox-ci-plan"},
			"kms-alias": {"alias/itsbabc1-sandbox-tfstate"},
			"kms-key":   {keyID},
		},
		AliasTargets: map[string]string{"alias/itsbabc1-sandbox-tfstate": keyID},
		Undeletable:  map[string]int{"kms-key": 1},
		Tags:         validTags(),
	}
}

func TestMarshal(t *testing.T) {
	t.Parallel()

	t.Run("組んだものを Parse が同じ値で読む", func(t *testing.T) {
		t.Parallel()
		raw, err := Marshal(valid())
		require.NoError(t, err)
		got, err := Parse(raw)
		require.NoError(t, err)
		assert.Equal(t, valid(), got)
	})

	t.Run("空の欄は空の配列として組む", func(t *testing.T) {
		t.Parallel()
		raw, err := Marshal(Set{GeneratedAt: generatedAt, Region: "us-east-1", Kinds: validKinds(), Deletable: empty(), AliasTargets: map[string]string{}, Undeletable: map[string]int{}, Tags: validTags()})
		require.NoError(t, err)
		assert.JSONEq(t, `{`+at+`"region":"us-east-1",`+kd+`"deletable":{"s3-bucket":[],"kms-key":[],"kms-alias":[],"iam-role":[]},"alias_targets":{},"undeletable":{}`+tg+`}`, string(raw))
	})

	t.Run("時刻は RFC3339 の UTC で組む", func(t *testing.T) {
		t.Parallel()
		raw, err := Marshal(valid())
		require.NoError(t, err)
		assert.Contains(t, string(raw), at)
	})

	t.Run("UTC でない時刻を組まない", func(t *testing.T) {
		t.Parallel()
		s := valid()
		s.GeneratedAt = generatedAt.In(time.FixedZone("JST", 9*60*60))
		_, err := Marshal(s)
		require.ErrorIs(t, err, ErrShape)
	})

	t.Run("欠けた欄を組まない", func(t *testing.T) {
		t.Parallel()
		s := valid()
		s.Deletable["kms-key"] = nil
		_, err := Marshal(s)
		require.ErrorIs(t, err, ErrShape)
	})
}

func TestParse(t *testing.T) {
	t.Parallel()

	for name, raw := range map[string]string{
		"JSON でない":        `{`,
		"2つ目の値":           `{"generated_at":"2026-12-06T00:00:00Z","region":"us-east-1",` + kd + `"deletable":{"s3-bucket":[],"kms-key":[],"kms-alias":[],"iam-role":[]},"alias_targets":{},"undeletable":{}` + tg + `}{}`,
		"知らない欄":           `{"generated_at":"2026-12-06T00:00:00Z","region":"us-east-1",` + kd + `"deletable":{"s3-bucket":[],"kms-key":[],"kms-alias":[],"iam-role":[]},"alias_targets":{},"undeletable":{}` + tg + `,"x":1}`,
		"欠けた欄":            `{"generated_at":"2026-12-06T00:00:00Z","region":"us-east-1",` + kd + `"deletable":{"s3-bucket":[],"kms-alias":[],"iam-role":[]},"alias_targets":{},"undeletable":{}` + tg + `}`,
		"null の欄":         `{"generated_at":"2026-12-06T00:00:00Z","region":"us-east-1",` + kd + `"deletable":{"s3-bucket":null,"kms-key":[],"kms-alias":[],"iam-role":[]},"alias_targets":{},"undeletable":{}` + tg + `}`,
		"region の形":       `{"generated_at":"2026-12-06T00:00:00Z","region":"Tokyo",` + kd + `"deletable":{"s3-bucket":[],"kms-key":[],"kms-alias":[],"iam-role":[]},"alias_targets":{},"undeletable":{}` + tg + `}`,
		"Bucket の形":       `{"generated_at":"2026-12-06T00:00:00Z","region":"us-east-1",` + kd + `"deletable":{"s3-bucket":["A_B"],"kms-key":[],"kms-alias":[],"iam-role":[]},"alias_targets":{},"undeletable":{}` + tg + `}`,
		"Bucket の重なり":     `{"generated_at":"2026-12-06T00:00:00Z","region":"us-east-1",` + kd + `"deletable":{"s3-bucket":["abc","abc"],"kms-key":[],"kms-alias":[],"iam-role":[]},"alias_targets":{},"undeletable":{}` + tg + `}`,
		"role の形":         `{"generated_at":"2026-12-06T00:00:00Z","region":"us-east-1",` + kd + `"deletable":{"s3-bucket":[],"kms-key":[],"kms-alias":[],"iam-role":["a b"]},"alias_targets":{},"undeletable":{}` + tg + `}`,
		"鍵の ID の形":        `{"generated_at":"2026-12-06T00:00:00Z","region":"us-east-1",` + kd + `"deletable":{"s3-bucket":[],"kms-key":["alias/x"],"kms-alias":[],"iam-role":[]},"alias_targets":{},"undeletable":{}` + tg + `}`,
		"alias の名前の形":     `{"generated_at":"2026-12-06T00:00:00Z","region":"us-east-1",` + kd + `"deletable":{"s3-bucket":[],"kms-key":[],"kms-alias":["x"],"iam-role":[]},"alias_targets":{"x":"` + keyID + `"},"undeletable":{}` + tg + `}`,
		"alias の参照先の形":    `{"generated_at":"2026-12-06T00:00:00Z","region":"us-east-1",` + kd + `"deletable":{"s3-bucket":[],"kms-key":[],"kms-alias":["alias/x"],"iam-role":[]},"alias_targets":{"alias/x":"x"},"undeletable":{}` + tg + `}`,
		"alias の重なり":      `{"generated_at":"2026-12-06T00:00:00Z","region":"us-east-1",` + kd + `"deletable":{"s3-bucket":[],"kms-key":[],"kms-alias":["alias/x","alias/x"],"iam-role":[]},"alias_targets":{"alias/x":"` + keyID + `"},"undeletable":{}` + tg + `}`,
		"消さない余剰の知らない種類":   `{"generated_at":"2026-12-06T00:00:00Z","region":"us-east-1",` + kd + `"deletable":{"s3-bucket":[],"kms-key":[],"kms-alias":[],"iam-role":[]},"alias_targets":{},"undeletable":{"ec2-instance":1}` + tg + `}`,
		"消さない余剰の0件":       `{"generated_at":"2026-12-06T00:00:00Z","region":"us-east-1",` + kd + `"deletable":{"s3-bucket":[],"kms-key":[],"kms-alias":[],"iam-role":[]},"alias_targets":{},"undeletable":{"kms-key":0}` + tg + `}`,
		"時刻が無い":           `{"region":"us-east-1",` + kd + `"deletable":{"s3-bucket":[],"kms-key":[],"kms-alias":[],"iam-role":[]},"alias_targets":{},"undeletable":{}` + tg + `}`,
		"時刻が null":        `{"generated_at":null,"region":"us-east-1",` + kd + `"deletable":{"s3-bucket":[],"kms-key":[],"kms-alias":[],"iam-role":[]},"alias_targets":{},"undeletable":{}` + tg + `}`,
		"時刻が RFC3339 でない": `{"generated_at":"2026-12-06 00:00:00","region":"us-east-1",` + kd + `"deletable":{"s3-bucket":[],"kms-key":[],"kms-alias":[],"iam-role":[]},"alias_targets":{},"undeletable":{}` + tg + `}`,
		"時刻が UTC でない":     `{"generated_at":"2026-12-06T09:00:00+09:00","region":"us-east-1",` + kd + `"deletable":{"s3-bucket":[],"kms-key":[],"kms-alias":[],"iam-role":[]},"alias_targets":{},"undeletable":{}` + tg + `}`,
		"tag が無い":         `{"generated_at":"2026-12-06T00:00:00Z","region":"us-east-1",` + kd + `"deletable":{"s3-bucket":[],"kms-key":[],"kms-alias":[],"iam-role":[]},"alias_targets":{},"undeletable":{}}`,
		"tag の知らない欄":      `{"generated_at":"2026-12-06T00:00:00Z","region":"us-east-1",` + kd + `"deletable":{"s3-bucket":[],"kms-key":[],"kms-alias":[],"iam-role":[]},"alias_targets":{},"undeletable":{},"tags":{"run_key":"tabp:run","run_prefix":"itsb","run_max_length":16,"usecase_key":"tabp:usecase","usecase":"state-backend","x":1}}`,
		"時刻が +00:00":      `{"generated_at":"2026-12-06T00:00:00+00:00","region":"us-east-1",` + kd + `"deletable":{"s3-bucket":[],"kms-key":[],"kms-alias":[],"iam-role":[]},"alias_targets":{},"undeletable":{}` + tg + `}`,
	} {
		t.Run(name+"なら ErrShape", func(t *testing.T) {
			t.Parallel()
			_, err := Parse([]byte(raw))
			require.ErrorIs(t, err, ErrShape)
		})
	}

	t.Run("alias_targets の欄が欠けた作業ファイルは、alias が0件でも ErrShape", func(t *testing.T) {
		t.Parallel()

		_, err := Parse([]byte(`{` + at + `"region":"us-east-1",` + kd + `"deletable":{"s3-bucket":[],"kms-key":[],"kms-alias":[],"iam-role":[]},"undeletable":{}` + tg + `}`))
		require.ErrorIs(t, err, ErrShape)
	})

	t.Run("形の崩れた種類が2つ在っても、理由は名前の順で最初の種類", func(t *testing.T) {
		t.Parallel()

		for range 20 {
			s := valid()
			s.Deletable["s3-bucket"] = []string{"A_B"}
			s.Deletable["iam-role"] = []string{"a b"}

			assert.Equal(t, "deletable の iam-role", s.invalid())
		}
	})

	t.Run("Z の時刻を UTC で読む", func(t *testing.T) {
		t.Parallel()
		raw := strings.Replace(`{"region":"us-east-1",`+kd+`"deletable":{"s3-bucket":[],"kms-key":[],"kms-alias":[],"iam-role":[]},"alias_targets":{},"undeletable":{}`+tg+`}`, `{`, `{`+at, 1)
		s, err := Parse([]byte(raw))
		require.NoError(t, err)
		assert.Equal(t, generatedAt, s.GeneratedAt)
		assert.Equal(t, time.UTC, s.GeneratedAt.Location())
	})

	// 作業ファイルの値は、公開の面へ出る error へ写さない。
	for name, raw := range map[string]string{
		"消さない余剰の知らない種類": `{"generated_at":"2026-12-06T00:00:00Z","region":"us-east-1",` + kd + `"deletable":{"s3-bucket":[],"kms-key":[],"kms-alias":[],"iam-role":[]},"alias_targets":{},"undeletable":{"itsb-secret-name":1}` + tg + `}`,
		"Bucket の形": `{"generated_at":"2026-12-06T00:00:00Z","region":"us-east-1",` + kd + `"deletable":{"s3-bucket":["itsb-secret_name"],"kms-key":[],"kms-alias":[],"iam-role":[]},"alias_targets":{},"undeletable":{}` + tg + `}`,
		"region の形": `{"generated_at":"2026-12-06T00:00:00Z","region":"itsb-secret-name",` + kd + `"deletable":{"s3-bucket":[],"kms-key":[],"kms-alias":[],"iam-role":[]},"alias_targets":{},"undeletable":{}` + tg + `}`,
	} {
		t.Run(name+"の error は値を含まない", func(t *testing.T) {
			t.Parallel()
			_, err := Parse([]byte(raw))
			require.ErrorIs(t, err, ErrShape)
			assert.NotContains(t, err.Error(), "secret")
		})
	}
}

func TestRead(t *testing.T) {
	t.Parallel()

	const work = "/work"

	files := func(t *testing.T, result string) map[string][]byte {
		t.Helper()

		raw, err := Marshal(valid())
		require.NoError(t, err)

		return map[string][]byte{filepath.Join(work, "results", Step): []byte(result), filepath.Join(work, File): raw}
	}

	read := func(m map[string][]byte, now time.Time) (Set, []byte, error) {
		return Read(func(path string) ([]byte, error) {
			b, ok := m[path]
			if !ok {
				return nil, os.ErrNotExist
			}

			return b, nil
		}, work, now)
	}

	for _, result := range []string{"0\n", "1\n"} {
		t.Run("結果が "+strings.TrimSpace(result)+" なら余剰と読んだバイト列を返す", func(t *testing.T) {
			t.Parallel()

			m := files(t, result)
			s, raw, err := read(m, generatedAt)
			require.NoError(t, err)
			assert.Equal(t, valid(), s)
			assert.Equal(t, m[filepath.Join(work, File)], raw)
		})
	}

	t.Run("時刻の窓の両側: ちょうど TTL 前は読み、1秒古ければ ErrStale", func(t *testing.T) {
		t.Parallel()

		require.Equal(t, time.Hour, TTL, "TTL は掃除の job の中の前の目的が書いたものだけを通す1時間")

		_, _, err := read(files(t, "0\n"), generatedAt.Add(TTL))
		require.NoError(t, err)
		_, _, err = read(files(t, "0\n"), generatedAt.Add(TTL+time.Second))
		require.ErrorIs(t, err, ErrStale)
	})

	t.Run("時刻の窓の両側: 分けた時刻ちょうどは読み、1秒先なら ErrStale", func(t *testing.T) {
		t.Parallel()

		_, _, err := read(files(t, "0\n"), generatedAt)
		require.NoError(t, err)
		_, _, err = read(files(t, "0\n"), generatedAt.Add(-time.Second))
		require.ErrorIs(t, err, ErrStale)
	})

	for name, result := range map[string]string{"2（照合が途中で落ちた）": "2\n", "空": "", "数でない": "x\n"} {
		t.Run("結果が"+name+"なら、作業ファイルを読まずに ErrNotDone", func(t *testing.T) {
			t.Parallel()

			_, _, err := read(files(t, result), generatedAt)
			require.ErrorIs(t, err, ErrNotDone)
		})
	}

	t.Run("結果が無ければ ErrNotDone", func(t *testing.T) {
		t.Parallel()

		m := files(t, "0\n")
		delete(m, filepath.Join(work, "results", Step))
		_, _, err := read(m, generatedAt)
		require.ErrorIs(t, err, ErrNotDone)
	})

	t.Run("作業ファイルが無ければ ErrShape", func(t *testing.T) {
		t.Parallel()

		m := files(t, "0\n")
		delete(m, filepath.Join(work, File))
		_, _, err := read(m, generatedAt)
		require.ErrorIs(t, err, ErrShape)
	})

	t.Run("作業ファイルの形が崩れていれば ErrShape", func(t *testing.T) {
		t.Parallel()

		m := files(t, "0\n")
		m[filepath.Join(work, File)] = []byte(`{"region":"ap-northeast-1"}`)
		_, _, err := read(m, generatedAt)
		require.ErrorIs(t, err, ErrShape)
	})
}

func TestSet_Count(t *testing.T) {
	t.Parallel()

	assert.Equal(t, 4, valid().Count())
	assert.Equal(t, 0, Set{}.Count())
}

func TestSet_IDs(t *testing.T) {
	t.Parallel()

	s := valid()
	s.Kinds["iam-role"] = "none"
	delete(s.Deletable, "iam-role")

	assert.Equal(t, []string{keyID}, s.IDs("kms-key"))
	assert.Nil(t, s.IDs("iam-role"), "消し方が none の種類")
	assert.Nil(t, s.IDs("ecr-repository"), "宣言に無い種類")
}

func TestSet_invalid(t *testing.T) {
	t.Parallel()

	t.Run("形に当たれば空文字", func(t *testing.T) {
		t.Parallel()
		assert.Empty(t, valid().invalid())
	})

	t.Run("消し方が none の種類は、消す側に list を持たず、消さない余剰にだけ数える", func(t *testing.T) {
		t.Parallel()

		s := valid()
		s.Kinds["iam-role"] = "none"
		delete(s.Deletable, "iam-role")
		s.Undeletable["iam-role"] = 2

		assert.Empty(t, s.invalid())
	})

	t.Run("alias を扱わない宣言は、参照先を持たない", func(t *testing.T) {
		t.Parallel()

		s := valid()
		delete(s.Kinds, "kms-alias")
		delete(s.Deletable, "kms-alias")
		s.AliasTargets = map[string]string{}

		assert.Empty(t, s.invalid())
	})

	t.Run("識別子の形の表は、種類の表の、消し方に none のほかを持つ種類と同じ種類を持つ", func(t *testing.T) {
		t.Parallel()

		var names []string

		for _, k := range replica.Kinds() {
			if slices.ContainsFunc(k.Deletes, func(how string) bool { return how != replica.DeleteNone }) {
				names = append(names, k.Name)
			}
		}

		require.Len(t, names, 4)

		assert.ElementsMatch(t, names, slices.Collect(maps.Keys(idPatterns)))
	})

	for name, c := range map[string]struct {
		mutate func(*Set)
		want   string
	}{
		"時刻がゼロ値":                       {func(s *Set) { s.GeneratedAt = time.Time{} }, "generated_at"},
		"時刻が UTC でない":                  {func(s *Set) { s.GeneratedAt = generatedAt.In(time.FixedZone("", 0)) }, "generated_at"},
		"region が空":                    {func(s *Set) { s.Region = "" }, "region"},
		"欄が欠ける":                        {func(s *Set) { s.Undeletable = nil }, "欠けた欄があります"},
		"種類の一覧が空":                      {func(s *Set) { s.Kinds = map[string]string{} }, "kinds"},
		"種類の一覧が欠ける":                    {func(s *Set) { s.Kinds = nil }, "欠けた欄があります"},
		"表に無い種類":                       {func(s *Set) { s.Kinds["secret-value"] = "nuke" }, "kinds"},
		"種類に許さない消し方":                   {func(s *Set) { s.Kinds["kms-key"] = "nuke" }, "kinds"},
		"Bucket の形でない":                 {func(s *Set) { s.Deletable["s3-bucket"] = []string{"A_B"} }, "deletable の s3-bucket"},
		"role の形でない":                   {func(s *Set) { s.Deletable["iam-role"] = []string{"a b"} }, "deletable の iam-role"},
		"鍵の ID の形でない":                  {func(s *Set) { s.Deletable["kms-key"] = []string{"x"} }, "deletable の kms-key"},
		"alias の名前の形でない":               {func(s *Set) { s.Deletable["kms-alias"] = []string{"x"} }, "deletable の kms-alias"},
		"識別子が重なる":                      {func(s *Set) { s.Deletable["iam-role"] = []string{"a", "a"} }, "deletable の iam-role"},
		"消す種類の list が欠ける":              {func(s *Set) { delete(s.Deletable, "iam-role") }, "deletable（欠けた種類が在ります）"},
		"消す種類の list が nil":             {func(s *Set) { s.Deletable["iam-role"] = nil }, "deletable（欠けた種類が在ります）"},
		"消さない種類が消す側に在る":                {func(s *Set) { s.Kinds["iam-role"] = "none" }, "deletable（消さない種類が在ります）"},
		"宣言に無い種類が消す側に在る":               {func(s *Set) { delete(s.Kinds, "iam-role") }, "deletable（宣言に無い種類が在ります）"},
		"alias の参照先の形でない":              {func(s *Set) { s.AliasTargets["alias/itsbabc1-sandbox-tfstate"] = "x" }, "alias_targets"},
		"alias の参照先が欠ける":               {func(s *Set) { s.AliasTargets = map[string]string{} }, "alias_targets"},
		"alias の参照先の欄が nil":            {func(s *Set) { s.AliasTargets = nil }, "欠けた欄があります"},
		"alias の参照先の名前が、余剰の alias と違う": {func(s *Set) { s.AliasTargets = map[string]string{"alias/other": keyID} }, "alias_targets"},
		"余剰に無い alias の参照先":             {func(s *Set) { s.AliasTargets["alias/other"] = keyID }, "alias_targets"},
		"消さない余剰が宣言に無い種類": {func(s *Set) {
			delete(s.Kinds, "kms-key")
			delete(s.Deletable, "kms-key")
		}, "undeletable"},
		"消さない余剰の知らない種類": {func(s *Set) { s.Undeletable = map[string]int{"secret-value": 1} }, "undeletable"},
		"消さない余剰の0件":     {func(s *Set) { s.Undeletable = map[string]int{"kms-key": 0} }, "undeletable"},
		"tag が欠ける":      {func(s *Set) { s.Tags = Tags{} }, "tags"},
		"tag の形が崩れる":    {func(s *Set) { s.Tags.Usecase = "State" }, "tags"},
	} {
		t.Run(name+"なら理由 "+c.want, func(t *testing.T) {
			t.Parallel()
			s := valid()
			c.mutate(&s)
			assert.Equal(t, c.want, s.invalid())
		})
	}
}

func TestTags_invalid(t *testing.T) {
	t.Parallel()

	t.Run("宣言の形に当たれば false", func(t *testing.T) {
		t.Parallel()
		assert.False(t, validTags().invalid())

		edge := validTags()
		edge.RunMaxLength = len(edge.RunPrefix) + 2
		assert.False(t, edge.invalid(), "run の値の長さの上限が、接頭辞と2文字ちょうど")

		edge.RunMaxLength = 64
		assert.False(t, edge.invalid(), "run の値の長さの上限が 64 ちょうど")
	})

	for name, mutate := range map[string]func(*Tags){
		"run の tag の key が空":       func(t *Tags) { t.RunKey = "" },
		"run の tag の key の形でない":    func(t *Tags) { t.RunKey = "tabp-run" },
		"usecase の tag の key が空":   func(t *Tags) { t.UsecaseKey = "" },
		"2つの key が同じ":              func(t *Tags) { t.UsecaseKey = t.RunKey },
		"run の接頭辞が空":               func(t *Tags) { t.RunPrefix = "" },
		"run の接頭辞の形でない":            func(t *Tags) { t.RunPrefix = "it-sb" },
		"run の長さの上限が接頭辞と2文字に1足りない": func(t *Tags) { t.RunMaxLength = len(t.RunPrefix) + 1 },
		"run の長さの上限が 64 を1超える":     func(t *Tags) { t.RunMaxLength = 65 },
		"usecase が空":               func(t *Tags) { t.Usecase = "" },
		"usecase の形でない":            func(t *Tags) { t.Usecase = "state backend" },
	} {
		t.Run(name+"なら true", func(t *testing.T) {
			t.Parallel()
			tags := validTags()
			mutate(&tags)
			assert.True(t, tags.invalid())
		})
	}
}

func TestTags_RunMatches(t *testing.T) {
	t.Parallel()

	for v, want := range map[string]bool{
		"itsb1a2b3c4d1":     true,
		"itsbab":            true,
		"itsb0123456789ab":  true,
		"itsb0123456789abc": false,
		"itsba":             false,
		"itsb":              false,
		"":                  false,
		"tabp1a2b":          false,
		"itsb1A2B":          false,
		"itsb1-2b":          false,
		"xitsb1a2b":         false,
	} {
		t.Run(v, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, want, validTags().RunMatches(v))
		})
	}
}

func Test_all(t *testing.T) {
	t.Parallel()

	assert.True(t, all([]string{"abc", "def"}, bucketPattern))
	assert.True(t, all([]string{}, bucketPattern))
	assert.False(t, all([]string{"abc", "abc"}, bucketPattern))
	assert.False(t, all([]string{"A"}, bucketPattern))
}

func Test_duplicated(t *testing.T) {
	t.Parallel()

	assert.False(t, duplicated([]string{"a", "b"}))
	assert.True(t, duplicated([]string{"b", "a", "b"}))
}
