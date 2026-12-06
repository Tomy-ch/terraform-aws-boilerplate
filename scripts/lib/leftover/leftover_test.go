package leftover

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	keyID = "1234abcd-12ab-34cd-56ef-1234567890ab"
	at    = `"generated_at":"2026-12-06T00:00:00Z",`
)

var generatedAt = time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)

func valid() Set {
	return Set{
		GeneratedAt: generatedAt,
		Region:      "ap-northeast-1",
		Buckets:     []string{"itsbabc1-sandbox-tfstate-111111111111-ap-northeast-1-an"},
		Roles:       []string{"itsbabc1-sandbox-ci-plan"},
		Aliases:     []Alias{{Name: "alias/itsbabc1-sandbox-tfstate", Target: keyID}},
		Keys:        []string{keyID},
		Undeletable: map[string]int{"kms-key": 1},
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
		raw, err := Marshal(Set{GeneratedAt: generatedAt, Region: "us-east-1", Buckets: []string{}, Roles: []string{}, Aliases: []Alias{}, Keys: []string{}, Undeletable: map[string]int{}})
		require.NoError(t, err)
		assert.JSONEq(t, `{`+at+`"region":"us-east-1","buckets":[],"roles":[],"aliases":[],"keys":[],"undeletable":{}}`, string(raw))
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
		s.Keys = nil
		_, err := Marshal(s)
		require.ErrorIs(t, err, ErrShape)
	})
}

func TestParse(t *testing.T) {
	t.Parallel()

	for name, raw := range map[string]string{
		"JSON でない":        `{`,
		"2つ目の値":           `{"generated_at":"2026-12-06T00:00:00Z","region":"us-east-1","buckets":[],"roles":[],"aliases":[],"keys":[],"undeletable":{}}{}`,
		"知らない欄":           `{"generated_at":"2026-12-06T00:00:00Z","region":"us-east-1","buckets":[],"roles":[],"aliases":[],"keys":[],"undeletable":{},"x":1}`,
		"欠けた欄":            `{"generated_at":"2026-12-06T00:00:00Z","region":"us-east-1","buckets":[],"roles":[],"aliases":[],"undeletable":{}}`,
		"null の欄":         `{"generated_at":"2026-12-06T00:00:00Z","region":"us-east-1","buckets":null,"roles":[],"aliases":[],"keys":[],"undeletable":{}}`,
		"region の形":       `{"generated_at":"2026-12-06T00:00:00Z","region":"Tokyo","buckets":[],"roles":[],"aliases":[],"keys":[],"undeletable":{}}`,
		"Bucket の形":       `{"generated_at":"2026-12-06T00:00:00Z","region":"us-east-1","buckets":["A_B"],"roles":[],"aliases":[],"keys":[],"undeletable":{}}`,
		"Bucket の重なり":     `{"generated_at":"2026-12-06T00:00:00Z","region":"us-east-1","buckets":["abc","abc"],"roles":[],"aliases":[],"keys":[],"undeletable":{}}`,
		"role の形":         `{"generated_at":"2026-12-06T00:00:00Z","region":"us-east-1","buckets":[],"roles":["a b"],"aliases":[],"keys":[],"undeletable":{}}`,
		"鍵の ID の形":        `{"generated_at":"2026-12-06T00:00:00Z","region":"us-east-1","buckets":[],"roles":[],"aliases":[],"keys":["alias/x"],"undeletable":{}}`,
		"alias の名前の形":     `{"generated_at":"2026-12-06T00:00:00Z","region":"us-east-1","buckets":[],"roles":[],"aliases":[{"name":"x","target":"` + keyID + `"}],"keys":[],"undeletable":{}}`,
		"alias の参照先の形":    `{"generated_at":"2026-12-06T00:00:00Z","region":"us-east-1","buckets":[],"roles":[],"aliases":[{"name":"alias/x","target":"x"}],"keys":[],"undeletable":{}}`,
		"alias の重なり":      `{"generated_at":"2026-12-06T00:00:00Z","region":"us-east-1","buckets":[],"roles":[],"aliases":[{"name":"alias/x","target":"` + keyID + `"},{"name":"alias/x","target":"` + keyID + `"}],"keys":[],"undeletable":{}}`,
		"消さない余剰の知らない種類":   `{"generated_at":"2026-12-06T00:00:00Z","region":"us-east-1","buckets":[],"roles":[],"aliases":[],"keys":[],"undeletable":{"ec2-instance":1}}`,
		"消さない余剰の0件":       `{"generated_at":"2026-12-06T00:00:00Z","region":"us-east-1","buckets":[],"roles":[],"aliases":[],"keys":[],"undeletable":{"kms-key":0}}`,
		"時刻が無い":           `{"region":"us-east-1","buckets":[],"roles":[],"aliases":[],"keys":[],"undeletable":{}}`,
		"時刻が null":        `{"generated_at":null,"region":"us-east-1","buckets":[],"roles":[],"aliases":[],"keys":[],"undeletable":{}}`,
		"時刻が RFC3339 でない": `{"generated_at":"2026-12-06 00:00:00","region":"us-east-1","buckets":[],"roles":[],"aliases":[],"keys":[],"undeletable":{}}`,
		"時刻が UTC でない":     `{"generated_at":"2026-12-06T09:00:00+09:00","region":"us-east-1","buckets":[],"roles":[],"aliases":[],"keys":[],"undeletable":{}}`,
		"時刻が +00:00":      `{"generated_at":"2026-12-06T00:00:00+00:00","region":"us-east-1","buckets":[],"roles":[],"aliases":[],"keys":[],"undeletable":{}}`,
	} {
		t.Run(name+"なら ErrShape", func(t *testing.T) {
			t.Parallel()
			_, err := Parse([]byte(raw))
			require.ErrorIs(t, err, ErrShape)
		})
	}

	t.Run("Z の時刻を UTC で読む", func(t *testing.T) {
		t.Parallel()
		raw := strings.Replace(`{"region":"us-east-1","buckets":[],"roles":[],"aliases":[],"keys":[],"undeletable":{}}`, `{`, `{`+at, 1)
		s, err := Parse([]byte(raw))
		require.NoError(t, err)
		assert.Equal(t, generatedAt, s.GeneratedAt)
		assert.Equal(t, time.UTC, s.GeneratedAt.Location())
	})

	// 作業ファイルの値は、公開の面へ出る error へ写さない。
	for name, raw := range map[string]string{
		"消さない余剰の知らない種類": `{"generated_at":"2026-12-06T00:00:00Z","region":"us-east-1","buckets":[],"roles":[],"aliases":[],"keys":[],"undeletable":{"itsb-secret-name":1}}`,
		"Bucket の形": `{"generated_at":"2026-12-06T00:00:00Z","region":"us-east-1","buckets":["itsb-secret_name"],"roles":[],"aliases":[],"keys":[],"undeletable":{}}`,
		"region の形": `{"generated_at":"2026-12-06T00:00:00Z","region":"itsb-secret-name","buckets":[],"roles":[],"aliases":[],"keys":[],"undeletable":{}}`,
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

func TestSet_invalid(t *testing.T) {
	t.Parallel()

	t.Run("形に当たれば空文字", func(t *testing.T) {
		t.Parallel()
		assert.Empty(t, valid().invalid())
	})

	for name, c := range map[string]struct {
		mutate func(*Set)
		want   string
	}{
		"時刻がゼロ値":          {func(s *Set) { s.GeneratedAt = time.Time{} }, "generated_at"},
		"時刻が UTC でない":     {func(s *Set) { s.GeneratedAt = generatedAt.In(time.FixedZone("", 0)) }, "generated_at"},
		"region が空":       {func(s *Set) { s.Region = "" }, "region"},
		"欄が欠ける":           {func(s *Set) { s.Undeletable = nil }, "欠けた欄があります"},
		"Bucket の形でない":    {func(s *Set) { s.Buckets = []string{"A_B"} }, "buckets"},
		"role の形でない":      {func(s *Set) { s.Roles = []string{"a b"} }, "roles"},
		"鍵の ID の形でない":     {func(s *Set) { s.Keys = []string{"x"} }, "keys"},
		"alias の参照先の形でない": {func(s *Set) { s.Aliases = []Alias{{Name: "alias/x", Target: "x"}} }, "aliases"},
		"alias の名前が重なる": {func(s *Set) {
			s.Aliases = []Alias{{Name: "alias/x", Target: keyID}, {Name: "alias/x", Target: keyID}}
		}, "aliases"},
		"消さない余剰の知らない種類": {func(s *Set) { s.Undeletable = map[string]int{"secret-value": 1} }, "undeletable"},
		"消さない余剰の0件":     {func(s *Set) { s.Undeletable = map[string]int{"kms-key": 0} }, "undeletable"},
	} {
		t.Run(name+"なら理由 "+c.want, func(t *testing.T) {
			t.Parallel()
			s := valid()
			c.mutate(&s)
			assert.Equal(t, c.want, s.invalid())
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
