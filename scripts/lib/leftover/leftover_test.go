package leftover

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const keyID = "1234abcd-12ab-34cd-56ef-1234567890ab"

func valid() Set {
	return Set{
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
		raw, err := Marshal(Set{Region: "us-east-1", Buckets: []string{}, Roles: []string{}, Aliases: []Alias{}, Keys: []string{}, Undeletable: map[string]int{}})
		require.NoError(t, err)
		assert.JSONEq(t, `{"region":"us-east-1","buckets":[],"roles":[],"aliases":[],"keys":[],"undeletable":{}}`, string(raw))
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
		"JSON でない":      `{`,
		"2つ目の値":         `{"region":"us-east-1","buckets":[],"roles":[],"aliases":[],"keys":[],"undeletable":{}}{}`,
		"知らない欄":         `{"region":"us-east-1","buckets":[],"roles":[],"aliases":[],"keys":[],"undeletable":{},"x":1}`,
		"欠けた欄":          `{"region":"us-east-1","buckets":[],"roles":[],"aliases":[],"undeletable":{}}`,
		"null の欄":       `{"region":"us-east-1","buckets":null,"roles":[],"aliases":[],"keys":[],"undeletable":{}}`,
		"region の形":     `{"region":"Tokyo","buckets":[],"roles":[],"aliases":[],"keys":[],"undeletable":{}}`,
		"Bucket の形":     `{"region":"us-east-1","buckets":["A_B"],"roles":[],"aliases":[],"keys":[],"undeletable":{}}`,
		"Bucket の重なり":   `{"region":"us-east-1","buckets":["abc","abc"],"roles":[],"aliases":[],"keys":[],"undeletable":{}}`,
		"role の形":       `{"region":"us-east-1","buckets":[],"roles":["a b"],"aliases":[],"keys":[],"undeletable":{}}`,
		"鍵の ID の形":      `{"region":"us-east-1","buckets":[],"roles":[],"aliases":[],"keys":["alias/x"],"undeletable":{}}`,
		"alias の名前の形":   `{"region":"us-east-1","buckets":[],"roles":[],"aliases":[{"name":"x","target":"` + keyID + `"}],"keys":[],"undeletable":{}}`,
		"alias の参照先の形":  `{"region":"us-east-1","buckets":[],"roles":[],"aliases":[{"name":"alias/x","target":"x"}],"keys":[],"undeletable":{}}`,
		"alias の重なり":    `{"region":"us-east-1","buckets":[],"roles":[],"aliases":[{"name":"alias/x","target":"` + keyID + `"},{"name":"alias/x","target":"` + keyID + `"}],"keys":[],"undeletable":{}}`,
		"消さない余剰の知らない種類": `{"region":"us-east-1","buckets":[],"roles":[],"aliases":[],"keys":[],"undeletable":{"ec2-instance":1}}`,
		"消さない余剰の0件":     `{"region":"us-east-1","buckets":[],"roles":[],"aliases":[],"keys":[],"undeletable":{"kms-key":0}}`,
	} {
		t.Run(name+"なら ErrShape", func(t *testing.T) {
			t.Parallel()
			_, err := Parse([]byte(raw))
			require.ErrorIs(t, err, ErrShape)
		})
	}

	// 作業ファイルの値は、公開の面へ出る error へ写さない。
	for name, raw := range map[string]string{
		"消さない余剰の知らない種類": `{"region":"us-east-1","buckets":[],"roles":[],"aliases":[],"keys":[],"undeletable":{"itsb-secret-name":1}}`,
		"Bucket の形": `{"region":"us-east-1","buckets":["itsb-secret_name"],"roles":[],"aliases":[],"keys":[],"undeletable":{}}`,
		"region の形": `{"region":"itsb-secret-name","buckets":[],"roles":[],"aliases":[],"keys":[],"undeletable":{}}`,
	} {
		t.Run(name+"の error は値を含まない", func(t *testing.T) {
			t.Parallel()
			_, err := Parse([]byte(raw))
			require.ErrorIs(t, err, ErrShape)
			assert.NotContains(t, err.Error(), "secret")
		})
	}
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
