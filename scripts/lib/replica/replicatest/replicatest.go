// Package replicatest は、検証の driver（scripts/replica-test）と usecase ごとの検証の中身（scripts/replica-probe-<usecase>）の
// テストが使う、aws・terraform・file の偽物と、公開の面の確かめを持ちます。
package replicatest

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/publicdiag"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
)

// Result は、偽の aws の1回の応答。Err が nil でなければ Out を返さない。
type Result struct {
	Out string
	Err error
}

// FakeAWS は、呼び出しを Calls（引数を空白で繋いだもの）と CallArgs（引数の列のまま）に控え、Responses の key に当たる応答を
// 返す。key は2通りで、引数の全部を空白で繋いだもの（filter の名前と値・名指しの flag と ID・region まで合う要求にだけ答える）を
// 先に引き、無ければ、引数の最初の2語と keyFlags の値を出てくる順に空白で繋いだものを引く。Queue に同じ key の応答の列が
// あれば、そちらを先頭から返す。当たらない呼び出しはテストを失敗させる。
type FakeAWS struct {
	t         testing.TB
	Responses map[string]Result
	Queue     map[string][]Result
	mu        sync.Mutex
	Calls     []string
	CallArgs  [][]string
}

// keyFlags は、FakeAWS の key に値を入れる flag。
var keyFlags = []string{"--key-id", "--bucket", "--key", "--version-id", "--prefix", "--endpoint-url", "--role-name"}

// NewFakeAWS は、responses を応答に持つ FakeAWS を返します。
func NewFakeAWS(t testing.TB, responses map[string]Result) *FakeAWS {
	t.Helper()

	if responses == nil {
		responses = map[string]Result{}
	}

	return &FakeAWS{t: t, Responses: responses, Queue: map[string][]Result{}}
}

// Run は、replica.AWSFunc として渡す偽の aws。
func (f *FakeAWS) Run(args ...string) ([]byte, error) {
	parts := slices.Clone(args[:2])

	for i := 2; i+1 < len(args); i++ {
		if slices.Contains(keyFlags, args[i]) {
			parts = append(parts, args[i+1])
		}
	}

	whole := strings.Join(args, " ")

	f.mu.Lock()
	f.Calls = append(f.Calls, whole)
	f.CallArgs = append(f.CallArgs, slices.Clone(args))

	var (
		r  Result
		ok bool
	)

	for _, key := range []string{whole, strings.Join(parts, " ")} {
		if q := f.Queue[key]; len(q) > 0 {
			r, ok, f.Queue[key] = q[0], true, q[1:]

			break
		}

		if r, ok = f.Responses[key]; ok {
			break
		}
	}
	f.mu.Unlock()

	if !ok {
		f.t.Errorf("想定しない aws の呼び出し: %s", strings.Join(args, " "))

		return nil, replica.ErrAWS
	}

	var ae *replica.AWSError
	if errors.As(r.Err, &ae) {
		return nil, &replica.AWSError{Call: strings.Join(args[:2], " "), Fields: ae.Fields}
	}

	if r.Err != nil {
		return nil, r.Err
	}

	return []byte(r.Out), nil
}

// CLIFailure は、aws CLI が stderr を出して失敗したときの応答。Call は FakeAWS が replica.HostAWS と同じく呼び出しの
// 最初の2語で埋める。
func CLIFailure(stderr string) Result {
	fields, _ := publicdiag.CLI(stderr)

	return Result{Err: &replica.AWSError{Fields: fields}}
}

// ExplicitDenyStderr は、operation が action の明示の Deny（policy の種類は kind）で拒まれた aws CLI の stderr。
func ExplicitDenyStderr(code, operation, action, kind string) string {
	return "\nAn error occurred (" + code + ") when calling the " + operation + " operation: User: arn:aws:sts::111111111111:assumed-role/" +
		"tabp-sandbox-ci-integration/x is not authorized to perform: " + action + " on resource: \"arn:aws:s3:::tabp-x\" with an explicit deny in " +
		"a " + kind + " policy\n"
}

// FakeTF は、terraform の起動を Steps の順に受け、dir・TF_DATA_DIR・引数列が一致することを確かめて応答する。
type FakeTF struct {
	t     testing.TB
	mu    sync.Mutex
	Steps []TFStep
	n     int
}

// TFStep は、FakeTF が受ける1回の起動と、その応答。
type TFStep struct {
	Dir, DataDir string
	Args         []string
	Out          string
	Code         int
	Err          error
}

// Run は、replica.TerraformFunc として渡す偽の terraform。
func (f *FakeTF) Run(dir, dataDir string, args ...string) ([]byte, int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if f.n >= len(f.Steps) {
		f.t.Errorf("想定しない terraform の起動: %s", strings.Join(args, " "))

		return nil, 0, replica.ErrTerraform
	}

	s := f.Steps[f.n]
	f.n++

	assert.Equal(f.t, s.Dir, dir)
	assert.Equal(f.t, s.DataDir, dataDir)
	assert.Equal(f.t, s.Args, args)

	return []byte(s.Out), s.Code, s.Err
}

// FakeFS は、file の読み書きを map で持つ。FailRead・FailWrite の path と FailMkdir・FailRemove は失敗させる。
type FakeFS struct {
	mu         sync.Mutex
	Files      map[string][]byte
	Perms      map[string]os.FileMode
	FailRead   map[string]bool
	FailWrite  map[string]bool
	FailMkdir  bool
	FailRemove bool
	Dirs       []string
}

// ReadFile は、Files の path の中身を返します。無ければ os.ErrNotExist にする。
func (f *FakeFS) ReadFile(path string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if f.FailRead[path] {
		return nil, os.ErrPermission
	}

	b, ok := f.Files[path]
	if !ok {
		return nil, os.ErrNotExist
	}

	return b, nil
}

// ReadDir は、Files のうち path の直下に在るものを名前の順に返す。1つも無ければ os.ErrNotExist にする。
func (f *FakeFS) ReadDir(path string) ([]os.DirEntry, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if f.FailRead[path] {
		return nil, os.ErrPermission
	}

	var entries []os.DirEntry

	for p := range f.Files {
		if filepath.Dir(p) == path {
			entries = append(entries, FileEntry(filepath.Base(p)))
		}
	}

	if len(entries) == 0 {
		return nil, os.ErrNotExist
	}

	slices.SortFunc(entries, func(a, b os.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })

	return entries, nil
}

// FileEntry は、名前だけを持つ通常の file の os.DirEntry。
type FileEntry string

// Name は、file の名前を返します。
func (e FileEntry) Name() string { return string(e) }

// IsDir は、false を返します。
func (FileEntry) IsDir() bool { return false }

// Type は、通常の file の型を返します。
func (FileEntry) Type() os.FileMode { return 0 }

// Info は、情報を持たないので os.ErrNotExist を返します。
func (FileEntry) Info() (os.FileInfo, error) { return nil, os.ErrNotExist }

// WriteFile は、中身と権限を Files と Perms に控えます。
func (f *FakeFS) WriteFile(path string, data []byte, perm os.FileMode) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	if f.FailWrite[path] {
		return os.ErrPermission
	}

	f.Files[path] = data
	f.Perms[path] = perm

	return nil
}

// Remove は、Files から path を消します。無ければ os.ErrNotExist にする。
func (f *FakeFS) Remove(path string) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	if f.FailRemove {
		return os.ErrPermission
	}

	if _, ok := f.Files[path]; !ok {
		return os.ErrNotExist
	}

	delete(f.Files, path)

	return nil
}

// MkdirAll は、作った directory を Dirs に控えます。
func (f *FakeFS) MkdirAll(path string, _ os.FileMode) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	if f.FailMkdir {
		return os.ErrPermission
	}

	f.Dirs = append(f.Dirs, path)

	return nil
}

// NewFakeTF は、steps の順に起動を受ける FakeTF を返します。テストの終わりに、Steps の起動がすべて使われたことを確かめる。
func NewFakeTF(t testing.TB, steps ...TFStep) *FakeTF {
	t.Helper()

	f := &FakeTF{t: t, Steps: steps}

	t.Cleanup(func() { assert.Equal(t, len(f.Steps), f.Used(), "terraform の起動の数") })

	return f
}

// Used は、受けた起動の数を返します。
func (f *FakeTF) Used() int {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.n
}

// NewFakeFS は、files を持つ FakeFS を返します。
func NewFakeFS(files map[string][]byte) *FakeFS {
	if files == nil {
		files = map[string][]byte{}
	}

	return &FakeFS{Files: files, Perms: map[string]os.FileMode{}, FailRead: map[string]bool{}, FailWrite: map[string]bool{}}
}

// AssertPublic は、出力の診断の行が許可の文法に当たり、出力のどこにも forbidden（資源の名前・鍵 ID・run の値・アカウント ID
// などの合成の値）が無いことを確かめます。
func AssertPublic(t testing.TB, out string, forbidden ...string) {
	t.Helper()

	for line := range strings.SplitSeq(strings.TrimSuffix(out, "\n"), "\n") {
		if strings.HasPrefix(line, publicdiag.Prefix) {
			assert.True(t, publicdiag.Valid(line), line)
		}
	}

	for _, s := range forbidden {
		assert.NotContains(t, out, s)
	}
}
