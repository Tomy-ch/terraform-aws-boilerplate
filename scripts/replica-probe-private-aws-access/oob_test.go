package main

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica/replicatest"
)

const (
	kModifyLogs = "ec2 modify-vpc-endpoint --vpc-endpoint-id vpce-0a000000000000003 --add-security-group-ids " + appSG +
		" --add-subnet-ids " + subnetSpare + " --remove-subnet-ids " + subnetC + tail
	kModifyS3 = "ec2 modify-vpc-endpoint --vpc-endpoint-id vpce-0a000000000000005 --add-route-table-ids " + routeSpare +
		" --remove-route-table-ids " + routeTable + tail

	planPath    = work + "/oob.tfplan"
	restorePath = work + "/oob-restore.tfplan"
	targetsPath = work + "/oob-targets.json"
	targetsJSON = `{"run":"` + thisRun + `","interface":"vpce-0a000000000000003","gateway":"vpce-0a000000000000005"}`
	logsAddr    = `module.private_aws_access.module.interface_endpoints.aws_vpc_endpoint.this["logs"]`
	s3Addr      = "module.private_aws_access.module.gateway_endpoint[0].aws_vpc_endpoint.s3"
)

// injectedEps は、oob-inject が変えた後の endpoint の要素。
func injectedEps(t *testing.T) map[string]map[string]any {
	t.Helper()

	m := eps(t)
	m["logs"]["Groups"] = []map[string]string{{"GroupId": logWriteSG}, {"GroupId": appSG}}
	m["logs"]["SubnetIds"] = []string{subnetA, subnetSpare}
	m["s3"]["RouteTableIds"] = []string{routeSpare}

	return m
}

// injectCalls は、oob-inject が、書き込みが通り、最初の読み直しで終えるまでに起動する aws の要求。
func injectCalls() []string {
	return []string{kEndpoints, kSpareSubnet, kSpareRoute, kLogsService, kModifyLogs, kModifyS3, kEndpoints}
}

// injectResponses は、書き込みが通り、読み直すと変えたとおりになっている応答。最初の読み取りは宣言どおり。
func injectResponses(t *testing.T) (map[string]replicatest.Result, replicatest.Result) {
	t.Helper()

	r := responses(t)
	before := r[kEndpoints]
	r[kEndpoints] = endpointList(t, injectedEps(t))
	r[kModifyLogs] = replicatest.Result{Out: `{"Return":true}`}
	r[kModifyS3] = replicatest.Result{Out: `{"Return":true}`}

	return r, before
}

type sleeper struct{ slept []time.Duration }

func (s *sleeper) sleep(d time.Duration) { s.slept = append(s.slept, d) }

func planArgs(out string) []string {
	args := []string{"plan", "-state=" + statePath, "-var=project=" + thisRun, "-detailed-exitcode", "-input=false", "-json"}
	if out != "" {
		args = append(args, "-out="+out)
	}

	return args
}

func tfPlan(out string, code int) replicatest.TFStep {
	return replicatest.TFStep{Dir: fixtureDir, DataDir: dataDir, Args: planArgs(out), Code: code}
}

func tfShow(path, out string) replicatest.TFStep {
	return replicatest.TFStep{Dir: fixtureDir, DataDir: dataDir, Args: []string{"show", "-json", path}, Out: out}
}

func tfApply(path string, code int) replicatest.TFStep {
	return replicatest.TFStep{Dir: fixtureDir, DataDir: dataDir, Args: []string{"apply", "-state=" + statePath, "-input=false", "-json", path}, Code: code}
}

// logsChange と s3Change は、帯域外の関連付けを宣言へ戻す update の、resource_changes の要素。logs は、apply の後に決まる
// 属性（network_interface_ids）を持つ。
func logsChange() map[string]any {
	return map[string]any{"address": logsAddr, "type": "aws_vpc_endpoint", "change": map[string]any{
		"actions": []string{"update"},
		"before": map[string]any{
			"id": "vpce-0a000000000000003", "policy": "p", "security_group_ids": []string{appSG, logWriteSG}, "subnet_ids": []string{subnetSpare, subnetA},
			"route_table_ids": []string{}, "network_interface_ids": []string{"eni-1"}, "tags_all": map[string]string{"tabp:run": thisRun},
			"dns_entry": []map[string]string{{"dns_name": "https://" + bodyMark + ".example.invalid"}},
		},
		"after": map[string]any{
			"id": "vpce-0a000000000000003", "policy": "p", "security_group_ids": []string{logWriteSG}, "subnet_ids": []string{subnetA, subnetC},
			"route_table_ids": []string{}, "tags_all": map[string]string{"tabp:run": thisRun},
			"dns_entry": []map[string]string{{"dns_name": "https://" + bodyMark + ".example.invalid"}},
		},
		"after_unknown": map[string]any{"network_interface_ids": true, "security_group_ids": []bool{false}, "subnet_ids": []bool{false, false}, "tags_all": map[string]any{}},
	}}
}

func s3Change() map[string]any {
	return map[string]any{"address": s3Addr, "type": "aws_vpc_endpoint", "change": map[string]any{
		"actions": []string{"update"},
		"before": map[string]any{
			"id": "vpce-0a000000000000005", "policy": "p", "route_table_ids": []string{routeSpare}, "security_group_ids": []string{}, "subnet_ids": []string{},
		},
		"after": map[string]any{
			"id": "vpce-0a000000000000005", "policy": "p", "route_table_ids": []string{routeTable}, "security_group_ids": []string{}, "subnet_ids": []string{},
		},
		"after_unknown": map[string]any{"route_table_ids": []bool{false}, "security_group_ids": []bool{}, "subnet_ids": []bool{}},
	}}
}

// beforeOf・afterOf・unknownOf は、resource_changes の要素 c の、変更の前後の属性と after_unknown。
func beforeOf(c map[string]any) map[string]any  { return inner(c)["before"].(map[string]any) }
func afterOf(c map[string]any) map[string]any   { return inner(c)["after"].(map[string]any) }
func unknownOf(c map[string]any) map[string]any { return inner(c)["after_unknown"].(map[string]any) }

func testTargets() targets {
	return targets{Run: thisRun, Interface: endpointIDs["logs"], Gateway: endpointIDs["s3"]}
}

func noop(address string) map[string]any {
	return map[string]any{"address": address, "change": map[string]any{"actions": []string{"no-op"}, "before": map[string]any{"id": "x"}, "after": map[string]any{"id": "x"}}}
}

func inner(c map[string]any) map[string]any { return c["change"].(map[string]any) }

func planJSON(t *testing.T, changes ...map[string]any) string {
	t.Helper()

	return toJSON(t, map[string]any{"format_version": "1.2", "resource_changes": changes})
}

// restorePlan は、2つの update と、変わらない資源を持つ、宣言へ戻す plan。
func restorePlan(t *testing.T) string {
	t.Helper()

	return planJSON(t, noop("aws_vpc.this"), logsChange(), s3Change(), noop("aws_subnet.a"))
}

func parsed(t *testing.T, changes ...map[string]any) []change {
	t.Helper()

	got, err := parsePlan([]byte(planJSON(t, changes...)))
	require.NoError(t, err)

	return got
}

func Test_pickTarget(t *testing.T) {
	t.Parallel()

	list := []endpoint{
		{ID: "1", Service: "com.amazonaws.ap-northeast-1.logs", Type: "Interface"}, {ID: "2", Service: "com.amazonaws.ap-northeast-1.s3", Type: "Gateway"},
		{ID: "3", Service: "com.amazonaws.ap-northeast-1.ecr.api", Type: "Interface"},
	}

	t.Run("service と型で、ただ1つに決める", func(t *testing.T) {
		t.Parallel()

		got, ok := pickTarget(list, region, "logs", "Interface")
		require.True(t, ok)
		assert.Equal(t, "1", got.ID)

		got, ok = pickTarget(list, region, "s3", "Gateway")
		require.True(t, ok)
		assert.Equal(t, "2", got.ID)
	})

	for name, c := range map[string]struct {
		list         []endpoint
		service, typ string
	}{
		"候補が 0":         {list, "secretsmanager", "Interface"},
		"候補が2つ":         {append([]endpoint{{ID: "9", Service: "com.amazonaws.ap-northeast-1.logs", Type: "Interface"}}, list...), "logs", "Interface"},
		"型が違う":          {list, "s3", "Interface"},
		"別の region の名前": {[]endpoint{{ID: "1", Service: "com.amazonaws.us-east-1.logs", Type: "Interface"}}, "logs", "Interface"},
		"名前の末尾だけが同じ":    {[]endpoint{{ID: "1", Service: "com.amazonaws.ap-northeast-1.x.logs", Type: "Interface"}}, "logs", "Interface"},
		"endpoint が無い":  {nil, "logs", "Interface"},
	} {
		t.Run(name+"なら false", func(t *testing.T) {
			t.Parallel()

			_, ok := pickTarget(c.list, region, c.service, c.typ)
			assert.False(t, ok)
		})
	}
}

func Test_owned(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		tags map[string]string
		want bool
	}{
		"この run の tag の対":             {map[string]string{"tabp:run": thisRun, "tabp:usecase": "private-aws-access", "Name": "x"}, true},
		"別の run の tag":                {map[string]string{"tabp:run": pastRun, "tabp:usecase": "private-aws-access"}, false},
		"この run の名前で始まる、長い run の tag": {map[string]string{"tabp:run": thisRun + "9", "tabp:usecase": "private-aws-access"}, false},
		"この run の名前の先頭だけの run の tag":  {map[string]string{"tabp:run": thisRun[:len(thisRun)-1], "tabp:usecase": "private-aws-access"}, false},
		"別の usecase の tag":            {map[string]string{"tabp:run": thisRun, "tabp:usecase": "state-backend"}, false},
		"run の tag の欠け":               {map[string]string{"tabp:usecase": "private-aws-access"}, false},
		"usecase の tag の欠け":           {map[string]string{"tabp:run": thisRun}, false},
		"tag が無い":                     {nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, c.want, owned(c.tags, thisRun))
		})
	}
}

func Test_injectedForm(t *testing.T) {
	t.Parallel()

	t.Run("interface 型は Security Group と予備の subnet を足して2つ目の AZ の subnet を外し、gateway 型は予備の Route Table を足して元の Route Table を外す", func(t *testing.T) {
		t.Parallel()

		rec := testRecord()
		iface, gw := injectedForm(rec)
		assert.Equal(t, association{Subnets: []string{subnetA, subnetSpare}, Groups: []string{logWriteSG, appSG}, Routes: []string{}}, iface)
		assert.Equal(t, association{Subnets: []string{}, Groups: []string{}, Routes: []string{routeSpare}}, gw)
		assert.Equal(t, association{Subnets: []string{subnetA, subnetC}, Groups: []string{logWriteSG}, Routes: []string{}}, declared(rec, "logs"), "宣言の形を書き換えない")
		assert.Equal(t, association{Subnets: []string{}, Groups: []string{}, Routes: []string{routeTable}}, declared(rec, "s3"), "宣言の形を書き換えない")
	})
}

func Test_oobInject(t *testing.T) {
	t.Parallel()

	// oobInject は実物の file の操作（hostFiles）を使うので、作業ディレクトリを、ケースごとの t.TempDir() にする。
	ready := func(t *testing.T) (*harness, replica.Args) {
		t.Helper()

		r, before := injectResponses(t)
		h := newHarness(t, r).in(t.TempDir()).withRecord(t, testRecord())
		h.aws.Queue[kEndpoints] = []replicatest.Result{before}

		args := stageArgs("oob-inject")
		args.Work = h.work

		return h, args
	}

	t.Run("書き込みが通り、読み直しがすぐ変えたとおりなら、待たずに OK で、実物の ID の file を 0600 で作る", func(t *testing.T) {
		t.Parallel()

		h, args := ready(t)

		out, err, res := runStage(t, h, args, oobInject)
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Equal(t, 2, strings.Count(out, "✅"))

		written, err := os.ReadFile(h.targets())
		require.NoError(t, err)
		assert.JSONEq(t, targetsJSON, string(written))

		info, err := os.Lstat(h.targets())
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o600), info.Mode())
		assert.NotContains(t, h.fs.Files, h.targets(), "ID の file は、Env の WriteFile を通さない")
	})

	t.Run("作業ディレクトリの直下の、ID の file の名前の実物の file だけを置き直す", func(t *testing.T) {
		t.Parallel()

		h, args := ready(t)
		require.NoError(t, os.WriteFile(h.targets(), []byte("old"), 0o644))
		require.NoError(t, os.WriteFile(filepath.Join(h.work, "other.json"), []byte("keep"), 0o644))

		_, err, res := runStage(t, h, args, oobInject)
		require.NoError(t, err)
		require.NoError(t, res)

		written, err := os.ReadFile(h.targets())
		require.NoError(t, err)
		assert.JSONEq(t, targetsJSON, string(written))

		kept, err := os.ReadFile(filepath.Join(h.work, "other.json"))
		require.NoError(t, err)
		assert.Equal(t, "keep", string(kept))
	})

	t.Run("ID の file の名前の実物の directory は消さず、NG にする", func(t *testing.T) {
		t.Parallel()

		h, args := ready(t)
		require.NoError(t, os.Mkdir(h.targets(), 0o700))

		out, err, res := runStage(t, h, args, oobInject)
		require.NoError(t, err)
		require.ErrorIs(t, res, replica.ErrNG)
		assert.Equal(t, "❌ 関連付けを変えた endpoint の ID を、作業ディレクトリへ記録できなかった\n", out)
		assert.DirExists(t, h.targets())
	})
}

func Test_unlink(t *testing.T) {
	t.Parallel()

	t.Run("通常の file を消す", func(t *testing.T) {
		t.Parallel()

		path := filepath.Join(t.TempDir(), "f")
		require.NoError(t, os.WriteFile(path, []byte("x"), 0o644))

		require.NoError(t, unlink(path))
		assert.NoFileExists(t, path)
	})

	t.Run("無い項目と、親の無い項目は、成功として扱う", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()

		require.NoError(t, unlink(filepath.Join(dir, "missing")))
		require.NoError(t, unlink(filepath.Join(dir, "no-parent", "missing")))
	})

	t.Run("symlink は、link そのものを消し、先の file に触れない（先の無い link も消す）", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		target, link, dangling := filepath.Join(dir, "target"), filepath.Join(dir, "link"), filepath.Join(dir, "dangling")
		require.NoError(t, os.WriteFile(target, []byte("keep"), 0o644))
		require.NoError(t, os.Symlink(target, link))
		require.NoError(t, os.Symlink(filepath.Join(dir, "nowhere"), dangling))

		require.NoError(t, unlink(link))
		require.NoError(t, unlink(dangling))

		_, err := os.Lstat(link)
		require.ErrorIs(t, err, fs.ErrNotExist)

		_, err = os.Lstat(dangling)
		require.ErrorIs(t, err, fs.ErrNotExist)

		kept, err := os.ReadFile(target)
		require.NoError(t, err)
		assert.Equal(t, "keep", string(kept))
	})

	t.Run("directory は、空でも空でなくても消さずに失敗する", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		empty, full := filepath.Join(dir, "empty"), filepath.Join(dir, "full")
		require.NoError(t, os.Mkdir(empty, 0o700))
		require.NoError(t, os.Mkdir(full, 0o700))
		require.NoError(t, os.WriteFile(filepath.Join(full, "f"), nil, 0o600))

		require.Error(t, unlink(empty))
		require.Error(t, unlink(full))
		assert.DirExists(t, empty)
		assert.FileExists(t, filepath.Join(full, "f"))
	})

	t.Run("親が directory でない path は失敗する", func(t *testing.T) {
		t.Parallel()

		file := filepath.Join(t.TempDir(), "f")
		require.NoError(t, os.WriteFile(file, nil, 0o600))

		require.ErrorIs(t, unlink(filepath.Join(file, "child")), syscall.ENOTDIR)
		assert.FileExists(t, file)
	})
}

func Test_createFile(t *testing.T) {
	t.Parallel()

	t.Run("無い path に、所有者だけが読み書きできる file を、中身と一緒に作る", func(t *testing.T) {
		t.Parallel()

		path := filepath.Join(t.TempDir(), "f")

		require.NoError(t, createFile(path, []byte("data")))

		info, err := os.Lstat(path)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o600), info.Mode())

		raw, err := os.ReadFile(path)
		require.NoError(t, err)
		assert.Equal(t, "data", string(raw))
	})

	t.Run("同じ名前の file が在れば失敗し、その中身と権限を変えない", func(t *testing.T) {
		t.Parallel()

		path := filepath.Join(t.TempDir(), "f")
		require.NoError(t, os.WriteFile(path, []byte("old"), 0o644))
		require.NoError(t, os.Chmod(path, 0o644))

		require.ErrorIs(t, createFile(path, []byte("data")), fs.ErrExist)

		raw, err := os.ReadFile(path)
		require.NoError(t, err)
		assert.Equal(t, "old", string(raw))

		info, err := os.Lstat(path)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o644), info.Mode())
	})

	t.Run("同じ名前の symlink が在れば失敗し、先の file へ書かず、先の無い link の先も作らない", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		target, link, nowhere, dangling := filepath.Join(dir, "target"), filepath.Join(dir, "link"), filepath.Join(dir, "nowhere"), filepath.Join(dir, "dangling")
		require.NoError(t, os.WriteFile(target, []byte("keep"), 0o644))
		require.NoError(t, os.Symlink(target, link))
		require.NoError(t, os.Symlink(nowhere, dangling))

		require.ErrorIs(t, createFile(link, []byte("data")), fs.ErrExist)
		require.ErrorIs(t, createFile(dangling, []byte("data")), fs.ErrExist)

		kept, err := os.ReadFile(target)
		require.NoError(t, err)
		assert.Equal(t, "keep", string(kept))
		assert.NoFileExists(t, nowhere)
	})

	t.Run("同じ名前の directory が在るか、親が無ければ失敗する", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()

		require.ErrorIs(t, createFile(dir, []byte("data")), fs.ErrExist)
		require.ErrorIs(t, createFile(filepath.Join(dir, "no-parent", "f"), []byte("data")), fs.ErrNotExist)
		assert.NoDirExists(t, filepath.Join(dir, "no-parent"))
	})
}

// realTemp は、テストが持つ一時ディレクトリの、実体の path。
func realTemp(t *testing.T) string {
	t.Helper()

	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)

	return dir
}

func Test_insideRoot(t *testing.T) {
	t.Parallel()

	inside := func(root, path string) bool {
		_, ok := insideRoot(root, path)

		return ok
	}

	t.Run("根の直下と、根の下の directory の中の項目は内（項目そのものは無くてもよい）で、整えた字面を返す", func(t *testing.T) {
		t.Parallel()

		a := realTemp(t)
		require.NoError(t, os.Mkdir(filepath.Join(a, "sub"), 0o700))

		assert.True(t, inside(a, filepath.Join(a, "f")))
		assert.True(t, inside(a, filepath.Join(a, "sub", "f")))

		clean, ok := insideRoot(a, a+"/sub/../sub/./f")
		assert.True(t, ok)
		assert.Equal(t, filepath.Join(a, "sub", "f"), clean)
	})

	t.Run("根そのもの・根の外・根と接頭辞だけが同じ隣の directory・相対の path・親の無い path は外", func(t *testing.T) {
		t.Parallel()

		base, b := realTemp(t), realTemp(t)
		root, sibling := filepath.Join(base, "root"), filepath.Join(base, "root-sibling")
		require.NoError(t, os.Mkdir(root, 0o700))
		require.NoError(t, os.Mkdir(sibling, 0o700))

		assert.False(t, inside(root, root))
		assert.False(t, inside(root, filepath.Join(b, "f")))
		assert.False(t, inside(root, root+"/../f"))
		assert.False(t, inside(root, filepath.Join(sibling, "f")))
		assert.False(t, inside(root, "relative"))
		assert.False(t, inside(root, filepath.Join(root, "no-parent", "f")))
		assert.True(t, inside(root, filepath.Join(root, "f")), "対照: 根の直下は内")
	})

	t.Run("親が、根の外を指す symlink なら外。根の中を指す symlink なら内", func(t *testing.T) {
		t.Parallel()

		a, b := realTemp(t), realTemp(t)
		require.NoError(t, os.Mkdir(filepath.Join(a, "sub"), 0o700))
		require.NoError(t, os.Symlink(b, filepath.Join(a, "out")))
		require.NoError(t, os.Symlink(filepath.Join(a, "sub"), filepath.Join(a, "in")))

		assert.False(t, inside(a, filepath.Join(a, "out", "f")))
		assert.True(t, inside(a, filepath.Join(a, "in", "f")))
	})

	t.Run("外を指す symlink を通って戻る、整えていない path（link/../f）は、字面を整えた根の中の path として内", func(t *testing.T) {
		t.Parallel()

		a, b := realTemp(t), realTemp(t)
		require.NoError(t, os.Mkdir(filepath.Join(b, "inner"), 0o700))
		require.NoError(t, os.Symlink(filepath.Join(b, "inner"), filepath.Join(a, "link")))

		clean, ok := insideRoot(a, a+"/link/../f")
		assert.True(t, ok)
		assert.Equal(t, filepath.Join(a, "f"), clean, "OS が link の先から辿る b/f でなく、根の直下の f")
	})
}

func Test_guarded(t *testing.T) {
	t.Parallel()

	// setup は、根にする一時ディレクトリ a と、外の例にする一時ディレクトリ b（実物の file を1つ持つ）と、a を根にした囲いを返す。
	setup := func(t *testing.T) (string, string, fileOps, *atomic.Int64) {
		t.Helper()

		a, b := realTemp(t), realTemp(t)
		require.NoError(t, os.WriteFile(filepath.Join(b, "f"), []byte("keep"), 0o644))

		var outside atomic.Int64

		return a, b, guarded(a, fileOps{Lstat: os.Lstat, Unlink: unlink, Create: createFile}, &outside), &outside
	}
	kept := func(t *testing.T, b string) {
		t.Helper()

		raw, err := os.ReadFile(filepath.Join(b, "f"))
		require.NoError(t, err)
		assert.Equal(t, "keep", string(raw))
	}

	t.Run("根の下では、実物の file を作り、種類を読み、消す（外への呼び出しを数えない）", func(t *testing.T) {
		t.Parallel()

		a, _, files, outside := setup(t)
		path := filepath.Join(a, "f")

		require.NoError(t, files.Create(path, []byte("data")))
		assert.FileExists(t, path)

		info, err := files.Lstat(path)
		require.NoError(t, err)
		assert.True(t, info.Mode().IsRegular())

		require.NoError(t, files.Unlink(path))
		assert.NoFileExists(t, path)
		assert.Equal(t, int64(0), outside.Load())
	})

	t.Run("根の外の実物の file は、種類を読まず、消さず、上書きもせずに errOutside を返し、外への呼び出しを数える", func(t *testing.T) {
		t.Parallel()

		_, b, files, outside := setup(t)

		require.ErrorIs(t, files.Unlink(filepath.Join(b, "f")), errOutside)
		assert.Equal(t, int64(1), outside.Load())
		require.ErrorIs(t, files.Create(filepath.Join(b, "f"), []byte("data")), errOutside)
		require.ErrorIs(t, files.Create(filepath.Join(b, "new"), []byte("data")), errOutside)

		_, err := files.Lstat(filepath.Join(b, "f"))
		require.ErrorIs(t, err, errOutside)
		assert.Equal(t, int64(4), outside.Load())
		kept(t, b)
		assert.NoFileExists(t, filepath.Join(b, "new"))
	})

	t.Run("根の中の、外を指す symlink を親に持つ path は、外に届かせない", func(t *testing.T) {
		t.Parallel()

		a, b, files, outside := setup(t)
		require.NoError(t, os.Symlink(b, filepath.Join(a, "out")))

		require.ErrorIs(t, files.Unlink(filepath.Join(a, "out", "f")), errOutside)
		require.ErrorIs(t, files.Create(filepath.Join(a, "out", "new"), []byte("data")), errOutside)
		assert.Equal(t, int64(2), outside.Load())
		kept(t, b)
		assert.NoFileExists(t, filepath.Join(b, "new"))
	})

	t.Run("外を指す symlink を通って戻る、整えていない path（link/../f）は、整えた根の中の path で操作し、外の file に届かせない", func(t *testing.T) {
		t.Parallel()

		a, b, files, outside := setup(t)
		require.NoError(t, os.Mkdir(filepath.Join(b, "inner"), 0o700))
		require.NoError(t, os.Symlink(filepath.Join(b, "inner"), filepath.Join(a, "link")))

		// OS は、この字面を、link の先（b/inner）の親の b/f と辿る。
		raw := a + "/link/../f"
		direct, err := os.ReadFile(raw)
		require.NoError(t, err)
		require.Equal(t, "keep", string(direct))

		require.NoError(t, files.Unlink(raw))
		kept(t, b)

		require.NoError(t, files.Create(a+"/link/../new", []byte("data")))
		assert.FileExists(t, filepath.Join(a, "new"))
		assert.NoFileExists(t, filepath.Join(b, "new"))
		assert.Equal(t, int64(0), outside.Load())
	})

	t.Run("host へは、判定に使った、整えた字面を渡す", func(t *testing.T) {
		t.Parallel()

		a := realTemp(t)

		var got []string

		var outside atomic.Int64

		files := guarded(a, fileOps{
			Lstat: func(path string) (fs.FileInfo, error) {
				got = append(got, "lstat "+path)

				return nil, fs.ErrNotExist
			},
			Unlink: func(path string) error {
				got = append(got, "unlink "+path)

				return nil
			},
			Create: func(path string, _ []byte) error {
				got = append(got, "create "+path)

				return nil
			},
		}, &outside)

		_, err := files.Lstat(a + "/x/../f")
		require.ErrorIs(t, err, fs.ErrNotExist)
		require.NoError(t, files.Unlink(a+"/./f"))
		require.NoError(t, files.Create(a+"//f", nil))
		assert.Equal(t, []string{"lstat " + filepath.Join(a, "f"), "unlink " + filepath.Join(a, "f"), "create " + filepath.Join(a, "f")}, got)
	})

	t.Run("根そのものと、相対の path は、host を1回も呼ばずに errOutside を返す", func(t *testing.T) {
		t.Parallel()

		a := realTemp(t)
		calls := 0

		var outside atomic.Int64

		files := guarded(a, fileOps{
			Lstat: func(string) (fs.FileInfo, error) {
				calls++

				return nil, nil
			},
			Unlink: func(string) error {
				calls++

				return nil
			},
			Create: func(string, []byte) error {
				calls++

				return nil
			},
		}, &outside)

		require.ErrorIs(t, files.Unlink(a), errOutside)
		require.ErrorIs(t, files.Unlink("relative"), errOutside)
		require.ErrorIs(t, files.Create("relative", []byte("data")), errOutside)

		_, err := files.Lstat("relative")
		require.ErrorIs(t, err, errOutside)
		assert.Equal(t, int64(4), outside.Load())
		assert.Zero(t, calls)
	})
}

func Test_inject(t *testing.T) {
	t.Parallel()

	run := func(t *testing.T, h *harness) (string, *sleeper, error, error) {
		t.Helper()

		sl := &sleeper{}
		out, err, res := runStage(t, h, stageArgs("oob-inject"), func(s *replica.Stage) error { return inject(s, sl.sleep, h.files()) })

		return out, sl, err, res
	}
	writes := func(h *harness) []string {
		var w []string

		for _, c := range h.aws.Calls {
			if strings.Contains(c, "modify-vpc-endpoint") {
				w = append(w, c)
			}
		}

		return w
	}

	t.Run("対象を確かめてから2つの書き込みを打ち、読み直して確かめ、引数列を固定する", func(t *testing.T) {
		t.Parallel()

		r, before := injectResponses(t)
		h := newHarness(t, r).withRecord(t, testRecord())
		h.aws.Queue[kEndpoints] = []replicatest.Result{before}

		out, sl, err, res := run(t, h)
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Equal(t, "✅ logs の endpoint は、帯域外に変えたとおりの関連付けで available\n✅ s3 の endpoint は、帯域外に変えたとおりの関連付けで available\n", out)
		assert.Equal(t, injectCalls(), h.aws.Calls)
		assert.Empty(t, sl.slept)
	})

	t.Run("書き込みの対象の ID と、足す Security Group・足す subnet・外す subnet・足す Route Table・外す Route Table を、それぞれ独立した引数で渡す", func(t *testing.T) {
		t.Parallel()

		r, before := injectResponses(t)
		h := newHarness(t, r).withRecord(t, testRecord())
		h.aws.Queue[kEndpoints] = []replicatest.Result{before}

		_, _, err, _ := run(t, h)
		require.NoError(t, err)
		require.Len(t, h.aws.CallArgs, 7)
		assert.Equal(t, []string{"ec2", "describe-vpc-endpoints", "--filters", "Name=vpc-id,Values=" + vpcID, "--region", region, "--output", "json"}, h.aws.CallArgs[0])
		assert.Equal(t, []string{
			"ec2", "modify-vpc-endpoint", "--vpc-endpoint-id", "vpce-0a000000000000003", "--add-security-group-ids", appSG,
			"--add-subnet-ids", subnetSpare, "--remove-subnet-ids", subnetC, "--region", region, "--output", "json",
		}, h.aws.CallArgs[4])
		assert.Equal(t, []string{
			"ec2", "modify-vpc-endpoint", "--vpc-endpoint-id", "vpce-0a000000000000005", "--add-route-table-ids", routeSpare,
			"--remove-route-table-ids", routeTable, "--region", region, "--output", "json",
		}, h.aws.CallArgs[5])
	})

	t.Run("読み戻した2つの endpoint の ID を、作業ディレクトリの file へ、所有者だけが読める権限で書く", func(t *testing.T) {
		t.Parallel()

		r, before := injectResponses(t)
		h := newHarness(t, r).withRecord(t, testRecord())
		h.aws.Queue[kEndpoints] = []replicatest.Result{before}

		_, _, err, res := run(t, h)
		require.NoError(t, err)
		require.NoError(t, res)
		assert.JSONEq(t, targetsJSON, string(h.fs.Files[targetsPath]))
		assert.Equal(t, os.FileMode(0o600), h.fs.Perms[targetsPath])
	})

	for name, breakFS := range map[string]func(h *harness){
		"書けなければ":            func(h *harness) { h.fs.FailWrite[targetsPath] = true },
		"前の file を消せなければ":   func(h *harness) { h.withTargets().fs.FailRemove = true },
		"置き場が directory なら": func(h *harness) { h.kinds[targetsPath] = fs.ModeDir | 0o700 },
		"除いた後も同じ名前のものが在れば":  func(h *harness) { h.withTargets().noUnlink = true },
		"置き場が名前付きの pipe なら": func(h *harness) { h.kinds[targetsPath] = fs.ModeNamedPipe | 0o600 },
		"置き場の種類を読めなければ":     func(h *harness) { h.lstatErr = fs.ErrPermission },
	} {
		t.Run("書き込みと読み直しの後に、ID の file を"+name+"、error でなく NG にする（関連付けは、もう変わっている）", func(t *testing.T) {
			t.Parallel()

			r, before := injectResponses(t)
			h := newHarness(t, r).withRecord(t, testRecord())
			h.aws.Queue[kEndpoints] = []replicatest.Result{before}
			breakFS(h)

			out, _, err, res := run(t, h)
			require.NoError(t, err)
			require.ErrorIs(t, res, replica.ErrNG)
			assert.Equal(t, "❌ 関連付けを変えた endpoint の ID を、作業ディレクトリへ記録できなかった\n", out)
			assert.Equal(t, injectCalls(), h.aws.Calls)
		})
	}

	t.Run("ID の file を途中まで書いて失敗すれば NG で、残った file を readTargets は replica.ErrPrecondition で拒む", func(t *testing.T) {
		t.Parallel()

		r, before := injectResponses(t)
		h := newHarness(t, r).withRecord(t, testRecord())
		h.aws.Queue[kEndpoints] = []replicatest.Result{before}
		h.partial = 20

		out, _, err, res := run(t, h)
		require.NoError(t, err)
		require.ErrorIs(t, res, replica.ErrNG)
		assert.Equal(t, "❌ 関連付けを変えた endpoint の ID を、作業ディレクトリへ記録できなかった\n", out)
		assert.Equal(t, targetsJSON[:20], string(h.fs.Files[targetsPath]), "途中までの JSON が残る")

		_, err = readTargets(stageOf(t, h, fixtureArgs("oob-plan"), &bytes.Buffer{}))
		require.ErrorIs(t, err, replica.ErrPrecondition)
	})

	t.Run("前の run の ID の file が在れば、消してから書く", func(t *testing.T) {
		t.Parallel()

		r, before := injectResponses(t)
		h := newHarness(t, r).withRecord(t, testRecord())
		h.aws.Queue[kEndpoints] = []replicatest.Result{before}
		h.fs.Files[targetsPath] = []byte(`{"run":"` + pastRun + `","interface":"vpce-0a000000000000008","gateway":"vpce-0a000000000000009"}`)
		h.fs.Perms[targetsPath] = 0o644

		_, _, err, res := run(t, h)
		require.NoError(t, err)
		require.NoError(t, res)
		assert.JSONEq(t, targetsJSON, string(h.fs.Files[targetsPath]))
		assert.Equal(t, os.FileMode(0o600), h.fs.Perms[targetsPath])
	})

	t.Run("available へ戻るまで、間隔を置いて読み直す", func(t *testing.T) {
		t.Parallel()

		r, before := injectResponses(t)
		pending := injectedEps(t)
		pending["logs"]["State"] = "pending"
		stale := eps(t)

		h := newHarness(t, r).withRecord(t, testRecord())
		h.aws.Queue[kEndpoints] = []replicatest.Result{before, endpointList(t, stale), endpointList(t, pending)}

		out, sl, err, res := run(t, h)
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Equal(t, 2, strings.Count(out, "✅"))
		assert.Equal(t, []time.Duration{10 * time.Second, 10 * time.Second}, sl.slept)
		assert.Len(t, h.aws.Calls, 9)
	})

	t.Run("29回は変えたとおりでなく、30回目の読み直しで初めて変えたとおりなら OK で、10秒の待ちは29回", func(t *testing.T) {
		t.Parallel()

		r, before := injectResponses(t)
		pending := injectedEps(t)
		pending["s3"]["State"] = "pending"

		h := newHarness(t, r).withRecord(t, testRecord())
		h.aws.Queue[kEndpoints] = append([]replicatest.Result{before}, slices.Repeat([]replicatest.Result{endpointList(t, pending)}, 29)...)

		out, sl, err, res := run(t, h)
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Equal(t, 2, strings.Count(out, "✅"))
		assert.Equal(t, slices.Repeat([]time.Duration{10 * time.Second}, 29), sl.slept)
		assert.Len(t, h.aws.Calls, 36)
		assert.Empty(t, h.aws.Queue[kEndpoints])
	})

	t.Run("限った回数だけ読み直しても変えたとおりにならなければ NG", func(t *testing.T) {
		t.Parallel()

		r, before := injectResponses(t)
		pending := injectedEps(t)
		pending["logs"]["State"] = "pending"
		r[kEndpoints] = endpointList(t, pending)

		h := newHarness(t, r).withRecord(t, testRecord())
		h.aws.Queue[kEndpoints] = []replicatest.Result{before}

		out, sl, err, res := run(t, h)
		require.NoError(t, err)
		require.ErrorIs(t, res, replica.ErrNG)
		assert.Contains(t, out, "❌ logs の endpoint が、帯域外に変えたとおりにならない: State が available でない\n")
		assert.Contains(t, out, "✅ s3 の endpoint は、帯域外に変えたとおりの関連付けで available\n")
		assert.Equal(t, slices.Repeat([]time.Duration{10 * time.Second}, 29), sl.slept)
		assert.Len(t, h.aws.Calls, 36)
	})

	t.Run("読み直しで、予備の subnet と Route Table が足されておらず、元の取り外しだけが済んでいれば NG", func(t *testing.T) {
		t.Parallel()

		r, before := injectResponses(t)
		removed := injectedEps(t)
		removed["logs"]["SubnetIds"], removed["s3"]["RouteTableIds"] = []string{subnetA}, []string{}
		r[kEndpoints] = endpointList(t, removed)

		h := newHarness(t, r).withRecord(t, testRecord())
		h.aws.Queue[kEndpoints] = []replicatest.Result{before}

		out, _, err, res := run(t, h)
		require.NoError(t, err)
		require.ErrorIs(t, res, replica.ErrNG)
		assert.Equal(t, "❌ logs の endpoint が、帯域外に変えたとおりにならない: subnet の集合が違う\n❌ s3 の endpoint が、帯域外に変えたとおりにならない: Route Table の集合が違う\n", out)
	})

	t.Run("読み直しで、予備は足されたが、元の subnet と Route Table も残っていれば NG", func(t *testing.T) {
		t.Parallel()

		r, before := injectResponses(t)
		kept := injectedEps(t)
		kept["logs"]["SubnetIds"], kept["s3"]["RouteTableIds"] = []string{subnetA, subnetC, subnetSpare}, []string{routeTable, routeSpare}
		r[kEndpoints] = endpointList(t, kept)

		h := newHarness(t, r).withRecord(t, testRecord())
		h.aws.Queue[kEndpoints] = []replicatest.Result{before}

		out, _, err, res := run(t, h)
		require.NoError(t, err)
		require.ErrorIs(t, res, replica.ErrNG)
		assert.Equal(t, "❌ logs の endpoint が、帯域外に変えたとおりにならない: subnet の集合が違う\n❌ s3 の endpoint が、帯域外に変えたとおりにならない: Route Table の集合が違う\n", out)
	})

	second := func(t *testing.T) map[string]any {
		t.Helper()

		e := ep(t, "logs")
		e["VpcEndpointId"] = "vpce-0a000000000000009"

		return e
	}

	for name, c := range map[string]struct {
		edit func(t *testing.T, m map[string]map[string]any)
		want error
	}{
		"logs の endpoint が別の run の tag": {func(_ *testing.T, m map[string]map[string]any) {
			m["logs"]["Tags"] = tags(pastRun, "private-aws-access")
		}, replica.ErrPrecondition},
		"S3 の endpoint が別の usecase の tag": {func(_ *testing.T, m map[string]map[string]any) { m["s3"]["Tags"] = tags(thisRun, "state-backend") }, replica.ErrPrecondition},
		"logs の endpoint の tag の欠け":       {func(_ *testing.T, m map[string]map[string]any) { delete(m["logs"], "Tags") }, replica.ErrPrecondition},
		"S3 の endpoint の usecase の tag の欠け": {func(_ *testing.T, m map[string]map[string]any) {
			m["s3"]["Tags"] = []map[string]string{{"Key": "tabp:run", "Value": thisRun}}
		}, replica.ErrPrecondition},
		"logs の endpoint が別の VPC":         {func(_ *testing.T, m map[string]map[string]any) { m["logs"]["VpcId"] = otherVPC }, replica.ErrResponse},
		"logs の endpoint の候補が2つ":          {func(t *testing.T, m map[string]map[string]any) { m["extra"] = second(t) }, replica.ErrPrecondition},
		"logs の endpoint が無い":             {func(_ *testing.T, m map[string]map[string]any) { delete(m, "logs") }, replica.ErrPrecondition},
		"S3 の endpoint が無い":               {func(_ *testing.T, m map[string]map[string]any) { delete(m, "s3") }, replica.ErrPrecondition},
		"S3 の endpoint が interface 型":     {func(_ *testing.T, m map[string]map[string]any) { m["s3"]["VpcEndpointType"] = "Interface" }, replica.ErrPrecondition},
		"logs の endpoint の関連付けが、既に宣言と違う":  {func(_ *testing.T, m map[string]map[string]any) { m["logs"]["SubnetIds"] = []string{subnetA} }, replica.ErrPrecondition},
		"S3 の endpoint の関連付けが、既に宣言と違う":    {func(_ *testing.T, m map[string]map[string]any) { m["s3"]["RouteTableIds"] = []string{} }, replica.ErrPrecondition},
		"logs の endpoint が available でない": {func(_ *testing.T, m map[string]map[string]any) { m["logs"]["State"] = "pending" }, replica.ErrPrecondition},
		"endpoint が 0 件":                  {func(_ *testing.T, m map[string]map[string]any) { clear(m) }, replica.ErrResponse},
	} {
		t.Run(name+"なら、書き込まない", func(t *testing.T) {
			t.Parallel()

			r, _ := injectResponses(t)
			h := newHarness(t, r).withRecord(t, testRecord())
			m := eps(t)
			c.edit(t, m)
			h.aws.Queue[kEndpoints] = []replicatest.Result{endpointList(t, m)}

			out, _, err, _ := run(t, h)
			require.ErrorIs(t, err, c.want)
			assert.Empty(t, out)
			assert.Equal(t, []string{kEndpoints}, h.aws.Calls)
			assert.NotContains(t, h.fs.Files, targetsPath)
		})
	}

	item := func(base map[string]any, edit func(m map[string]any)) map[string]any {
		edit(base)

		return base
	}

	for name, c := range map[string]struct {
		key   string
		r     func(t *testing.T) replicatest.Result
		calls []string
		want  error
	}{
		"予備の subnet が別の run の tag": {kSpareSubnet, func(t *testing.T) replicatest.Result {
			return subnetList(t, item(spareSubnetItem(), func(m map[string]any) { m["Tags"] = tags(pastRun, "private-aws-access") }))
		}, injectCalls()[:3], replica.ErrPrecondition},
		"予備の subnet の run の tag が、この run の名前で始まる長い値": {kSpareSubnet, func(t *testing.T) replicatest.Result {
			return subnetList(t, item(spareSubnetItem(), func(m map[string]any) { m["Tags"] = tags(thisRun+"9", "private-aws-access") }))
		}, injectCalls()[:3], replica.ErrPrecondition},
		"予備の subnet が別の usecase の tag": {kSpareSubnet, func(t *testing.T) replicatest.Result {
			return subnetList(t, item(spareSubnetItem(), func(m map[string]any) { m["Tags"] = tags(thisRun, "state-backend") }))
		}, injectCalls()[:3], replica.ErrPrecondition},
		"予備の subnet の tag の欠け": {kSpareSubnet, func(t *testing.T) replicatest.Result {
			return subnetList(t, item(spareSubnetItem(), func(m map[string]any) { delete(m, "Tags") }))
		}, injectCalls()[:3], replica.ErrPrecondition},
		"予備の Route Table が別の run の tag": {kSpareRoute, func(t *testing.T) replicatest.Result {
			return routeTableList(t, item(spareRouteItem(), func(m map[string]any) { m["Tags"] = tags(pastRun, "private-aws-access") }))
		}, injectCalls()[:3], replica.ErrPrecondition},
		"予備の Route Table の usecase の tag の欠け": {kSpareRoute, func(t *testing.T) replicatest.Result {
			return routeTableList(t, item(spareRouteItem(), func(m map[string]any) { m["Tags"] = []map[string]string{{"Key": "tabp:run", "Value": thisRun}} }))
		}, injectCalls()[:3], replica.ErrPrecondition},
		"logs の endpoint service が、予備の subnet の AZ に無い": {kLogsService, func(t *testing.T) replicatest.Result {
			return serviceList(t, serviceDetail("Interface", "ap-northeast-1a", "ap-northeast-1c"))
		}, injectCalls()[:4], replica.ErrPrecondition},
		"logs の endpoint service の AZ が空": {kLogsService, func(t *testing.T) replicatest.Result {
			return serviceList(t, serviceDetail("Interface"))
		}, injectCalls()[:4], replica.ErrPrecondition},
		"予備の subnet の AZ が、endpoint service の AZ と大文字小文字だけ違う": {kSpareSubnet, func(t *testing.T) replicatest.Result {
			return subnetList(t, item(spareSubnetItem(), func(m map[string]any) { m["AvailabilityZone"] = strings.ToUpper(spareZone) }))
		}, injectCalls()[:4], replica.ErrPrecondition},
		"予備の subnet が別の VPC": {kSpareSubnet, func(t *testing.T) replicatest.Result {
			return subnetList(t, item(spareSubnetItem(), func(m map[string]any) { m["VpcId"] = otherVPC }))
		}, injectCalls()[:2], replica.ErrResponse},
		"予備の subnet が 0 件": {kSpareSubnet, func(t *testing.T) replicatest.Result { return subnetList(t) }, injectCalls()[:2], replica.ErrResponse},
		"予備の subnet の応答が、名指した ID と違う要素": {kSpareSubnet, func(t *testing.T) replicatest.Result {
			return subnetList(t, item(spareSubnetItem(), func(m map[string]any) { m["SubnetId"] = subnetC }))
		}, injectCalls()[:2], replica.ErrResponse},
		"予備の subnet の AZ の欠け": {kSpareSubnet, func(t *testing.T) replicatest.Result {
			return subnetList(t, item(spareSubnetItem(), func(m map[string]any) { delete(m, "AvailabilityZone") }))
		}, injectCalls()[:2], replica.ErrResponse},
		"予備の Route Table が別の VPC": {kSpareRoute, func(t *testing.T) replicatest.Result {
			return routeTableList(t, item(spareRouteItem(), func(m map[string]any) { m["VpcId"] = otherVPC }))
		}, injectCalls()[:3], replica.ErrResponse},
		"予備の Route Table の応答に NextToken が残る": {kSpareRoute, func(t *testing.T) replicatest.Result {
			return replicatest.Result{Out: toJSON(t, map[string]any{"RouteTables": []map[string]any{spareRouteItem()}, "NextToken": "t"})}
		}, injectCalls()[:3], replica.ErrResponse},
		"logs の endpoint service の応答の AvailabilityZones が null": {kLogsService, func(t *testing.T) replicatest.Result {
			return serviceList(t, item(serviceDetail("Interface"), func(m map[string]any) { m["AvailabilityZones"] = nil }))
		}, injectCalls()[:4], replica.ErrResponse},
		"logs の endpoint service が 0 件":   {kLogsService, func(t *testing.T) replicatest.Result { return serviceList(t) }, injectCalls()[:4], replica.ErrResponse},
		"予備の subnet の読み取りが aws の失敗":       {kSpareSubnet, func(*testing.T) replicatest.Result { return replicatest.Result{Err: replica.ErrAWS} }, injectCalls()[:2], replica.ErrAWS},
		"予備の Route Table の読み取りが aws の失敗":  {kSpareRoute, func(*testing.T) replicatest.Result { return replicatest.Result{Err: replica.ErrAWS} }, injectCalls()[:3], replica.ErrAWS},
		"endpoint service の読み取りが aws の失敗": {kLogsService, func(*testing.T) replicatest.Result { return replicatest.Result{Err: replica.ErrAWS} }, injectCalls()[:4], replica.ErrAWS},
	} {
		t.Run(name+"なら、書き込まない", func(t *testing.T) {
			t.Parallel()

			r, before := injectResponses(t)
			r[c.key] = c.r(t)
			h := newHarness(t, r).withRecord(t, testRecord())
			h.aws.Queue[kEndpoints] = []replicatest.Result{before}

			out, _, err, _ := run(t, h)
			require.ErrorIs(t, err, c.want)
			assert.Empty(t, out)
			assert.Equal(t, c.calls, h.aws.Calls)
			assert.Empty(t, writes(h))
			assert.NotContains(t, h.fs.Files, targetsPath)
		})
	}

	for name, drop := range map[string]func(rec *replica.Record){
		"予備の subnet の ID": func(rec *replica.Record) {
			delete(rec.Outputs, "subnet_spare_id")
			rec.Resources["subnet"] = []string{subnetA, subnetC}
		},
		"予備の Route Table の ID": func(rec *replica.Record) {
			delete(rec.Outputs, "route_table_spare_id")
			rec.Resources["route-table"] = []string{routeTable}
		},
		"予備の subnet の output（資源の一覧には在る）": func(rec *replica.Record) { delete(rec.Outputs, "subnet_spare_id") },
	} {
		t.Run("記録は在って、"+name+"が欠ければ、aws を起動せず replica.ErrRecord", func(t *testing.T) {
			t.Parallel()

			rec := testRecord()
			drop(&rec)

			r, _ := injectResponses(t)
			h := newHarness(t, r).withRecord(t, rec)

			out, _, err, _ := run(t, h)
			require.ErrorIs(t, err, replica.ErrRecord)
			assert.Empty(t, out)
			assert.Empty(t, h.aws.Calls)
		})
	}

	t.Run("1つ目の書き込みが通らなければ NG で、2つ目を打たない", func(t *testing.T) {
		t.Parallel()

		r, before := injectResponses(t)
		r[kModifyLogs] = unauthorized("ModifyVpcEndpoint")
		h := newHarness(t, r).withRecord(t, testRecord())
		h.aws.Queue[kEndpoints] = []replicatest.Result{before}

		out, _, err, res := run(t, h)
		require.NoError(t, err)
		require.ErrorIs(t, res, replica.ErrNG)
		assert.Contains(t, out, "❌ logs の endpoint の関連付けの書き換えの要求が、通らなかった\n診断: kind=cli; operation=ModifyVpcEndpoint; code=UnauthorizedOperation")
		assert.Equal(t, []string{kModifyLogs}, writes(h))
		assert.Equal(t, injectCalls()[:5], h.aws.Calls)
	})

	t.Run("2つ目の書き込みが通らなければ NG で、読み直さない", func(t *testing.T) {
		t.Parallel()

		r, before := injectResponses(t)
		r[kModifyS3] = unauthorized("ModifyVpcEndpoint")
		h := newHarness(t, r).withRecord(t, testRecord())
		h.aws.Queue[kEndpoints] = []replicatest.Result{before}

		out, _, err, res := run(t, h)
		require.NoError(t, err)
		require.ErrorIs(t, res, replica.ErrNG)
		assert.Contains(t, out, "❌ s3 の endpoint の関連付けの書き換えの要求が、通らなかった\n")
		assert.Equal(t, injectCalls()[:6], h.aws.Calls)
	})

	for name, edit := range map[string]func(m map[string]map[string]any){
		"書き込んだ endpoint が、読み直した応答に無い": func(m map[string]map[string]any) { delete(m, "s3") },
		"読み直した endpoint の ID が違う":     func(m map[string]map[string]any) { m["logs"]["VpcEndpointId"] = "vpce-0a000000000000009" },
		"読み直した応答の SubnetIds の欠け":      func(m map[string]map[string]any) { delete(m["logs"], "SubnetIds") },
	} {
		t.Run(name+"なら replica.ErrResponse（合格にしない）", func(t *testing.T) {
			t.Parallel()

			r, before := injectResponses(t)
			m := injectedEps(t)
			edit(m)
			r[kEndpoints] = endpointList(t, m)
			h := newHarness(t, r).withRecord(t, testRecord())
			h.aws.Queue[kEndpoints] = []replicatest.Result{before}

			out, _, err, _ := run(t, h)
			require.ErrorIs(t, err, replica.ErrResponse)
			assert.NotContains(t, out, "✅")
			assert.NotContains(t, h.fs.Files, targetsPath)
		})
	}

	for _, key := range []string{kModifyLogs, kModifyS3} {
		t.Run("aws を起動できなければ replica.ErrAWS で、後の要求を打たない: "+strings.Fields(key)[3], func(t *testing.T) {
			t.Parallel()

			r, before := injectResponses(t)
			r[key] = replicatest.Result{Err: replica.ErrAWS}
			h := newHarness(t, r).withRecord(t, testRecord())
			h.aws.Queue[kEndpoints] = []replicatest.Result{before}

			_, _, err, _ := run(t, h)
			require.ErrorIs(t, err, replica.ErrAWS)
			assert.Equal(t, key, h.aws.Calls[len(h.aws.Calls)-1])
		})
	}

	t.Run("最初の読み取りが aws の失敗なら replica.ErrAWS で、書き込まない", func(t *testing.T) {
		t.Parallel()

		r, _ := injectResponses(t)
		r[kEndpoints] = replicatest.CLIFailure("\nAn error occurred (UnauthorizedOperation) when calling the DescribeVpcEndpoints operation: x\n")
		h := newHarness(t, r).withRecord(t, testRecord())

		_, _, err, _ := run(t, h)
		require.ErrorIs(t, err, replica.ErrAWS)
		assert.Empty(t, writes(h))
	})

	t.Run("記録の file が無ければ aws を起動せず replica.ErrPrecondition", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)

		_, _, err, _ := run(t, h)
		require.ErrorIs(t, err, replica.ErrPrecondition)
		assert.Empty(t, h.aws.Calls)
	})
}

func Test_requireSpares(t *testing.T) {
	t.Parallel()

	check := func(t *testing.T, edit func(r map[string]replicatest.Result)) (*replicatest.FakeAWS, error) {
		t.Helper()

		r := responses(t)
		if edit != nil {
			edit(r)
		}

		f := replicatest.NewFakeAWS(t, r)

		return f, requireSpares(f.Run, region, thisRun, testRecord())
	}
	edited := func(base map[string]any, edit func(m map[string]any)) map[string]any {
		edit(base)

		return base
	}

	t.Run("予備の2つがこの run の tag の対を持ち、予備の subnet の AZ に logs の endpoint service が在れば nil で、読み取りは3回", func(t *testing.T) {
		t.Parallel()

		f, err := check(t, nil)
		require.NoError(t, err)
		assert.Equal(t, []string{kSpareSubnet, kSpareRoute, kLogsService}, f.Calls)
	})

	t.Run("AZ は、固定の名前でなく、予備の subnet の応答の AZ で照らす", func(t *testing.T) {
		t.Parallel()

		_, err := check(t, func(r map[string]replicatest.Result) {
			r[kSpareSubnet] = subnetList(t, edited(spareSubnetItem(), func(m map[string]any) { m["AvailabilityZone"] = "ap-northeast-1c" }))
			r[kLogsService] = serviceList(t, serviceDetail("Interface", "ap-northeast-1c"))
		})
		require.NoError(t, err)

		_, err = check(t, func(r map[string]replicatest.Result) {
			r[kSpareSubnet] = subnetList(t, edited(spareSubnetItem(), func(m map[string]any) { m["AvailabilityZone"] = "ap-northeast-1c" }))
		})
		require.NoError(t, err, "既定の応答の endpoint service は 1c にも在る")

		_, err = check(t, func(r map[string]replicatest.Result) {
			r[kSpareSubnet] = subnetList(t, edited(spareSubnetItem(), func(m map[string]any) { m["AvailabilityZone"] = "ap-northeast-1c" }))
			r[kLogsService] = serviceList(t, serviceDetail("Interface", spareZone))
		})
		require.ErrorIs(t, err, replica.ErrPrecondition)
	})

	// 前提の欠けの文は、公開の面にそのまま出る。応答の値を足す変更を、全文の一致で落とす。
	const (
		notOwned = "endpoint へ足す予備の subnet と Route Table を、この run の複製と確かめられない"
		noZone   = "logs の endpoint service が、予備の subnet の AZ に無い"
	)

	for name, c := range map[string]struct {
		edit  func(t *testing.T, r map[string]replicatest.Result)
		calls []string
		msg   string
	}{
		"予備の subnet が別の run の tag": {func(t *testing.T, r map[string]replicatest.Result) {
			r[kSpareSubnet] = subnetList(t, edited(spareSubnetItem(), func(m map[string]any) { m["Tags"] = tags(pastRun, "private-aws-access") }))
		}, []string{kSpareSubnet, kSpareRoute}, notOwned},
		"予備の subnet の run の tag が、この run の名前で始まる長い値": {func(t *testing.T, r map[string]replicatest.Result) {
			r[kSpareSubnet] = subnetList(t, edited(spareSubnetItem(), func(m map[string]any) { m["Tags"] = tags(thisRun+"9", "private-aws-access") }))
		}, []string{kSpareSubnet, kSpareRoute}, notOwned},
		"予備の subnet が別の usecase の tag": {func(t *testing.T, r map[string]replicatest.Result) {
			r[kSpareSubnet] = subnetList(t, edited(spareSubnetItem(), func(m map[string]any) { m["Tags"] = tags(thisRun, "state-backend") }))
		}, []string{kSpareSubnet, kSpareRoute}, notOwned},
		"予備の subnet の Tags が null": {func(t *testing.T, r map[string]replicatest.Result) {
			r[kSpareSubnet] = subnetList(t, edited(spareSubnetItem(), func(m map[string]any) { m["Tags"] = nil }))
		}, []string{kSpareSubnet, kSpareRoute}, notOwned},
		"予備の Route Table が別の run の tag": {func(t *testing.T, r map[string]replicatest.Result) {
			r[kSpareRoute] = routeTableList(t, edited(spareRouteItem(), func(m map[string]any) { m["Tags"] = tags(pastRun, "private-aws-access") }))
		}, []string{kSpareSubnet, kSpareRoute}, notOwned},
		"予備の Route Table の run の tag が、この run の名前で始まる長い値": {func(t *testing.T, r map[string]replicatest.Result) {
			r[kSpareRoute] = routeTableList(t, edited(spareRouteItem(), func(m map[string]any) { m["Tags"] = tags(thisRun+"9", "private-aws-access") }))
		}, []string{kSpareSubnet, kSpareRoute}, notOwned},
		"予備の Route Table が別の usecase の tag": {func(t *testing.T, r map[string]replicatest.Result) {
			r[kSpareRoute] = routeTableList(t, edited(spareRouteItem(), func(m map[string]any) { m["Tags"] = tags(thisRun, "state-backend") }))
		}, []string{kSpareSubnet, kSpareRoute}, notOwned},
		"予備の Route Table の tag の欠け": {func(t *testing.T, r map[string]replicatest.Result) {
			r[kSpareRoute] = routeTableList(t, edited(spareRouteItem(), func(m map[string]any) { delete(m, "Tags") }))
		}, []string{kSpareSubnet, kSpareRoute}, notOwned},
		"logs の endpoint service が、予備の subnet の AZ に無い": {func(t *testing.T, r map[string]replicatest.Result) {
			r[kLogsService] = serviceList(t, serviceDetail("Interface", "ap-northeast-1a", "ap-northeast-1c"))
		}, []string{kSpareSubnet, kSpareRoute, kLogsService}, noZone},
		"logs の endpoint service の AZ が空": {func(t *testing.T, r map[string]replicatest.Result) {
			r[kLogsService] = serviceList(t, serviceDetail("Interface"))
		}, []string{kSpareSubnet, kSpareRoute, kLogsService}, noZone},
		"endpoint service の AZ が、予備の subnet の AZ で始まる長い名前": {func(t *testing.T, r map[string]replicatest.Result) {
			r[kLogsService] = serviceList(t, serviceDetail("Interface", spareZone+"x"))
		}, []string{kSpareSubnet, kSpareRoute, kLogsService}, noZone},
	} {
		t.Run(name+"なら replica.ErrPrecondition", func(t *testing.T) {
			t.Parallel()

			f, err := check(t, func(r map[string]replicatest.Result) { c.edit(t, r) })
			require.ErrorIs(t, err, replica.ErrPrecondition)
			assert.Equal(t, c.calls, f.Calls)
			assert.Equal(t, c.msg+": "+replica.ErrPrecondition.Error(), err.Error())
			assertPublic(t, err.Error())
			assert.False(t, replica.Unpublishable(err.Error(), thisRun))
		})
	}

	for name, c := range map[string]struct {
		key   string
		r     func(t *testing.T) replicatest.Result
		calls []string
		want  error
	}{
		"予備の subnet が別の VPC": {kSpareSubnet, func(t *testing.T) replicatest.Result {
			return subnetList(t, edited(spareSubnetItem(), func(m map[string]any) { m["VpcId"] = otherVPC }))
		}, []string{kSpareSubnet}, replica.ErrResponse},
		"予備の subnet の AZ の欠け": {kSpareSubnet, func(t *testing.T) replicatest.Result {
			return subnetList(t, edited(spareSubnetItem(), func(m map[string]any) { delete(m, "AvailabilityZone") }))
		}, []string{kSpareSubnet}, replica.ErrResponse},
		"予備の Route Table が 0 件": {kSpareRoute, func(t *testing.T) replicatest.Result { return routeTableList(t) }, []string{kSpareSubnet, kSpareRoute}, replica.ErrResponse},
		"予備の Route Table が別の VPC": {kSpareRoute, func(t *testing.T) replicatest.Result {
			return routeTableList(t, edited(spareRouteItem(), func(m map[string]any) { m["VpcId"] = otherVPC }))
		}, []string{kSpareSubnet, kSpareRoute}, replica.ErrResponse},
		"endpoint service の応答の ServiceDetails が無い": {kLogsService, func(*testing.T) replicatest.Result { return replicatest.Result{Out: `{}`} }, []string{kSpareSubnet, kSpareRoute, kLogsService}, replica.ErrResponse},
		"予備の subnet の読み取りが aws の失敗":                {kSpareSubnet, func(*testing.T) replicatest.Result { return replicatest.Result{Err: replica.ErrAWS} }, []string{kSpareSubnet}, replica.ErrAWS},
		"予備の Route Table の読み取りが aws の失敗":           {kSpareRoute, func(*testing.T) replicatest.Result { return replicatest.Result{Err: replica.ErrAWS} }, []string{kSpareSubnet, kSpareRoute}, replica.ErrAWS},
		"endpoint service の読み取りが aws の失敗":          {kLogsService, func(*testing.T) replicatest.Result { return replicatest.Result{Err: replica.ErrAWS} }, []string{kSpareSubnet, kSpareRoute, kLogsService}, replica.ErrAWS},
	} {
		t.Run(name+"なら、その error で返す（前提の欠けにしない）", func(t *testing.T) {
			t.Parallel()

			f, err := check(t, func(r map[string]replicatest.Result) { r[c.key] = c.r(t) })
			require.ErrorIs(t, err, c.want)
			require.NotErrorIs(t, err, replica.ErrPrecondition)
			assert.Equal(t, c.calls, f.Calls)
		})
	}
}

func Test_requireResult(t *testing.T) {
	t.Parallel()

	check := func(t *testing.T, h *harness, step string, accept ...string) error {
		t.Helper()

		return requireResult(stageOf(t, h, fixtureArgs("oob-plan"), &bytes.Buffer{}), step, accept...)
	}

	t.Run("名指した段の結果が、受ける値のどれかなら nil", func(t *testing.T) {
		t.Parallel()

		require.NoError(t, check(t, newHarness(t, nil).withResult("oob-inject", "0\n"), "oob-inject", "0"))
		require.NoError(t, check(t, newHarness(t, nil).withResult("oob-restore", "0\n"), "oob-restore", "0", "1"))
		require.NoError(t, check(t, newHarness(t, nil).withResult("oob-restore", "1\n"), "oob-restore", "0", "1"))
	})

	for name, code := range map[string]string{"1（合わない）": "1\n", "2（判定できない）": "2\n", "空": "", "改行が無い": "0", "0 で始まる別の値": "01\n", "改行だけ": "\n"} {
		t.Run("0 だけを受けるとき、結果が "+name+" なら replica.ErrPrecondition", func(t *testing.T) {
			t.Parallel()

			require.ErrorIs(t, check(t, newHarness(t, nil).withResult("oob-inject", code), "oob-inject", "0"), replica.ErrPrecondition)
		})
	}

	for name, code := range map[string]string{"2（判定できない）": "2\n", "空": "", "改行が無い 1": "1", "2つの値": "0\n1\n", "1 で始まる別の値": "10\n"} {
		t.Run("0 と 1 を受けるとき、結果が "+name+" なら replica.ErrPrecondition", func(t *testing.T) {
			t.Parallel()

			require.ErrorIs(t, check(t, newHarness(t, nil).withResult("oob-restore", code), "oob-restore", "0", "1"), replica.ErrPrecondition)
		})
	}

	t.Run("受ける値を1つも渡さなければ、どの結果も replica.ErrPrecondition", func(t *testing.T) {
		t.Parallel()

		require.ErrorIs(t, check(t, newHarness(t, nil).withResult("oob-inject", "0\n"), "oob-inject"), replica.ErrPrecondition)
		require.ErrorIs(t, check(t, newHarness(t, nil).withResult("oob-inject", "\n"), "oob-inject"), replica.ErrPrecondition)
	})

	t.Run("結果の file が無ければ replica.ErrPrecondition（ほかの段の 0 を読まない）", func(t *testing.T) {
		t.Parallel()

		require.ErrorIs(t, check(t, newHarness(t, nil).withResult("oob-plan", "0\n"), "oob-inject", "0"), replica.ErrPrecondition)
		require.ErrorIs(t, check(t, newHarness(t, nil).withResult("oob-inject", "0\n"), "oob-restore", "0", "1"), replica.ErrPrecondition)
	})

	t.Run("結果を読めなければ replica.ErrPrecondition", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil).withResult("oob-inject", "0\n")
		h.fs.FailRead[work+"/results/oob-inject"] = true

		require.ErrorIs(t, check(t, h, "oob-inject", "0"), replica.ErrPrecondition)
	})
}

func Test_writeTargets(t *testing.T) {
	t.Parallel()

	write := func(t *testing.T, h *harness, ids targets) error {
		t.Helper()

		return writeTargets(stageOf(t, h, stageArgs("oob-inject"), &bytes.Buffer{}), h.files(), ids)
	}

	t.Run("作業ディレクトリの直下の固定の名前を unlink してから、run の名前と2つの ID を、排他に作る", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)
		h.fs.Files[work+"/other.json"] = []byte("keep")

		require.NoError(t, write(t, h, testTargets()))
		assert.Equal(t, []string{work + "/oob-targets.json"}, h.removed)
		assert.JSONEq(t, targetsJSON, string(h.fs.Files[targetsPath]))
		assert.Contains(t, h.fs.Files, work+"/other.json")
	})

	t.Run("同じ名前の前の file と symlink は、消してから作り直す", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)
		h.fs.Files[targetsPath] = []byte("old")

		require.NoError(t, write(t, h, testTargets()))
		assert.JSONEq(t, targetsJSON, string(h.fs.Files[targetsPath]))

		h = newHarness(t, nil)
		h.kinds[targetsPath] = fs.ModeSymlink | 0o777

		require.NoError(t, write(t, h, testTargets()))
		assert.JSONEq(t, targetsJSON, string(h.fs.Files[targetsPath]))
		assert.NotContains(t, h.kinds, targetsPath)
	})

	t.Run("作れなければ replica.ErrPrecondition", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)
		h.fs.FailWrite[targetsPath] = true

		require.ErrorIs(t, write(t, h, testTargets()), replica.ErrPrecondition)
	})

	t.Run("unlink が失敗すれば replica.ErrPrecondition で、作らない（前の file は元のまま）", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)
		h.fs.Files[targetsPath] = []byte("old")
		h.fs.FailRemove = true

		require.ErrorIs(t, write(t, h, testTargets()), replica.ErrPrecondition)
		assert.Equal(t, "old", string(h.fs.Files[targetsPath]))
	})

	for name, mode := range map[string]fs.FileMode{
		"directory": fs.ModeDir | 0o700, "名前付きの pipe": fs.ModeNamedPipe | 0o600, "socket": fs.ModeSocket | 0o600,
		"device": fs.ModeDevice | 0o600, "文字の device": fs.ModeDevice | fs.ModeCharDevice | 0o600, "種類の分からないもの": fs.ModeIrregular | 0o600,
	} {
		t.Run("同じ名前の "+name+" は、unlink を呼ばず、作らずに replica.ErrPrecondition", func(t *testing.T) {
			t.Parallel()

			h := newHarness(t, nil)
			h.kinds[targetsPath] = mode

			require.ErrorIs(t, write(t, h, testTargets()), replica.ErrPrecondition)
			assert.Empty(t, h.removed)
			assert.Contains(t, h.kinds, targetsPath)
			assert.NotContains(t, h.fs.Files, targetsPath)
		})
	}

	t.Run("同じ名前のものの種類を読めなければ（無い、のほかの失敗）、unlink を呼ばず、作らずに replica.ErrPrecondition", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil).withTargets()
		h.lstatErr = fs.ErrPermission

		require.ErrorIs(t, write(t, h, testTargets()), replica.ErrPrecondition)
		assert.Empty(t, h.removed)
		assert.JSONEq(t, targetsJSON, string(h.fs.Files[targetsPath]))
	})

	t.Run("同じ名前のものが無ければ、そのまま進み、unlink の後に作る", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)

		require.NoError(t, write(t, h, testTargets()))
		assert.Equal(t, []string{targetsPath}, h.removed)
		assert.JSONEq(t, targetsJSON, string(h.fs.Files[targetsPath]))
	})

	t.Run("unlink が失敗すれば、作成を呼ばない", func(t *testing.T) {
		t.Parallel()

		created := 0
		files := fileOps{
			Lstat:  func(string) (fs.FileInfo, error) { return nil, fs.ErrNotExist },
			Unlink: func(string) error { return fs.ErrPermission },
			Create: func(string, []byte) error {
				created++

				return nil
			},
		}

		require.ErrorIs(t, writeTargets(stageOf(t, newHarness(t, nil), stageArgs("oob-inject"), &bytes.Buffer{}), files, testTargets()), replica.ErrPrecondition)
		assert.Zero(t, created)
	})

	t.Run("同じ名前の directory は、消さず、作らずに replica.ErrPrecondition", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)
		h.kinds[targetsPath] = fs.ModeDir | 0o700

		require.ErrorIs(t, write(t, h, testTargets()), replica.ErrPrecondition)
		assert.Contains(t, h.kinds, targetsPath)
		assert.NotContains(t, h.fs.Files, targetsPath)
	})

	t.Run("unlink の後に同じ名前のものが在れば、上書きせずに replica.ErrPrecondition（先に在ったものは元のまま）", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)
		h.fs.Files[targetsPath] = []byte("placed")
		h.noUnlink = true

		require.ErrorIs(t, write(t, h, testTargets()), replica.ErrPrecondition)
		assert.Equal(t, "placed", string(h.fs.Files[targetsPath]))
	})

	t.Run("前の file を除いた後に作れなければ、同じ run の前の ID は残らず、readTargets は replica.ErrPrecondition", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil).withTargets()
		h.fs.FailWrite[targetsPath] = true
		s := stageOf(t, h, stageArgs("oob-inject"), &bytes.Buffer{})

		_, err := readTargets(s)
		require.NoError(t, err, "前の ID は、この run のものとして読める")

		require.ErrorIs(t, writeTargets(s, h.files(), targets{Run: thisRun, Interface: "vpce-0a000000000000008", Gateway: "vpce-0a000000000000009"}), replica.ErrPrecondition)
		assert.NotContains(t, h.fs.Files, targetsPath)

		_, err = readTargets(s)
		require.ErrorIs(t, err, replica.ErrPrecondition)
	})

	// 在る file の権限・symlink の先・directory は、os の file でしか表せないので、t.TempDir() の下の実物の file で確かめる。
	host := func(t *testing.T) (*replica.Stage, string) {
		t.Helper()

		dir := t.TempDir()

		return &replica.Stage{Args: replica.Args{Step: "oob-inject", Run: thisRun, Work: dir}, Env: replica.Env{ReadFile: os.ReadFile}}, filepath.Join(dir, "oob-targets.json")
	}
	// stale は、成功を返して何もしない unlink と、実物の排他の作成の組（unlink と作成の間に、同じ名前のものが置かれた状態）。
	stale := fileOps{Lstat: os.Lstat, Unlink: func(string) error { return nil }, Create: createFile}

	t.Run("既に 0644 の file が在っても、書いた後の file は 0600 で、中身は新しい", func(t *testing.T) {
		t.Parallel()

		s, path := host(t)
		require.NoError(t, os.WriteFile(path, []byte("old"), 0o644))
		require.NoError(t, os.Chmod(path, 0o644))

		require.NoError(t, writeTargets(s, hostFiles, testTargets()))

		info, err := os.Lstat(path)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o600), info.Mode())

		got, err := readTargets(s)
		require.NoError(t, err)
		assert.Equal(t, testTargets(), got)
	})

	t.Run("同じ名前の symlink は、link が消えて新しい通常の file になり、先の file は元のまま", func(t *testing.T) {
		t.Parallel()

		s, path := host(t)
		outside := filepath.Join(t.TempDir(), "outside")
		require.NoError(t, os.WriteFile(outside, []byte("keep"), 0o644))
		require.NoError(t, os.Symlink(outside, path))

		require.NoError(t, writeTargets(s, hostFiles, testTargets()))

		info, err := os.Lstat(path)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o600), info.Mode(), "symlink でない、0600 の通常の file")

		kept, err := os.ReadFile(outside)
		require.NoError(t, err)
		assert.Equal(t, "keep", string(kept))
	})

	for name, fill := range map[string]bool{"空の": false, "空でない": true} {
		t.Run("同じ名前の実物の、"+name+" directory は消えず、replica.ErrPrecondition", func(t *testing.T) {
			t.Parallel()

			s, path := host(t)
			require.NoError(t, os.Mkdir(path, 0o700))

			if fill {
				require.NoError(t, os.WriteFile(filepath.Join(path, "f"), []byte("keep"), 0o600))
			}

			require.ErrorIs(t, writeTargets(s, hostFiles, testTargets()), replica.ErrPrecondition)
			assert.DirExists(t, path)

			if fill {
				assert.FileExists(t, filepath.Join(path, "f"))
			}
		})
	}

	t.Run("unlink の後に、同じ名前の実物の file が在れば、上書きせず replica.ErrPrecondition（権限と中身は元のまま）", func(t *testing.T) {
		t.Parallel()

		s, path := host(t)
		require.NoError(t, os.WriteFile(path, []byte("placed"), 0o644))
		require.NoError(t, os.Chmod(path, 0o644))

		require.ErrorIs(t, writeTargets(s, stale, testTargets()), replica.ErrPrecondition)

		raw, err := os.ReadFile(path)
		require.NoError(t, err)
		assert.Equal(t, "placed", string(raw))

		info, err := os.Lstat(path)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o644), info.Mode())
	})

	t.Run("unlink の後に、同じ名前の実物の symlink が在れば、その先へ書かず replica.ErrPrecondition", func(t *testing.T) {
		t.Parallel()

		s, path := host(t)
		outside := filepath.Join(t.TempDir(), "outside")
		require.NoError(t, os.WriteFile(outside, []byte("keep"), 0o644))
		require.NoError(t, os.Symlink(outside, path))

		require.ErrorIs(t, writeTargets(s, stale, testTargets()), replica.ErrPrecondition)

		kept, err := os.ReadFile(outside)
		require.NoError(t, err)
		assert.Equal(t, "keep", string(kept))

		info, err := os.Lstat(path)
		require.NoError(t, err)
		assert.NotZero(t, info.Mode()&fs.ModeSymlink, "link は元のまま")
	})

	t.Run("同じ名前の実物の名前付きの pipe は消えず、replica.ErrPrecondition", func(t *testing.T) {
		t.Parallel()

		s, path := host(t)
		require.NoError(t, syscall.Mkfifo(path, 0o600))

		require.ErrorIs(t, writeTargets(s, hostFiles, testTargets()), replica.ErrPrecondition)

		info, err := os.Lstat(path)
		require.NoError(t, err)
		assert.NotZero(t, info.Mode()&fs.ModeNamedPipe, "pipe は元のまま")
	})

	t.Run("file が無くても、実物の file を作り、readTargets で読める", func(t *testing.T) {
		t.Parallel()

		s, path := host(t)

		require.NoError(t, writeTargets(s, hostFiles, testTargets()))

		got, err := readTargets(s)
		require.NoError(t, err)
		assert.Equal(t, testTargets(), got)
		assert.FileExists(t, path)
	})
}

func Test_readTargets(t *testing.T) {
	t.Parallel()

	read := func(t *testing.T, h *harness) (targets, error) {
		t.Helper()

		return readTargets(stageOf(t, h, fixtureArgs("oob-plan"), &bytes.Buffer{}))
	}

	t.Run("writeTargets が書いた2つの ID を返す", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)
		require.NoError(t, writeTargets(stageOf(t, h, stageArgs("oob-inject"), &bytes.Buffer{}), h.files(), testTargets()))

		got, err := read(t, h)
		require.NoError(t, err)
		assert.Equal(t, testTargets(), got)
	})

	for name, raw := range map[string]string{
		"空":                   ``,
		"JSON でない":            `x`,
		"null":                `null`,
		"interface の欠け":       `{"run":"itpa1a2b3c","gateway":"vpce-0a000000000000005"}`,
		"gateway の欠け":         `{"run":"itpa1a2b3c","interface":"vpce-0a000000000000003"}`,
		"interface が ID の形の外": `{"run":"itpa1a2b3c","interface":"vpce-xyz","gateway":"vpce-0a000000000000005"}`,
		"gateway が別の種類の ID":   `{"run":"itpa1a2b3c","interface":"vpce-0a000000000000003","gateway":"sg-0a000000000000001"}`,
		"ID が数":               `{"run":"itpa1a2b3c","interface":1,"gateway":"vpce-0a000000000000005"}`,
		"2つが同じ ID":            `{"run":"itpa1a2b3c","interface":"vpce-0a000000000000003","gateway":"vpce-0a000000000000003"}`,
		"同じ key が2回":          `{"run":"itpa1a2b3c","interface":"vpce-0a000000000000009","interface":"vpce-0a000000000000003","gateway":"vpce-0a000000000000005"}`,
		"run の名前の欠け":          `{"interface":"vpce-0a000000000000003","gateway":"vpce-0a000000000000005"}`,
		"前の run の名前":          `{"run":"itpa9z8y7x","interface":"vpce-0a000000000000003","gateway":"vpce-0a000000000000005"}`,
		"run の名前が数":           `{"run":1,"interface":"vpce-0a000000000000003","gateway":"vpce-0a000000000000005"}`,
		"run の名前が二重（後がこの run）": `{"run":"itpa9z8y7x","run":"itpa1a2b3c","interface":"vpce-0a000000000000003","gateway":"vpce-0a000000000000005"}`,
	} {
		t.Run("file が"+name+"なら replica.ErrPrecondition", func(t *testing.T) {
			t.Parallel()

			h := newHarness(t, nil)
			h.fs.Files[targetsPath] = []byte(raw)

			_, err := read(t, h)
			require.ErrorIs(t, err, replica.ErrPrecondition)
		})
	}

	t.Run("file が無いか、読めなければ replica.ErrPrecondition", func(t *testing.T) {
		t.Parallel()

		_, err := read(t, newHarness(t, nil))
		require.ErrorIs(t, err, replica.ErrPrecondition)

		h := newHarness(t, nil).withTargets()
		h.fs.FailRead[targetsPath] = true

		_, err = read(t, h)
		require.ErrorIs(t, err, replica.ErrPrecondition)
	})
}

func Test_parsePlan(t *testing.T) {
	t.Parallel()

	t.Run("no-op でない変更だけを、前後の属性と一緒に返す", func(t *testing.T) {
		t.Parallel()

		got, err := parsePlan([]byte(restorePlan(t)))
		require.NoError(t, err)
		require.Len(t, got, 2)
		assert.Equal(t, logsAddr, got[0].Address)
		assert.Equal(t, []string{"update"}, got[0].Actions)
		assert.False(t, got[0].Carried)
		assert.JSONEq(t, `["`+subnetSpare+`","`+subnetA+`"]`, string(got[0].Before["subnet_ids"]))
		assert.JSONEq(t, `["`+subnetA+`","`+subnetC+`"]`, string(got[0].After["subnet_ids"]))
		assert.JSONEq(t, `true`, string(got[0].Unknown["network_interface_ids"]))
		assert.Equal(t, s3Addr, got[1].Address)
	})

	t.Run("どの資源も no-op なら、変更は空（error にしない）", func(t *testing.T) {
		t.Parallel()

		got, err := parsePlan([]byte(planJSON(t, noop("aws_vpc.this"))))
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	for name, edit := range map[string]func(c map[string]any){
		"取り込み（importing）を伴う":      func(c map[string]any) { inner(c)["importing"] = map[string]any{"id": "x"} },
		"移動（previous_address）を伴う": func(c map[string]any) { c["previous_address"] = "aws_subnet.old" },
	} {
		t.Run("no-op でも、"+name+"要素は、変更に数える", func(t *testing.T) {
			t.Parallel()

			c := noop("aws_subnet.a")
			edit(c)

			got, err := parsePlan([]byte(planJSON(t, c, noop("aws_vpc.this"))))
			require.NoError(t, err)
			require.Len(t, got, 1)
			assert.Equal(t, "aws_subnet.a", got[0].Address)
			assert.True(t, got[0].Carried)
		})

		t.Run("update の要素が"+name+"ことを、変更に控える", func(t *testing.T) {
			t.Parallel()

			c := logsChange()
			edit(c)

			got, err := parsePlan([]byte(planJSON(t, c, s3Change())))
			require.NoError(t, err)
			require.Len(t, got, 2)
			assert.True(t, got[0].Carried)
			assert.False(t, got[1].Carried)
		})
	}

	t.Run("大文字小文字だけが違う tag の key（Name と name）を持つ資源が在っても、読める", func(t *testing.T) {
		t.Parallel()

		n := noop("aws_vpc.this")
		inner(n)["before"] = map[string]any{"id": "x", "tags": map[string]string{"Name": "a", "name": "b"}}
		l := logsChange()
		beforeOf(l)["tags_all"], afterOf(l)["tags_all"] = map[string]string{"Name": "a", "name": "b"}, map[string]string{"Name": "a", "name": "b"}

		got, err := parsePlan([]byte(planJSON(t, n, l, s3Change())))
		require.NoError(t, err)
		require.Len(t, got, 2)
		assert.JSONEq(t, `{"Name":"a","name":"b"}`, string(got[0].Before["tags_all"]))
	})

	for name, raw := range map[string]string{
		"no-op の要素の Previous_Address": `{"resource_changes":[{"address":"a","Previous_Address":"b","change":{"actions":["no-op"]}}]}`,
		"no-op の要素の Importing":        `{"resource_changes":[{"address":"a","change":{"actions":["no-op"],"Importing":{"id":"x"}}}]}`,
		"actions と並ぶ Actions":         `{"resource_changes":[{"address":"a","change":{"actions":["no-op"],"Actions":["delete"]}}]}`,
		"Actions だけ":                  `{"resource_changes":[{"address":"a","change":{"Actions":["update"]}}]}`,
		"Address":                     `{"resource_changes":[{"address":"a","Address":"b","change":{"actions":["no-op"]}}]}`,
		"Change":                      `{"resource_changes":[{"address":"a","change":{"actions":["no-op"]},"Change":{"actions":["delete"]}}]}`,
		"Before":                      `{"resource_changes":[{"address":"a","change":{"actions":["no-op"],"Before":{"id":"x"}}}]}`,
		"AFTER":                       `{"resource_changes":[{"address":"a","change":{"actions":["no-op"],"AFTER":{"id":"x"}}}]}`,
		"After_Unknown":               `{"resource_changes":[{"address":"a","change":{"actions":["no-op"],"After_Unknown":{"id":true}}}]}`,
		"resource_changes と並ぶ Resource_Changes": `{"resource_changes":[{"address":"a","change":{"actions":["no-op"]}}],"Resource_Changes":[]}`,
		"Resource_Changes だけ":                   `{"Resource_Changes":[{"address":"a","change":{"actions":["update"]}}]}`,
		"長い s の previouſ_address（Unicode の畳み込みで previous_address と同じ）": `{"resource_changes":[{"address":"a","previouſ_address":"b","change":{"actions":["no-op"]}}]}`,
		"長い s の actionſ と並ぶ actions":                                   `{"resource_changes":[{"address":"a","change":{"actions":["no-op"],"actionſ":["delete"]}}]}`,
		"長い s の reſource_changes":                                      `{"reſource_changes":[],"resource_changes":[{"address":"a","change":{"actions":["no-op"]}}]}`,
	} {
		t.Run("欄の名前と大文字小文字だけが違う key（"+name+"）は replica.ErrResponse（欄を読み落とさない）", func(t *testing.T) {
			t.Parallel()

			_, err := parsePlan([]byte(raw))
			require.ErrorIs(t, err, replica.ErrResponse)
		})
	}

	t.Run("2つの正しい update に、Previous_Address を持つ no-op の要素が混ざれば replica.ErrResponse", func(t *testing.T) {
		t.Parallel()

		n := noop("aws_subnet.a")
		n["Previous_Address"] = "aws_subnet.old"

		_, err := parsePlan([]byte(planJSON(t, logsChange(), s3Change(), n)))
		require.ErrorIs(t, err, replica.ErrResponse)
	})

	t.Run("属性の中の、欄の名前と大文字小文字だけが違う key（Actions・Before の tag など）は、受ける", func(t *testing.T) {
		t.Parallel()

		l := logsChange()
		tags := map[string]string{"Actions": "a", "Before": "b", "Address": "c", "Change": "d"}
		beforeOf(l)["tags_all"], afterOf(l)["tags_all"] = tags, tags
		beforeOf(l)["Importing"], afterOf(l)["Importing"] = "x", "x"

		got, err := parsePlan([]byte(planJSON(t, l, s3Change())))
		require.NoError(t, err)
		assert.Len(t, got, 2)
	})

	t.Run("importing が null の要素と、previous_address が address と同じ要素は、取り込みにも移動にも数えない", func(t *testing.T) {
		t.Parallel()

		a, b := noop("aws_subnet.a"), noop("aws_subnet.c")
		inner(a)["importing"] = nil
		b["previous_address"] = "aws_subnet.c"

		got, err := parsePlan([]byte(planJSON(t, a, b)))
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	for name, raw := range map[string]string{
		"JSON でない":                              `x`,
		"空の出力":                                  ``,
		"resource_changes が無い":                  `{"format_version":"1.2"}`,
		"resource_changes が null":               `{"resource_changes":null}`,
		"resource_changes が空":                   `{"resource_changes":[]}`,
		"address の欠け":                           `{"resource_changes":[{"change":{"actions":["update"]}}]}`,
		"change の欠け":                            `{"resource_changes":[{"address":"a"}]}`,
		"actions の欠け":                           `{"resource_changes":[{"address":"a","change":{}}]}`,
		"actions が空":                            `{"resource_changes":[{"address":"a","change":{"actions":[]}}]}`,
		"要素が null":                              `{"resource_changes":[null]}`,
		"actions が二重（置換の後に update）":             `{"resource_changes":[{"address":"a","change":{"actions":["delete","create"],"actions":["update"]}}]}`,
		"address が二重":                           `{"resource_changes":[{"address":"b","address":"a","change":{"actions":["update"]}}]}`,
		"resource_changes が二重":                  `{"resource_changes":[{"address":"b","change":{"actions":["create"]}}],"resource_changes":[{"address":"a","change":{"actions":["no-op"]}}]}`,
		"tag の同じ key が二重":                       `{"resource_changes":[{"address":"a","change":{"actions":["update"],"before":{"tags":{"Name":"a","Name":"b"}}}}]}`,
		"resource_changes の外の object の key が二重": `{"prior_state":{"x":1,"x":2},"resource_changes":[{"address":"a","change":{"actions":["no-op"]}}]}`,
		"address が文字列でない":                       `{"resource_changes":[{"address":1,"change":{"actions":["update"]}}]}`,
		"actions が文字列の配列でない":                    `{"resource_changes":[{"address":"a","change":{"actions":"update"}}]}`,
		"before が object でない":                   `{"resource_changes":[{"address":"a","change":{"actions":["update"],"before":[1]}}]}`,
		"change が object でない":                   `{"resource_changes":[{"address":"a","change":[]}]}`,
		"float64 に収まらない数（1e400）の後ろの、同じ key の重なり": `{"resource_changes":[{"address":"a","change":{"actions":["update"],"before":{"n":1e400,"id":"x","id":"y"}}}]}`,
		"変更の前の属性の key が二重":                       `{"resource_changes":[{"address":"a","change":{"actions":["update"],"before":{"id":"x","id":"y"}}}]}`,
	} {
		t.Run(name+"は replica.ErrResponse", func(t *testing.T) {
			t.Parallel()

			_, err := parsePlan([]byte(raw))
			require.ErrorIs(t, err, replica.ErrResponse)
		})
	}
}

func Test_miscased(t *testing.T) {
	t.Parallel()

	object := func(keys ...string) map[string]json.RawMessage {
		m := map[string]json.RawMessage{}
		for _, key := range keys {
			m[key] = json.RawMessage(`1`)
		}

		return m
	}

	for name, c := range map[string]struct {
		m    map[string]json.RawMessage
		want bool
	}{
		"欄の名前そのもの":           {object("actions", "before"), false},
		"欄の名前でない、大文字を持つ key": {object("actions", "Name", "Type"), false},
		"先頭が大文字の欄の名前":        {object("actions", "Before"), true},
		"全部が大文字の欄の名前":        {object("ACTIONS"), true},
		"途中が大文字の欄の名前":        {object("after_Unknown"), true},
		"欄の名前に無い語の大文字":       {object("Actions2"), false},
		"空の object":          {object(), false},
		"無い object":          {nil, false},
		"Unicode の畳み込みで欄の名前と同じになる key（長い s）":                           {object("actionſ"), true},
		"Unicode の畳み込みで key になるが、どの欄の名前とも一致しない key（ケルビンの K の Key）は受ける": {map[string]json.RawMessage{"\u212Aey": json.RawMessage(`1`)}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, c.want, miscased(c.m, "actions", "before", "after_unknown"))
		})
	}
}

func Test_sameKeyTwice(t *testing.T) {
	t.Parallel()

	for raw, want := range map[string]bool{
		`{"a":1,"a":2}`:                             true,
		`{"a":1,"b":{"c":1,"c":1}}`:                 true,
		`{"a":[{"b":1},{"c":1,"d":2,"c":3}]}`:       true,
		`[{"a":1,"a":1}]`:                           true,
		`{"a":{"x":1},"b":[1,2],"a":3}`:             true,
		`{"a":12345678901234567890,"b":1,"b":2}`:    true,
		`{"a":1e400,"b":1,"b":2}`:                   true,
		`{"a":[1e400,-1e999],"b":{"c":1,"c":2}}`:    true,
		`{"a":1e400,"b":1}`:                         false,
		`{"Name":"a","name":"b"}`:                   false,
		`{"a":1,"A":2,"b":{"a":1}}`:                 false,
		`{"a":{"a":{"a":1}},"b":[{"a":1},{"a":1}]}`: false,
		`{"a":"a","b":"a"}`:                         false,
		`{}`:                                        false,
		`[]`:                                        false,
		`"a"`:                                       false,
	} {
		t.Run("値が "+raw, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, want, sameKeyTwice([]byte(raw)))
		})
	}
}

func Test_blank(t *testing.T) {
	t.Parallel()

	for raw, want := range map[string]bool{
		``: true, `null`: true, `[]`: true, `[ ]`: true, `[""]`: false, `["a"]`: false, `[null]`: false, `0`: false, `""`: false, `{}`: false, `false`: false,
	} {
		t.Run("値が "+raw, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, want, blank(json.RawMessage(raw)))
		})
	}
}

func Test_planFaults(t *testing.T) {
	t.Parallel()

	rec := testRecord()
	faults := func(t *testing.T, changes ...map[string]any) []string {
		t.Helper()

		got, err := planFaults(parsed(t, changes...), rec, testTargets())
		require.NoError(t, err)

		return got
	}

	t.Run("oob-inject が変えた2つの endpoint の関連付けを、宣言へ戻す update だけなら空（並びと、変わらない資源を見ない）", func(t *testing.T) {
		t.Parallel()

		assert.Empty(t, faults(t, logsChange(), s3Change()))
		assert.Empty(t, faults(t, s3Change(), noop("aws_vpc.this"), logsChange()))
	})

	t.Run("属性の全体が apply の後に決まるなら、その属性の前後を比べない", func(t *testing.T) {
		t.Parallel()

		l := logsChange()
		require.Equal(t, true, unknownOf(l)["network_interface_ids"])
		require.NotContains(t, afterOf(l), "network_interface_ids")

		assert.Empty(t, faults(t, l, s3Change()))
	})

	for name, edit := range map[string]func(l, s map[string]any){
		"logs の Route Table の欄が、前後とも無い": func(l, _ map[string]any) {
			delete(beforeOf(l), "route_table_ids")
			delete(afterOf(l), "route_table_ids")
		},
		"logs の Route Table の欄が、前後とも null":    func(l, _ map[string]any) { beforeOf(l)["route_table_ids"], afterOf(l)["route_table_ids"] = nil, nil },
		"logs の Route Table の欄が、前は null で後は空": func(l, _ map[string]any) { beforeOf(l)["route_table_ids"] = nil },
		"logs の Route Table の欄が、前は空で後は無い":     func(l, _ map[string]any) { delete(afterOf(l), "route_table_ids") },
		"S3 の subnet と Security Group の欄が、前後とも無い": func(_, s map[string]any) {
			for _, m := range []map[string]any{beforeOf(s), afterOf(s)} {
				delete(m, "subnet_ids")
				delete(m, "security_group_ids")
			}
		},
		"S3 の subnet の欄が前後とも null で、Security Group の欄が前は無く後は null": func(_, s map[string]any) {
			beforeOf(s)["subnet_ids"], afterOf(s)["subnet_ids"], afterOf(s)["security_group_ids"] = nil, nil, nil
			delete(beforeOf(s), "security_group_ids")
		},
	} {
		t.Run("宣言が空の集合の欄は、欠け・null・空の配列を空と読む: "+name, func(t *testing.T) {
			t.Parallel()

			l, s := logsChange(), s3Change()
			edit(l, s)

			assert.Empty(t, faults(t, l, s))
		})
	}

	t.Run("変更の後の id が未知でも、変更の前の id が oob-inject の ID と同じなら空", func(t *testing.T) {
		t.Parallel()

		l, s := logsChange(), s3Change()
		for _, c := range []map[string]any{l, s} {
			delete(afterOf(c), "id")
			unknownOf(c)["id"] = true
		}

		assert.Empty(t, faults(t, l, s))
	})

	t.Run("S3 の変更が移動を伴えば、logs の変更の読めない id より先に、移動の点だけを返す", func(t *testing.T) {
		t.Parallel()

		l, s := logsChange(), s3Change()
		delete(beforeOf(l), "id")
		delete(afterOf(l), "id")
		s["previous_address"] = "aws_vpc_endpoint.old"

		assert.Equal(t, []string{"取り込み（import）か移動（moved）を伴う変更が在る"}, faults(t, l, s))
	})

	t.Run("logs の変更が置換なら、S3 の変更の読めない Route Table の欄より先に、置換の点だけを返す", func(t *testing.T) {
		t.Parallel()

		l, s := logsChange(), s3Change()
		inner(l)["actions"] = []string{"delete", "create"}
		beforeOf(s)["route_table_ids"] = 0

		assert.Equal(t, []string{"in-place の update でない変更が在る"}, faults(t, l, s))
	})

	t.Run("一部の tag が未知でも、既知の部分が前後で同じなら空", func(t *testing.T) {
		t.Parallel()

		l := logsChange()
		beforeOf(l)["tags_all"] = map[string]string{"tabp:run": thisRun, "Name": "x"}
		unknownOf(l)["tags_all"] = map[string]bool{"Name": true}

		assert.Empty(t, faults(t, l, s3Change()))
	})

	extra := func() map[string]any {
		c := logsChange()
		c["address"] = `module.private_aws_access.module.interface_endpoints.aws_vpc_endpoint.this["ecr.api"]`

		return c
	}

	const (
		count    = "変更が、2つの endpoint ちょうどでない"
		inPlace  = "in-place の update でない変更が在る"
		carried  = "取り込み（import）か移動（moved）を伴う変更が在る"
		others   = "戻す関連付けのほかの属性が変わる"
		undecide = "関連付けの属性に、apply の後に決まる値が在る"
		target   = "変更の対象が、oob-inject が書き込んだ endpoint でない"
		toDecl   = "変更の後の関連付けが、宣言と違う"
		fromOOB  = "変更の前の関連付けが、帯域外に変えたとおりでない"
	)

	for name, c := range map[string]struct {
		changes func() []map[string]any
		want    []string
	}{
		"変更が3つ": {func() []map[string]any { return []map[string]any{logsChange(), s3Change(), extra()} }, []string{count}},
		"変更が3つで、その中に置換と、id を読めない変更が在る": {func() []map[string]any {
			l, e := logsChange(), extra()
			inner(l)["actions"] = []string{"delete", "create"}
			delete(beforeOf(e), "id")
			e["previous_address"] = "aws_vpc_endpoint.old"

			return []map[string]any{l, s3Change(), e}
		}, []string{count}},
		"変更が1つ":           {func() []map[string]any { return []map[string]any{logsChange(), noop(s3Addr)} }, []string{count}},
		"変更が無い":           {func() []map[string]any { return []map[string]any{noop(logsAddr), noop(s3Addr)} }, []string{count}},
		"別の endpoint の変更": {func() []map[string]any { return []map[string]any{extra(), s3Change()} }, []string{count}},
		"同じ address が2つ":  {func() []map[string]any { return []map[string]any{logsChange(), logsChange()} }, []string{count}},
		"2つの update に、変わらない資源の取り込みが加わる": {func() []map[string]any {
			n := noop("aws_subnet.a")
			inner(n)["importing"] = map[string]any{"id": "x"}

			return []map[string]any{logsChange(), s3Change(), n}
		}, []string{count}},
		"2つの update に、変わらない資源の移動が加わる": {func() []map[string]any {
			n := noop("aws_subnet.a")
			n["previous_address"] = "aws_subnet.old"

			return []map[string]any{logsChange(), s3Change(), n}
		}, []string{count}},
		"置換（delete と create）": {func() []map[string]any {
			l := logsChange()
			inner(l)["actions"] = []string{"delete", "create"}

			return []map[string]any{l, s3Change()}
		}, []string{inPlace}},
		"作成": {func() []map[string]any {
			s := s3Change()
			inner(s)["actions"], inner(s)["before"] = []string{"create"}, nil

			return []map[string]any{logsChange(), s}
		}, []string{inPlace}},
		"endpoint の update が取り込みを伴う": {func() []map[string]any {
			l := logsChange()
			inner(l)["importing"] = map[string]any{"id": "x"}

			return []map[string]any{l, s3Change()}
		}, []string{carried}},
		"endpoint の update が移動を伴う": {func() []map[string]any {
			s := s3Change()
			s["previous_address"] = "aws_vpc_endpoint.old"

			return []map[string]any{logsChange(), s}
		}, []string{carried}},
		"policy も変わる": {func() []map[string]any {
			l := logsChange()
			afterOf(l)["policy"] = "q"

			return []map[string]any{l, s3Change()}
		}, []string{others}},
		"変更の後にだけ在る属性": {func() []map[string]any {
			s := s3Change()
			afterOf(s)["private_dns_enabled"] = true

			return []map[string]any{logsChange(), s}
		}, []string{others}},
		"一部の tag が未知で、既知の run の tag が変わる": {func() []map[string]any {
			l := logsChange()
			afterOf(l)["tags_all"] = map[string]string{"tabp:run": pastRun}
			unknownOf(l)["tags_all"] = map[string]bool{"Name": true}

			return []map[string]any{l, s3Change()}
		}, []string{others}},
		"logs の endpoint に Route Table が増える": {func() []map[string]any {
			l := logsChange()
			afterOf(l)["route_table_ids"] = []string{routeTable}

			return []map[string]any{l, s3Change()}
		}, []string{others}},
		"S3 の endpoint に Security Group が増える": {func() []map[string]any {
			s := s3Change()
			afterOf(s)["security_group_ids"] = []string{appSG}

			return []map[string]any{logsChange(), s}
		}, []string{others}},
		"S3 の endpoint に subnet が増える": {func() []map[string]any {
			s := s3Change()
			afterOf(s)["subnet_ids"] = []string{subnetA}

			return []map[string]any{logsChange(), s}
		}, []string{others}},
		"変更の後の subnet の全体が未知": {func() []map[string]any {
			l := logsChange()
			delete(afterOf(l), "subnet_ids")
			unknownOf(l)["subnet_ids"] = true

			return []map[string]any{l, s3Change()}
		}, []string{undecide}},
		"変更の後の Security Group の一部が未知": {func() []map[string]any {
			l := logsChange()
			unknownOf(l)["security_group_ids"] = []bool{true}

			return []map[string]any{l, s3Change()}
		}, []string{undecide}},
		"変更の後の Route Table の一部が未知": {func() []map[string]any {
			s := s3Change()
			unknownOf(s)["route_table_ids"] = []bool{true}

			return []map[string]any{logsChange(), s}
		}, []string{undecide}},
		"S3 の endpoint の、変わらない Security Group の欄が未知": {func() []map[string]any {
			s := s3Change()
			unknownOf(s)["security_group_ids"] = true

			return []map[string]any{logsChange(), s}
		}, []string{undecide}},
		"変更の後の Security Group が、宣言より多い": {func() []map[string]any {
			l := logsChange()
			afterOf(l)["security_group_ids"] = []string{logWriteSG, appSG}

			return []map[string]any{l, s3Change()}
		}, []string{toDecl}},
		"変更の後の Route Table が空": {func() []map[string]any {
			s := s3Change()
			afterOf(s)["route_table_ids"] = []string{}

			return []map[string]any{logsChange(), s}
		}, []string{toDecl}},
		"logs の endpoint が、前後とも Route Table を持つ": {func() []map[string]any {
			l := logsChange()
			beforeOf(l)["route_table_ids"], afterOf(l)["route_table_ids"] = []string{routeTable}, []string{routeTable}

			return []map[string]any{l, s3Change()}
		}, []string{toDecl, fromOOB}},
		"S3 の endpoint が、前後とも Security Group を持つ": {func() []map[string]any {
			s := s3Change()
			beforeOf(s)["security_group_ids"], afterOf(s)["security_group_ids"] = []string{appSG}, []string{appSG}

			return []map[string]any{logsChange(), s}
		}, []string{toDecl, fromOOB}},
		"S3 の endpoint が、前後とも subnet を持つ": {func() []map[string]any {
			s := s3Change()
			beforeOf(s)["subnet_ids"], afterOf(s)["subnet_ids"] = []string{subnetA}, []string{subnetA}

			return []map[string]any{logsChange(), s}
		}, []string{toDecl, fromOOB}},
		"before と after の向きが逆": {func() []map[string]any {
			l, s := logsChange(), s3Change()
			delete(beforeOf(l), "network_interface_ids")
			delete(unknownOf(l), "network_interface_ids")
			inner(l)["before"], inner(l)["after"] = inner(l)["after"], inner(l)["before"]
			inner(s)["before"], inner(s)["after"] = inner(s)["after"], inner(s)["before"]

			return []map[string]any{l, s}
		}, []string{toDecl, fromOOB}},
		"変更の前に、足した Security Group が無い": {func() []map[string]any {
			l := logsChange()
			beforeOf(l)["security_group_ids"] = []string{logWriteSG, batchSG}

			return []map[string]any{l, s3Change()}
		}, []string{fromOOB}},
		"変更の前の subnet が宣言どおり（予備が無く、外した subnet が在る）": {func() []map[string]any {
			l := logsChange()
			beforeOf(l)["subnet_ids"] = []string{subnetA, subnetC}

			return []map[string]any{l, s3Change()}
		}, []string{fromOOB}},
		"変更の前に、予備の subnet は在るが、外した subnet も残る": {func() []map[string]any {
			l := logsChange()
			beforeOf(l)["subnet_ids"] = []string{subnetA, subnetC, subnetSpare}

			return []map[string]any{l, s3Change()}
		}, []string{fromOOB}},
		"変更の前に、予備の subnet が無い（取り外しだけ）": {func() []map[string]any {
			l := logsChange()
			beforeOf(l)["subnet_ids"] = []string{subnetA}

			return []map[string]any{l, s3Change()}
		}, []string{fromOOB}},
		"変更の前の Route Table が、予備でない別の表": {func() []map[string]any {
			s := s3Change()
			beforeOf(s)["route_table_ids"] = []string{mainRoute}

			return []map[string]any{logsChange(), s}
		}, []string{fromOOB}},
		"変更の前に、予備の Route Table は在るが、元の Route Table も残る": {func() []map[string]any {
			s := s3Change()
			beforeOf(s)["route_table_ids"] = []string{routeTable, routeSpare}

			return []map[string]any{logsChange(), s}
		}, []string{fromOOB}},
		"変更の前に、予備の Route Table が無い（取り外しだけ）": {func() []map[string]any {
			s := s3Change()
			beforeOf(s)["route_table_ids"] = []string{}

			return []map[string]any{logsChange(), s}
		}, []string{fromOOB}},
		"変更の後に、予備の subnet が残る": {func() []map[string]any {
			l := logsChange()
			afterOf(l)["subnet_ids"] = []string{subnetA, subnetC, subnetSpare}
			unknownOf(l)["subnet_ids"] = []bool{false, false, false}

			return []map[string]any{l, s3Change()}
		}, []string{toDecl}},
		"変更の後に、予備の Route Table が残る": {func() []map[string]any {
			s := s3Change()
			afterOf(s)["route_table_ids"] = []string{routeTable, routeSpare}
			unknownOf(s)["route_table_ids"] = []bool{false, false}

			return []map[string]any{logsChange(), s}
		}, []string{toDecl}},
		"変更の後の Route Table が、予備だけ": {func() []map[string]any {
			s := s3Change()
			afterOf(s)["route_table_ids"] = []string{routeSpare}

			return []map[string]any{logsChange(), s}
		}, []string{toDecl}},
		"logs の変更の対象が、別の endpoint の ID": {func() []map[string]any {
			l := logsChange()
			beforeOf(l)["id"], afterOf(l)["id"] = "vpce-0a000000000000009", "vpce-0a000000000000009"

			return []map[string]any{l, s3Change()}
		}, []string{target}},
		"変更の後の id が未知で、変更の前の id が別の endpoint": {func() []map[string]any {
			l := logsChange()
			delete(afterOf(l), "id")
			unknownOf(l)["id"] = true
			beforeOf(l)["id"] = "vpce-0a000000000000009"

			return []map[string]any{l, s3Change()}
		}, []string{target}},
		"logs の endpoint が、前後とも空でない Route Table を持つ（空と読まない）": {func() []map[string]any {
			l := logsChange()
			beforeOf(l)["route_table_ids"], afterOf(l)["route_table_ids"] = []string{mainRoute}, []string{mainRoute}

			return []map[string]any{l, s3Change()}
		}, []string{toDecl, fromOOB}},
		"logs の Route Table の欄が、無い値から空でない配列に変わる": {func() []map[string]any {
			l := logsChange()
			delete(beforeOf(l), "route_table_ids")
			afterOf(l)["route_table_ids"] = []string{routeTable}

			return []map[string]any{l, s3Change()}
		}, []string{others}},
		"2つの変更の対象の ID が、入れ替わっている": {func() []map[string]any {
			l, s := logsChange(), s3Change()
			beforeOf(l)["id"], afterOf(l)["id"] = endpointIDs["s3"], endpointIDs["s3"]
			beforeOf(s)["id"], afterOf(s)["id"] = endpointIDs["logs"], endpointIDs["logs"]

			return []map[string]any{l, s}
		}, []string{target}},
	} {
		t.Run(name+"は、その点を返す", func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, c.want, faults(t, c.changes()...))
		})
	}

	for name, edit := range map[string]func(l, s map[string]any){
		"S3 の変更の前の Route Table の欄の欠け":    func(_, s map[string]any) { delete(beforeOf(s), "route_table_ids") },
		"S3 の変更の前の Route Table の欄が null": func(_, s map[string]any) { beforeOf(s)["route_table_ids"] = nil },
		"S3 の変更の前の Route Table の欄が数":     func(_, s map[string]any) { beforeOf(s)["route_table_ids"] = 0 },
		"S3 の変更の前後の subnet の欄が数":         func(_, s map[string]any) { beforeOf(s)["subnet_ids"], afterOf(s)["subnet_ids"] = 0, 0 },
		"S3 の変更の前後の Security Group の欄が単一の文字列": func(_, s map[string]any) {
			beforeOf(s)["security_group_ids"], afterOf(s)["security_group_ids"] = appSG, appSG
		},
		"S3 の変更の後の Route Table の欄の欠け":         func(_, s map[string]any) { delete(afterOf(s), "route_table_ids") },
		"logs の変更の前の Security Group の欄が null": func(l, _ map[string]any) { beforeOf(l)["security_group_ids"] = nil },
		"logs の変更の前の subnet の欄の欠け":            func(l, _ map[string]any) { delete(beforeOf(l), "subnet_ids") },
		"logs の変更の後の Security Group が単一の文字列":  func(l, _ map[string]any) { afterOf(l)["security_group_ids"] = logWriteSG },
		"logs の変更の後の subnet の要素の重なり":          func(l, _ map[string]any) { afterOf(l)["subnet_ids"] = []string{subnetA, subnetC, subnetC} },
		"logs の変更の前の subnet の要素が null":        func(l, _ map[string]any) { beforeOf(l)["subnet_ids"] = []any{subnetA, nil} },
		"logs の変更の前後の Route Table の欄が数": func(l, _ map[string]any) {
			beforeOf(l)["route_table_ids"], afterOf(l)["route_table_ids"] = 0, 0
		},
		"変更の前後の id が null": func(l, _ map[string]any) { beforeOf(l)["id"], afterOf(l)["id"] = nil, nil },
		"変更の前後の id が空文字":   func(_, s map[string]any) { beforeOf(s)["id"], afterOf(s)["id"] = "", "" },
		"変更の前後の id が object": func(l, _ map[string]any) {
			beforeOf(l)["id"], afterOf(l)["id"] = map[string]string{}, map[string]string{}
		},
		"変更の前の id だけが null で、後の id は既知": func(l, _ map[string]any) { beforeOf(l)["id"] = nil },
		"変更の前の id だけが数で、後の id は既知":      func(_, s map[string]any) { beforeOf(s)["id"] = 5 },
		"変更の前の id だけが空文字で、後の id は既知":    func(_, s map[string]any) { beforeOf(s)["id"] = "" },
		"変更の前の id が null で、ほかの属性（policy）も変わる": func(l, _ map[string]any) {
			beforeOf(l)["id"], afterOf(l)["id"] = nil, nil
			afterOf(l)["policy"] = "q"
		},
		"変更の前の id が無く、関連付けの属性が apply の後に決まる": func(_, s map[string]any) {
			delete(beforeOf(s), "id")
			delete(afterOf(s), "id")
			unknownOf(s)["route_table_ids"] = true
		},
		"変更の前の id が null で、後の id が未知": func(_, s map[string]any) {
			beforeOf(s)["id"] = nil
			delete(afterOf(s), "id")
			unknownOf(s)["id"] = true
		},
		"変更の前の id の欠け": func(l, _ map[string]any) { delete(beforeOf(l), "id"); delete(afterOf(l), "id") },
		"変更の前の id が数":  func(_, s map[string]any) { beforeOf(s)["id"], afterOf(s)["id"] = 5, 5 },
	} {
		t.Run(name+"は replica.ErrResponse", func(t *testing.T) {
			t.Parallel()

			l, s := logsChange(), s3Change()
			edit(l, s)

			_, err := planFaults(parsed(t, l, s), rec, testTargets())
			require.ErrorIs(t, err, replica.ErrResponse)
		})
	}
}

func Test_merged(t *testing.T) {
	t.Parallel()

	t.Run("2つの map の key を合わせ、元の map を変えない。nil も受ける", func(t *testing.T) {
		t.Parallel()

		a := map[string]json.RawMessage{"x": json.RawMessage(`1`)}
		b := map[string]json.RawMessage{"y": json.RawMessage(`2`)}

		assert.Len(t, merged(a, b), 2)
		assert.Len(t, a, 1)
		assert.Len(t, merged(nil, b), 1)
		assert.Empty(t, merged(nil, nil))
	})
}

func Test_anyUnknown(t *testing.T) {
	t.Parallel()

	for raw, want := range map[string]bool{
		`true`: true, `false`: false, `[false,true]`: true, `[false,false]`: false, `{"a":{"b":[true]}}`: true, `{"true":false}`: false, `{}`: false, `[]`: false, ``: false, `x`: false,
	} {
		t.Run("値が "+raw, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, want, anyUnknown(json.RawMessage(raw)))
		})
	}
}

func Test_knownEqual(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		before, after, unknown string
		want                   bool
	}{
		"同じ文字列": {`"a"`, `"a"`, ``, true},
		"違う文字列": {`"a"`, `"b"`, ``, false},
		"空白と key の並びだけが違う object":          {`{"a":1,"b":[1,2]}`, "{ \"b\": [1, 2],\n\"a\": 1 }", `{}`, true},
		"全体が未知なら、前後が違っても同じ":                {`["eni-1"]`, ``, `true`, true},
		"未知が false なら、前後を比べる":              {`"a"`, `"b"`, `false`, false},
		"object の未知の key を除いて同じ":           {`{"a":"1","b":"2"}`, `{"a":"1"}`, `{"b":true}`, true},
		"object の未知でない key の値が違う":          {`{"a":"1","b":"2"}`, `{"a":"9"}`, `{"b":true}`, false},
		"object の未知でない key が消える":           {`{"a":"1","c":"3"}`, `{"a":"1"}`, `{"b":true}`, false},
		"object の未知でない key が増える":           {`{"a":"1"}`, `{"a":"1","c":"3"}`, `{"b":true}`, false},
		"入れ子の object の未知を除いて同じ":            {`{"t":{"a":"1","b":"2"}}`, `{"t":{"a":"1"}}`, `{"t":{"b":true}}`, true},
		"入れ子の object の未知でない値が違う":           {`{"t":{"a":"1","b":"2"}}`, `{"t":{"a":"9"}}`, `{"t":{"b":true}}`, false},
		"配列の未知の要素を除いて同じ":                   {`["a","b"]`, `["a",null]`, `[false,true]`, true},
		"配列の未知でない要素が違う":                    {`["a","b"]`, `["x",null]`, `[false,true]`, false},
		"配列の長さが違う":                         {`["a","b"]`, `["a"]`, `[false]`, false},
		"null と、無い値は違う":                    {`null`, ``, ``, false},
		"無い値と、null は違う":                    {``, `null`, ``, false},
		"object の key の null と、無い key は違う": {`{"a":null}`, `{}`, `{}`, false},
		"字面の違う数は違う（数を読み替えない）":              {`1`, `1.0`, ``, false},
		"float64 に収まらない、違う整数は違う":           {`12345678901234567890`, `12345678901234567891`, ``, false},
		"object と配列は違う":                    {`{}`, `[]`, ``, false},
		"真偽値の違い":                           {`true`, `false`, ``, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, c.want, knownEqual(json.RawMessage(c.before), json.RawMessage(c.after), json.RawMessage(c.unknown)))
		})
	}
}

func Test_idList(t *testing.T) {
	t.Parallel()

	t.Run("文字列の配列を、そのまま返す。空の配列は、空の集合", func(t *testing.T) {
		t.Parallel()

		got, ok := idList(json.RawMessage(`["b","a"]`))
		require.True(t, ok)
		assert.Equal(t, []string{"b", "a"}, got)

		got, ok = idList(json.RawMessage(`[]`))
		require.True(t, ok)
		assert.Empty(t, got)
	})

	for name, raw := range map[string]string{
		"欄の欠け": ``, "null": `null`, "単一の文字列": `"a"`, "数": `1`, "object": `{}`, "数の要素": `["a",1]`, "null の要素": `["a",null]`,
		"空文字の要素": `["a",""]`, "重なった要素": `["a","b","a"]`, "入れ子の配列": `[["a"]]`,
	} {
		t.Run(name+"は false", func(t *testing.T) {
			t.Parallel()

			_, ok := idList(json.RawMessage(raw))
			assert.False(t, ok)
		})
	}
}

func Test_planAssociation(t *testing.T) {
	t.Parallel()

	attrs := func(routes, groups, subnets string) map[string]json.RawMessage {
		m := map[string]json.RawMessage{"id": json.RawMessage(`"x"`)}

		for key, raw := range map[string]string{"route_table_ids": routes, "security_group_ids": groups, "subnet_ids": subnets} {
			if raw != "" {
				m[key] = json.RawMessage(raw)
			}
		}

		return m
	}

	t.Run("3つの関連付けの欄を、それぞれの集合に読む", func(t *testing.T) {
		t.Parallel()

		got, ok := planAssociation(attrs(`["r"]`, `["g1","g2"]`, `[]`), nil)
		require.True(t, ok)
		assert.Equal(t, association{Routes: []string{"r"}, Groups: []string{"g1", "g2"}, Subnets: []string{}}, got)
	})

	t.Run("空と読んでよい欄は、欠けと null を空の集合に読み、配列はそのまま読む", func(t *testing.T) {
		t.Parallel()

		got, ok := planAssociation(attrs(``, `["g"]`, `["s"]`), []string{"route_table_ids"})
		require.True(t, ok)
		assert.Equal(t, association{Routes: []string{}, Groups: []string{"g"}, Subnets: []string{"s"}}, got)

		got, ok = planAssociation(attrs(`["r"]`, `null`, ``), []string{"security_group_ids", "subnet_ids"})
		require.True(t, ok)
		assert.Equal(t, association{Routes: []string{"r"}, Groups: []string{}, Subnets: []string{}}, got)

		got, ok = planAssociation(attrs(`["r"]`, `["g"]`, `[]`), []string{"route_table_ids", "security_group_ids", "subnet_ids"})
		require.True(t, ok)
		assert.Equal(t, association{Routes: []string{"r"}, Groups: []string{"g"}, Subnets: []string{}}, got)
	})

	for name, c := range map[string]struct {
		attrs map[string]json.RawMessage
		blank []string
	}{
		"Route Table の欄の欠け":                {attrs(``, `[]`, `[]`), nil},
		"Security Group の欄の欠け":             {attrs(`[]`, ``, `[]`), nil},
		"subnet の欄の欠け":                     {attrs(`[]`, `[]`, ``), nil},
		"Route Table の欄が null":             {attrs(`null`, `[]`, `[]`), nil},
		"Security Group が単一の文字列":           {attrs(`[]`, `"g"`, `[]`), nil},
		"subnet の要素の重なり":                   {attrs(`[]`, `[]`, `["s","s"]`), nil},
		"属性が無い（変更の前が null）":                {nil, nil},
		"空と読んでよい欄でない Route Table の欄の欠け":    {attrs(``, `[]`, `[]`), []string{"security_group_ids", "subnet_ids"}},
		"空と読んでよい欄でない subnet の欄が null":      {attrs(`[]`, `[]`, `null`), []string{"route_table_ids"}},
		"空と読んでよい Route Table の欄が数":         {attrs(`0`, `[]`, `[]`), []string{"route_table_ids"}},
		"空と読んでよい Security Group の欄が単一の文字列": {attrs(`[]`, `"g"`, `[]`), []string{"security_group_ids", "subnet_ids"}},
		"空と読んでよい subnet の欄の要素の重なり":         {attrs(`[]`, `[]`, `["s","s"]`), []string{"security_group_ids", "subnet_ids"}},
	} {
		t.Run(name+"は false", func(t *testing.T) {
			t.Parallel()

			_, ok := planAssociation(c.attrs, c.blank)
			assert.False(t, ok)
		})
	}
}

func Test_planFixture(t *testing.T) {
	t.Parallel()

	call := func(t *testing.T, steps ...replicatest.TFStep) ([]change, int, string, error) {
		t.Helper()

		var out bytes.Buffer

		changes, code, err := planFixture(stageOf(t, newHarness(t, nil, steps...), fixtureArgs("oob-plan"), &out), planPath)
		assertPublic(t, out.String())

		return changes, code, out.String(), err
	}

	t.Run("差分が在れば、plan を保存して show し、no-op でない変更を返す（引数列を固定する）", func(t *testing.T) {
		t.Parallel()

		changes, code, _, err := call(t, tfPlan(planPath, 2), tfShow(planPath, restorePlan(t)))
		require.NoError(t, err)
		assert.Equal(t, 2, code)
		assert.Len(t, changes, 2)
	})

	t.Run("差分が無ければ、show を起動せずに 0 を返す", func(t *testing.T) {
		t.Parallel()

		changes, code, _, err := call(t, tfPlan(planPath, 0))
		require.NoError(t, err)
		assert.Equal(t, 0, code)
		assert.Empty(t, changes)
	})

	t.Run("plan が失敗すれば、診断の行を出して replica.ErrTerraform で、show を起動しない", func(t *testing.T) {
		t.Parallel()

		_, _, out, err := call(t, tfPlan(planPath, 1))
		require.ErrorIs(t, err, replica.ErrTerraform)
		assert.Contains(t, out, "診断: kind=core; exit=1\n")
	})

	t.Run("show が失敗すれば replica.ErrTerraform", func(t *testing.T) {
		t.Parallel()

		show := tfShow(planPath, "")
		show.Code = 1

		_, _, _, err := call(t, tfPlan(planPath, 2), show)
		require.ErrorIs(t, err, replica.ErrTerraform)
	})

	for name, out := range map[string]string{"空の出力": ``, "resource_changes が空": `{"resource_changes":[]}`, "JSON でない出力": `Error`} {
		t.Run("show が"+name+"なら replica.ErrResponse", func(t *testing.T) {
			t.Parallel()

			_, _, _, err := call(t, tfPlan(planPath, 2), tfShow(planPath, out))
			require.ErrorIs(t, err, replica.ErrResponse)
		})
	}

	t.Run("terraform を起動できなければ、その error を返す", func(t *testing.T) {
		t.Parallel()

		step := tfPlan(planPath, 0)
		step.Err = replica.ErrTerraform

		_, _, _, err := call(t, step)
		require.ErrorIs(t, err, replica.ErrTerraform)

		show := tfShow(planPath, "")
		show.Err = replica.ErrTerraform

		_, _, _, err = call(t, tfPlan(planPath, 2), show)
		require.ErrorIs(t, err, replica.ErrTerraform)
	})
}

func Test_oobPlan(t *testing.T) {
	t.Parallel()

	ready := func(t *testing.T, steps ...replicatest.TFStep) *harness {
		t.Helper()

		return newHarness(t, nil, steps...).withRecord(t, testRecord()).withResult("oob-inject", "0\n").withTargets()
	}

	t.Run("帯域外の関連付けが、2つの update として差分に出れば OK", func(t *testing.T) {
		t.Parallel()

		out, err, res := runStage(t, ready(t, tfPlan(planPath, 2), tfShow(planPath, restorePlan(t))), fixtureArgs("oob-plan"), oobPlan)
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Equal(t, "✅ 帯域外の関連付けが、2つの endpoint の関連付けを宣言へ戻す update として plan の差分に出る\n", out)
	})

	t.Run("plan が終了コード 0（差分なし）なら NG", func(t *testing.T) {
		t.Parallel()

		out, err, res := runStage(t, ready(t, tfPlan(planPath, 0)), fixtureArgs("oob-plan"), oobPlan)
		require.NoError(t, err)
		require.ErrorIs(t, res, replica.ErrNG)
		assert.Equal(t, "❌ 帯域外の関連付けが、plan の差分に出ない\n診断: kind=core; exit=0\n", out)
	})

	swappedLogs := logsChange()
	delete(beforeOf(swappedLogs), "network_interface_ids")
	inner(swappedLogs)["before"], inner(swappedLogs)["after"] = inner(swappedLogs)["after"], inner(swappedLogs)["before"]

	replaced := logsChange()
	inner(replaced)["actions"] = []string{"delete", "create"}

	third := logsChange()
	third["address"] = "aws_security_group.consumer_app"

	otherID := s3Change()
	beforeOf(otherID)["id"], afterOf(otherID)["id"] = "vpce-0a000000000000009", "vpce-0a000000000000009"

	for name, c := range map[string]struct {
		plan string
		want string
	}{
		"変更が3つ":                {planJSON(t, logsChange(), s3Change(), third), "変更が、2つの endpoint ちょうどでない"},
		"変更が1つだけ":              {planJSON(t, logsChange(), noop(s3Addr)), "変更が、2つの endpoint ちょうどでない"},
		"update でない action":    {planJSON(t, replaced, s3Change()), "in-place の update でない変更が在る"},
		"before と after の向きが逆": {planJSON(t, swappedLogs, s3Change()), "変更の前の関連付けが、帯域外に変えたとおりでない"},
		"変更の対象が、oob-inject の書いた ID と違う": {planJSON(t, logsChange(), otherID), "変更の対象が、oob-inject が書き込んだ endpoint でない"},
	} {
		t.Run(name+"なら NG", func(t *testing.T) {
			t.Parallel()

			out, err, res := runStage(t, ready(t, tfPlan(planPath, 2), tfShow(planPath, c.plan)), fixtureArgs("oob-plan"), oobPlan)
			require.NoError(t, err)
			require.ErrorIs(t, res, replica.ErrNG)
			assert.Contains(t, out, "❌ plan の差分が、帯域外の関連付けを宣言へ戻す update だけでない: ")
			assert.Contains(t, out, c.want)
		})
	}

	t.Run("show の出力を読めなければ replica.ErrResponse（合格にしない）", func(t *testing.T) {
		t.Parallel()

		out, err, _ := runStage(t, ready(t, tfPlan(planPath, 2), tfShow(planPath, `{"resource_changes":[]}`)), fixtureArgs("oob-plan"), oobPlan)
		require.ErrorIs(t, err, replica.ErrResponse)
		assert.Empty(t, out)
	})

	for name, edit := range map[string]func(s map[string]any){
		"欠ければ":    func(s map[string]any) { delete(beforeOf(s), "route_table_ids") },
		"null なら": func(s map[string]any) { beforeOf(s)["route_table_ids"] = nil },
		"数なら":     func(s map[string]any) { beforeOf(s)["route_table_ids"] = 0 },
	} {
		t.Run("S3 の変更の前の Route Table の欄が"+name+" replica.ErrResponse（外れた証拠なしに合格にしない）", func(t *testing.T) {
			t.Parallel()

			s := s3Change()
			edit(s)

			out, err, _ := runStage(t, ready(t, tfPlan(planPath, 2), tfShow(planPath, planJSON(t, logsChange(), s))), fixtureArgs("oob-plan"), oobPlan)
			require.ErrorIs(t, err, replica.ErrResponse)
			assert.Empty(t, out)
		})
	}

	for name, raw := range map[string]string{"無い": "", "壊れている": `{"interface":"vpce-0a000000000000003"`, "ID の形の外": `{"interface":"x","gateway":"y"}`} {
		t.Run("oob-inject の書いた ID の file が"+name+"なら、terraform を起動せず replica.ErrPrecondition", func(t *testing.T) {
			t.Parallel()

			h := newHarness(t, nil).withRecord(t, testRecord()).withResult("oob-inject", "0\n")
			if raw != "" {
				h.fs.Files[targetsPath] = []byte(raw)
			}

			_, err, _ := runStage(t, h, fixtureArgs("oob-plan"), oobPlan)
			require.ErrorIs(t, err, replica.ErrPrecondition)
		})
	}

	t.Run("plan が失敗すれば replica.ErrTerraform", func(t *testing.T) {
		t.Parallel()

		_, err, _ := runStage(t, ready(t, tfPlan(planPath, 1)), fixtureArgs("oob-plan"), oobPlan)
		require.ErrorIs(t, err, replica.ErrTerraform)
	})

	for name, h := range map[string]func(t *testing.T) *harness{
		"oob-inject の結果が 1": func(t *testing.T) *harness {
			return newHarness(t, nil).withRecord(t, testRecord()).withResult("oob-inject", "1\n").withTargets()
		},
		"oob-inject の結果が 2": func(t *testing.T) *harness {
			return newHarness(t, nil).withRecord(t, testRecord()).withResult("oob-inject", "2\n").withTargets()
		},
		"oob-inject の結果が無い": func(t *testing.T) *harness { return newHarness(t, nil).withRecord(t, testRecord()).withTargets() },
		"記録が無い":             func(t *testing.T) *harness { return newHarness(t, nil).withResult("oob-inject", "0\n").withTargets() },
	} {
		t.Run(name+"なら、terraform を起動せず replica.ErrPrecondition", func(t *testing.T) {
			t.Parallel()

			_, err, _ := runStage(t, h(t), fixtureArgs("oob-plan"), oobPlan)
			require.ErrorIs(t, err, replica.ErrPrecondition)
		})
	}
}

func Test_oobRestore(t *testing.T) {
	t.Parallel()

	ready := func(t *testing.T, steps ...replicatest.TFStep) *harness {
		t.Helper()

		return newHarness(t, nil, steps...).withRecord(t, testRecord()).withResult("oob-inject", "0\n").withTargets()
	}

	t.Run("自分で取り直した plan を確かめてから、その plan だけを apply し、後の plan が差分 0 なら OK（引数列を固定する）", func(t *testing.T) {
		t.Parallel()

		h := ready(t, tfPlan(restorePath, 2), tfShow(restorePath, restorePlan(t)), tfApply(restorePath, 0), tfPlan("", 0))

		out, err, res := runStage(t, h, fixtureArgs("oob-restore"), oobRestore)
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Equal(t, "✅ 帯域外の関連付けを apply で宣言へ戻し、戻した後の plan に差分が無い\n診断: kind=core; exit=0\n", out)
	})

	t.Run("oob-plan の保存した plan が無くても、自分の plan で戻す（-auto-approve の apply を起動しない）", func(t *testing.T) {
		t.Parallel()

		h := ready(t, tfPlan(restorePath, 2), tfShow(restorePath, restorePlan(t)), tfApply(restorePath, 0), tfPlan("", 0))
		require.NotContains(t, h.fs.Files, planPath)

		_, err, res := runStage(t, h, fixtureArgs("oob-restore"), oobRestore)
		require.NoError(t, err)
		require.NoError(t, res)

		for _, step := range h.tf.Steps {
			assert.NotContains(t, step.Args, "-auto-approve")
			assert.NotContains(t, step.Args, planPath)
		}

		assert.Equal(t, []string{"apply", "-state=" + statePath, "-input=false", "-json", restorePath}, h.tf.Steps[2].Args)
	})

	t.Run("戻した後の plan が終了コード 2 なら NG", func(t *testing.T) {
		t.Parallel()

		h := ready(t, tfPlan(restorePath, 2), tfShow(restorePath, restorePlan(t)), tfApply(restorePath, 0), tfPlan("", 2))

		out, err, res := runStage(t, h, fixtureArgs("oob-restore"), oobRestore)
		require.NoError(t, err)
		require.ErrorIs(t, res, replica.ErrNG)
		assert.Equal(t, "❌ apply で戻した後の plan に、差分が残る\n診断: kind=core; exit=2\n", out)
	})

	replaced := logsChange()
	inner(replaced)["actions"] = []string{"delete", "create"}

	third := s3Change()
	third["address"] = "aws_route_table.this"

	created := s3Change()
	created["address"] = "aws_vpc_endpoint.other"
	inner(created)["actions"] = []string{"create"}

	policyToo := logsChange()
	afterOf(policyToo)["policy"] = "q"

	knownTag := logsChange()
	afterOf(knownTag)["tags_all"] = map[string]string{"tabp:run": pastRun}
	unknownOf(knownTag)["tags_all"] = map[string]bool{"Name": true}

	imported := noop("aws_subnet.a")
	inner(imported)["importing"] = map[string]any{"id": "x"}

	moved := noop("aws_subnet.a")
	moved["previous_address"] = "aws_subnet.old"

	logsRoute := logsChange()
	afterOf(logsRoute)["route_table_ids"] = []string{routeTable}

	s3Group := s3Change()
	afterOf(s3Group)["security_group_ids"] = []string{appSG}

	s3Subnet := s3Change()
	beforeOf(s3Subnet)["subnet_ids"], afterOf(s3Subnet)["subnet_ids"] = []string{subnetA}, []string{subnetA}

	unknownGroup := logsChange()
	unknownOf(unknownGroup)["security_group_ids"] = []bool{true}

	otherID := logsChange()
	beforeOf(otherID)["id"], afterOf(otherID)["id"] = "vpce-0a000000000000009", "vpce-0a000000000000009"

	extraGroup := logsChange()
	beforeOf(extraGroup)["security_group_ids"] = []string{appSG, batchSG, logWriteSG}

	keptRoute := s3Change()
	beforeOf(keptRoute)["route_table_ids"] = []string{mainRoute}

	for name, c := range map[string]struct {
		plan string
		want string
	}{
		"置換":              {planJSON(t, replaced, s3Change()), "in-place の update でない変更が在る"},
		"3件目の変更":          {planJSON(t, logsChange(), s3Change(), third), "変更が、2つの endpoint ちょうどでない"},
		"作成":              {planJSON(t, logsChange(), created), "変更が、2つの endpoint ちょうどでない"},
		"1つの endpoint だけ": {planJSON(t, logsChange(), noop(s3Addr)), "変更が、2つの endpoint ちょうどでない"},
		"関連付けのほかの属性":      {planJSON(t, policyToo, s3Change()), "戻す関連付けのほかの属性が変わる"},
		"一部の tag が未知で、既知の run の tag の変更":          {planJSON(t, knownTag, s3Change()), "戻す関連付けのほかの属性が変わる"},
		"変わらない資源の取り込み":                            {planJSON(t, logsChange(), s3Change(), imported), "変更が、2つの endpoint ちょうどでない"},
		"変わらない資源の移動":                              {planJSON(t, logsChange(), s3Change(), moved), "変更が、2つの endpoint ちょうどでない"},
		"logs の endpoint に増える Route Table":        {planJSON(t, logsRoute, s3Change()), "戻す関連付けのほかの属性が変わる"},
		"S3 の endpoint に増える Security Group":       {planJSON(t, logsChange(), s3Group), "戻す関連付けのほかの属性が変わる"},
		"S3 の endpoint の、宣言に無い subnet":            {planJSON(t, logsChange(), s3Subnet), "変更の後の関連付けが、宣言と違う"},
		"apply の後に決まる Security Group":             {planJSON(t, unknownGroup, s3Change()), "関連付けの属性に、apply の後に決まる値が在る"},
		"oob-inject の書いた ID と違う対象":                {planJSON(t, otherID, s3Change()), "変更の対象が、oob-inject が書き込んだ endpoint でない"},
		"oob-inject が足していない Security Group の取り外し": {planJSON(t, extraGroup, s3Change()), "変更の前の関連付けが、帯域外に変えたとおりでない"},
		"oob-inject が外していない Route Table の差し替え":    {planJSON(t, logsChange(), keptRoute), "変更の前の関連付けが、帯域外に変えたとおりでない"},
	} {
		t.Run("差分が"+name+"を含めば、apply せずに NG", func(t *testing.T) {
			t.Parallel()

			h := ready(t, tfPlan(restorePath, 2), tfShow(restorePath, c.plan))

			out, err, res := runStage(t, h, fixtureArgs("oob-restore"), oobRestore)
			require.NoError(t, err)
			require.ErrorIs(t, res, replica.ErrNG)
			assert.Contains(t, out, "❌ 戻す plan の差分が、2つの endpoint の関連付けの update だけでないので、apply しない: "+c.want)
			assert.Equal(t, 2, h.tf.Used())
		})
	}

	t.Run("差分が無ければ（終了コード 0）、apply せずに NG", func(t *testing.T) {
		t.Parallel()

		h := ready(t, tfPlan(restorePath, 0))

		out, err, res := runStage(t, h, fixtureArgs("oob-restore"), oobRestore)
		require.NoError(t, err)
		require.ErrorIs(t, res, replica.ErrNG)
		assert.Contains(t, out, "❌ 帯域外の関連付けが plan の差分に出ないので、apply で戻せない\n")
	})

	t.Run("apply が失敗すれば、診断の行を出して replica.ErrTerraform で、後の plan を起動しない", func(t *testing.T) {
		t.Parallel()

		apply := tfApply(restorePath, 1)
		apply.Out = `{"type":"diagnostic","diagnostic":{"severity":"error","summary":"x","detail":"operation error EC2: ModifyVpcEndpoint, https response error StatusCode: 403, RequestID: r, api error UnauthorizedOperation: x"}}` + "\n"
		h := ready(t, tfPlan(restorePath, 2), tfShow(restorePath, restorePlan(t)), apply)

		out, err, _ := runStage(t, h, fixtureArgs("oob-restore"), oobRestore)
		require.ErrorIs(t, err, replica.ErrTerraform)
		assert.Contains(t, out, "operation=ModifyVpcEndpoint")
		assert.Contains(t, out, "診断: kind=core; exit=1\n")
		assert.NotContains(t, out, "✅")
	})

	t.Run("後の plan が失敗すれば replica.ErrTerraform", func(t *testing.T) {
		t.Parallel()

		h := ready(t, tfPlan(restorePath, 2), tfShow(restorePath, restorePlan(t)), tfApply(restorePath, 0), tfPlan("", 1))

		_, err, _ := runStage(t, h, fixtureArgs("oob-restore"), oobRestore)
		require.ErrorIs(t, err, replica.ErrTerraform)
	})

	t.Run("show の出力を読めなければ replica.ErrResponse で、apply しない", func(t *testing.T) {
		t.Parallel()

		h := ready(t, tfPlan(restorePath, 2), tfShow(restorePath, `x`))

		_, err, _ := runStage(t, h, fixtureArgs("oob-restore"), oobRestore)
		require.ErrorIs(t, err, replica.ErrResponse)
	})

	single := logsChange()
	afterOf(single)["security_group_ids"] = logWriteSG

	doubled := logsChange()
	afterOf(doubled)["subnet_ids"] = []string{subnetA, subnetC, subnetC}

	twice := strings.Replace(planJSON(t, logsChange(), s3Change()), `"actions":["update"]`, `"actions":["delete","create"],"actions":["update"]`, 1)
	require.Contains(t, twice, `"actions":["delete","create"],"actions":["update"]`)

	for name, plan := range map[string]string{
		"復元の後の Security Group が単一の文字列": planJSON(t, single, s3Change()),
		"復元の後の subnet が重なった配列":         planJSON(t, doubled, s3Change()),
		"actions が二重の show":            twice,
	} {
		t.Run(name+"なら replica.ErrResponse で、apply しない", func(t *testing.T) {
			t.Parallel()

			h := ready(t, tfPlan(restorePath, 2), tfShow(restorePath, plan))

			out, err, _ := runStage(t, h, fixtureArgs("oob-restore"), oobRestore)
			require.ErrorIs(t, err, replica.ErrResponse)
			assert.Empty(t, out)
			assert.Equal(t, 2, h.tf.Used())
		})
	}

	t.Run("oob-inject の書いた ID の file が無ければ、terraform を起動せず replica.ErrPrecondition", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil).withRecord(t, testRecord()).withResult("oob-inject", "0\n")

		_, err, _ := runStage(t, h, fixtureArgs("oob-restore"), oobRestore)
		require.ErrorIs(t, err, replica.ErrPrecondition)
	})

	t.Run("terraform を起動できなければ、その error を返す", func(t *testing.T) {
		t.Parallel()

		apply := tfApply(restorePath, 0)
		apply.Err = replica.ErrTerraform

		_, err, _ := runStage(t, ready(t, tfPlan(restorePath, 2), tfShow(restorePath, restorePlan(t)), apply), fixtureArgs("oob-restore"), oobRestore)
		require.ErrorIs(t, err, replica.ErrTerraform)

		after := tfPlan("", 0)
		after.Err = replica.ErrTerraform

		_, err, _ = runStage(t, ready(t, tfPlan(restorePath, 2), tfShow(restorePath, restorePlan(t)), tfApply(restorePath, 0), after), fixtureArgs("oob-restore"), oobRestore)
		require.ErrorIs(t, err, replica.ErrTerraform)
	})

	for name, h := range map[string]func(t *testing.T) *harness{
		"oob-inject の結果が 1": func(t *testing.T) *harness {
			return newHarness(t, nil).withRecord(t, testRecord()).withResult("oob-inject", "1\n").withTargets()
		},
		"oob-inject の結果が無い": func(t *testing.T) *harness { return newHarness(t, nil).withRecord(t, testRecord()).withTargets() },
		"oob-plan の結果だけが 0（oob-inject は 2）": func(t *testing.T) *harness {
			return newHarness(t, nil).withRecord(t, testRecord()).withResult("oob-plan", "0\n").withResult("oob-inject", "2\n").withTargets()
		},
		"記録が無い": func(t *testing.T) *harness { return newHarness(t, nil).withResult("oob-inject", "0\n").withTargets() },
	} {
		t.Run(name+"なら、terraform を起動せず replica.ErrPrecondition", func(t *testing.T) {
			t.Parallel()

			_, err, _ := runStage(t, h(t), fixtureArgs("oob-restore"), oobRestore)
			require.ErrorIs(t, err, replica.ErrPrecondition)
		})
	}
}

func Test_oobVerify(t *testing.T) {
	t.Parallel()

	restored := func(t *testing.T, r map[string]replicatest.Result) *harness {
		t.Helper()

		return newHarness(t, r).withRecord(t, testRecord()).withResult("oob-restore", "0\n")
	}

	t.Run("5つの service を1回ずつ、available で関連付けが宣言とちょうど同じと報告する（読み取りは1回）", func(t *testing.T) {
		t.Parallel()

		h := restored(t, responses(t))

		out, err, res := runStage(t, h, stageArgs("oob-verify"), oobVerify)
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Equal(t, "✅ ecr.api の endpoint は available で、関連付けは宣言とちょうど同じ\n"+
			"✅ ecr.dkr の endpoint は available で、関連付けは宣言とちょうど同じ\n"+
			"✅ logs の endpoint は available で、関連付けは宣言とちょうど同じ\n"+
			"✅ secretsmanager の endpoint は available で、関連付けは宣言とちょうど同じ\n"+
			"✅ s3 の endpoint は available で、関連付けは宣言とちょうど同じ\n", out)
		assert.Equal(t, []string{kEndpoints}, h.aws.Calls)
	})

	t.Run("帯域外の関連付けが残っていれば、2つの endpoint が NG", func(t *testing.T) {
		t.Parallel()

		r := responses(t)
		r[kEndpoints] = endpointList(t, injectedEps(t))

		out, err, res := runStage(t, restored(t, r), stageArgs("oob-verify"), oobVerify)
		require.NoError(t, err)
		require.ErrorIs(t, res, replica.ErrNG)
		assert.Contains(t, out, "❌ logs の endpoint が、宣言と違う: subnet の集合が違う、Security Group の集合が違う\n")
		assert.Contains(t, out, "❌ s3 の endpoint が、宣言と違う: Route Table の集合が違う\n")
		assert.Equal(t, 3, strings.Count(out, "✅"))
	})

	t.Run("元の subnet と Route Table は戻ったが、予備の subnet と Route Table が残っていれば、2つの endpoint が NG", func(t *testing.T) {
		t.Parallel()

		r := withEndpoints(t, func(m map[string]map[string]any) {
			m["logs"]["SubnetIds"] = []string{subnetA, subnetC, subnetSpare}
			m["s3"]["RouteTableIds"] = []string{routeTable, routeSpare}
		})

		out, err, res := runStage(t, restored(t, r), stageArgs("oob-verify"), oobVerify)
		require.NoError(t, err)
		require.ErrorIs(t, res, replica.ErrNG)
		assert.Contains(t, out, "❌ logs の endpoint が、宣言と違う: subnet の集合が違う\n")
		assert.Contains(t, out, "❌ s3 の endpoint が、宣言と違う: Route Table の集合が違う\n")
		assert.Equal(t, 3, strings.Count(out, "✅"))
	})

	t.Run("戻した後に available でない endpoint は NG", func(t *testing.T) {
		t.Parallel()

		r := withEndpoints(t, func(m map[string]map[string]any) { m["logs"]["State"] = "pending" })

		out, err, res := runStage(t, restored(t, r), stageArgs("oob-verify"), oobVerify)
		require.NoError(t, err)
		require.ErrorIs(t, res, replica.ErrNG)
		assert.Contains(t, out, "❌ logs の endpoint が、宣言と違う: State が available でない\n")
	})

	t.Run("S3 の endpoint を欠けば、集合の欠けの1行だけを出して NG", func(t *testing.T) {
		t.Parallel()

		r := withEndpoints(t, func(m map[string]map[string]any) { delete(m, "s3") })

		out, err, res := runStage(t, restored(t, r), stageArgs("oob-verify"), oobVerify)
		require.NoError(t, err)
		require.ErrorIs(t, res, replica.ErrNG)
		assert.Equal(t, "❌ VPC の endpoint の集合が、宣言の service と違う: 宣言の service の endpoint が欠ける\n", out)
	})

	t.Run("oob-restore の結果が 1（復元を試みて、合わなかった）でも、関連付けを読み、宣言どおりなら OK", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, responses(t)).withRecord(t, testRecord()).withResult("oob-restore", "1\n")

		out, err, res := runStage(t, h, stageArgs("oob-verify"), oobVerify)
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Equal(t, 5, strings.Count(out, "✅"))
		assert.Equal(t, []string{kEndpoints}, h.aws.Calls)
	})

	t.Run("oob-restore の結果が 1 で、帯域外の関連付けが残っていれば NG（判定できない、にしない）", func(t *testing.T) {
		t.Parallel()

		r := responses(t)
		r[kEndpoints] = endpointList(t, injectedEps(t))
		h := newHarness(t, r).withRecord(t, testRecord()).withResult("oob-restore", "1\n")

		out, err, res := runStage(t, h, stageArgs("oob-verify"), oobVerify)
		require.NoError(t, err)
		require.ErrorIs(t, res, replica.ErrNG)
		assert.Equal(t, 2, strings.Count(out, "❌"))
	})

	for name, h := range map[string]func(t *testing.T) *harness{
		"oob-restore の結果が形の外（01）": func(t *testing.T) *harness {
			return newHarness(t, responses(t)).withRecord(t, testRecord()).withResult("oob-restore", "01\n")
		},
		"oob-restore の結果が 2": func(t *testing.T) *harness {
			return newHarness(t, responses(t)).withRecord(t, testRecord()).withResult("oob-restore", "2\n")
		},
		"oob-restore の結果が無い（oob-inject と oob-plan は 0）": func(t *testing.T) *harness {
			return newHarness(t, responses(t)).withRecord(t, testRecord()).withResult("oob-inject", "0\n").withResult("oob-plan", "0\n")
		},
	} {
		t.Run(name+"なら、aws を起動せず replica.ErrPrecondition（復元していない run を合格にしない）", func(t *testing.T) {
			t.Parallel()

			hh := h(t)

			out, err, _ := runStage(t, hh, stageArgs("oob-verify"), oobVerify)
			require.ErrorIs(t, err, replica.ErrPrecondition)
			assert.Empty(t, out)
			assert.Empty(t, hh.aws.Calls)
		})
	}

	for name, c := range map[string]struct {
		r    replicatest.Result
		want error
	}{
		"endpoint が 0 件":      {replicatest.Result{Out: `{"VpcEndpoints":[]}`}, replica.ErrResponse},
		"VpcEndpoints の欄が無い":  {replicatest.Result{Out: `{}`}, replica.ErrResponse},
		"VpcEndpoints が null": {replicatest.Result{Out: `{"VpcEndpoints":null}`}, replica.ErrResponse},
		"NextToken が残る":       {replicatest.Result{Out: `{"VpcEndpoints":[],"NextToken":"t"}`}, replica.ErrResponse},
		"parse できない":          {replicatest.Result{Out: `x`}, replica.ErrResponse},
		"aws の失敗":             {replicatest.Result{Err: replica.ErrAWS}, replica.ErrAWS},
	} {
		t.Run(name+"は、error で返す（合格にしない）", func(t *testing.T) {
			t.Parallel()

			r := responses(t)
			r[kEndpoints] = c.r

			out, err, _ := runStage(t, restored(t, r), stageArgs("oob-verify"), oobVerify)
			require.ErrorIs(t, err, c.want)
			assert.Empty(t, out)
		})
	}

	t.Run("ID の欠けた endpoint は replica.ErrResponse", func(t *testing.T) {
		t.Parallel()

		r := withEndpoints(t, func(m map[string]map[string]any) { delete(m["logs"], "VpcEndpointId") })

		_, err, _ := runStage(t, restored(t, r), stageArgs("oob-verify"), oobVerify)
		require.ErrorIs(t, err, replica.ErrResponse)
	})

	t.Run("記録が無ければ aws を起動せず replica.ErrPrecondition", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil).withResult("oob-restore", "0\n")

		_, err, _ := runStage(t, h, stageArgs("oob-verify"), oobVerify)
		require.ErrorIs(t, err, replica.ErrPrecondition)
		assert.Empty(t, h.aws.Calls)
	})
}
